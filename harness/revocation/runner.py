"""Run one revocation trial end to end.

  1. measure laptop clock offset vs Amazon Time Sync
  2. create a fresh principal, wait until it is consistently authorized everywhere
  3. start the probe Lambda in every region (chained 14-min segments)
  4. after a baseline, revoke -> t0
  5. wait until every region reports stable denial (or the max duration)
  6. delete the principal (+ SCP), write results/<trial_id>.json
"""
import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import NoCredentialsError

from probe import probe_calls as pc
from revocation import methods, principals
from revocation.ntp import ntp_offset

HARNESS_DIR = Path(__file__).resolve().parent.parent
TARGETS_FILE = HARNESS_DIR / "targets.json"

LAMBDA_CFG = Config(
    retries={"max_attempts": 1},  # never retry: a retried invoke would run a duplicate probe
    read_timeout=960,
    connect_timeout=10,
    tcp_keepalive=True,
)


import threading

_ctx = threading.local()


def log(msg):
    prefix = getattr(_ctx, "prefix", "")
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {prefix}{msg}", flush=True)


def load_targets():
    if not TARGETS_FILE.exists():
        sys.exit(f"{TARGETS_FILE} missing - run terraform apply in infra/harness first")
    return json.loads(TARGETS_FILE.read_text())


# --------------------------------------------------------------------------- auth
def _is_auth_error(e):
    from botocore.exceptions import (
        ClientError,
        NoCredentialsError,
        SSOTokenLoadError,
        TokenRetrievalError,
        UnauthorizedSSOTokenError,
    )

    if isinstance(e, (SSOTokenLoadError, UnauthorizedSSOTokenError, TokenRetrievalError, NoCredentialsError)):
        return True
    if isinstance(e, ClientError):
        return e.response["Error"]["Code"] in ("ExpiredToken", "ExpiredTokenException", "UnrecognizedClientException")
    return False


def with_auth_retry(fn, max_hours=14):
    """Run fn(); if our own SSO login has expired, wait for `aws sso login` and retry."""
    deadline = time.time() + max_hours * 3600
    warned = False
    while True:
        try:
            return fn()
        except Exception as e:  # noqa: BLE001
            if not _is_auth_error(e) or time.time() > deadline:
                raise
            if not warned:
                log(f"AUTH EXPIRED ({type(e).__name__}) - run: aws sso login   (waiting)")
                warned = True
            time.sleep(60)


def frozen_session(profile, min_minutes=45):
    """A session with fixed credentials that stay valid for the whole trial.

    A new boto3 Session fetches fresh role credentials (60 min for our permission sets).
    Freezing them means an SSO login that expires mid-trial can't break the timed part
    (revoke, probe invokes, segment chaining). Waits for `aws sso login` if needed."""
    def get():
        s = boto3.Session(profile_name=profile)
        c = s.get_credentials()
        if c is None:
            raise NoCredentialsError()
        fc = c.get_frozen_credentials()
        exp = getattr(c, "_expiry_time", None)
        if exp is not None:
            left = (exp - datetime.now(timezone.utc)).total_seconds() / 60
            if left < min_minutes:
                raise RuntimeError(f"{profile}: role credentials last only {left:.0f} min (< {min_minutes})")
        return boto3.Session(aws_access_key_id=fc.access_key, aws_secret_access_key=fc.secret_key,
                             aws_session_token=fc.token, region_name=s.region_name)
    return with_auth_retry(get)


def wait_for_auth(profiles):
    for prof in profiles:
        with_auth_retry(lambda: boto3.Session(profile_name=prof).client("sts").get_caller_identity())


# --------------------------------------------------------------------------- warm-up
def warmup(p, regions, services, cfg, min_wait, rounds=3, timeout=300):
    """Block until the new principal is authorized for every probe in every region,
    `rounds` times in a row. New principals are eventually consistent too."""
    def factory():
        return boto3.Session(
            aws_access_key_id=p.creds["AccessKeyId"],
            aws_secret_access_key=p.creds["SecretAccessKey"],
            aws_session_token=p.creds.get("SessionToken"),
        )

    # Warm-up always uses fresh connections so it can't be fooled by a cached decision.
    calls = {r: pc.build_calls(factory, r, cfg["regions"][r], conn="fresh") for r in regions}
    time.sleep(min_wait)
    deadline = time.time() + timeout
    streak = 0
    with ThreadPoolExecutor(16) as ex:
        while streak < rounds:
            futs = {ex.submit(pc.call_once, calls[r][s]): (r, s) for r in regions for s in services}
            bad = {futs[f]: f.result() for f in futs if f.result() != "OK"}
            if bad:
                streak = 0
                if time.time() > deadline:
                    raise RuntimeError(f"principal never became fully authorized: {bad}")
                log(f"  warm-up: {len(bad)} probes not OK yet, e.g. {next(iter(bad.items()))}")
            else:
                streak += 1
            time.sleep(2)


# --------------------------------------------------------------------------- probes
def run_region(lam, function_name, base, overall_deadline, offset):
    segments, state, seg = [], None, 0
    while True:
        payload = dict(base, segment=seg, state=state)
        resp = lam.invoke(FunctionName=function_name, Payload=json.dumps(payload).encode())
        body = json.loads(resp["Payload"].read())
        if resp.get("FunctionError"):
            return {"error": body, "segments": segments}
        segments.append(body)
        state = body["state"]
        if body["stopped"] or time.time() + offset >= overall_deadline - 5:
            return {"segments": segments}
        seg += 1


def merge_segments(segments):
    merged = {}
    for seg in segments:
        for svc, s in seg["summary"].items():
            m = merged.setdefault(
                svc,
                {"n": 0, "codes": {}, "last_ok_t1": None, "first_denied_t1": None, "flaps": 0},
            )
            m["n"] += s["n"]
            for code, c in s["codes"].items():
                m["codes"][code] = m["codes"].get(code, 0) + c
            if s["last_ok_t1"] is not None:
                m["last_ok_t1"] = max(m["last_ok_t1"] or 0, s["last_ok_t1"])
            if m["first_denied_t1"] is None and s["first_denied_t1"] is not None:
                m["first_denied_t1"] = s["first_denied_t1"]
            m["flaps"] += s["flaps"]
            m["last_class"] = s["last_class"]
    return merged


def summarize(region_results, t0):
    out = {}
    for region, res in region_results.items():
        if "error" in res:
            out[region] = {"error": res["error"]}
        merged = merge_segments(res.get("segments", []))
        for svc, m in merged.items():
            m["exposure_s"] = (
                round(m["last_ok_t1"] - t0, 3) if m["last_ok_t1"] is not None else None
            )
            m["revoked"] = m.get("last_class") == "denied"
        out.setdefault(region, {}).update(merged)
    return out


def print_table(summary, services, max_seconds):
    regions = list(summary)
    print("\nexposure after t0 (seconds, last successful call - t0):")
    print(f"{'service':<10}" + "".join(f"{r:>16}" for r in regions))
    for svc in services:
        row = f"{svc:<10}"
        for r in regions:
            m = summary[r].get(svc)
            if not m:
                cell = "-"
            elif not m["revoked"]:
                cell = f">{max_seconds}s"
            elif m["exposure_s"] is None:
                cell = "never ok"
            else:
                cell = f"{m['exposure_s']:.2f}"
                if m["flaps"]:
                    cell += f" ({m['flaps']}f)"
            row += f"{cell:>16}"
        print(row)
    print()


# --------------------------------------------------------------------------- trial
def run_trial(args):
    cfg = load_targets()
    methods.validate(args.method, args.cred)
    regions = args.regions or list(cfg["regions"])
    services = args.services or list(pc.SERVICES)
    max_seconds = int(args.max_minutes * 60)

    target = frozen_session(args.profile)
    iam = target.client("iam")
    org = frozen_session(args.mgmt_profile).client("organizations") if args.method == "scp" else None
    pools = cfg.get("probe_pools") or [{"name": "target", "profile": args.profile, "function": "rev-probe"}]
    pool = pools[getattr(args, "pool", 0) or 0]
    pool_session = frozen_session(pool["profile"])
    lams = {r: pool_session.client("lambda", region_name=r, config=LAMBDA_CFG) for r in regions}

    try:
        offset, rtt = ntp_offset()
        log(f"clock offset vs time.aws.com: {offset * 1000:+.1f} ms (rtt {rtt * 1000:.1f} ms)")
    except OSError as e:
        offset, rtt = 0.0, None
        log(f"WARNING: NTP failed ({e}); assuming laptop clock is correct")

    trial_id = principals.new_trial_id()
    _ctx.prefix = f"{trial_id} {args.method}/{args.cred}/{args.conn}: "
    log(f"start, regions={','.join(regions)}")
    p, rev, region_results, error = None, {}, {}, None
    started = time.time()
    try:
        p = principals.create(
            iam, trial_id, args.cred, cfg["probe_policy_arn"], args.method,
            session_seconds=max_seconds + args.warmup + 1800,
        )
        log(f"created {p.target_arn}; warming up")
        if "s3_presigned" in services:
            # Signed before revocation, like a download link an app already handed out.
            key_session = boto3.Session(
                aws_access_key_id=p.creds["AccessKeyId"],
                aws_secret_access_key=p.creds["SecretAccessKey"],
                aws_session_token=p.creds.get("SessionToken"),
            )
            for r in regions:
                cfg["regions"][r]["presigned_url"] = pc.presign(key_session, r, cfg["regions"][r])
        warmup(p, regions, services, cfg, args.warmup)
        log("principal authorized everywhere; starting probes")

        now_true = time.time() + offset
        overall_deadline = now_true + args.baseline + max_seconds
        base = {
            "trial_id": trial_id,
            "creds": p.creds,
            "services": services,
            "conn": args.conn,
            "interval": args.interval,
            "intervals": {"iam": args.iam_interval},
            "stop_after": args.stop_after,
            "min_until": now_true + args.baseline + args.min_seconds,
            "overall_deadline": overall_deadline,
        }
        with ThreadPoolExecutor(len(regions)) as ex:
            futs = {
                ex.submit(
                    run_region, lams[r], pool["function"],
                    {**base, "presigned_url": cfg["regions"][r].get("presigned_url")},
                    overall_deadline, offset
                ): r
                for r in regions
            }
            time.sleep(args.baseline)
            rev = methods.revoke(args.method, p, iam, org, cfg["account_id"])
            log(f"REVOKED via {args.method} (API latency {(rev['t_return'] - rev['t_send']) * 1000:.0f} ms); probing")
            for f in as_completed(futs):
                r = futs[f]
                try:
                    region_results[r] = f.result()
                except Exception as e:  # noqa: BLE001
                    region_results[r] = {"error": repr(e)}
                if "error" in region_results[r]:
                    log(f"  {r} PROBE ERROR: {str(region_results[r]['error'])[:200]}")
                else:
                    log(f"  {r} done ({len(region_results[r].get('segments', []))} segment(s))")
            bad = [r for r, res in region_results.items() if "error" in res]
            if bad:
                raise RuntimeError(f"probe failed in {bad}")
    except BaseException as e:
        error = repr(e)
        raise
    finally:
        if rev.get("scp_id"):
            with_auth_retry(lambda: methods.cleanup_scp(
                boto3.Session(profile_name=args.mgmt_profile).client("organizations"),
                rev["scp_id"], cfg["account_id"]))
        if p:
            # fresh profile session: the frozen trial credentials may have expired by now
            with_auth_retry(lambda: principals.destroy(boto3.Session(profile_name=args.profile).client("iam"), p))
            log("principal deleted")

        t0 = rev["t_return"] + offset if rev else None
        summary = summarize(region_results, t0) if t0 else {}
        record = {
            "trial_id": trial_id,
            "method": args.method,
            "cred_type": args.cred,
            "regions": regions,
            "services": services,
            "params": {
                "conn": args.conn,
                "interval": args.interval,
                "iam_interval": args.iam_interval,
                "stop_after": args.stop_after,
                "min_seconds": args.min_seconds,
                "max_seconds": max_seconds,
                "baseline": args.baseline,
            },
            "clock": {"offset": offset, "rtt": rtt},
            "probe_pool": pool["name"],
            "principal": {"target_arn": p.target_arn if p else None},
            "revocation": (
                {
                    "t0_send": rev["t_send"] + offset,
                    "t0": t0,
                    "api_latency": rev["t_return"] - rev["t_send"],
                    **{k: v for k, v in rev.items() if k not in ("t_send", "t_return")},
                }
                if rev
                else None
            ),
            "wall_seconds": time.time() - started,
            "error": error,
            "summary": summary,
            "region_results": region_results,
        }
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"{trial_id}.json"
        path.write_text(json.dumps(record, indent=1))
        log(f"wrote {path}")

    if not getattr(args, "quiet", False):
        print_table(summary, services, max_seconds)
    return record


# --------------------------------------------------------------------------- batch
def run_batch(args):
    """Run every (method, cred, conn) combination `args.trials` times, in random
    order, `args.concurrency` trials at a time. Trials are independent: each has
    its own principal ARN, so caches and deny policies can't leak between them."""
    import copy
    import queue
    import random

    CONTROL = ("delete_key", "role_session")  # known not to revoke; fewer trials
    combos = [
        (m, c, conn)
        for c, ms in methods.METHODS.items()
        if not args.creds or c in args.creds
        for m in ms
        if not args.methods or m in args.methods
        for conn in args.conns
    ]
    jobs = [
        combo
        for combo in combos
        for _ in range(args.control_trials if combo[:2] == CONTROL else args.trials)
    ]
    random.shuffle(jobs)

    # Probe pool slots: each running trial holds one slot in one account.
    cfg = load_targets()
    pools = cfg.get("probe_pools") or [{"name": "target", "profile": args.profile, "slots": args.concurrency}]
    slots = queue.Queue()
    for i, pl in enumerate(pools):
        for _ in range(pl["slots"]):
            slots.put(i)
    concurrency = min(args.concurrency, slots.qsize())
    profiles = sorted({args.profile, args.mgmt_profile} | {pl["profile"] for pl in pools})
    log(
        f"batch: {len(jobs)} trials ({len(combos)} combos), concurrency {concurrency}, "
        f"pools {[(pl['name'], pl['slots']) for pl in pools]}"
    )

    scp_slots = threading.Semaphore(args.max_scp)
    done, failed = [], []
    lock = threading.Lock()

    def one(i, combo):
        method, cred, conn = combo
        time.sleep(min(i, concurrency) * args.stagger)  # spread out the first wave
        sem = scp_slots if method == "scp" else None
        pool_idx = None
        try:
            if sem:
                sem.acquire()  # before taking a pool slot, so waiting SCP trials don't hog slots
            pool_idx = slots.get()
            wait_for_auth(profiles)
            a = copy.copy(args)
            a.method, a.cred, a.conn, a.quiet, a.pool = method, cred, conn, True, pool_idx
            run_trial(a)
            with lock:
                done.append(combo)
        except Exception as e:  # noqa: BLE001 - one bad trial must not stop the batch
            with lock:
                failed.append((combo, repr(e)))
            log(f"FAILED {combo}: {e!r}")
        finally:
            if pool_idx is not None:
                slots.put(pool_idx)
            if sem:
                sem.release()
            _ctx.prefix = ""
            log(f"progress: {len(done)} ok, {len(failed)} failed, {len(jobs) - len(done) - len(failed)} left")

    with ThreadPoolExecutor(concurrency) as ex:
        list(ex.map(lambda ij: one(*ij), enumerate(jobs)))

    log(f"BATCH COMPLETE: {len(done)} ok, {len(failed)} failed")
    for combo, err in failed:
        log(f"  failed {combo}: {err}")


# --------------------------------------------------------------------------- cleanup
TRIAL_NAME = re.compile(r"^rev-\d{14}-[0-9a-f]{4}(-r)?$")


def cleanup_orphans(args):
    """Delete leftover trial users/roles/SCPs (e.g. after a crash or Ctrl-C)."""
    cfg = load_targets()
    iam = boto3.Session(profile_name=args.profile).client("iam")
    for page in iam.get_paginator("list_roles").paginate():
        for r in page["Roles"]:
            if TRIAL_NAME.match(r["RoleName"]):
                log(f"deleting role {r['RoleName']}")
                principals.delete_role(iam, r["RoleName"])
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            if TRIAL_NAME.match(u["UserName"]):
                log(f"deleting user {u['UserName']}")
                principals.delete_user(iam, u["UserName"])
    org = boto3.Session(profile_name=args.mgmt_profile).client("organizations")
    for page in org.get_paginator("list_policies").paginate(Filter="SERVICE_CONTROL_POLICY"):
        for pol in page["Policies"]:
            if re.match(r"^rev-\d{14}-[0-9a-f]{4}$", pol["Name"]):
                for t in org.list_targets_for_policy(PolicyId=pol["Id"])["Targets"]:
                    org.detach_policy(PolicyId=pol["Id"], TargetId=t["TargetId"])
                log(f"deleting SCP {pol['Name']}")
                org.delete_policy(PolicyId=pol["Id"])
    log(f"cleanup done (account {cfg['account_id']})")
