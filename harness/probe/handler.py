"""Probe Lambda: hammer every service in this region with the given credentials.

One invocation == one segment (Lambda max is 15 min). The orchestrator chains
segments, passing `state` along, until access has been stably denied.

Event:
{
  "trial_id": "...", "segment": 0,
  "creds": {"AccessKeyId", "SecretAccessKey", "SessionToken"?},
  "services": [...], "interval": 0.1, "intervals": {"iam": 0.5},
  "overall_deadline": <epoch>, "min_until": <epoch>, "stop_after": 300,
  "state": {...} | null
}
"""
import gzip
import json
import os
import threading
import time

import boto3

import probe_calls as pc

REGION = os.environ["AWS_REGION"]
RESULTS_BUCKET = os.environ["RESULTS_BUCKET"]
TARGETS = {
    "bucket": os.environ["PROBE_BUCKET"],
    "key": os.environ["PROBE_KEY"],
    "table": os.environ["PROBE_TABLE"],
    "function": os.environ["PROBE_FUNCTION"],
    "assume_role_arn": os.environ["ASSUME_ROLE_ARN"],
}

_results_s3 = boto3.client("s3")  # uses the Lambda execution role, never the test creds


def handler(event, context):
    started = time.time()
    creds = event["creds"]
    conn = event.get("conn", "reuse")
    calls = pc.build_calls(
        lambda: boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds.get("SessionToken"),
            region_name=REGION,
        ),
        REGION,
        {**TARGETS, "presigned_url": event.get("presigned_url")},
        conn=conn,
    )
    services = event.get("services") or list(pc.SERVICES)
    default_interval = float(event.get("interval", 0.1))
    intervals = event.get("intervals") or {}
    stop_after = float(event.get("stop_after", 300))
    min_until = float(event.get("min_until", 0))
    state = event.get("state") or {"last_ok": None, "any_denied": False, "last_class": {}}

    # Leave 30 s to upload results before Lambda's hard timeout.
    deadline = min(
        float(event["overall_deadline"]),
        started + context.get_remaining_time_in_millis() / 1000 - 30,
    )

    stop = threading.Event()
    lock = threading.Lock()
    shared = {"last_ok": state["last_ok"], "any_denied": state["any_denied"]}
    records = {s: [] for s in services}

    def worker(svc):
        fn = calls[svc]
        interval = float(intervals.get(svc, default_interval))
        rec = records[svc]
        nxt = time.time()
        while not stop.is_set():
            wait = nxt - time.time()
            if wait > 0 and stop.wait(wait):
                break
            t1 = time.time()
            code = pc.call_once(fn)
            t2 = time.time()
            rec.append((round(t1, 4), round(t2, 4), code))
            cls = pc.classify(code)
            if cls == "ok":
                with lock:
                    shared["last_ok"] = max(shared["last_ok"] or 0, t1)
            elif cls == "denied":
                with lock:
                    shared["any_denied"] = True
            nxt = max(nxt + interval, t2)

    threads = [threading.Thread(target=worker, args=(s,), daemon=True) for s in services]
    for t in threads:
        t.start()

    reason = "deadline"
    while True:
        now = time.time()
        if now >= deadline:
            break
        with lock:
            last_ok, any_denied = shared["last_ok"], shared["any_denied"]
        if any_denied and now >= min_until:
            if last_ok is not None and now - last_ok >= stop_after:
                reason = "stable_denied"
                break
            if last_ok is None and now - started >= stop_after:
                reason = "never_ok"
                break
        time.sleep(0.5)

    stop.set()
    for t in threads:
        t.join(timeout=10)

    raw_key = f"raw/{event['trial_id']}/{REGION}/seg{int(event.get('segment', 0)):02d}.jsonl.gz"
    lines = (
        json.dumps({"svc": svc, "t1": t1, "t2": t2, "code": code}, separators=(",", ":"))
        for svc, rec in records.items()
        for t1, t2, code in rec
    )
    _results_s3.put_object(
        Bucket=RESULTS_BUCKET,
        Key=raw_key,
        Body=gzip.compress("\n".join(lines).encode()),
        ContentType="application/x-ndjson",
        ContentEncoding="gzip",
    )

    summary = {
        svc: _summarize(rec, state["last_class"].get(svc)) for svc, rec in records.items()
    }
    return {
        "region": REGION,
        "conn": conn,
        "segment": event.get("segment", 0),
        "reason": reason,
        "stopped": reason in ("stable_denied", "never_ok"),
        "started": started,
        "ended": time.time(),
        "raw_key": raw_key,
        "summary": summary,
        "state": {
            "last_ok": shared["last_ok"],
            "any_denied": shared["any_denied"],
            "last_class": {svc: s["last_class"] for svc, s in summary.items()},
        },
    }


def _summarize(rec, prev_class):
    s = {
        "n": len(rec),
        "codes": {},
        "first_t1": None,
        "last_ok_t1": None,
        "last_ok_t2": None,
        "first_denied_t1": None,
        "flaps": 0,
    }
    prev = prev_class
    for t1, t2, code in rec:
        s["codes"][code] = s["codes"].get(code, 0) + 1
        if s["first_t1"] is None:
            s["first_t1"] = t1
        cls = pc.classify(code)
        if cls == "ok":
            s["last_ok_t1"], s["last_ok_t2"] = t1, t2
            if prev == "denied":
                s["flaps"] += 1
        elif cls == "denied" and s["first_denied_t1"] is None:
            s["first_denied_t1"] = t1
        if cls in ("ok", "denied"):
            prev = cls
    s["last_class"] = prev
    return s
