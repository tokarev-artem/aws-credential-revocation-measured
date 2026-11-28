"""Summarize trial results.

usage: uv run python analyze.py ../results/pilot [--by method,cred,conn] [--csv out.csv]

Per (trial, region, service) row:
  first_denied  first denied call after t0 (s)  -> when revocation starts to bite
  last_ok       last successful call after t0 (s) -> real exposure window
  flaps         successes after a denial
Aggregates: median / p90 / max per group and service.
"""
import argparse
import csv
import json
import statistics
import sys
from pathlib import Path


def rows(results_dir):
    for f in sorted(Path(results_dir).glob("*.json")):
        r = json.loads(f.read_text())
        if not r.get("revocation") or r.get("error"):
            continue
        t0 = r["revocation"]["t0"]
        conn = r["params"].get("conn", "reuse")
        max_s = r["params"]["max_seconds"]
        for region, svcs in r["summary"].items():
            for svc, m in svcs.items():
                if svc == "error":
                    continue
                fd = m.get("first_denied_t1")
                yield {
                    "trial": r["trial_id"],
                    "method": r["method"],
                    "cred": r["cred_type"],
                    "conn": conn,
                    "region": region,
                    "service": svc,
                    "revoked": m["revoked"],
                    "first_denied": round(fd - t0, 2) if fd and fd >= t0 - 1 else None,
                    "last_ok": (m["exposure_s"] or 0.0) if m["revoked"] else float(max_s),
                    "flaps": m["flaps"],
                    "n": m["n"],
                    "throttled": sum(c for k, c in m["codes"].items() if "hrottl" in k or k == "TooManyRequestsException"),
                }


def pct(xs, p):
    xs = sorted(x for x in xs if x is not None)
    if not xs:
        return None
    k = (len(xs) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def fmt(x):
    return "-" if x is None else f"{x:7.1f}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results_dir")
    ap.add_argument("--by", default="method,cred,conn")
    ap.add_argument("--csv")
    args = ap.parse_args()

    data = list(rows(args.results_dir))
    if not data:
        sys.exit("no completed trials")
    if args.csv:
        with open(args.csv, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(data[0]))
            w.writeheader()
            w.writerows(data)

    keys = args.by.split(",")
    groups = {}
    for d in data:
        groups.setdefault(tuple(d[k] for k in keys) + (d["service"],), []).append(d)

    trials = len({d["trial"] for d in data})
    print(f"{trials} trials, {len(data)} region x service measurements\n")
    hdr = f"{' / '.join(keys):<40}{'service':<10}{'n':>3} | {'1st deny p50':>12}{'max':>8} | {'last ok p50':>12}{'p90':>8}{'max':>8} | {'flaps':>5} {'not revoked':>11} {'thr':>5}"
    print(hdr)
    print("-" * len(hdr))
    last = None
    for g in sorted(groups):
        ds = groups[g]
        label = " / ".join(g[:-1])
        if last and label != last:
            print()
        last = label
        fd = [d["first_denied"] for d in ds]
        lo = [d["last_ok"] for d in ds]
        print(
            f"{label:<40}{g[-1]:<10}{len(ds):>3} | {fmt(pct(fd, .5)):>12}{fmt(pct(fd, 1)):>8} | "
            f"{fmt(pct(lo, .5)):>12}{fmt(pct(lo, .9)):>8}{fmt(pct(lo, 1)):>8} | "
            f"{sum(d['flaps'] for d in ds):>5} {sum(not d['revoked'] for d in ds):>11} {sum(d['throttled'] for d in ds):>5}"
        )

    # Headline: per method/cred/conn, worst service per trial (attacker picks the best door)
    print("\nworst-case exposure per trial (max over services & regions), seconds:")
    per = {}
    for d in data:
        per.setdefault((d["method"], d["cred"], d["conn"]), {}).setdefault(d["trial"], []).append(d["last_ok"])
    for k in sorted(per):
        worst = [max(v) for v in per[k].values()]
        print(f"  {' / '.join(k):<38} trials={len(worst)}  p50={fmt(pct(worst, .5))}  max={fmt(max(worst))}")


if __name__ == "__main__":
    main()
