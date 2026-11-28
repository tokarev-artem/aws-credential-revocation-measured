import argparse
import os

from revocation.methods import METHODS
from revocation.runner import cleanup_orphans, run_batch, run_trial

ALL_METHODS = sorted({m for ms in METHODS.values() for m in ms})


def main():
    ap = argparse.ArgumentParser(prog="python -m revocation")
    ap.add_argument("--profile", default=os.environ.get("REVOCATION_PROFILE", "revocation-target"),
                    help="target account profile (env REVOCATION_PROFILE)")
    ap.add_argument("--mgmt-profile", default=os.environ.get("REVOCATION_MGMT_PROFILE", "management"),
                    help="Organizations management profile, for SCP trials (env REVOCATION_MGMT_PROFILE)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("trial", help="run revocation trial(s)")
    t.add_argument("--method", required=True, choices=ALL_METHODS)
    t.add_argument("--cred", required=True, choices=list(METHODS))
    t.add_argument("--regions", type=lambda s: s.split(","), help="comma-separated (default: all)")
    t.add_argument("--services", type=lambda s: s.split(","), help="comma-separated (default: all)")
    t.add_argument("--conn", choices=["reuse", "fresh"], default="reuse",
                   help="reuse HTTP keep-alive connections, or open a new one per request")
    t.add_argument("--trials", type=int, default=1)
    t.add_argument("--pool", type=int, default=0, help="index into probe_pools in targets.json")
    t.add_argument("--interval", type=float, default=0.1, help="seconds between probes per service")
    t.add_argument("--iam-interval", type=float, default=0.5, help="IAM is global: probe it slower")
    t.add_argument("--stop-after", type=float, default=300, help="stop N s after the last success")
    t.add_argument("--min-seconds", type=float, default=60, help="never stop earlier than this after t0")
    t.add_argument("--max-minutes", type=float, default=15)
    t.add_argument("--baseline", type=float, default=15, help="probe before revoking (s)")
    t.add_argument("--warmup", type=float, default=30, help="min wait after creating principal (s)")
    t.add_argument("--out", default="results")

    b = sub.add_parser("batch", help="run the method x cred x conn matrix, several trials in parallel",
                       parents=[], conflict_handler="resolve")
    for action in t._actions:  # inherit every trial option
        if action.dest in ("help", "method", "cred", "conn"):
            continue
        b._add_action(action)
    b.add_argument("--methods", type=lambda s: s.split(","), help="subset of methods (default: all)")
    b.add_argument("--creds", type=lambda s: s.split(","), help="subset of cred types (default: all)")
    b.add_argument("--conns", type=lambda s: s.split(","), default=["reuse", "fresh"])
    b.add_argument("--concurrency", type=int, default=8, help="capped by total probe pool slots")
    b.add_argument("--control-trials", type=int, default=5,
                   help="trials for delete_key/role_session (known not to revoke)")
    b.add_argument("--max-scp", type=int, default=3, help="max concurrent SCP trials (5 SCPs/account limit)")
    b.add_argument("--stagger", type=float, default=20, help="seconds between first-wave starts")

    sub.add_parser("cleanup", help="delete leftover trial users, roles and SCPs")

    args = ap.parse_args()
    if args.cmd == "cleanup":
        cleanup_orphans(args)
        return
    if args.cmd == "batch":
        run_batch(args)
        return
    for i in range(args.trials):
        if args.trials > 1:
            print(f"\n===== trial {i + 1}/{args.trials} =====")
        run_trial(args)


if __name__ == "__main__":
    main()
