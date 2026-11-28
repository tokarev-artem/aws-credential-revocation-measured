"""Article charts from trial results.

usage: uv run python charts.py ../results/full [--out ../charts]

Writes PNGs (light, static - for the article):
  survival.png  share of (trial, region) still accepting requests vs seconds after revoke,
                one panel per service, kept connection vs new connection per request
  methods.png   per revocation method: median first denial vs median worst-case last success
  regions.png   median last success per region x service (new connection per request)
"""
import argparse
import statistics
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from analyze import rows  # noqa: E402

# Reference palette (dataviz skill), light mode.
SURFACE, TEXT, TEXT2, GRID = "#ffffff", "#191919", "#666666", "#e6e6e6"
CONN_COLOR = {"reuse": "#257de0", "fresh": "#f47230"}  # slots 1, 2
CONN_LABEL = {"reuse": "Kept connection (keep-alive)", "fresh": "New connection per request"}
NEUTRAL = "#9c9c9c"
SEQ = ["#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]
SERVICES = ["iam", "sts", "s3", "ec2", "dynamodb", "lambda"]
SERVICE_LABEL = {"iam": "IAM", "sts": "STS AssumeRole", "s3": "S3 GetObject", "ec2": "EC2 Describe",
                 "dynamodb": "DynamoDB GetItem", "lambda": "Lambda Invoke"}
METHODS = ["delete_key", "inline_deny", "managed_deny", "boundary", "revoke_sessions", "scp"]
METHOD_LABEL = {"delete_key": "Delete access key", "inline_deny": "Inline Deny *",
                "managed_deny": "Attach AWSDenyAll", "boundary": "AWSDenyAll as boundary",
                "revoke_sessions": "Revoke older sessions", "scp": "SCP Deny *"}

plt.rcParams.update({
    "font.family": "sans-serif", "font.size": 10, "text.color": TEXT,
    "axes.edgecolor": GRID, "axes.labelcolor": TEXT2, "axes.facecolor": SURFACE,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8,
    "axes.spines.top": False, "axes.spines.right": False,
    "xtick.color": TEXT2, "ytick.color": TEXT2, "xtick.major.size": 0, "ytick.major.size": 0,
    "figure.facecolor": SURFACE, "savefig.facecolor": SURFACE, "legend.frameon": False,
})


def control(r):
    """delete_key can't end an already-issued STS session: shown separately, not as a revocation."""
    return r["method"] == "delete_key" and r["cred"] == "role_session"


def survival(data, out):
    fig, axes = plt.subplots(2, 3, figsize=(12, 6.6), sharex=True, sharey=True)
    xs = list(range(0, 661, 2))
    for ax, svc in zip(axes.flat, SERVICES):
        for conn in ("reuse", "fresh"):
            v = [r["last_ok"] for r in data if r["service"] == svc and r["conn"] == conn]
            if not v:
                continue
            ys = [100 * sum(x > t for x in v) / len(v) for t in xs]
            ax.plot(xs, ys, color=CONN_COLOR[conn], lw=2, label=CONN_LABEL[conn])
        ax.set_title(SERVICE_LABEL[svc], loc="left", fontsize=11, color=TEXT, fontweight="bold")
        ax.set_xticks(range(0, 661, 120))
        ax.set_ylim(0, 102)
        ax.yaxis.set_major_formatter(lambda y, _: f"{y:.0f}%")
    for ax in axes[1]:
        ax.set_xlabel("seconds after revocation")
    for ax in axes[:, 0]:
        ax.set_ylabel("still accepting requests")
    h, l = axes.flat[0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper right", ncol=2, bbox_to_anchor=(0.99, 0.995))
    fig.suptitle("Share of revoked credentials still working, by service", x=0.01, ha="left",
                 fontsize=13, fontweight="bold")
    fig.text(0.01, 0.935, f"n = {len({r['trial'] for r in data})} trials x 6 regions, "
             "all revocation methods pooled", color=TEXT2, fontsize=9)
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    fig.savefig(out / "survival.png", dpi=200)
    plt.close(fig)


def methods(data, out):
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.2), sharey=True)
    for ax, conn in zip(axes, ("reuse", "fresh")):
        for i, m in enumerate(METHODS):
            sel = [r for r in data if r["method"] == m and r["conn"] == conn]
            if not sel:
                continue
            fd = statistics.median(r["first_denied"] for r in sel if r["first_denied"] is not None)
            worst = defaultdict(float)
            for r in sel:
                worst[r["trial"]] = max(worst[r["trial"]], r["last_ok"])
            lo = statistics.median(worst.values())
            y = len(METHODS) - 1 - i
            ax.plot([fd, lo], [y, y], color=GRID, lw=3, solid_capstyle="round", zorder=1)
            ax.scatter([fd], [y], s=64, color=NEUTRAL, zorder=2, edgecolor=SURFACE, linewidth=2)
            ax.scatter([lo], [y], s=64, color=CONN_COLOR[conn], zorder=2, edgecolor=SURFACE, linewidth=2)
            ax.annotate(f"{fd:.0f} s", (fd, y), xytext=(0, 9), textcoords="offset points",
                        ha="center", fontsize=8.5, color=TEXT2)
            ax.annotate(f"{lo:.0f} s", (lo, y), xytext=(0, 9), textcoords="offset points",
                        ha="center", fontsize=8.5, color=TEXT)
        ax.set_title(CONN_LABEL[conn], loc="left", fontsize=11, fontweight="bold")
        ax.set_xlim(-10, 680)
        ax.set_ylim(-0.6, len(METHODS) - 0.4)
        ax.set_xlabel("seconds after revocation (median across trials)")
        ax.grid(axis="y", visible=False)
    axes[0].set_yticks(range(len(METHODS)), [METHOD_LABEL[m] for m in reversed(METHODS)])
    fig.legend(handles=[
        plt.Line2D([], [], marker="o", ls="", color=NEUTRAL, markersize=8, label="first request denied"),
        plt.Line2D([], [], marker="o", ls="", color=CONN_COLOR["reuse"], markersize=8,
                   label="last success, kept connection"),
        plt.Line2D([], [], marker="o", ls="", color=CONN_COLOR["fresh"], markersize=8,
                   label="last success, new connection per request"),
    ], loc="lower center", ncol=3, bbox_to_anchor=(0.5, -0.01))
    fig.text(0.5, 0.075, "last success = worst service and region in each trial, median across trials",
             ha="center", color=TEXT2, fontsize=8.5)
    fig.suptitle("Revocation starts in seconds and ends in minutes, whatever the method", x=0.01,
                 ha="left", fontsize=13, fontweight="bold")
    fig.tight_layout(rect=(0, 0.1, 1, 0.95))
    fig.savefig(out / "methods.png", dpi=200)
    plt.close(fig)


def regions(data, out, conn="fresh"):
    sel = [r for r in data if r["conn"] == conn]
    regs = sorted({r["region"] for r in sel})
    grid = [[statistics.median([r["last_ok"] for r in sel if r["region"] == g and r["service"] == s] or [0])
             for s in SERVICES] for g in regs]
    fig, ax = plt.subplots(figsize=(9, 4.2))
    cmap = matplotlib.colors.LinearSegmentedColormap.from_list("seq", SEQ)
    im = ax.imshow(grid, cmap=cmap, vmin=0, vmax=600, aspect="auto")
    for i, row in enumerate(grid):
        for j, v in enumerate(row):
            ax.text(j, i, f"{v:.0f}", ha="center", va="center", fontsize=9.5,
                    color="#ffffff" if v > 330 else TEXT)
    ax.set_xticks(range(len(SERVICES)), [SERVICE_LABEL[s].replace(" ", "\n", 1) for s in SERVICES])
    ax.set_yticks(range(len(regs)), regs)
    ax.grid(False)
    for s in ax.spines.values():
        s.set_visible(False)
    cb = fig.colorbar(im, ax=ax, fraction=0.04, pad=0.02)
    cb.outline.set_visible(False)
    cb.set_label("seconds", color=TEXT2)
    ax.set_title(f"Median seconds until the last successful request, by region\n"
                 f"({CONN_LABEL[conn].lower()})", loc="left", fontsize=12, fontweight="bold")
    fig.tight_layout()
    fig.savefig(out / f"regions-{conn}.png", dpi=200)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results")
    ap.add_argument("--out", default="../charts")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    data = [r for r in rows(a.results) if not control(r)]
    survival(data, out)
    methods(data, out)
    regions(data, out, "fresh")
    regions(data, out, "reuse")
    print(f"{len(data)} rows -> {out}/")


if __name__ == "__main__":
    main()
