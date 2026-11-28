"""Architecture diagram for the article. usage: uv run python diagram.py [--out ../charts]"""
import argparse
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

TEXT, TEXT2, LINE = "#191919", "#666666", "#9c9c9c"
BLUE, BLUE_BG = "#257de0", "#eaf3fe"
ORANGE, ORANGE_BG = "#f47230", "#fef1ea"
GRAY_BG = "#f4f4f4"


def box(ax, x, y, w, h, title, sub="", fc=GRAY_BG, ec=LINE, tc=TEXT):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=0.12",
                                fc=fc, ec=ec, lw=1.4))
    ax.text(x + w / 2, y + h / 2 + (0.13 if sub else 0), title, ha="center", va="center",
            fontsize=10.5, fontweight="bold", color=tc)
    if sub:
        ax.text(x + w / 2, y + h / 2 - 0.2, sub, ha="center", va="center", fontsize=8.5, color=TEXT2)


def arrow(ax, a, b, label="", color=LINE, rad=0.0, lx=0, ly=0.12):
    ax.add_patch(FancyArrowPatch(a, b, arrowstyle="-|>", mutation_scale=12, lw=1.4, color=color,
                                 connectionstyle=f"arc3,rad={rad}"))
    if label:
        ax.text((a[0] + b[0]) / 2 + lx, (a[1] + b[1]) / 2 + ly, label, ha="center", va="bottom",
                fontsize=8.5, color=TEXT2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="../charts")
    out = Path(ap.parse_args().out)
    out.mkdir(parents=True, exist_ok=True)

    fig, ax = plt.subplots(figsize=(12, 5.6))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 5.35)
    ax.axis("off")

    # orchestrator
    box(ax, 0.2, 2.2, 2.3, 1.2, "Orchestrator", "laptop, Python\nNTP-corrected clock")

    # IAM / Organizations
    box(ax, 3.4, 4.2, 2.6, 1.0, "IAM / Organizations", "create principal, then revoke", BLUE_BG, BLUE)
    arrow(ax, (1.35, 3.4), (3.4, 4.7), "1  create   3  revoke at t0", rad=-0.15, lx=-0.35, ly=0.12)

    # probe lambdas, 6 regions
    ax.add_patch(FancyBboxPatch((3.4, 0.5), 3.6, 3.2, boxstyle="round,pad=0,rounding_size=0.15",
                                fc="none", ec=LINE, lw=1, ls=(0, (4, 3))))
    ax.text(3.55, 3.5, "Probe Lambdas, 6 regions in parallel", fontsize=9, color=TEXT2, va="center")
    regions = ["us-east-1", "us-west-2", "eu-central-1", "eu-west-2", "ap-southeast-1", "sa-east-1"]
    for i, r in enumerate(regions):
        x = 3.6 + (i % 2) * 1.7
        y = 2.45 - (i // 2) * 0.85
        box(ax, x, y, 1.5, 0.65, r, "", ORANGE_BG, ORANGE)
    arrow(ax, (2.5, 2.8), (3.4, 2.8), "", lx=0, ly=0.1)
    ax.text(2.95, 2.95, "2  start", ha="center", fontsize=8.5, color=TEXT2)

    # services
    box(ax, 8.0, 1.4, 3.7, 2.4, "", "")
    ax.text(9.85, 3.5, "AWS services, same region", ha="center", fontsize=10.5, fontweight="bold", color=TEXT)
    svcs = ["S3 GetObject  ·  presigned URL", "DynamoDB GetItem", "Lambda Invoke", "EC2 DescribeInstances",
            "IAM ListAccountAliases", "STS AssumeRole"]
    for i, s in enumerate(svcs):
        ax.text(8.25, 3.1 - i * 0.28, s, fontsize=9, color=TEXT, va="center")
    arrow(ax, (7.0, 2.6), (8.0, 2.6), "every 100 ms,\ntrial credentials", lx=0, ly=0.08)
    ax.text(7.5, 2.15, "OK / denied", ha="center", fontsize=8.5, color=TEXT2)

    # results
    box(ax, 8.0, 0.1, 3.7, 0.9, "S3 results bucket", "every request: start, end, result (JSONL)")
    arrow(ax, (7.0, 0.75), (8.0, 0.55), "4  raw\nrecords", lx=0, ly=0.08)
    arrow(ax, (3.4, 1.5), (1.35, 2.2), "summary", rad=-0.15, lx=-0.2, ly=-0.35)

    fig.suptitle("How a trial works", x=0.02, ha="left", fontsize=13, fontweight="bold")
    fig.tight_layout(rect=(0, 0, 1, 0.97))
    fig.savefig(out / "architecture.png", dpi=200, facecolor="#ffffff")
    print(out / "architecture.png")


if __name__ == "__main__":
    main()
