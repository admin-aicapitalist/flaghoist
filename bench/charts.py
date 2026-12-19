# /// script
# requires-python = ">=3.10"
# dependencies = ["matplotlib>=3.8"]
# ///
"""Draw the README charts from the bench receipts: `uv run bench/charts.py`.

Every value comes from a JSON receipt in bench/receipts/; nothing is typed in by hand.
Writes docs/img/<name>-light.svg and <name>-dark.svg.
"""

import json
from pathlib import Path

import matplotlib

matplotlib.use("svg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
RECEIPT = ROOT / "bench/receipts/bench-p2.json"
OUT = ROOT / "docs/img"

THEMES = {
    "light": {
        "surface": "#ffffff",
        "text": "#191919",
        "muted": "#666666",
        "grid": "#e6e6e6",
        "s1": "#257de0",
        "s2": "#f47230",
    },
    "dark": {
        "surface": "#0d1117",
        "text": "#efefef",
        "muted": "#9c9c9c",
        "grid": "#30363d",
        "s1": "#338ced",
        "s2": "#e76624",
    },
}


def style(ax, t):
    ax.set_facecolor(t["surface"])
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(t["grid"])
    ax.tick_params(colors=t["muted"], length=0, labelsize=10)
    ax.grid(axis="x" if ax.get_label() == "h" else "y", color=t["grid"], linewidth=0.8)
    ax.set_axisbelow(True)
    ax.minorticks_off()


def titles(ax, t, title, sub):
    ax.text(0, 1.2, title, transform=ax.transAxes, color=t["text"], fontsize=12, fontweight="bold")
    ax.text(0, 1.07, sub, transform=ax.transAxes, color=t["muted"], fontsize=10)


def save(fig, name, mode, t):
    fig.patch.set_facecolor(t["surface"])
    fig.savefig(OUT / f"{name}-{mode}.svg", facecolor=t["surface"], bbox_inches="tight", pad_inches=0.25)
    plt.close(fig)


def throughput(res, mode, t):
    rows = [r for r in res["load"] if r["fsync"]]
    labels = [f"{r['agents']:,}" for r in rows]
    vals = [r["msgs_per_s"] for r in rows]
    fig, ax = plt.subplots(figsize=(7, 3.6))
    style(ax, t)
    bars = ax.bar(labels, vals, width=0.55, color=t["s1"])
    ax.set_yscale("log")
    ax.set_ylim(50, max(vals) * 4)
    ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
    for b, v in zip(bars, vals):
        ax.annotate(
            f"{v:,}",
            (b.get_x() + b.get_width() / 2, v),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            color=t["text"],
            fontsize=11,
            fontweight="bold",
        )
    ax.set_xlabel("agents sending at once", color=t["muted"], fontsize=10)
    ax.minorticks_off()
    titles(
        ax,
        t,
        "Signed messages stored per second, each fsynced before its ack",
        "one daemon, one machine; log scale",
    )
    save(fig, "throughput", mode, t)


def latency(res, mode, t):
    push = {r["fsync"]: r["send_to_push"] for r in res["push"]}
    wake = res["wake"]["send_to_wake"]
    rows = [  # top to bottom
        ("pushed to a watching agent", push[False]),
        ("pushed, message fsynced first", push[True]),
        ("wakes a sleeping agent", wake),
    ][::-1]
    fig, ax = plt.subplots(figsize=(7, 2.8))
    ax.set_label("h")
    style(ax, t)
    y = range(len(rows))
    p50 = [r[1]["p50_us"] / 1000 for r in rows]
    p99 = [r[1]["p99_us"] / 1000 for r in rows]
    ax.barh(y, p50, height=0.5, color=t["s1"], label="p50")
    ax.scatter(p99, y, s=60, color=t["s2"], zorder=3, edgecolors=t["surface"], linewidths=2, label="p99")
    ax.set_xscale("log")
    ax.set_xlim(0.03, 40)
    ax.set_yticks(list(y), [r[0] for r in rows], color=t["text"], fontsize=10)
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g} ms"))
    for i, (a, b) in enumerate(zip(p50, p99)):
        txt = f"{a * 1000:.0f} µs" if a < 1 else f"{a:.2f} ms"
        ax.annotate(
            txt,
            (max(a, b), i),
            xytext=(10, 0),
            textcoords="offset points",
            va="center",
            color=t["text"],
            fontsize=11,
            fontweight="bold",
        )
    ax.minorticks_off()
    ax.legend(
        loc="lower right", frameon=False, fontsize=9, labelcolor=t["muted"], ncols=2, bbox_to_anchor=(1, 1.02)
    )
    titles(ax, t, "From send to the recipient knowing", "median bar, p99 dot; log scale")
    save(fig, "latency", mode, t)


def main():
    res = json.loads(RECEIPT.read_text())["results"]
    OUT.mkdir(parents=True, exist_ok=True)
    plt.rcParams["svg.fonttype"] = "none"
    plt.rcParams["font.family"] = ["DejaVu Sans", "sans-serif"]
    for mode, t in THEMES.items():
        throughput(res, mode, t)
        latency(res, mode, t)
    print("wrote", ", ".join(sorted(p.name for p in OUT.glob("*.svg"))))


if __name__ == "__main__":
    main()
