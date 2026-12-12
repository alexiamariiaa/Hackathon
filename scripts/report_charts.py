#!/usr/bin/env python3
"""Render the SVG charts for REPORT.md directly from saved captures, with no external dependencies.

Usage: scripts/report_charts.py [output_dir]   (default: results/charts)
Reads from artifacts/ and only writes there when explicitly requested as output_dir.
"""
import json
import math
from pathlib import Path
import sys

from plot import esc, load, summarize

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "artifacts"
INK, MUTED, GRID = "#191919", "#666666", "#e4e4e4"
# Colorblind-safe categorical palette. Duration buckets use a single sequential ramp.
BLUE, ORANGE, AQUA = SERIES = ["#257de0", "#f47230", "#00b894"]
RAMP = ["#84b9f3", "#519ced", "#257de0", "#1757ac", "#0e3d7e"]
IPC = ["shm", "unix", "net"]
W = 820


def text(x, y, value, size=12, color=INK, anchor="start", bold=False):
    return (f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{color}" '
            f'text-anchor="{anchor}"{" font-weight=" + chr(34) + "600" + chr(34) if bold else ""}>{esc(value)}</text>')


def hbar(x, y, w, h, color, title, rounded=True):
    """Horizontal bar with a flat base and rounded value end."""
    w = max(w, 1)
    r = min(4, w / 2) if rounded else 0
    return (f'<path d="M{x:.1f} {y:.1f}h{w - r:.1f}q{r:.1f} 0 {r:.1f} {r:.1f}v{h - 2 * r:.1f}'
            f'q0 {r:.1f} {-r:.1f} {r:.1f}h{r - w:.1f}z" fill="{color}"><title>{esc(title)}</title></path>')


def legend(x, y, names, colors):
    out = []
    for name, color in zip(names, colors):
        out += [f'<rect x="{x:.1f}" y="{y - 10}" width="11" height="11" rx="2" fill="{color}"/>',
                text(x + 17, y, name, 12, MUTED)]
        x += 34 + 6.7 * len(name)
    return "".join(out)


def save(path, height, title, subtitle, body):
    path.write_text(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{height}" viewBox="0 0 {W} {height}" '
        'font-family="system-ui, \'DejaVu Sans\', sans-serif">'
        '<rect width="100%" height="100%" fill="#ffffff"/>' + text(20, 28, title, 16, bold=True)
        + text(20, 47, subtitle, 12, MUTED) + "".join(body) + "</svg>\n")


def number(v):
    return f"{v:,.0f}" if v >= 100 else f"{v:.3g}"


def panels(path, title, subtitle, specs, left=92, row=30):
    """Side-by-side panels, each with its own x-scale. specs: (title, [(label, value)])."""
    gap, rows = 26, max(len(r) for _, r in specs)
    width = (W - 40 - gap * (len(specs) - 1)) / len(specs)
    body = []
    for i, (name, values) in enumerate(specs):
        x = 20 + i * (width + gap)
        room = width - left - 62
        high = max(v for _, v in values) or 1
        body += [text(x, 78, name, 13, bold=True),
                 f'<path d="M{x + left:.1f} 90v{rows * row}" stroke="{GRID}"/>']
        for j, (label, v) in enumerate(values):
            y = 96 + j * row
            body += [text(x + left - 8, y + 13, label, 12, MUTED, "end"),
                     hbar(x + left, y, room * v / high, 18, BLUE, f"{name}, {label}: {number(v)}"),
                     text(x + left + max(1, room * v / high) + 6, y + 13, number(v), 12)]
    save(path, 106 + rows * row, title, subtitle, body)


def shares(path, title, subtitle, rows, names, colors, label_min=7, light=()):
    """100% stacked horizontal bars. rows: (label, [values])."""
    left, right = 190, W - 24
    body = [legend(left, 74, names, colors)]
    for j, (label, values) in enumerate(rows):
        y, x, total = 88 + j * 27, left, sum(values) or 1
        body.append(text(left - 10, y + 14, label, 12, MUTED, "end"))
        for i, (v, color) in enumerate(zip(values, colors)):
            w = (right - left) * v / total
            if w < .5:
                continue
            body.append(f'<rect x="{x:.1f}" y="{y}" width="{max(.8, w - 2):.1f}" height="19" rx="2" fill="{color}">'
                        f'<title>{esc(f"{label}, {names[i]}: {v / total * 100:.1f}%")}</title></rect>')
            if v / total * 100 >= label_min:
                body.append(text(x + (w - 2) / 2, y + 14, f"{v / total * 100:.0f}%", 11,
                                 INK if i in light else "#ffffff", "middle"))
            x += w
    save(path, 104 + len(rows) * 27, title, subtitle, body)


def lines(path, title, subtitle, series, unit):
    left, top, width, height = 62, 84, W - 62 - 110, 230
    end = max(x for _, pts in series for x, _ in pts)
    high = max(y for _, pts in series for _, y in pts)
    step = next(s for s in (1, 2, 5, 10, 20, 50) if high / s <= 6)
    high = math.ceil(high / step) * step
    body = [legend(left, 70, [n for n, _ in series], SERIES)]
    for k in range(int(high / step) + 1):
        y = top + height - height * k * step / high
        body += [f'<path d="M{left} {y:.1f}h{width}" stroke="{GRID}"/>',
                 text(left - 8, y + 4, f"{k * step} {unit}", 11, MUTED, "end")]
    for k in range(0, int(end) + 1, 10):
        body.append(text(left + width * k / end, top + height + 18, f"{k} s", 11, MUTED, "middle"))
    for (name, pts), color in zip(series, SERIES):
        path_d = "M" + "L".join(f"{left + width * x / end:.1f} {top + height - height * y / high:.1f}" for x, y in pts)
        x, y = pts[-1]
        px, py = left + width * x / end, top + height - height * y / high
        body += [f'<path d="{path_d}" fill="none" stroke="{color}" stroke-width="2" stroke-linejoin="round">'
                 f'<title>{esc(name)}</title></path>',
                 f'<circle cx="{px:.1f}" cy="{py:.1f}" r="5" fill="{color}" stroke="#ffffff" stroke-width="2"/>']
    # Label only the standout endpoint to keep the right margin uncluttered.
    name, pts = max(series, key=lambda s: s[1][-1][1])
    body.append(text(left + width * pts[-1][0] / end + 10, top + height - height * pts[-1][1] / high + 4,
                     f"{name}: {pts[-1][1]:.0f} {unit}", 12, bold=True))
    save(path, top + height + 34, title, subtitle, body)


def strip(path, title, subtitle, rows, unit):
    """Strip plot: each dot is one run; vertical tick marks the median."""
    left, width = 210, W - 210 - 80
    high = math.ceil(max(max(v) for _, v in rows) / 10) * 10
    body = []
    for k in range(0, int(high) + 1, 10):
        x = left + width * k / high
        body += [f'<path d="M{x:.1f} 66v{len(rows) * 27}" stroke="{GRID}"/>',
                 text(x, 84 + len(rows) * 27, f"{k} {unit}", 11, MUTED, "middle")]
    for j, (label, values) in enumerate(rows):
        y = 80 + j * 27
        med = sorted(values)[len(values) // 2]
        body += [text(left - 12, y + 4, label, 12, MUTED, "end"),
                 f'<path d="M{left + width * med / high:.1f} {y - 10}v20" stroke="{INK}" stroke-width="2"/>']
        body += [f'<circle cx="{left + width * v / high:.1f}" cy="{y}" r="4.5" fill="{BLUE}" fill-opacity=".75" '
                 f'stroke="#ffffff" stroke-width="1"><title>{esc(f"{label}: {v:.2f} {unit}")}</title></circle>' for v in values]
        body.append(text(W - 20, y + 4, f"{med:.1f}", 12, anchor="end"))
    save(path, 98 + len(rows) * 27, title, subtitle, body)


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results/charts"
    out.mkdir(parents=True, exist_ok=True)
    runs = {p.stem: load(p)[0] for p in (DATA / "verified").glob("*.json")}
    total = {k: summarize(v) for k, v in runs.items()}
    work = ["market-data", "cpu-intensive", "io-intensive"]

    panels(out / "syscalls.svg", "Consumer Syscall Counts by IPC Mechanism",
           "Verified dataset. Each workload panel uses its own x-axis scale.",
           [(w, [(i, total[f"{w}-{i}-consumer"]["syscalls"]) for i in IPC]) for w in work], left=40)
    shares(out / "durations.svg", "Consumer Syscall Duration Distribution",
           "Share of total syscalls per latency bucket (verified dataset).",
           [(f"{w} {i}", total[f"{w}-{i}-consumer"]["hist"]) for w in work for i in IPC],
           ["<10 µs", "10–100 µs", "0.1–1 ms", "1–10 ms", "≥10 ms"], RAMP, light=(0, 1))
    shares(out / "time_split.svg", "Process Time Breakdown",
           "Share of accounted process time. market-data omitted (runs for only a few milliseconds).",
           [(f"{w} {i} {'consumer' if r == 'consumer' else 'producer'}",
             [total[f"{w}-{i}-{r}"][k] for k in ("cpu_ms", "blocked_ms", "runq_ms")])
            for w in work[1:] for r in ("consumer", "producer") for i in IPC],
           ["on CPU", "blocked", "runnable (runq wait)"], SERIES, light=(1, 2))

    series = []
    for i in IPC:
        elapsed, pts = 0, []
        for s in runs[f"io-intensive-{i}-consumer"]:
            elapsed += s["interval_s"]
            if s["messages"]:
                pts.append((elapsed, s["e2e_latency_us"]["p50"] / 1e6))
        series.append((i, pts))
    lines(out / "queue.svg", "io-intensive: Message Age at Processing Time",
          "Per-second median end-to-end latency. Steps reflect power-of-2 histogram buckets.", series, "s")

    exp = {n: {p.stem.rsplit("-", 1)[1]: summarize(load(p)[0]) for p in
               (DATA / "initial/experiments").glob(f"{n}-unix-consumer-*.json")} for n in work[:2]}
    names = [("split", "separate CPU"), ("samecpu", "same CPU"), ("hogs", "2 CPU hogs")]
    panels(out / "placement.svg", "Effect of CPU Sharing on the Consumer",
           "UNIX consumer pinned to CPU 1. 'CPU hogs' are infinite loops pinned to the same core.",
           [("cpu-intensive: runq wait (ms)", [(n, exp["cpu-intensive"][k]["runq_ms"]) for k, n in names]),
            ("market-data: p99 latency (ms)", [(n, exp["market-data"][k]["e2e_p99"] / 1000) for k, n in names])])

    profiles = json.loads((DATA / "bonus/profiles.json").read_text())
    label = {"bare": "no observer", "basic": "TODO 1–6 only", "sched": "+ scheduling", "memory": "+ memory",
             "io": "+ I/O & top calls", "app": "+ uprobe & -s", "alerts": "+ alerts", "block": "+ block I/O"}
    strip(out / "profiles.svg", "market-data Consumer Runtime (100 Messages)",
          "Five runs per profile in the VM. Vertical tick and right-hand number show the median.",
          [(label[k], [r["ms"] for r in v["runs"]]) for k, v in profiles.items()], "ms")

    cost = json.loads((DATA / "bonus/extensions-cost.json").read_text())["ns_per_syscall"]
    cost_label = {
        "fără observer": "no observer",
        "înainte de extensii": "before extensions",
        "cu extensiile implicite": "default extensions",
    }
    panels(out / "extensions_cost.svg", "Per-Syscall Cost of Bonus Extensions",
           "dd with 800,000 syscalls, median of 3 runs (ns). Measured on a 12-CPU host.",
           [("ns per syscall", [(cost_label.get(k, k), sorted(v)[1]) for k, v in cost.items()])], left=190, row=27)

    probes = [json.loads(line) for line in (DATA / "bonus/insight-examples.json").read_text().splitlines()]
    probes = max((p for p in probes if p["event"] == "probe_cost"), key=lambda p: p["total_ms"])["probes"]
    panels(out / "probe_cost.svg", "Kernel Time Spent per eBPF Probe (--probe-cost)",
           "io-intensive UNIX consumer, 10,000 messages. Top eight probes, total ms.",
           [("total ms", [(p["name"], p["total_ms"]) for p in probes[:8]])], left=190, row=27)
    print("\n".join(sorted(str(p) for p in out.glob("*.svg"))))


if __name__ == "__main__":
    main()
