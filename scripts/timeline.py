#!/usr/bin/env python3
"""Render process timelines and directed wakeup graphs directly from JSONL captures."""
from collections import Counter, defaultdict
from html import escape
import json
from pathlib import Path
import sys

from plot import pct

INK, MUTED = "#12273b", "#435d71"


def label(x, y, text, size=13, color=INK, anchor="start", bold=400):
    return (f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" '
            f'fill="{color}" font-weight="{bold}">{escape(str(text))}</text>')


def save(path, height, body):
    path.write_text(f'<svg xmlns="http://www.w3.org/2000/svg" width="1040" height="{height}" '
                    f'viewBox="0 0 1040 {height}" font-family="DejaVu Sans, sans-serif">'
                    '<rect width="100%" height="100%" fill="white"/>'
                    + "".join(body) + "</svg>\n")


def timeline(path, pid, rows):
    # Use actual monotonic interval durations; vertical axes are scaled independently.
    width, left = 770, 230
    seconds = sum(r["interval_s"] for r in rows) or 1
    body = [label(32, 39, "Process Timeline", 24, bold=700),
            label(32, 66, f"{path.stem}   /   PID {pid}   /   {len(rows)} intervals", 14, MUTED)]
    specs = [
        ("CPU", "%", lambda r: r["cpu_percent"], "#1966aa"),
        ("Runq Wait", "ms", lambda r: r["runnable_delay_ms"], "#c06312"),
        ("Blocked Time", "ms", lambda r: r["off_cpu_blocked_ms"], "#8852ad"),
        ("Throughput", "msgs/s", lambda r: r["messages_per_sec"], "#087665"),
        ("Est. p99", "ms", lambda r: r["e2e_latency_us"]["p99"] / 1000, "#006a87"),
        ("Page Faults", "count", lambda r: r["page_faults"], "#667a31"),
        ("Slow Calls", "count", lambda r: r["_alerts"], "#b43748"),
    ]
    for j in range(6):
        x = left + j * width / 5
        body.append(f'<path d="M{x} 90V684" stroke="#dee6ec" stroke-dasharray="4 4"/>')
        body.append(label(x, 708, f"{seconds * j / 5:.1f} s", 12, MUTED, "middle"))
    for i, (name, unit, value, color) in enumerate(specs):
        vals = [value(r) for r in rows]
        high = max(vals)
        bottom = 159 + i * 86
        body += [label(32, bottom - 31, name, 15, bold=600),
                 label(32, bottom - 9, f"max {high:,.2f} {unit}", 12, MUTED),
                 f'<path d="M{left} {bottom}h{width}" stroke="#cdd8df"/>']
        elapsed = 0
        for row, v in zip(rows, vals):
            x = left + elapsed * width / seconds
            w = row["interval_s"] * width / seconds
            h = v / (high or 1) * 62
            elapsed += row["interval_s"]
            body.append(f'<rect x="{x:.2f}" y="{bottom-h:.2f}" width="{max(.2, w-.5):.2f}" '
                        f'height="{h:.2f}" fill="{color}"><title>{elapsed:.3f} s · {v:g} {unit}</title></rect>')
    body.append(label(32, 748, "Elapsed time since attach. Alerts are grouped by interval received.", 13, MUTED))
    save(path.with_name(f"{path.stem}-{pid}-timeline.svg"), 772, body)


def graph(path, edges, names):
    # Merge histograms across intervals before estimating full-run percentiles.
    body = [label(32, 40, "Cross-Process Wakeups", 24, bold=700),
            label(32, 67, "Waker → process scheduled on CPU. Wakeup latencies in µs.", 14, MUTED)]
    for i, ((src, dst), group) in enumerate(sorted(edges.items())):
        h = Counter()
        for edge in group:
            for upper, count in edge["hist_us"]:
                h[upper] += count
        hist = sorted(h.items())
        n = sum(h.values())
        # Guard against division by zero if an edge has no histogram samples.
        mean = sum(e["mean_us"] * e["count"] for e in group) / n if n else 0.0
        migrations = sum(e["migrations"] for e in group)
        y = 133 + i * 110
        for x, pid in [(32, src), (838, dst)]:
            body.append(f'<rect x="{x}" y="{y-27}" width="170" height="54" rx="8" fill="#e1eff8"/>')
            if pid in names:
                body.append(label(x + 85, y - 3, names[pid], 14, INK, "middle", 700))
                body.append(label(x + 85, y + 16, f"PID {pid}", 12, MUTED, "middle"))
            else:
                body.append(label(x + 85, y + 6, f"PID {pid}", 16, INK, "middle", 700))
        wake_word = "wakeup" if n == 1 else "wakeups"
        mig_word = "migration" if migrations == 1 else "migrations"
        body += [f'<path d="M218 {y}H818m-10 -6 10 6 -10 6" fill="none" stroke="#087665" stroke-width="2.5"/>',
                 label(520, y - 12, f"{n} {wake_word}   ·   {migrations} {mig_word}   ·   mean {mean:.1f}", 15, INK, "middle", 600),
                 label(520, y + 24, f"p95 ≈ {pct(hist, .95):.1f}   /   p99 ≈ {pct(hist, .99):.1f}", 14, MUTED, "middle")]
    save(path.with_name(path.stem + "-graph.svg"), 89 + 110 * len(edges), body)


def render(path):
    samples, edges, alerts = defaultdict(list), defaultdict(list), Counter()
    names = {}
    for line in path.read_text().splitlines():
        obj = json.loads(line)
        if obj.get("event") == "exec":
            names[obj["pid"]] = obj["comm"]
        if obj.get("event") == "slow_syscall":
            alerts[obj["pid"]] += 1
        if obj.get("event") != "sample":
            continue
        pid = obj["pid"]
        obj["_alerts"] = alerts.pop(pid, 0)
        samples[pid].append(obj)
        for edge in obj.get("wake_edges", []):
            edges[edge["from"], edge["to"]].append(edge)
    for pid, rows in samples.items():
        timeline(path, pid, rows)
    if edges:
        graph(path, edges, names)


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        render(Path(arg))
