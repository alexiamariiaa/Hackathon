#!/usr/bin/env python3
"""Plot observer results as SVG charts, no third-party packages needed.

Usage: scripts/plot.py [results_dir]   (default: results)
Writes <results_dir>/plots/*.svg and prints a markdown summary table.
"""
import glob
import json
import math
import os
import sys

IPCS = ["shm", "unix", "net"]
WORKLOADS = ["market-data", "cpu-intensive", "io-intensive"]
COLORS = ["#4C78A8", "#F58518", "#54A24B", "#E45756", "#72B7B2", "#B279A2"]
BUCKETS = ["<10 µs", "10–100 µs", "100 µs–1 ms", "1–10 ms", "≥10 ms"]


def load(path):
    samples, events = [], []
    with open(path) as f:
        for num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except ValueError as exc:
                raise ValueError(f"{path}, linia {num}: JSON invalid") from exc
            if o.get("event", "sample") == "sample":
                samples.append(o)
            else:
                events.append(o)
    return samples, events


def merge_hist(samples, key):
    h = {}
    for s in samples:
        for upper, count in s.get(key, []):
            h[upper] = h.get(upper, 0) + count
    return sorted(h.items())


def pct(hist, p, cap=None):
    total = sum(c for _, c in hist)
    if not total:
        return 0.0
    # Linear interpolation within the bucket, capped to the probe's accepted domain.
    target, cum = p * total, 0
    for upper, c in hist:
        if cum + c >= target:
            low = upper / 2 if upper > 0.002 else 0.0
            if cap is not None:
                low, upper = min(low, cap), min(upper, cap)
            return low + (upper - low) * (target - cum) / c
        cum += c
    return hist[-1][0] if cap is None else min(hist[-1][0], cap)


def summarize(samples):
    if not samples:
        return None
    n = len(samples)
    s = {
        "samples": n,
        "syscalls": sum(x["syscall_count"] for x in samples),
        "errors": sum(x["syscall_errors"] for x in samples),
        "hist": [sum(x["syscall_duration_histogram"][i] for x in samples)
                 for i in range(5)],
    }
    if "cpu_percent" in samples[0]:
        sc = merge_hist(samples, "syscall_latency_histogram_us")
        e2e = merge_hist(samples, "e2e_latency_histogram_us")
        top = {}
        # Older captures used a 60s cap and a truncated top list.
        cap = 300e6 if "messages_invalid" in samples[0] else 60e6
        elapsed, series = 0.0, []
        for x in samples:
            elapsed += x["interval_s"]
            series.append((elapsed, x["cpu_percent"]))
            counts = x.get("syscall_counts")
            if counts is None:
                counts = {t["name"]: t["count"] for t in x.get("top_syscalls", [])}
            for name, count in counts.items():
                top[name] = top.get(name, 0) + count
        s.update({
            "cpu_avg": samples[-1]["cpu_time_ms"] / (10 * elapsed) if elapsed else 0,
            "cpu_ms": samples[-1]["cpu_time_ms"],
            "csw": sum(x["context_switches"] for x in samples),
            "invol": sum(x["involuntary_switches"] for x in samples),
            "migr": sum(x["cpu_migrations"] for x in samples),
            "runq_ms": sum(x["runnable_delay_ms"] for x in samples),
            "blocked_ms": sum(x["off_cpu_blocked_ms"] for x in samples),
            "faults": sum(x["page_faults"] for x in samples),
            "read_b": sum(x["read_bytes"] for x in samples),
            "write_b": sum(x["write_bytes"] for x in samples),
            "msgs": sum(x["messages"] for x in samples),
            "sc_p50": pct(sc, 0.5), "sc_p99": pct(sc, 0.99),
            "e2e_p50": pct(e2e, 0.5, cap), "e2e_p99": pct(e2e, 0.99, cap),
            "top": sorted(top.items(), key=lambda kv: -kv[1])[:3],
            "cpu_series": series,
        })
    return s


# ---------------------------------------------------------------- SVG -----

def esc(t):
    return str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def compact(value):
    """Keep adjacent labels short without switching to scientific notation."""
    for divisor, suffix in ((1e9, "G"), (1e6, "M"), (1e3, "k")):
        if value >= divisor:
            return f"{value / divisor:.3g}{suffix}"
    return f"{value:.3g}"


def svg(w, h, body, title):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
            f'viewBox="0 0 {w} {h}" font-family="sans-serif" font-size="12">'
            f'<rect width="100%" height="100%" fill="white"/>'
            f'<text x="{w / 2}" y="22" text-anchor="middle" font-size="15" '
            f'font-weight="bold">{esc(title)}</text>{body}</svg>')


def bar_chart(path, title, groups, series, values, ylabel, log=False,
              stacked=False):
    """values[g][s]; grouped (or stacked) bars."""
    # Budget room for the longest category and for values above adjacent bars.
    L, R, T, B = 72, 152, 48, 48
    group_width = max([len(g) * 7 + 16 for g in groups] + [0])
    if not stacked:
        group_width = max(group_width, 43 * len(series))
    W, H = L + max(640, group_width * len(groups)) + R, 408
    pw, ph = W - L - R, H - T - B
    vals = [v for row in values for v in row if v is not None]
    vmax = max(([sum(r) for r in values] if stacked else vals) or [1]) or 1
    if log:
        vmin = min([v for v in vals if v > 0] or [1])
        # Start below the smallest value so its bar never has zero height.
        lo, hi = math.ceil(math.log10(vmin)) - 1, math.ceil(math.log10(vmax))
        hi = hi if hi > lo else lo + 1
        ymap = lambda v: T + ph - (ph * (math.log10(v) - lo) / (hi - lo)
                                   if v > 0 else 0)
        ticks = [10 ** k for k in range(lo, hi + 1)]
    else:
        step = 10 ** math.floor(math.log10(vmax))
        top = math.ceil(vmax / step) * step
        ymap = lambda v: T + ph - ph * v / top
        ticks = [top * k / 5 for k in range(6)]
    b = []
    for t in ticks:
        y = ymap(t)
        b.append(f'<line x1="{L}" x2="{L + pw}" y1="{y:.1f}" y2="{y:.1f}" '
                 f'stroke="#ddd"/><text x="{L - 6}" y="{y + 4:.1f}" '
                 f'text-anchor="end">{compact(t)}</text>')
    gw = pw / max(1, len(groups))
    for gi, g in enumerate(groups):
        x0 = L + gi * gw
        b.append(f'<text x="{x0 + gw / 2:.1f}" y="{T + ph + 18}" '
                 f'text-anchor="middle">{esc(g)}</text>')
        if stacked:
            acc, bw = 0, gw * 0.5
            for si, v in enumerate(values[gi]):
                if not v:
                    continue
                y1, y2 = ymap(acc), ymap(acc + v)
                b.append(f'<rect x="{x0 + gw * 0.25:.1f}" y="{y2:.1f}" '
                         f'width="{bw:.1f}" height="{y1 - y2:.1f}" '
                         f'fill="{COLORS[si % 6]}"/>')
                acc += v
        else:
            bw = gw * 0.8 / len(series)
            for si, v in enumerate(values[gi]):
                if v is None or (log and v <= 0):
                    continue
                y = ymap(v)
                x = x0 + gw * 0.1 + si * bw
                # Prevent negative SVG rect widths when many narrow bars are drawn.
                b.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{max(0.5, bw - 2):.1f}" '
                         f'height="{T + ph - y:.1f}" fill="{COLORS[si % 6]}"/>'
                         f'<text x="{x + bw / 2 - 1:.1f}" y="{y - 3:.1f}" '
                         f'text-anchor="middle" font-size="10">{compact(v)}</text>')
    for si, s in enumerate(series):
        y = T + 10 + si * 18
        b.append(f'<rect x="{L + pw + 15}" y="{y}" width="12" height="12" '
                 f'fill="{COLORS[si % 6]}"/><text x="{L + pw + 32}" '
                 f'y="{y + 10}">{esc(s)}</text>')
    b.append(f'<line x1="{L}" x2="{L}" y1="{T}" y2="{T + ph}" stroke="#333"/>'
             f'<line x1="{L}" x2="{L + pw}" y1="{T + ph}" y2="{T + ph}" '
             f'stroke="#333"/><text x="16" y="{T + ph / 2}" text-anchor="middle"'
             f' transform="rotate(-90 16 {T + ph / 2})">{esc(ylabel)}</text>')
    with open(path, "w") as f:
        f.write(svg(W, H, "".join(b), title))


def line_chart(path, title, series, ylabel):
    """Plot all series against actual elapsed time, even if samples arrive late."""
    W, H, L, R, T, B = 760, 340, 70, 150, 40, 50
    pw, ph = W - L - R, H - T - B
    end = max((x for v in series.values() for x, _ in v), default=1) or 1
    vmax = max((y for v in series.values() for _, y in v), default=1) or 1
    top = math.ceil(vmax / 25) * 25
    b = []
    for k in range(6):
        y = T + ph - ph * k / 5
        b.append(f'<line x1="{L}" x2="{L + pw}" y1="{y:.1f}" y2="{y:.1f}" '
                 f'stroke="#ddd"/><text x="{L - 6}" y="{y + 4:.1f}" '
                 f'text-anchor="end">{top * k / 5:g}</text>')
    for si, (name, ys) in enumerate(series.items()):
        pts = " ".join(f"{L + pw * x / end:.1f},"
                       f"{T + ph - ph * y / top:.1f}" for x, y in ys)
        b.append(f'<polyline points="{pts}" fill="none" stroke-width="2" '
                 f'stroke="{COLORS[si % 6]}"/>')
        y = T + 10 + si * 18
        b.append(f'<rect x="{L + pw + 15}" y="{y}" width="12" height="12" '
                 f'fill="{COLORS[si % 6]}"/><text x="{L + pw + 32}" '
                 f'y="{y + 10}">{esc(name)}</text>')
    for k in range(6):
        b.append(f'<text x="{L + pw * k / 5:.1f}" y="{T + ph + 16}" '
                 f'text-anchor="middle">{end * k / 5:.1f}</text>')
    b.append(f'<text x="{L + pw / 2}" y="{H - 12}" text-anchor="middle">'
             f'time (s)</text><text x="16" y="{T + ph / 2}" '
             f'text-anchor="middle" transform="rotate(-90 16 {T + ph / 2})">'
             f'{esc(ylabel)}</text>')
    with open(path, "w") as f:
        f.write(svg(W, H, "".join(b), title))


def main():
    rdir = sys.argv[1] if len(sys.argv) > 1 else "results"
    out = os.path.join(rdir, "plots")
    os.makedirs(out, exist_ok=True)
    data = {}
    for f in glob.glob(os.path.join(rdir, "*.json")):
        name = os.path.basename(f)[:-5]
        samples, events = load(f)
        if len({s["pid"] for s in samples}) > 1:
            # Do not sum cumulative CPU times across different processes.
            continue
        s = summarize(samples)
        if s:
            data[name] = s
    get = lambda w, i, r="consumer": data.get(f"{w}-{i}-{r}")

    bar_chart(os.path.join(out, "syscalls.svg"),
              "System calls per run (consumer)", WORKLOADS, IPCS,
              [[(get(w, i) or {}).get("syscalls") for i in IPCS]
               for w in WORKLOADS], "syscalls (log)", log=True)

    groups = [f"{w.split('-')[0]}/{i}" for w in WORKLOADS for i in IPCS]
    hists = []
    for w in WORKLOADS:
        for i in IPCS:
            h = (get(w, i) or {}).get("hist", [0] * 5)
            t = sum(h) or 1
            hists.append([100.0 * v / t for v in h])
    bar_chart(os.path.join(out, "histogram.svg"),
              "Syscall duration distribution (consumer)", groups, BUCKETS,
              hists, "% of syscalls", stacked=True)

    lat = [w for w in WORKLOADS if any((get(w, i) or {}).get("msgs")
                                       for i in IPCS)]
    groups = [f"{w.split('-')[0]}/{i}" for w in lat for i in IPCS]
    bar_chart(os.path.join(out, "e2e_latency.svg"),
              "Market update latency, producer -> consumer (uprobe)", groups,
              ["p50", "p99"],
              [[(get(w, i) or {}).get("e2e_p50"), (get(w, i) or {}).get("e2e_p99")]
               for w in lat for i in IPCS], "microseconds (log)", log=True)

    line_chart(os.path.join(out, "cpu_intensive_cpu.svg"),
               "cpu-intensive consumer CPU utilization",
               {i: (get("cpu-intensive", i) or {}).get("cpu_series", [])
                for i in IPCS}, "CPU %")

    groups = [f"{w.split('-')[0]}/{i}" for w in WORKLOADS for i in IPCS]
    bar_chart(os.path.join(out, "offcpu.svg"),
              "Where the consumer's time goes", groups,
              ["on CPU", "waiting for CPU", "blocked"],
              [[(get(w, i) or {}).get("cpu_ms"), (get(w, i) or {}).get("runq_ms"),
                (get(w, i) or {}).get("blocked_ms")]
               for w in WORKLOADS for i in IPCS], "ms (log)", log=True)

    # experiments
    edir = os.path.join(rdir, "experiments")
    exp = {}
    for f in glob.glob(os.path.join(edir, "*.json")):
        name = os.path.basename(f)[:-5]
        if name.startswith("overhead"):
            continue
        s = summarize(load(f)[0])
        if s:
            exp[name] = s
    scen = ["split", "samecpu", "hogs"]
    if exp:
        bar_chart(os.path.join(out, "exp_runq.svg"),
                  "CPU placement: runnable delay of the consumer",
                  ["market-data/unix", "cpu-intensive/unix"], scen,
                  [[(exp.get(f"{w}-unix-consumer-{s}") or {}).get("runq_ms")
                    for s in scen] for w in ["market-data", "cpu-intensive"]],
                  "ms (log)", log=True)
        bar_chart(os.path.join(out, "exp_e2e.svg"),
                  "CPU placement: market update p99 latency",
                  ["market-data/unix"], scen,
                  [[(exp.get(f"market-data-unix-consumer-{s}") or {}).get("e2e_p99")
                    for s in scen]], "microseconds")
    ov = os.path.join(edir, "overhead.json")
    if os.path.exists(ov):
        with open(ov) as f:
            o = json.load(f)
        bar_chart(os.path.join(out, "overhead.svg"),
                  "Cost per system call, dd bs=1 syscall storm",
                  ["bare", "eBPF observer", "strace -c"], ["ns / syscall"],
                  [[o["bare_ns_per_syscall"]], [o["ebpf_ns_per_syscall"]],
                   [o["strace_ns_per_syscall"]]], "ns per syscall (log)",
                  log=True)

    # markdown summary
    print("| run | samples | syscalls | errors | <10us | <100us | <1ms | <10ms "
          "| >=10ms | CPU % | ctx sw (invol) | runq ms | blocked ms | faults "
          "| msgs | e2e p50/p99 us | top syscalls |")
    print("|" + "---|" * 17)
    for name in sorted(data, key=lambda n: (
            [w in n for w in WORKLOADS].index(True) if any(w in n for w in WORKLOADS) else 9,
            [i in n.split("-") for i in IPCS].index(True) if any(i in n.split("-") for i in IPCS) else 9,
            n)):
        s = data[name]
        h = s["hist"]
        ext = ("| {cpu_avg:.1f} | {csw} ({invol}) | {runq_ms:.1f} | "
               "{blocked_ms:.1f} | {faults} | {msgs} | ".format(**s) +
               (f"{s['e2e_p50']:.0f}/{s['e2e_p99']:.0f}" if s["msgs"] else "-") +
               " | " + ", ".join(f"{k} {v}" for k, v in s["top"]) + " |"
               ) if "cpu_avg" in s else "| | | | | | | | |"
        print(f"| {name} | {s['samples']} | {s['syscalls']} | {s['errors']} | "
              + " | ".join(str(v) for v in h) + " " + ext)


if __name__ == "__main__":
    main()
