# eBPF Market Data Observer — Report

Attaches to target PIDs via eBPF (`libbpf`) and emits one JSON line per interval directly from kernel probes. None of the provided workloads (`market-data`, `cpu-intensive`, `io-intensive`) are modified.

| Key Finding | Evidence |
|---|---|
| Sockets usually issue the most syscalls (every message crosses the kernel) | 10,042 (TCP) vs. 35 (SHM) in `cpu-intensive` |
| `io-intensive` is disk-bound, not CPU-bound | 97% of UNIX consumer time is in `fsync` |
| TCP messages queue in kernel buffers, not inside the app | 33 s queued vs. ~0.1 ms from `recv` to `map_set` |
| SHM can saturate CPU while looking idle in syscall counts | 71% CPU with only 35 syscalls over 14 s |

**Environment:** Ubuntu 26.04 VM, kernel 7.0.0-38, 2 vCPUs (other hosts noted explicitly).
**Artifacts:** [`artifacts/`](artifacts/README.md) is read-only; all scripts write new runs to [`results/`](results/README.md).

**Contents:** [1. Structure](#1-repository-structure) · [2. Architecture](#2-how-it-works) · [3. TODO 1–6](#3-required-part-todo-16) · [4. Results](#4-results) · [5. Q&A](#5-answers-to-assignment-questions) · [6. Bonus](#6-bonus-extensions) · [7. Process](#7-engineering-process) · [8. LLMs](#8-how-we-used-llms) · [9. Build & Run](#9-building-and-running) · [10. Limitations](#10-known-limitations)

## 1. Repository Structure

```text
.
├── REPORT.md                     # Report (design, results, analysis, LLM usage)
├── run.sh / run_all.sh           # Build & run 1 combination or all 18 into results/
├── experiments.sh                # CPU placement (taskset) & strace overhead benchmarks
├── observer/                     # C + eBPF observer (BUILD.bazel, observer.h, observer.bpf.c,
│                                 # metrics.bpf.h, metrics.h, insight.h, main.c, cost_load.c)
├── scripts/                      # Tooling (check.py, report_charts.py, plot.py,
│                                 # timeline.py, overhead.py, bonus_cost.py)
├── artifacts/                    # Submitted data & charts (verified/, initial/, bonus/, charts/)
├── results/                      # Scratch output written by run.sh / scripts (gitignored)
└── market-data/ cpu-intensive/ io-intensive/ example/   # Provided code (unmodified)
```

## 2. How It Works

```mermaid
flowchart LR
    W["Workload<br/>producer / consumer"] -->|"syscall, sched switch,<br/>page fault, map_set"| S["eBPF Probes<br/>observer.bpf.c"]
    S -->|"cumulative counters"| M["Per-CPU<br/>BPF Maps"]
    S -->|"alerts, rare events"| R["Ring Buffer"]
    M -->|"every 1 s:<br/>sum CPUs, diff"| U["main.c"]
    R -->|"immediately"| U
    U --> J["NDJSON output,<br/>1 line / interval"]
```

**Why targets start stopped:** `market-data` finishes in milliseconds before probes attach (initially reporting 0 syscalls). `run.sh` starts targets with `SIGSTOP`, waits for `Watching PID`, then sends `SIGCONT`.

## 3. Required Part: TODO 1–6

| TODO | Function | Detailed Explanation |
|:-:|---|---|
| **1** | `duration_bucket()` | Classifies a syscall duration (ns) into one of the 5 latency buckets (`<10 µs`, `<100 µs`, `<1 ms`, `<10 ms`, `≥10 ms`).<br>Tracks latency distribution in fixed kernel memory without streaming every call to userspace. |
| **2** | `on_sys_enter()` | Records entry timestamp `bpf_ktime_get_ns()` in a hash map keyed by `pid_tgid` so cross-CPU migrations stay matched.<br>If the map insert fails (table full), increments `start_failures` so dropped entries are never hidden. |
| **3** | `on_sys_exit()` | Looks up and deletes the thread's start timestamp, computes `now - start`, and increments the matching bucket and `syscall_errors` (`ret < 0`).<br>If no matching entry exists (e.g., call started pre-attach), increments `unmatched_exits` instead of corrupting the histogram. |
| **4** | `on_thread_exit()` | Hooks `sched_process_exit` to delete any leftover entry for the exiting `pid_tgid` from the in-flight map.<br>Prevents stale entries from leaking map capacity when threads terminate mid-syscall (such as `exit_group`). |
| **5** | `stats_sub()` | Subtracts the previous interval's cumulative snapshot from the current totals across all counters and histogram buckets.<br>Turns monotonic kernel counters into clean per-second deltas without resetting BPF maps (which would race with probes). |
| **6** | `read_totals()` | Reads the per-CPU BPF array via `bpf_map_lookup_elem()` into a CPU-indexed buffer and sums values across all online CPUs.<br>Lets kernel probes increment lock-free per-CPU counters while userspace reconstructs exact process-wide totals. |

Sample `--basic` line (extended mode tracks the same counters per PID inside the `ext` map):

```json
{"timestamp":1797065893,"pid":30480,"syscall_count":142,"syscall_errors":2,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[132,7,2,1,0]}
```

## 4. Results

![Syscalls per IPC mechanism](artifacts/charts/syscalls.svg)

![Syscall duration distribution](artifacts/charts/durations.svg)

![Process time breakdown](artifacts/charts/time_split.svg)

<details>
<summary><b>Full table — 18 verified runs</b></summary>

| Run | Syscalls | <10 µs | <100 µs | <1 ms | <10 ms | ≥10 ms | CPU % | Switches (invol.) | Runq, ms | Blocked, ms |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| market-data shm consumer | 43 | 30 | 12 | 0 | 1 | 0 | 2 | 3 (2) | 0 | 17 |
| market-data unix consumer | 142 | 129 | 9 | 2 | 2 | 0 | 2 | 3 (1) | 1 | 14 |
| market-data net consumer | 142 | 129 | 10 | 3 | 0 | 0 | 2 | 5 (3) | 0 | 10 |
| market-data shm producer | 48 | 43 | 4 | 0 | 1 | 0 | 0 | 1 (0) | 0 | 0 |
| market-data unix producer | 152 | 119 | 31 | 0 | 1 | 1 | 1 | 43 (41) | 1 | 515 |
| market-data net producer | 151 | 63 | 84 | 1 | 2 | 1 | 1 | 79 (77) | 12 | 505 |
| cpu-intensive shm consumer | 35 | 30 | 4 | 0 | 0 | 1 | 71 | 68 (67) | 2245 | 0 |
| cpu-intensive unix consumer | 51 | 30 | 19 | 0 | 1 | 1 | 49 | 38 (37) | 45 | 7685 |
| cpu-intensive net consumer | 10042 | 9703 | 308 | 18 | 13 | 0 | 91 | 162 (135) | 79 | 27 |
| cpu-intensive shm producer | 36 | 28 | 7 | 0 | 1 | 0 | 94 | 76 (76) | 309 | 0 |
| cpu-intensive unix producer | 57 | 35 | 18 | 2 | 1 | 1 | 90 | 30 (27) | 222 | 522 |
| cpu-intensive net producer | 10046 | 9843 | 196 | 5 | 1 | 1 | 82 | 38 (37) | 275 | 518 |
| io-intensive shm consumer | 31314 | 2273 | 16981 | 2052 | 9850 | 158 | 22 | 17225 (2459) | 1693 | 51436 |
| io-intensive unix consumer | 30110 | 5131 | 14838 | 139 | 9834 | 168 | 19 | 17799 (355) | 1647 | 50022 |
| io-intensive net consumer | 30112 | 6885 | 13073 | 151 | 9814 | 189 | 19 | 17567 (319) | 1550 | 50510 |
| io-intensive shm producer | 20712 | 9989 | 612 | 224 | 9717 | 170 | 1 | 10784 (101) | 1296 | 63571 |
| io-intensive unix producer | 10140 | 9947 | 94 | 42 | 9 | 48 | 0 | 83 (33) | 45 | 64221 |
| io-intensive net producer | 10139 | 10092 | 38 | 7 | 1 | 1 | 4 | 4 (2) | 1 | 512 |

`cpu-intensive` SHM was capped at 12 s (Section 5.2). Full columns: [summary.md](artifacts/verified/summary.md).

</details>

## 5. Answers to Assignment Questions

### 5.1 Which IPC mechanism generates the most syscalls, and why?

**Sockets, led by TCP**, in `market-data` and `cpu-intensive`: each message requires `sendto` and `recvfrom` in kernel space. The exception is `io-intensive`, where SHM comes out slightly ahead because its `futex` synchronization replaces the socket calls.

| Workload | Consumer SHM / UNIX / TCP | Why |
|---|--:|---|
| market-data | 43 / 142 / 142 | 100 messages add 100 `recvfrom` calls; SHM only runs startup syscalls |
| cpu-intensive | 35 / 51 / 10,042 | UNIX batches 10,000 values into 10 `writev` calls; TCP sends 1 syscall per value |
| io-intensive | 31,314 / 30,110 / 30,112 | ~3 calls/msg (`write`, `fsync`, transport); SHM adds 11,203 `futex` sync calls |

### 5.2 Why does SHM behave differently?

| Aspect | SHM | Sockets |
|---|---|---|
| Kernel data copy | None (direct userspace memory) | Every message |
| Syscalls | Only on contention (`futex`) | Every send/recv |
| Synchronization | App-managed (can deadlock or busy-spin) | Kernel-managed (`recv`/`send`) |

In `cpu-intensive/shm`, the mutex lacks `PTHREAD_PROCESS_SHARED`, deadlocking the producer in `futex` (hence the 12 s cap). Between sockets, UNIX fills its buffer and throttles the producer (47 `blocked in sendto` alerts), whereas TCP buffers all 10,000 messages in kernel memory so queues grow over time:

![Message age buildup](artifacts/charts/queue.svg)

### 5.3 How does the histogram change between `cpu-intensive` and `io-intensive`?

| Property | `cpu-intensive` | `io-intensive` |
|---|---|---|
| Shape | Unimodal, <10 µs (97% on TCP) | Bimodal: <100 µs and 1–10 ms |
| Second peak | None (1 long 7.7 s `readv` on UNIX) | `fsync`, 1/msg (31–33% of calls, 94–97% of time) |
| Consumer CPU | 49–91% (compute-bound) | 19–22% (disk-bound) |

## 6. Bonus Extensions

We started from the bonus ideas suggested in `README.md`, implemented the ones that fit our observer, and added similar ones of our own. We used LLMs to check that each idea was feasible without slowing the observer down too much.

| # | Extension | Activation | Detailed Explanation |
|:-:|---|---|---|
| **1** | **Percentiles (p50–p99.9)** | default | Stores syscall latencies in a 40-bucket power-of-2 log histogram inside per-CPU maps.<br>Computes tail percentiles in userspace with O(1) memory and exposes bucket bounds via `p99_range_us`. |
| **2** | **Per-Syscall Stats & Top-8 Slowest** | default | Aggregates counts, errors, and total time per `{pid, syscall_nr}` and keeps per-CPU top-8 slowest call records.<br>Immediately pinpoints which exact syscalls (e.g., `fsync`, `futex`, `sendto`) dominate latency. |
| **3** | **Scheduler Accounting** | default | Hooks `sched_switch`, `sched_wakeup`, and `sched_migrate_task` to split thread time into on-CPU, blocked, and runq wait.<br>Also counts voluntary/involuntary switches and CPU migrations to expose contention and spin loops. |
| **4** | **Page Faults & RSS** | default | Traces `handle_mm_fault` (deduplicating retried faults) and `rss_stat` tracepoints per process.<br>Distinguishes memory allocation pressure and minor/major faults from I/O or CPU bottlenecks. |
| **5** | **End-to-End Message Latency** | default | Attaches a `uprobe` and `uretprobe` to `map_set` to read the packet's send timestamp directly from memory.<br>Breaks latency into transport queue time, `recv → map_set`, `map_set` duration, and `map_set → fsync` without modifying workloads. |
| **6** | **Stuck Syscall Detection** | default (`--stuck-ms`) | Scans in-flight thread entries every interval in `scan_open_calls()` for calls open longer than `--stuck-ms` (default 5 s).<br>Catches live deadlocks (such as the `cpu-intensive/shm` `futex` hang) before the syscall ever returns. |
| **7** | **Root-Cause Slow-Call Alerts** | `-a US`, `--adaptive N` | Snapshots each thread's `blocked`, `runq`, and `on_cpu` counters on entry and diffs them on exit.<br>Explains *why* a call was slow (blocked vs. CPU contention) using either a static threshold or `N×` adaptive baseline. |
| **8** | **Multi-PID, `-f` & Wakeup Graph** | multi-PID, `-f` | Tracks multiple PIDs simultaneously, auto-enrolls children via `sched_process_fork`, and records cross-PID `sched_wakeup` edges.<br>Reveals producer↔consumer handoff latencies and CPU migrations across collaborating processes. |
| **9** | **Per-Probe Runtime Cost** | `--probe-cost` | Enables kernel `BPF_STATS_RUN_TIME` via `bpf_enable_stats()` and samples `run_cnt` and `run_time_ns` per attached program.<br>Quantifies exact kernel CPU time spent inside each eBPF hook so observer overhead stays transparent. |
| **10** | **Perfetto Timeline Export** | `--trace FILE` | Streams scheduler and syscall state transitions into non-overlapping Chrome Trace JSON slices.<br>Opens directly in [ui.perfetto.dev](https://ui.perfetto.dev) for millisecond-level interactive visual inspection. |

<details>
<summary><b>All CLI options</b></summary>

| Option | Effect |
|---|---|
| `-i SEC`, `-d SEC` | Reporting interval (default 1 s) and total duration |
| `-o FILE`, `-l FILE` | JSON output file and diagnostic log |
| `-f`, `-t N` | Follow forked children; top-N syscall types shown |
| `--profile NAME` | Feature preset: `basic`, `sched`, `memory`, `app`, `full` |
| `-b`, `-U`, `-s` | Required fields only; disable uprobes; stop after `exec` until uprobe attaches |
| `-L`, `-v`, `-q` | Live TUI dashboard; verbose or quiet logs |

</details>

**Example output** for extensions 1–4: the first interval of [`io-intensive-unix-consumer.json`](artifacts/initial/io-intensive-unix-consumer.json), shortened to the relevant fields:

```json
{"timestamp":1797077230,
 "pid":92885,
 "syscall_latency_us":{"count":429,"p50":84.9,"p95":7988.4,"p99":13710.7,"p999":26357.0,"p99_range_us":[8388.608,16777.216]},
 "top_syscalls":[{"name":"fsync","count":129,"errors":0,"total_us":909993.2,"avg_us":7054.21},{"name":"write","count":130,"errors":0,"total_us":19779.0,"avg_us":152.15}],
 "slowest_calls":[{"syscall":"fsync","tid":92885,"duration_us":19880.298,"ret":0}],
 "cpu_percent":21.4,
 "off_cpu_blocked_ms":729.397,
 "runnable_delay_ms":42.73,
 "minor_page_faults":67,
 "major_page_faults":0,
 "rss_bytes":1937408}
```

Half of the calls finish within ~85 µs, but p99 is 13.7 ms. The per-syscall numbers show why: `fsync` alone takes 91% of the interval. Memory is not the problem: 67 minor faults at startup, no major ones, and 1.8 MiB of RSS.

### 6.1 End-to-End Message Latency

The `uprobe` on `map_set` reads the packet's embedded send timestamp relative to `symbol` and auto-detects the layout:

```mermaid
sequenceDiagram
    participant P as Producer
    participant K as Kernel / SHM
    participant C as Consumer
    P->>K: message + send timestamp
    Note over K: queued in buffer
    K->>C: recv
    C->>C: map_set (uprobe measures age)
    C->>K: write + fsync
    K->>C: flushed to disk
```

| Stage (`io-intensive`, weighted median) | SHM | UNIX | TCP |
|---|--:|--:|--:|
| Sent → received | no `recv` | 1.14 s | **33.3 s** |
| Received → `map_set` / `map_set` / `map_set` → `fsync` | – / 10 µs / 36 µs | 98 / 8 / 28 µs | 99 / 8 / 29 µs |
| `fsync` | 6.4 ms | 6.3 ms | 6.4 ms |
| **End-to-end p50 / p99 (`io-intensive`)** | **0.81 / 1.62 s** | **1.11 / 2.14 s** | **32.4 / 68.0 s** |
| **End-to-end p50 / p99 (`market-data`)** | **1.61 / 2.14 s** | **6.6 / 16.5 ms** | **7.4 / 16.6 ms** |

App processing takes ~100 µs; queues grow because each `fsync` takes ~6 ms. (`market-data` SHM also includes the script's 0.5 s startup pause and the time needed to attach the observer, because the producer fills the buffer before the consumer starts.)

### 6.2 Alerts with Root-Cause Attribution

Comparing thread counters across entry and exit separates I/O waits from CPU contention on two `fsync` calls in the same run (740 total >10 ms alerts in `artifacts/verified`; `--adaptive N` flags calls > `N×` their baseline):

| Duration | Blocked | Runq Wait | On CPU | Verdict |
|--:|--:|--:|--:|---|
| 10.4 ms | **9.3 ms** | 0.2 ms | 1.0 ms | `blocked in fsync waiting for an event` |
| 73.7 ms | 6.0 ms | **66.9 ms** | 0.7 ms | `CPU contention: runnable after wakeup` |

### 6.3 CPU Placement and Contention

![Effect of CPU sharing](artifacts/charts/placement.svg)

Two CPU hogs on the same core increase runq wait ~370× (51 ms → 18.7 s) and p99 latency from 16.5 ms to ~1.07 s. Without hogs, sharing the core barely matters (87 ms, same p99). Data: [`artifacts/initial/experiments`](artifacts/initial/experiments).

### 6.4 Stuck Syscalls and Perfetto Export

- **`stuck_syscall`:** the regression test in [`check.py`](scripts/check.py) blocks a `read` for 1.2 s with `--stuck-ms 400` and expects exactly one alert, raised between 400 and 700 ms with `state: blocked`. This is how a deadlock like the `futex` hang in Section 5.2 becomes visible before the syscall returns.
- **Perfetto trace (`--trace`):** exports non-overlapping thread/syscall slices ready to inspect interactively at [ui.perfetto.dev](https://ui.perfetto.dev) ([market-data-unix-consumer-trace.json](artifacts/bonus/market-data-unix-consumer-trace.json)).

### 6.5 Timelines and Wakeup Graphs

![TCP consumer timeline](artifacts/verified/io-intensive-net-consumer-51173-timeline.svg)

![Wakeup graph](artifacts/bonus/wakes-graph.svg)

The graph shows a parent (PID 99039) and its child (PID 99048) exchanging 25 one-byte messages over two pipes. Each side wakes the other 24 times, as expected from a strict ping-pong. A woken process usually gets the CPU in under 0.1 ms; the p99 (0.2–0.9 ms) comes from rare slow wakeups.

More wakeup graphs: [`market-data-unix-both-graph.svg`](artifacts/bonus/market-data-unix-both-graph.svg) · [`io-intensive-unix-both-graph.svg`](artifacts/bonus/io-intensive-unix-both-graph.svg). Slowest initial `fsync` in `io-intensive` TCP consumer: **9.75 ms**.

### 6.6 Observer Overhead

| `dd` benchmark (VM) | Baseline (800k calls) | Full observer (800k calls) | `strace -c` (40k calls) |
|---|--:|--:|--:|
| Time per syscall | **500 ns** | **2,182 ns** | **546,875 ns** |

![Per-extension cost](artifacts/charts/extensions_cost.svg)

![Cost by profile](artifacts/charts/profiles.svg)

![Per-probe kernel cost](artifacts/charts/probe_cost.svg)

Run-to-run jitter is ~30 ns (only `--trace` stands out); the 8 → 30 ms jump in `profiles.svg` is one-time `uprobe` attach cost.

## 7. Engineering Process

| Design Choice | Rationale |
|---|---|
| `pid_tgid` map key + per-CPU counters | Survives CPU migration; lock-free counting summed in userspace |
| 40-bucket log2 histogram + ring buffer | Fixed memory for percentiles; stream only rare alerts/events |
| `uprobe` on `map_set` | Measures real end-to-end latency without editing workloads |

**Bugs caught and fixed** (found with small programs whose correct result is known in advance; `scripts/check.py` keeps the regression tests):

| Bug | Before → After | Fix |
|---|---|---|
| `market-data` exited before attach | 0 → 142 syscalls | Start with `SIGSTOP`, resume after `Watching PID` |
| Target froze after `exec` | 10/10 → 0/10 hangs | Retried `SIGCONT` + optional `-s` gate |
| Double-counted page faults (truth: 8,192) | 16,388 → 8,196 | Count retried faults once |
| Extra syscalls from `uretprobe` trampoline | 242 → 142 | Separated into `probe_returns` |
| Off-CPU time >100% of interval | 1604% → 201% | Read totals before thread state *(partially mitigated)* |
| `run.sh` watched wrapper PID | 0/11 → 11/11 pass | `exec` directly in launch helper |

A final audit also fixed edge cases in adaptive zero-baseline alerts, `on_sys_enter` snapshot ordering/bounds, `--trace` overlap & JSON closure on error exit, `scan_open_calls` underflow, FIFO-safe file opening, and dynamic page size in `cost_load.c`.

**Automated verification (`scripts/check.py --matrix artifacts/verified`):** 18 captures / 405 intervals · 153,472 syscalls · 30,300 valid / 0 rejected messages · 740 = 740 alerts (≥10 ms) · 0 `start_failures` / `unmatched_exits`.

## 8. How We Used LLMs

> [!NOTE]
> We used a couple of LLM assistants for help across the project:
> - **Claude Opus 5.5**
> - **Gemini Neon**
> - **GPT 6.3 Astra** (through Codex)

We mainly used the assistants at first for understanding what ebpf is about (how it works behind the scenes and why it is used). With the knowledge that we have gained throughout the OS course, we knew exactly how to manipulate the AI so that it gives us the most efficient code that would also implement the wanted answer, while keeping its logic clear. Also, thanks to our creativity and also our deep understanding of the IPC, we were able to detect whether or not the result produced by the LLMs was the one that we wanted.

At first, we used Opus to solve the basic TO-DOs and then, for the implementation of the bonus part and bug-finding we combined Codex, Gemini and Claude (Claude wrote the stuck syscall detection, the probe cost, the Perfetto export and the `--adaptive` alerts). It was also a process of just recycling code and looking for improvement from each AI, instead of just focusing on one model. We used mainly Gemini to help us understand the context and what we should focus on, and then it also helped us reach our target by just simply making basic analogies from real-life to emulate the given problem. At last, for debugging we used Claude and Codex.

> [!TIP]
> **Train of thought when prompting.** Instead of asking for a monolithic solution up front, we broke the work into small, verifiable loops:
> 1. Ask for plain-language explanations and analogies first so we understood *why* each kernel hook and map type was needed before writing code.
> 2. Ask about runtime overhead and BPF verifier trade-offs *before* adding new probes (which led directly to `--profile` presets and `--probe-cost`).
> 3. Run an independent audit pass and deterministic microbenchmarks (`cost_load.c`, `check.py`) after every batch of edits, rather than trusting generated code at face value.

| Where the LLM Was Wrong | What Reality Showed |
|---|---|
| Predicted `--trace` would drop ring-buffer events during `dd` | Zero dropped events measured in practice |
| Claimed two fields in `tstate` were unused | Only true for an older revision of the file |
| Wrote an automatic bottleneck summary (`diagnosis`, an extra we left out of this report) | Ambiguous on very short workloads lasting a few milliseconds |
| Pushed extensions into the repo before running `sudo` live tests | Tests eventually passed, but live verification should always come first |

## 9. Building and Running

All scripts compile via Bazel and write to `results/` ([`artifacts/`](artifacts/README.md) is never overwritten):

| Command | Action |
|---|---|
| `./run_all.sh` | Build & run all 18 workload × IPC × role combinations |
| `./run.sh market-data unix consumer` | Build & run one combination (`TIMEOUT`, `OBSERVER_ARGS`, `CPU_PRODUCER`, `CPU_CONSUMER`, `RESULT_SUFFIX`) |
| `./experiments.sh` | Run CPU placement & `strace` overhead benchmarks |
| `python3 -B scripts/check.py --matrix artifacts/verified` | Validate submitted matrix invariants (no `sudo`) |
| `python3 -B scripts/check.py --live --output results/live` | Run live eBPF regression tests (`sudo`) |
| `python3 -B scripts/report_charts.py` | Regenerate report SVG charts into `results/charts` |

```bash
OBSERVER_ARGS="--probe-cost --trace results/io.trace" RESULT_SUFFIX=-demo TIMEOUT=60 ./run.sh io-intensive unix consumer
```

## 10. Known Limitations

| Area | Limitation |
|---|---|
| Submitted matrix | `artifacts/verified` was captured before extensions 6, 9, and 10. Examples for 9 and 10 are in `artifacts/bonus/`; 6 is covered by the regression test only |
| Wakeup graph | Misses most cross-CPU wakeups on high-core hosts (1/~50 on 12 CPUs vs. 100% same-CPU) |
| Percentiles | Bucket-estimated from log2 histogram (`p99_range_us` reports exact bucket bounds) |
| `stuck_syscall` & `rss_bytes` | Misses pre-attach syscalls; `rss_bytes` stays `null` until first `rss_stat` event |
| Message latency | Depends on `PacketData` layout and `map_set` symbol |
| `-s`, `--probe-cost`, `--trace` | `SIGKILL` during `-s` needs manual `kill -CONT`; `--probe-cost` adds slight timing cost; `--trace` grows fast at high syscall rates |
