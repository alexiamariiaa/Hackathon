# eBPF Market Data Observer — Report

The observer attaches to one or more target processes by PID and emits one JSON line per interval summarizing process behavior directly from the Linux kernel using eBPF (`libbpf`). None of the provided workloads (`market-data`, `cpu-intensive`, `io-intensive`) are modified.

| Key Finding | Evidence |
|---|---|
| Sockets issue the most syscalls because every message crosses into the kernel | 10,042 syscalls for TCP vs. 35 for SHM in `cpu-intensive` |
| In `io-intensive`, the bottleneck is disk durability, not CPU | 97% of the UNIX consumer's time is spent in `fsync` |
| Over TCP, messages queue in kernel buffers rather than stalling inside the app | 33 s waiting in the queue vs. ~0.1 ms from `recv` to `map_set` |
| An SHM consumer can saturate the CPU while looking idle in syscall counts | 71% CPU usage with only 35 syscalls over 14 s |

**Environment:** Ubuntu 26.04 VM, Linux kernel 7.0.0-38, 2 vCPUs. Whenever measurements were taken on a different machine, this is noted explicitly.
**Submitted artifacts:** [`artifacts/`](artifacts/README.md). No script writes to `artifacts/`; all new runs write into [`results/`](results/README.md) so the submitted data is never overwritten.

**Contents:** [1. Repository Structure](#1-repository-and-submission-structure) · [2. How It Works](#2-how-it-works) · [3. Required Part (TODO 1–6)](#3-required-part-todo-16) · [4. Results](#4-results) · [5. Answers to Questions](#5-answers-to-assignment-questions) · [6. Bonus](#6-bonus-extensions) · [7. Engineering Process](#7-engineering-process-and-thought-process) · [8. LLM Usage](#8-how-we-used-llms) · [9. Build & Run](#9-building-and-running) · [10. Limitations](#10-known-limitations)

## 1. Repository and Submission Structure

```text
.
├── REPORT.md                     # This report (architecture, results, analysis, LLM usage)
├── MODULE.bazel / .bazelversion  # Bazel workspace configuration
├── run.sh                        # Builds and runs a single workload + IPC + role capture
├── run_all.sh                    # Builds and runs the full 18-combination matrix
├── experiments.sh                # CPU placement (taskset) and strace overhead benchmarks
├── observer/                     # Our eBPF + libbpf observer implementation
│   ├── BUILD.bazel               # Build targets for observer and cost_load
│   ├── observer.h                # Shared kernel/userspace data structures and constants
│   ├── observer.bpf.c            # eBPF kernel programs (syscalls, sched, mm, block, uprobes)
│   ├── metrics.bpf.h             # Kernel-side aggregation, histograms, alerts, and wakeups
│   ├── metrics.h                 # Userspace aggregation, percentile math, and JSON output
│   ├── insight.h                 # Automated diagnosis, per-symbol stats, stuck calls, Perfetto trace
│   ├── main.c                    # CLI, libbpf lifecycle, ring buffer, signal handling, live TUI
│   └── cost_load.c               # Deterministic microbenchmark workload for probe overhead & tests
├── scripts/                      # Verification, plotting, and analysis tooling
│   ├── check.py                  # Offline matrix validator (--matrix) & live regression suite (--live)
│   ├── report_charts.py          # Regenerates the SVG charts used in this report
│   ├── plot.py                   # Generates summary markdown tables and diagnostic plots
│   ├── timeline.py               # Renders SVG execution timelines and wakeup graphs
│   ├── overhead.py               # Measures dd / observer / strace syscall overhead
│   └── bonus_cost.py             # Measures per-extension and per-profile observer cost
├── artifacts/                    # Preserved submission artifacts (read-only; never overwritten)
│   ├── README.md                 # Index of submitted datasets and environments
│   ├── verified/                 # 18 verified captures, summary.md, and SVG timeline
│   ├── initial/                  # Initial capture series and CPU-placement / overhead experiments
│   ├── bonus/                    # Profile costs, wakeup graphs, insights, and Perfetto trace
│   └── charts/                   # Report figures generated from the verified/bonus datasets
├── results/                      # Scratch output directory written by run.sh / run_all.sh / scripts
│   └── README.md
├── market-data/                  # Provided workload (unmodified)
├── cpu-intensive/                # Provided workload (unmodified)
├── io-intensive/                 # Provided workload (unmodified)
└── example/                      # Provided libbpf counter example (unmodified)
```

## 2. How It Works

```mermaid
flowchart LR
    W["Workload<br/>producer / consumer"] -->|"syscall, sched switch,<br/>page fault, map_set"| S["eBPF Probes<br/>observer.bpf.c"]
    S -->|"cumulative counters"| M["Per-CPU<br/>BPF Maps"]
    S -->|"alerts, rare events"| R["Ring Buffer"]
    M -->|"once per second:<br/>sum across CPUs, then diff"| U["main.c"]
    R -->|"immediately"| U
    U --> J["NDJSON output,<br/>one line per interval"]
```

**Why targets are started stopped.** `market-data` finishes in a few milliseconds, before the observer can load its BPF programs and attach: our first run reported 0 syscalls. `run.sh` launches the target stopped with `SIGSTOP`, waits until the observer prints `Watching PID`, and then resumes the target with `SIGCONT`.

## 3. Required Part: TODO 1–6

| TODO | Location | Responsibility |
|:-:|---|---|
| 1 | `duration_bucket()` | Maps a syscall duration into one of the 5 required latency buckets |
| 2 | `on_sys_enter()` | Saves the entry timestamp keyed by `pid_tgid`; increments `start_failures` if the map is full |
| 3 | `on_sys_exit()` | Computes `duration = now - start`; updates the histogram and `errors`; increments `unmatched_exits` if no matching entry exists |
| 4 | `on_thread_exit()` | Cleans up in-flight map entries when a thread exits |
| 5 | `stats_sub()` | Computes the per-interval delta relative to the previous snapshot |
| 6 | `read_totals()` | Sums per-CPU map values across all online CPUs |

Example JSON output line in `--basic` mode:

```json
{"timestamp":1797065893,"pid":30480,"syscall_count":142,"syscall_errors":2,"unmatched_exits":0,"start_failures":0,"syscall_duration_histogram":[132,7,2,1,0]}
```

`--basic` emits only these required fields and uses the exact pipeline above. In extended mode, the same core counters are tracked per process inside the `ext` map so multiple PIDs can be observed simultaneously.

## 4. Results

![Syscalls per IPC mechanism](artifacts/charts/syscalls.svg)

![Syscall duration distribution](artifacts/charts/durations.svg)

![Where process time is spent](artifacts/charts/time_split.svg)

<details>
<summary><b>Full table — 18 verified runs</b></summary>

| Run | Syscalls | <10 µs | <100 µs | <1 ms | <10 ms | ≥10 ms | CPU % | Switches (involuntary) | Runq, ms | Blocked, ms |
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

`cpu-intensive` SHM was capped at 12 s (see Section 5.2). Additional columns: [summary.md](artifacts/verified/summary.md).

</details>

## 5. Answers to Assignment Questions

### 5.1 Which IPC mechanism generates the most syscalls, and why?

**Sockets, led by TCP.** Every message requires a `sendto` and a `recvfrom` crossing into kernel space.

| Workload | Consumer SHM / UNIX / TCP | Explanation |
|---|--:|---|
| market-data | 43 / 142 / 142 | 100 messages = 100 extra `recvfrom` calls; SHM only issues process startup syscalls |
| cpu-intensive | 35 / 51 / 10,042 | UNIX sends 10,000 values in 10 `writev` batches; TCP issues one syscall per value |
| io-intensive | 31,314 / 30,110 / 30,112 | ~3 syscalls per message: `write`, `fsync`, and transport/synchronization |

Usage patterns matter just as much as the transport itself: batching with `writev` cuts transport syscalls by 1,000×. In `io-intensive`, SHM reaches the same syscall volume as sockets solely because of synchronization overhead (11,203 `futex` calls in the consumer).

### 5.2 Why does the SHM variant behave differently?

| Aspect | SHM | Sockets |
|---|---|---|
| Does payload data cross the kernel? | No | Yes, on every message |
| When do syscalls occur? | Only when one process waits on the other (`futex`) | On every send/receive |
| Who coordinates synchronization? | Application code | The kernel |
| What does waiting look like? | Blocked `futex` or busy-wait spin (invisible in syscall counts) | Blocked `recv` / `send` |

**Application-level synchronization can break.** In `cpu-intensive/shm`, the shared-memory mutex is missing `PTHREAD_PROCESS_SHARED`, so a wakeup issued by one process never reaches the other. On our first run, the producer stayed blocked in `futex` for over 10 minutes; that is why this variant runs with a 12 s timeout.

**UNIX and TCP sockets differ in buffering.** On UNIX sockets, the socket buffer fills up and exerts backpressure on the producer (47 `blocked in sendto` alerts). On TCP, all 10,000 messages fit inside the kernel send/receive buffers, so the producer finishes within one second while messages accumulate in the queue:

![Message age buildup](artifacts/charts/queue.svg)

### 5.3 How does the latency histogram change between `cpu-intensive` and `io-intensive`?

| Property | `cpu-intensive` | `io-intensive` |
|---|---|---|
| Shape | Unimodal, concentrated under 10 µs (97% on TCP) | Bimodal: <100 µs and 1–10 ms |
| Second peak | Absent | `fsync`, once per message (31–33% of all syscalls) |
| Consumer CPU usage | 49–91% | 19–22% |
| Bottleneck | Computation | Disk I/O: 94–97% of consumer time is in `fsync` |

The single long syscall in `cpu-intensive` UNIX is a 7.7 s `readv`: the consumer blocks while waiting for the producer to finish computing the first batch.

## 6. Bonus Extensions

| # | Extension | Measurement Mechanism | Activation |
|:-:|---|---|---|
| 1 | Percentiles p50–p99.9 | 40-bucket power-of-2 log histogram | default |
| 2 | Per-syscall stats & top-8 slowest calls | `{pid, syscall}` maps & per-CPU top lists | default |
| 3 | On-CPU, blocked, runq wait, switches, migrations | `sched_switch`, `sched_wakeup`, `sched_migrate_task` | default |
| 4 | Page faults & RSS | `handle_mm_fault`, `rss_stat` | default |
| 5 | File / socket / pipe I/O breakdown | fd + inode inspection on syscall entry | default |
| 6 | End-to-end message latency & pipeline stages | `uprobe` & `uretprobe` on `map_set` | default |
| 7 | Stale price detection | Message age exceeding `--stale-us` | default (1 ms) |
| 8 | Stuck syscall detection | Open syscalls exceeding `--stuck-ms` | default (5 s) |
| 9 | Automated final diagnosis | Rule engine over run totals | default |
| 10 | Alerts with root-cause attribution | Thread counter deltas between entry and exit | `-a US`, `--adaptive N` |
| 11 | Per-ticker symbol latency | `{pid, symbol}` BPF map | `--symbols` |
| 12 | Multi-PID tracking, children & wakeup graph | `sched_process_fork`, `sched_wakeup` | multiple PIDs, `-f` |
| 13 | Block-layer disk latency | `block_rq_issue` / `block_rq_complete` | `--block` |
| 14 | Per-probe eBPF runtime cost | `bpf_enable_stats` | `--probe-cost` |
| 15 | Interactive timeline export | Chrome Trace / Perfetto slices ([ui.perfetto.dev](https://ui.perfetto.dev)) | `--trace FILE` |

<details>
<summary><b>All CLI options</b></summary>

| Option | Effect |
|---|---|
| `-i SEC`, `-d SEC` | Reporting interval (default 1 s) and total capture duration |
| `-o FILE`, `-l FILE` | JSON output file and diagnostic log file |
| `-f`, `-t N` | Follow forked children; number of top syscall types shown |
| `--profile NAME` | Feature preset: `basic`, `sched`, `memory`, `app`, `full` |
| `-b`, `-U` | Required fields only; disable `uprobe` attachment |
| `-s` | Stop target after `exec` until uprobes are attached |
| `-L`, `-v`, `-q` | Live terminal dashboard; verbose or quiet diagnostics |

</details>

### 6.1 End-to-End Message Latency

Each market-data packet embeds its send timestamp. The `uprobe` on `map_set` locates that timestamp relative to the `symbol` argument and automatically identifies the packet layout from the price offset.

```mermaid
sequenceDiagram
    participant P as Producer
    participant K as Kernel / Shared Memory
    participant C as Consumer
    P->>K: message + send timestamp
    Note over K: queued in buffer
    K->>C: recv
    C->>C: map_set (uprobe measures age)
    C->>K: write + fsync
    K->>C: flushed to disk
```

| Stage (`io-intensive`) | SHM | UNIX | TCP |
|---|--:|--:|--:|
| Sent → received | no `recv` | 1.14 s | **33.3 s** |
| Received → `map_set` | – | 98 µs | 99 µs |
| `map_set` duration | 10 µs | 8 µs | 8 µs |
| `map_set` → `fsync` | 36 µs | 28 µs | 29 µs |
| `fsync` duration | 6.4 ms | 6.3 ms | 6.4 ms |

Weighted average of per-second medians (weighted by message count). **The application itself processes messages in ~100 µs; queues grow only because every `fsync` takes ~6 ms.**

| End-to-end latency to `map_set` | SHM | UNIX | TCP |
|---|--:|--:|--:|
| `market-data`, p50 / p99 | 1.61 / 2.14 s | 6.6 / 16.5 ms | 7.4 / 16.6 ms |
| `io-intensive`, p50 / p99 | 0.81 / 1.62 s | 1.11 / 2.14 s | 32.4 / 68.0 s |

In `market-data` SHM, the measured latency includes the 0.5 s startup pause in the launch script plus observer attachment: the producer fills the ring buffer before the consumer begins reading.

### 6.2 Alerts with Root-Cause Attribution

On syscall entry we snapshot the thread's scheduler counters (`blocked`, `runq`, `on_cpu`), and on exit we diff them. Below are two slow `fsync` calls from the same run with completely different causes:

| Duration | Blocked | Runq Wait | On CPU | Diagnosis |
|--:|--:|--:|--:|---|
| 10.4 ms | **9.3 ms** | 0.2 ms | 1.0 ms | `blocked in fsync waiting for an event` |
| 73.7 ms | 6.0 ms | **66.9 ms** | 0.7 ms | `CPU contention: runnable after wakeup` |

The verified dataset contains 740 alerts above the 10 ms threshold. `--adaptive N` replaces the static threshold by firing whenever a syscall exceeds `N×` its own exponential moving average.

### 6.3 CPU Placement and Contention

![CPU placement experiments](artifacts/charts/placement.svg)

Pinning two CPU hogs to the same core increases run-queue wait nearly 200× (from 85 ms to 16.6 s) and pushes p99 message latency from 16 ms to ~1 s. Without CPU hogs, co-locating producer and consumer on the same core increases run-queue wait 10×, but it stays below 1 s and message latency does not degrade. Raw data: [`artifacts/initial/experiments`](artifacts/initial/experiments).

### 6.4 Automated Insights and Diagnostics

| Event | Real Example (12-CPU host) |
|---|---|
| `diagnosis` (UNIX producer) | `input`: 100% of time spent in `accept`, waiting for the consumer |
| `diagnosis` (`cpu-intensive` consumer) | `cpu`: on-CPU 100% of the time |
| `symbol_latency` | Slowest tickers: TSLA 275.8 µs, GOOGL 275.3 µs (tight spread — no ticker starved) |
| `stuck_syscall` | Synthetic test with a `read` blocked for 1.2 s: emits one alert upon crossing 0.4 s |

`stuck_syscall` closes a real observability gap: ordinary syscall metrics are only recorded on syscall exit, so the `futex` deadlock in Section 5.2 was invisible while it was happening and originally had to be confirmed with `ps`.

See also: [full insight event examples](artifacts/bonus/insight-examples.json) · [Perfetto trace ready to load in ui.perfetto.dev](artifacts/bonus/market-data-unix-consumer-trace.json).

### 6.5 Timelines, Wakeup Graphs, Disk I/O, and Resources

![TCP consumer timeline](artifacts/verified/io-intensive-net-consumer-51173-timeline.svg)

![Wakeup graph](artifacts/bonus/wakes-graph.svg)

Additional multi-process producer↔consumer wakeup graphs are stored in [`artifacts/bonus/market-data-unix-both-graph.svg`](artifacts/bonus/market-data-unix-both-graph.svg) and [`artifacts/bonus/io-intensive-unix-both-graph.svg`](artifacts/bonus/io-intensive-unix-both-graph.svg).

| Metric (`io-intensive` TCP consumer) | Value |
|---|--:|
| Bytes received on socket | 270,000 (= 10,000 × 27 B) |
| Block-layer disk requests completed (system-wide) | 50,456 |
| Slowest `fsync` in the first interval | 9.75 ms |

### 6.6 Observer Overhead

| `dd` benchmark (inside VM) | Time per syscall |
|---|--:|
| Baseline (no observer, 800,000 syscalls) | 481 ns |
| Full observer (800,000 syscalls) | 1,601 ns |
| `strace -c` (40,000 syscalls) | 975,925 ns |

![Per-extension cost](artifacts/charts/extensions_cost.svg)

Run-to-run jitter for the same configuration is ~30 ns, so only `--trace` stands out clearly. These extension-cost figures were measured on a separate host from the VM `dd` table above.

![Cost by profile](artifacts/charts/profiles.svg)

The jump from 8 ms to 30 ms reflects one-time `uprobe` attachment cost, which is noticeable on such a short-lived workload.

![Per-probe kernel cost](artifacts/charts/probe_cost.svg)

## 7. Engineering Process and Thought Process

### 7.1 Design Decisions

| Question | Design Choice | Rationale |
|---|---|---|
| What if a syscall migrates across CPUs? | Key in-flight state by `pid_tgid` | Follows the thread rather than the CPU |
| How do we count cheaply at high rates? | Per-CPU BPF maps | Avoids atomic contention; userspace sums across CPUs |
| How do we get percentiles without storing every call? | 40-bucket log2 histogram | Fixed memory footprint; bucket bounds are exposed in `p99_range_us` |
| What should be sent as individual events? | Only alerts and rare events via ring buffer | Emitting one event per syscall would overwhelm userspace |
| How do we measure message latency without changing workloads? | `uprobe` on `map_set` | Packets already embed the producer's send timestamp |

### 7.2 What Went Wrong and How We Fixed It

We validated probes with small deterministic microbenchmarks whose expected counts were known ahead of time (`observer/cost_load.c`), not just the full workloads.

| Bug Found | Before | After | Fix |
|---|--:|--:|---|
| `market-data` exited before observer attached | 0 syscalls | 142 | Start target stopped (`SIGSTOP`), resume after `Watching PID` |
| Target stayed frozen after `exec` | 10 / 10 runs | 0 / 10 | Retried `SIGCONT` and optional `-s` stop gate |
| Double-counted page faults (ground truth: 8,192) | 16,388 | 8,196 | Count retried faults only once |
| Extra syscalls on TCP caused by `uretprobe` trampoline | 242 | 142 | Tracked separately in `probe_returns` |
| Off-CPU time exceeded 100% of the interval | 1604% | 201% | Read totals before live thread state; **partially mitigated** |
| `run.sh` attached to the wrong wrapper PID | Always failed | 11 / 11 combinations | `exec` directly inside the launch helper |

A subsequent full-codebase audit also identified and fixed edge-case bugs across both kernel and userspace code:
- **Adaptive alerts when `usual_ns == 0`:** changed `check_unusual()` to return `bool` and compare `duration / adaptive_ratio > usual`, preventing dropped alerts and multiplication overflow.
- **Snapshot ordering & bounds in `on_sys_enter()`:** wrote `snap_*` before `barrier(); t->sc_start = ts` and clamped `sc_nr < MAX_SYSCALL_NR`.
- **Trace safety & JSON integrity:** tracked per-track end timestamps so `--trace` slices never overlap, skipped 0-duration `TR_BLOCKED` slices after `sched_wakeup_new`, and guaranteed the JSON array closes (`]`) even on error exits.
- **Resource & filesystem safety:** guarded `scan_open_calls()` against unsigned underflow, released symbol entries on `forget_pid()`, rejected FIFOs via `O_NONBLOCK` + `S_ISFIFO` in `open_write_nofollow()`, and replaced the hardcoded `4096` page size in `cost_load.c` with `sysconf(_SC_PAGESIZE)`.

### 7.3 Verification

| Verified Matrix (`artifacts/verified`) | Count |
|---|--:|
| Captures / 1-second samples | 18 / 405 |
| Total syscalls recorded | 153,472 |
| Valid / rejected market messages | 30,300 / 0 |
| Alerts matching syscalls ≥ 10 ms | 740 = 740 |
| `start_failures` / `unmatched_exits` | 0 / 0 |

`scripts/check.py` verifies all of these invariants automatically.

## 8. How We Used LLMs

> **TO BE COMPLETED before submission:** Please review and personalize the marked team reflections below so they accurately reflect each teammate's individual workflow.

We used two LLM coding assistants across the project:
- **Claude Code (Claude Opus)** — used with repository access to inspect code, explain BPF mechanics, hunt bugs, implement extensions, write regression tests, and draft the initial report and charts.
- **Antigravity (Gemini)** — used for conceptual explanations and analogies of eBPF maps/probes, brainstorming bonus ideas, performing an independent post-merge security & bug audit across C/eBPF/Python/Bash files, applying fixes, translating all code comments and the report into English, and verifying offline invariants.

| Stage | What We Asked | Who Wrote the Code |
|---|---|---|
| Understanding | Step-by-step explanations of the `example/counter` template, TODO 1–6, per-CPU maps, and every field in `tstate` | – |
| Auditing & Verification | Search for bugs, race conditions, and verifier/edge-case flaws in the observer and scripts (source of most rows in Section 7.2) | Tests & fixes: LLM (reviewed and executed by us) |
| Bug Fixes | Fix confirmed issues in `observer/`, `run.sh`, and `scripts/` without touching workloads | LLM |
| Choosing Extensions | Estimate overhead of each probe, identify what could be turned off via profiles, and brainstorm extensions beyond the base spec | – |
| Extensions 7, 8, 9, 11, 14, 15 & `--adaptive` | Implementation, regression tests, and documentation | LLM |
| Report & Documentation | English translation, chart generation script, directory structure, and report synthesis from real measurements | LLM |

**Train of thought when prompting.** Instead of asking for a monolithic solution up front, we broke the work into small, verifiable loops:
1. Ask for plain-language explanations and analogies first so we understood *why* each kernel hook and map type was needed before writing code.
2. Ask about runtime overhead and BPF verifier trade-offs *before* adding new probes (which led directly to `--profile` presets and `--probe-cost`).
3. Run an independent audit pass and deterministic microbenchmarks (`cost_load.c`, `check.py`) after every batch of edits, rather than trusting generated code at face value.

> **TO BE COMPLETED (Ștefan):** Confirm or rewrite the train-of-thought section above from your perspective. Add which LLM suggestions you rejected or modified, and note which parts of the codebase you can explain without assistance.

> **TO BE COMPLETED (Alexia):** Add how you used the LLM during the initial implementation, the other bonus extensions, the VM test runs, and the bug-audit / English-translation passes.

| Where the LLM Was Wrong | What Reality Showed |
|---|---|
| Predicted `--trace` would drop ring-buffer events during `dd` | Zero dropped events measured in practice |
| Claimed two fields in `tstate` were unused | Only true for an older revision of the file |
| Auto-generated `diagnosis` wording | Ambiguous on very short workloads lasting a few milliseconds |
| Pushed extensions into the repo before running `sudo` live tests | Tests eventually passed, but live verification should always come first |

## 9. Building and Running

All scripts below compile with Bazel as needed and write their outputs into `results/` — [`artifacts/`](artifacts/README.md) is never overwritten.

| Command | Description |
|---|---|
| `./run_all.sh` | Builds and runs all 18 workload × IPC × role combinations into `results/` |
| `./run.sh market-data unix consumer` | Builds and runs a single combination into `results/` |
| `./experiments.sh` | Runs the CPU-placement scenarios (Section 6.3) and `strace` comparison |
| `python3 -B scripts/check.py --matrix artifacts/verified` | Validates all invariants on the submitted dataset (no `sudo` required) |
| `python3 -B scripts/check.py --live --output results/live` | Runs the live eBPF regression test suite (requires `sudo`) |
| `python3 -B scripts/report_charts.py` | Regenerates all report SVG charts into `results/charts` |

`run.sh` supports `TIMEOUT`, `OBSERVER_ARGS`, `CPU_PRODUCER`, `CPU_CONSUMER`, and `RESULT_SUFFIX`:

```bash
OBSERVER_ARGS="--symbols --trace results/io.trace" RESULT_SUFFIX=-demo TIMEOUT=60 ./run.sh io-intensive unix consumer
```

## 10. Known Limitations

| Area | Limitation |
|---|---|
| Submitted matrix captures | Recorded prior to extensions 7–9, 11, 14, and 15, so those JSON files do not contain the newer fields (demonstrated separately in `artifacts/bonus/`) |
| Wakeup graph | Misses most cross-CPU wakeups (1 of ~50 on a 12-CPU host, vs. 100% captured on the same CPU); the `follow` test can fail on high-core-count machines for this reason |
| Percentiles | Estimated from power-of-2 histogram buckets; exact bucket bounds are reported in `p99_range_us` |
| `diagnosis` | Heuristic rules show where time was spent rather than proving root cause; less informative on very short-lived processes |
| `stuck_syscall` | Cannot detect syscalls that started before the observer attached |
| Message latency | Relies on the `PacketData` layout and the `map_set` symbol |
| `rss_bytes` | Reported as `null` until the first `rss_stat` change after attachment |
| `-s` stop gate | If the observer is killed with `SIGKILL` during the stop window, the target must be resumed manually with `kill -CONT` |
| `--probe-cost` | Excludes kernel probe-entry overhead, and enabling timing adds a small cost itself |
| `--trace` | Produces large JSON files at hundreds of thousands of syscalls per second |
| `--block` | Counts block-layer requests across the entire machine, not filtered per PID |
