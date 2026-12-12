#!/usr/bin/env python3
"""Regression tests for the eBPF observer and JSON schema validation (without modifying workloads)."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
OBS = ROOT / "bazel-bin/observer/observer"
BASIC = {"timestamp", "pid", "syscall_count", "syscall_errors", "unmatched_exits",
         "start_failures", "syscall_duration_histogram"}


def validate(path):
    samples, prev = [], {}
    for number, line in enumerate(path.read_text().splitlines(), 1):
        obj = json.loads(line)
        loc = f"{path}:{number}"
        if obj.get("event") == "block_io":
            assert obj["block_io_requests"] == sum(n for _, n in obj["block_io_latency_histogram_us"]), loc
        if obj.get("event", "sample") != "sample":
            continue
        samples.append(obj)
        n = obj["syscall_count"]
        assert len(obj["syscall_duration_histogram"]) == 5, loc
        assert sum(obj["syscall_duration_histogram"]) == n >= obj["syscall_errors"], loc
        if "observer_health" not in obj:
            continue
        assert obj["syscall_latency_us"]["count"] == n, loc
        assert obj["messages"] == obj["e2e_latency_us"]["count"], loc
        # Check percentile monotonicity and consistency of derived counters.
        for key in ("syscall_latency_us", "e2e_latency_us"):
            d = obj[key]
            assert d["p50"] <= d["p95"] <= d["p99"] <= d["p999"], (loc, key)
        assert obj["rss_bytes"] is None or obj["rss_bytes"] >= 0, loc
        assert obj["minor_page_faults"] + obj["major_page_faults"] == obj["page_faults"], loc
        assert obj["context_switches"] == obj["voluntary_switches"] + obj["involuntary_switches"], loc
        assert obj["cpu_time_ms"] >= prev.get(obj["pid"], 0), loc
        prev[obj["pid"]] = obj["cpu_time_ms"]
        assert abs(obj["off_cpu_time_ms"] - obj["off_cpu_blocked_ms"] - obj["runnable_delay_ms"]) < .002, loc
        delays = [v["duration_us"] for v in obj["slowest_calls"]]
        assert delays == sorted(delays, reverse=True), loc
        assert not any(v for k, v in obj["observer_health"].items() if k.endswith("_total")), loc
    assert samples, path
    return samples


def matrix(folder):
    """Verify total conservation across independently read BPF maps."""
    samples = calls = alerts = messages = 0
    for workload in ("market-data", "cpu-intensive", "io-intensive"):
        for ipc in ("shm", "unix", "net"):
            for role in ("producer", "consumer"):
                path = folder / f"{workload}-{ipc}-{role}.json"
                rows = validate(path)
                events = [json.loads(line) for line in path.read_text().splitlines()]
                n = sum(r["syscall_count"] for r in rows)
                assert n == sum(sum(r["syscall_counts"].values()) for r in rows), path
                slow = sum(e["event"] == "slow_syscall" for e in events)
                assert slow == sum(r["syscall_duration_histogram"][-1] for r in rows), path
                # Reference workloads are single-threaded.
                for r in rows:
                    assert r["off_cpu_time_ms"] <= r["interval_s"] * 1000 + 1, path
                    assert not (r["unmatched_exits"] or r["start_failures"] or r["messages_invalid"]), path
                count = sum(r["messages"] for r in rows)
                expected = {"market-data": 100, "io-intensive": 10000}.get(workload, 0)
                assert count == (expected if role == "consumer" else 0), path
                stages = [r["message_stages"] for r in rows]
                assert sum(s["map_set_us"]["count"] for s in stages) == count, path
                if workload == "io-intensive" and role == "consumer":
                    assert sum(s["publish_to_sync_us"]["count"] for s in stages) == count, path
                samples += len(rows)
                calls += n
                alerts += slow
                messages += count
    print(f"18 capturi, {samples} intervale, {calls} apeluri, {alerts} alerte, {messages} mesaje")


def command(*args):
    return ([] if os.getuid() == 0 else ["sudo", "-n"]) + [str(OBS), *map(str, args)]


def send_observer_signal(proc, sig=signal.SIGTERM):
    # The observer runs under sudo (root); a normal user gets PermissionError on proc.send_signal().
    if os.getuid() == 0:
        proc.send_signal(sig)
    else:
        sp.run(["sudo", "-n", "kill", f"-{int(sig)}", str(proc.pid)], check=False)


def wait_ready(proc, log):
    # Poll a separate log file so the test cannot deadlock in readline().
    until = time.monotonic() + 10
    while time.monotonic() < until and proc.poll() is None:
        if "Watching PID" in log.read_text():
            return
        time.sleep(.01)
    raise RuntimeError(log.read_text())


# Synchronous ping-pong over two pipes generates cross-process wakeups in both directions.
PING = """
import os, time
r, w = os.pipe()
a, b = os.pipe()
child = os.fork()
if child == 0:
    for _ in range(25):
        os.read(r, 1)
        time.sleep(.002)
        os.write(b, b'x')
    os._exit(0)
for _ in range(25):
    time.sleep(.002)
    os.write(w, b'x')
    os.read(a, 1)
os.waitpid(child, 0)
time.sleep(.45)
"""


# Multi-threaded test to verify thread_start/thread_exit and threads-map cleanup.
THREADS = """
import threading, time
def worker():
    time.sleep(.05)
ts = [threading.Thread(target=worker) for _ in range(3)]
for t in ts: t.start()
for t in ts: t.join()
time.sleep(.25)
"""

# Multi-PID test where the child exits before the parent (verifies io_cache and release_resources).
CHILD_EXITS_FIRST = """
import os, time
r, w = os.pipe()
child = os.fork()
if child == 0:
    os.write(w, b'a' * 16)
    time.sleep(.15)
    os._exit(0)
os.read(r, 16)
os.waitpid(child, 0)
time.sleep(.2)
os.write(w, b'b' * 8)
os.read(r, 8)
time.sleep(.25)
"""


def live_tests(folder):
    folder.mkdir(exist_ok=True, parents=True)
    # Include 1e-400 (ERANGE underflow) to verify it is rejected rather than treated as infinite duration.
    for args in (["-i", "nan"], ["-d", "inf"], ["-d", "1e-400"], ["-t", "-2"], ["-a", "-1"]):
        p = sp.run(command(*args, os.getpid()), capture_output=True, timeout=5)
        assert p.returncode and b"Usage" in p.stderr, args
    with tempfile.TemporaryDirectory() as tmp:
        # Verify rejecting identical paths for -o and -l.
        same = Path(tmp) / "same.json"
        p = sp.run(command("-o", same, "-l", same, os.getpid()), capture_output=True, timeout=5)
        assert p.returncode != 0, "same output/log must fail"

        log = Path(tmp) / "observer.log"
        for name, args, script in [
            ("basic", ["-b", "-s", "-a", "1"], PING),
            ("follow", ["-f", "-a", "1000", "-i", ".1", "-t", "3"], PING),
            ("duration", ["-i", "3", "-d", ".18"], PING),
            ("signal", ["-i", "3"], PING),
            ("threads", ["-b", "-f", "-i", ".1"], THREADS),
            ("io_reuse", ["-f", "-i", ".1"], CHILD_EXITS_FIRST),
        ]:
            # Start our own controlled test process and release it only after attaching.
            output = folder / "wakes.json" if name == "follow" else Path(tmp) / f"{name}.json"
            target = sp.Popen([sys.executable, "-c", "import sys; sys.stdin.readline()\n" + script],
                              stdin=sp.PIPE)
            observer = None
            try:
                with log.open("w") as err, output.open("w") as out:
                    observer = sp.Popen(command(*args, target.pid), stdout=out, stderr=err)
                    wait_ready(observer, log)
                    target.stdin.write(b"\n")
                    target.stdin.flush()
                    if name == "signal":
                        time.sleep(.12)
                        send_observer_signal(observer, signal.SIGTERM)
                    assert observer.wait(timeout=6) == 0, log.read_text()
                    assert target.wait(timeout=4) == 0
                rows = validate(output)
                if name in ("basic", "threads"):
                    assert all(set(r) == BASIC for r in rows)
                    assert len(rows) == len(output.read_text().splitlines())
                elif name == "follow":
                    assert len({r["pid"] for r in rows}) == 2
                    assert sum(e["count"] for r in rows for e in r["wake_edges"]) >= 2
                    assert any(v["type"] == "pipe" for r in rows for v in r["io_by_resource"])
                    assert all(len(r["slowest_calls"]) <= 3 for r in rows)
                    assert all(r["off_cpu_time_ms"] <= r["interval_s"] * 1000 + 5 for r in rows)
                elif name == "io_reuse":
                    # After the child exits, the parent's per-resource I/O must not be double-counted.
                    parent_rows = [r for r in rows if r["pid"] == target.pid]
                    pipe_reads = sum(v["read_bytes"] for r in parent_rows
                                     for v in r["io_by_resource"] if v["type"] == "pipe")
                    assert pipe_reads == 24, f"expected 24 pipe bytes, got {pipe_reads}"
                else:
                    assert len(rows) == 1 and rows[0]["partial"] and rows[0]["interval_s"] < 2
                print(name, "OK")
            finally:
                if observer and observer.poll() is None:
                    send_observer_signal(observer, signal.SIGTERM)
                    observer.wait(timeout=4)
                if target and target.poll() is None:
                    target.terminate()
                    target.wait(timeout=4)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", type=Path, help="18 capturi cu pragul de 10 ms")
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--output", type=Path, default=ROOT / "results/bonus")
    parser.add_argument("files", nargs="*", type=Path)
    opt = parser.parse_args()
    if opt.matrix:
        matrix(opt.matrix)
    if opt.live:
        live_tests(opt.output)
    for name in opt.files:
        rows = validate(name)
        print(name.name, len(rows), "intervale,", sum(s["syscall_count"] for s in rows), "apeluri")
