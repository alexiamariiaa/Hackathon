#!/usr/bin/env python3
"""Regression tests for the eBPF observer and JSON schema validation (without modifying workloads)."""
import argparse
from collections import Counter
from contextlib import ExitStack, suppress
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
        for edge in obj["wake_edges"]:
            assert edge["to"] == obj["pid"], loc
            assert edge["count"] == sum(n for _, n in edge["hist_us"]), loc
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
                assert all("syscall_counts" in r for r in rows), f"{path}: missing per-syscall counts"
                # Check that the launcher traced the workload itself, including short-lived producers.
                prefix = {"market-data": "md", "cpu-intensive": "cpuint", "io-intensive": "io"}[workload]
                comm = f"{prefix}-{ipc}-{role}"[:15]  # Linux TASK_COMM_LEN includes the terminator.
                pid = rows[0]["pid"]
                assert all(r["pid"] == pid for r in rows), path
                for kind in ("exec", "thread_exit"):
                    assert any(e.get("event") == kind and e["pid"] == pid and e["comm"] == comm
                               for e in events), f"{path}: missing {kind} for {comm}"
                n = sum(r["syscall_count"] for r in rows)
                assert n == sum(sum(r["syscall_counts"].values()) for r in rows), path
                slow = sum(e["event"] == "slow_syscall" for e in events)
                assert slow == sum(r["syscall_duration_histogram"][-1] for r in rows), path
                io_ops = ("read_operations", "write_operations", "sync_operations", "io_errors")
                assert sum(r["io_latency_us"]["count"] for r in rows) == sum(r[k] for r in rows for k in io_ops), path
                # Reference workloads are single-threaded.
                for r in rows:
                    assert r["off_cpu_time_ms"] <= r["interval_s"] * 1000 + 1, path
                    assert not (r["unmatched_exits"] or r["start_failures"] or r["messages_invalid"]), path
                count = sum(r["messages"] for r in rows)
                expected = {"market-data": 100, "io-intensive": 10000}.get(workload, 0)
                assert count == (expected if role == "consumer" else 0), path
                stages = [r["message_stages"] for r in rows]
                expected_stages = {"map_set_us": count}
                if ipc != "shm":
                    expected_stages.update(publish_to_recv_us=count, recv_to_map_us=count)
                if workload == "io-intensive" and role == "consumer":
                    expected_stages.update(map_to_sync_start_us=count, sync_us=count, publish_to_sync_us=count)
                for key, total in expected_stages.items():
                    assert sum(s[key]["count"] for s in stages) == total, (path, key)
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


def stop_observer(proc):
    if proc.poll() is None:
        send_observer_signal(proc)
        try:
            proc.wait(timeout=4)
        except sp.TimeoutExpired:
            send_observer_signal(proc, signal.SIGKILL)
            proc.wait(timeout=3)


def stop_target(proc):
    # Each test owns a session so a failed run can reap its peers, including forked children.
    if proc.stdin:
        with suppress(BrokenPipeError):
            proc.stdin.close()
    if proc.poll() is None:
        with suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGTERM)
            os.killpg(proc.pid, signal.SIGCONT)
        try:
            proc.wait(timeout=3)
        except sp.TimeoutExpired:
            with suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=3)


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
    os.close(w)
    os.close(a)
    for _ in range(25):
        if not os.read(r, 1):
            break
        time.sleep(.002)
        os.write(b, b'x')
    os._exit(0)
os.close(r)
os.close(b)
for _ in range(25):
    time.sleep(.002)
    os.write(w, b'x')
    os.read(a, 1)
os.waitpid(child, 0)
time.sleep(.45)
"""


# Multi-threaded test: basic mode must stay silent, full mode must report each start and exit.
THREADS = """
import threading, time
def worker():
    time.sleep(.05)
ts = [threading.Thread(target=worker) for _ in range(3)]
for t in ts: t.start()
for t in ts: t.join()
time.sleep(.25)
"""

# A non-leader exec changes the caller's TID between sys_enter and sys_exit.
WORKER_EXEC = """
import os, threading
worker = threading.Thread(target=os.execv, args=("/bin/true", ["true"]))
worker.start()
worker.join()
raise RuntimeError("exec failed")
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


# Each pipe has a new inode and two descriptors, so the resource map must reclaim old keys.
MANY_PIPES = """
import os
for _ in range(6000):
    r, w = os.pipe()
    os.write(w, b'x')
    os.read(r, 1)
    os.close(r)
    os.close(w)
"""


def pipe_reads(rows):
    """Sum pipe reads, leaving out the stdin pipe used to release the target."""
    return sum(v["read_bytes"] for r in rows for v in r["io_by_resource"]
               if v["type"] == "pipe" and v["fd"] > 2)


def live_tests(folder):
    folder.mkdir(exist_ok=True, parents=True)
    p = sp.run(command("--help"), capture_output=True, timeout=5)
    assert p.returncode == 0 and b"Usage" in p.stdout + p.stderr
    # Leave an exited child unreaped. kill(pid, 0) alone accepts this PID.
    with sp.Popen(["/bin/true"]) as zombie:
        os.waitid(os.P_PID, zombie.pid, os.WEXITED | os.WNOWAIT)
        p = sp.run(command("-d", ".1", zombie.pid), capture_output=True, timeout=5)
        assert p.returncode and not p.stdout, "zombie target must be rejected"
    # Include 1e-400 (ERANGE underflow) to verify it is rejected rather than treated as infinite duration.
    for args in (["-i", "nan"], ["-d", "inf"], ["-d", "1e-400"], ["-d", "1e-20"],
                 ["-t", "-2"], ["-a", "-1"]):
        p = sp.run(command(*args, os.getpid()), capture_output=True, timeout=5)
        assert p.returncode and b"Usage" in p.stderr, args
    with tempfile.TemporaryDirectory() as tmp:
        # A bad log destination must not truncate an existing capture.
        same = Path(tmp) / "same.json"
        same.write_text("sentinel")
        alias = Path(tmp) / "alias"
        alias.hardlink_to(same)
        symlink = Path(tmp) / "symlink"
        symlink.symlink_to(same)
        for bad_log in (same, alias, symlink, Path(tmp) / "missing" / "log"):
            p = sp.run(command("-o", same, "-l", bad_log, os.getpid()), capture_output=True, timeout=5)
            assert p.returncode != 0 and same.read_text() == "sentinel", bad_log

        log = Path(tmp) / "observer.log"
        for name, args, script in [
            ("basic", ["-b", "-s", "-a", "1"], PING),
            ("follow", ["-f", "-a", "1000", "-i", ".1", "-t", "3"], PING),
            ("duration", ["-i", "3", "-d", ".18"], PING),
            ("signal", ["-i", "3"], PING),
            ("threads_basic", ["-b", "-f", "-i", ".1"], THREADS),
            ("threads_full", ["-i", ".1"], THREADS),
            ("exec_basic", ["-b", "-i", ".1"], WORKER_EXEC),
            ("exec_full", ["-i", ".1"], WORKER_EXEC),
            ("io_reuse", ["-f", "-i", ".1"], CHILD_EXITS_FIRST),
            ("io_churn", ["-i", ".1"], MANY_PIPES),
        ]:
            # Start our own controlled test process and release it only after attaching.
            output = folder / "wakes.json" if name == "follow" else Path(tmp) / f"{name}.json"
            target = sp.Popen([sys.executable, "-c", "import sys; sys.stdin.readline()\n" + script],
                              stdin=sp.PIPE, start_new_session=True)
            with ExitStack() as cleanup:
                cleanup.callback(stop_target, target)
                with log.open("w") as err, output.open("w") as out:
                    observer = sp.Popen(command(*args, target.pid), stdout=out, stderr=err)
                    cleanup.callback(stop_observer, observer)
                    wait_ready(observer, log)
                    target.stdin.write(b"\n")
                    target.stdin.flush()
                    if name == "signal":
                        time.sleep(.12)
                        send_observer_signal(observer, signal.SIGTERM)
                    assert observer.wait(timeout=6) == 0, log.read_text()
                    assert target.wait(timeout=4) == 0
                rows = validate(output)
                if script == WORKER_EXEC:
                    # The pre-attach stdin read and the child's clone return have
                    # no observed entry on their respective threads.
                    assert sum(r["unmatched_exits"] for r in rows) <= 2, name
                    if name == "exec_full":
                        assert sum(r["syscall_counts"].get("execve", 0) for r in rows) == 1
                    else:
                        assert all(set(r) == BASIC for r in rows)
                elif name == "threads_full":
                    kinds = Counter(json.loads(line).get("event") for line in output.read_text().splitlines())
                    assert kinds["thread_start"] == 3 and kinds["thread_exit"] == 4, kinds
                elif name in ("basic", "threads_basic"):
                    assert all(set(r) == BASIC for r in rows)
                    assert len(rows) == len(output.read_text().splitlines())
                elif name == "follow":
                    assert len({r["pid"] for r in rows}) == 2
                    assert sum(e["count"] for r in rows for e in r["wake_edges"]) >= 2
                    assert all(sum(e["count"] for e in r["wake_edges"]) == r["cross_process_wakeups"] for r in rows)
                    assert pipe_reads(rows) == 50
                    assert all(len(r["slowest_calls"]) <= 3 for r in rows)
                    assert all(r["off_cpu_time_ms"] <= r["interval_s"] * 1000 + 5 for r in rows)
                elif name == "io_reuse":
                    # After the child exits, the parent's per-resource I/O must not be double-counted.
                    n = pipe_reads([r for r in rows if r["pid"] == target.pid])
                    assert n == 24, f"expected 24 pipe bytes, got {n}"
                elif name == "io_churn":
                    # Evicted keys may lose unsampled reads but must never wrap or fill the map.
                    assert 0 < pipe_reads(rows) <= 6000
                else:
                    assert len(rows) == 1 and rows[0]["partial"] and rows[0]["interval_s"] < 2
                print(name, "OK")


# One call that lasts much longer than the interval and the test threshold.
STUCK = """
import os, threading, time
r, w = os.pipe()
threading.Timer(1.2, lambda: os.write(w, b'x')).start()
os.read(r, 1)
time.sleep(.1)
"""

# Sixty short sleeps set the usual duration and the last one clearly exceeds it.
UNUSUAL = """
import time
for _ in range(60): time.sleep(.001)
time.sleep(.15)
"""

BUSY = """
import time
until = time.monotonic() + .8
while time.monotonic() < until: pass
"""


def observe(tmp, name, args, script=None, argv=None, cwd=None):
    """Hold the target at a barrier, attach the observer and return its events."""
    log, output = tmp / f"{name}.log", tmp / f"{name}.json"
    argv = argv or [sys.executable, "-c", "import sys; sys.stdin.readline()\n" + script]
    # Use a dedicated session and stop_target/stop_observer so even SIGSTOP-paused
    # targets are resumed and reaped cleanly if a test fails.
    target = sp.Popen(argv, stdin=sp.PIPE, stdout=sp.DEVNULL, cwd=cwd, start_new_session=True)
    with ExitStack() as cleanup:
        cleanup.callback(stop_target, target)
        with log.open("w") as err, output.open("w") as out:
            observer = sp.Popen(command(*args, target.pid), stdout=out, stderr=err)
            cleanup.callback(stop_observer, observer)
            wait_ready(observer, log)
            target.stdin.write(b"\n")
            target.stdin.flush()
            assert observer.wait(timeout=15) == 0, log.read_text()
            assert target.wait(timeout=4) == 0
        validate(output)
        return target.pid, [json.loads(line) for line in output.read_text().splitlines()]


def pick(events, kind):
    return [e for e in events if e.get("event") == kind]


def check_trace(path, cpu_ms):
    """Slices on the same track must not overlap."""
    trace = json.loads(path.read_text())
    tracks, running = {}, 0
    for e in trace:
        if e["ph"] == "X":
            tracks.setdefault((e["pid"], e["tid"]), []).append((e["ts"], e["ts"] + e["dur"]))
            running += e["dur"] / 1000 if e["name"] == "running" else 0
    assert len(tracks) >= 2
    for spans in tracks.values():
        spans.sort()
        assert all(a[1] <= b[0] + .01 for a, b in zip(spans, spans[1:])), path
    assert abs(running - cpu_ms) <= max(2, cpu_ms * .05), (running, cpu_ms)
    return trace


def insight_tests():
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        for args in (["--adaptive", "1"], ["--stuck-ms", "-1"], ["-b", "--trace", tmp / "x"]):
            p = sp.run(command(*args, os.getpid()), capture_output=True, timeout=5)
            assert p.returncode and b"Usage" in p.stderr, args

        # A stuck call is reported once even though it spans several intervals.
        _, events = observe(tmp, "stuck", ["-i", ".1", "--stuck-ms", "400"], STUCK)
        stuck = [e for e in pick(events, "stuck_syscall") if e["syscall"] == "read"]
        assert len(stuck) == 1 and 400 <= stuck[0]["elapsed_ms"] < 700, stuck
        assert stuck[0]["state"] == "blocked" and stuck[0]["blocked_ms"] > 350, stuck
        _, events = observe(tmp, "stuck_off", ["-i", ".1", "--stuck-ms", "0"], STUCK)
        assert not pick(events, "stuck_syscall")
        # Stopping the observer during the call must show up in the diagnosis.
        _, events = observe(tmp, "stuck_end", ["-i", ".1", "--stuck-ms", "300", "-d", ".9"], STUCK)
        assert pick(events, "diagnosis")[0]["bottleneck"] == "stuck_syscall"
        print("stuck OK")

        _, events = observe(tmp, "unusual", ["--adaptive", "20"], UNUSUAL)
        alerts = [e for e in pick(events, "slow_syscall") if e["syscall"] == "clock_nanosleep"]
        assert len(alerts) == 1 and alerts[0]["trigger"] == "adaptive", alerts
        assert alerts[0]["duration_us"] > 20 * alerts[0]["usual_us"] > 20000, alerts
        assert pick(events, "diagnosis")[0]["bottleneck"] == "sleep"
        print("adaptive OK")

        trace = tmp / "trace.json"
        _, events = observe(tmp, "busy", ["--probe-cost", "--trace", trace], BUSY)
        diagnosis = pick(events, "diagnosis")
        assert len(diagnosis) == 1 and diagnosis[0]["bottleneck"] == "cpu", diagnosis
        parts = sum(diagnosis[0][k] for k in ("cpu_percent", "blocked_percent", "runnable_percent"))
        assert abs(parts - 100) < .3, diagnosis
        check_trace(trace, pick(events, "sample")[-1]["cpu_time_ms"])
        cost = pick(events, "probe_cost")[0]
        assert {"on_sys_enter", "on_sys_exit", "on_switch"} <= {p["name"] for p in cost["probes"]}
        assert abs(sum(p["total_ms"] for p in cost["probes"]) - cost["total_ms"]) < .1
        print("diagnosis, timeline, probe cost OK")

        message_test(tmp)


def message_test(tmp):
    """Real UNIX consumer: count stale messages and the messages of each symbol."""
    work, binary = ROOT / "market-data/unix-sock", ROOT / "bazel-bin/market-data"
    socket = Path("/tmp/producer_consumer.sock")
    if socket.exists():
        raise RuntimeError(f"Socket already in use: {socket}")
    for name, stale in (("all_stale", 1), ("none_stale", 100000000)):
        server = sp.Popen([binary / "md-unix-producer"], cwd=work, stdout=sp.DEVNULL)
        try:
            until = time.monotonic() + 3
            while not socket.exists() and time.monotonic() < until and server.poll() is None:
                time.sleep(.01)
            if not socket.exists():
                raise RuntimeError("Producer did not create socket")
            trace = tmp / f"{name}.trace"
            _, events = observe(tmp, name, ["-s", "--symbols", "-t", "512", "--trace", trace,
                                            "--stale-us", stale], cwd=work,
                                argv=["bash", "-c", 'read -r; exec "$0"', binary / "md-unix-consumer"])
            assert server.wait(timeout=5) == 0
        finally:
            if server.poll() is None:
                server.terminate()
                server.wait(timeout=3)
            # Clean up any leftover socket if our producer crashed or had to be terminated.
            if server.returncode != 0:
                socket.unlink(missing_ok=True)
        samples = pick(events, "sample")
        assert sum(r["messages"] for r in samples) == 100
        expected = 100 if name == "all_stale" else 0
        assert sum(r["messages_stale"] for r in samples) == expected
        table = pick(events, "symbol_latency")
        assert len(table) == 1 and table[0]["symbols"] == len(table[0]["slowest"])
        assert sum(s["updates"] for s in table[0]["slowest"]) == 100
        assert sum(s["stale"] for s in table[0]["slowest"]) == expected
        assert all(s["symbol"] and s["mean_us"] <= s["max_us"] for s in table[0]["slowest"])
        assert sum(e["ph"] == "C" for e in check_trace(trace, samples[-1]["cpu_time_ms"])) == 100
    print("stale, symbols OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", type=Path, help="directory with the 18 captures (10 ms alert threshold)")
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--output", type=Path, default=ROOT / "results/bonus")
    parser.add_argument("files", nargs="*", type=Path)
    opt = parser.parse_args()
    if opt.matrix:
        matrix(opt.matrix)
    if opt.live:
        insight_tests()
        live_tests(opt.output)
    for name in opt.files:
        rows = validate(name)
        print(name.name, len(rows), "intervale,", sum(s["syscall_count"] for s in rows), "apeluri")
