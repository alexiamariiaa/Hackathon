#!/usr/bin/env python3
"""Teste de regresie pentru observator și verificări JSON, fără modificarea workload-urilor."""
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
        # Verificăm monotonia percentilelor și consistența contoarelor derivate.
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
    """Verificăm și conservarea totalurilor între hărțile citite separat."""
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
                # Aplicațiile de referință rulează pe câte un singur fir.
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
    # Observerul rulează sub sudo (root); un user normal primește PermissionError la proc.send_signal().
    if os.getuid() == 0:
        proc.send_signal(sig)
    else:
        sp.run(["sudo", "-n", "kill", f"-{int(sig)}", str(proc.pid)], check=False)


def wait_ready(proc, log):
    # Citim un fișier separat ca să nu blocăm testul în readline().
    until = time.monotonic() + 10
    while time.monotonic() < until and proc.poll() is None:
        if "Watching PID" in log.read_text():
            return
        time.sleep(.01)
    raise RuntimeError(log.read_text())


# Schimbul sincron prin două pipe-uri produce treziri în ambele direcții.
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


# Test multi-thread pentru a verifica thread_start/thread_exit și curățarea hărții threads.
THREADS = """
import threading, time
def worker():
    time.sleep(.05)
ts = [threading.Thread(target=worker) for _ in range(3)]
for t in ts: t.start()
for t in ts: t.join()
time.sleep(.25)
"""

# Test multi-PID în care copilul iese înaintea părintelui (verifică io_cache și release_resources).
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
    # Includem și 1e-400 (underflow ERANGE) ca să verificăm că nu devine durată infinită.
    for args in (["-i", "nan"], ["-d", "inf"], ["-d", "1e-400"], ["-t", "-2"], ["-a", "-1"]):
        p = sp.run(command(*args, os.getpid()), capture_output=True, timeout=5)
        assert p.returncode and b"Usage" in p.stderr, args
    with tempfile.TemporaryDirectory() as tmp:
        # Verificăm respingerea fișierului identic pentru -o și -l.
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
            # Pornim numai propriul proces de test și îl eliberăm după atașare.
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
                    # După ieșirea copilului, I/O-ul pe resurse al părintelui nu trebuie dublat.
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


# Un apel care durează mult mai mult decât intervalul și pragul de test.
STUCK = """
import os, threading, time
r, w = os.pipe()
threading.Timer(1.2, lambda: os.write(w, b'x')).start()
os.read(r, 1)
time.sleep(.1)
"""

# Șaizeci de pauze scurte stabilesc durata obișnuită, iar ultima o depășește clar.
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
    """Pornim ținta oprită la o barieră, atașăm observerul și întoarcem evenimentele."""
    log, output = tmp / f"{name}.log", tmp / f"{name}.json"
    argv = argv or [sys.executable, "-c", "import sys; sys.stdin.readline()\n" + script]
    target = sp.Popen(argv, stdin=sp.PIPE, stdout=sp.DEVNULL, cwd=cwd)
    observer = None
    try:
        with log.open("w") as err, output.open("w") as out:
            observer = sp.Popen(command(*args, target.pid), stdout=out, stderr=err)
            wait_ready(observer, log)
            target.stdin.write(b"\n")
            target.stdin.flush()
            assert observer.wait(timeout=15) == 0, log.read_text()
            assert target.wait(timeout=4) == 0
        validate(output)
        return target.pid, [json.loads(line) for line in output.read_text().splitlines()]
    finally:
        if observer and observer.poll() is None:
            send_observer_signal(observer)
            observer.wait(timeout=4)
        if target.poll() is None:
            target.terminate()
            target.wait(timeout=4)


def pick(events, kind):
    return [e for e in events if e.get("event") == kind]


def check_trace(path, cpu_ms):
    """Segmentele de pe aceeași bandă nu au voie să se suprapună."""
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

        # Apelul blocat se anunță o singură dată, deși durează mai multe intervale.
        _, events = observe(tmp, "stuck", ["-i", ".1", "--stuck-ms", "400"], STUCK)
        stuck = [e for e in pick(events, "stuck_syscall") if e["syscall"] == "read"]
        assert len(stuck) == 1 and 400 <= stuck[0]["elapsed_ms"] < 700, stuck
        assert stuck[0]["state"] == "blocked" and stuck[0]["blocked_ms"] > 350, stuck
        _, events = observe(tmp, "stuck_off", ["-i", ".1", "--stuck-ms", "0"], STUCK)
        assert not pick(events, "stuck_syscall")
        # Oprirea observerului în timpul apelului trebuie să ajungă în diagnostic.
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
    """Consumatorul UNIX real: numărăm mesajele expirate și pe cele ale fiecărui simbol."""
    work, binary = ROOT / "market-data/unix-sock", ROOT / "bazel-bin/market-data"
    socket = Path("/tmp/producer_consumer.sock")
    if socket.exists():
        raise RuntimeError(f"Socket ocupat: {socket}")
    for name, stale in (("all_stale", 1), ("none_stale", 100000000)):
        server = sp.Popen([binary / "md-unix-producer"], cwd=work, stdout=sp.DEVNULL)
        try:
            until = time.monotonic() + 3
            while not socket.exists() and time.monotonic() < until:
                time.sleep(.01)
            trace = tmp / f"{name}.trace"
            _, events = observe(tmp, name, ["-s", "--symbols", "-t", "512", "--trace", trace,
                                            "--stale-us", stale], cwd=work,
                                argv=["bash", "-c", 'read -r; exec "$0"', binary / "md-unix-consumer"])
            assert server.wait(timeout=5) == 0
        finally:
            if server.poll() is None:
                server.terminate()
                server.wait(timeout=3)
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
    parser.add_argument("--matrix", type=Path, help="18 capturi cu pragul de 10 ms")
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
