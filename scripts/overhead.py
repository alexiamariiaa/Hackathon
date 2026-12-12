#!/usr/bin/env python3
"""Benchmark observer overhead across profiles on the same 100-message UNIX consumer."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import random
import select
import statistics
import subprocess as sp
import tempfile
import time

from check import ROOT, command, stop_observer, stop_target, validate, wait_ready

WORK = ROOT / "market-data/unix-sock"
BIN = ROOT / "bazel-bin/market-data"
SOCKET = Path("/tmp/producer_consumer.sock")
PROFILES = {
    "bare": [],
    "basic": ["--basic"],
    "sched": ["--profile", "sched"],
    "memory": ["--profile", "memory"],
    "io": ["--no-uprobe"],
    "app": ["--profile", "app", "-s"],
    "alerts": ["-s", "-a", "100"],
    "block": ["-s", "-a", "100", "--block"],
}


def stop_server(server):
    if server.poll() is None:
        stop_target(server)
        # Clean up only the socket left behind by a server we had to terminate.
        if SOCKET.is_socket():
            SOCKET.unlink(missing_ok=True)


def trial(name, tmp):
    # Do not interfere with another run using the same UNIX socket path.
    if SOCKET.exists():
        raise RuntimeError(f"Socket already in use: {SOCKET}")
    obs = None
    log, output = tmp / "diag", tmp / "capture"
    with ExitStack() as cleanup:
        server = sp.Popen([BIN / "md-unix-producer"], cwd=WORK, stdout=sp.DEVNULL,
                          start_new_session=True)
        cleanup.callback(stop_server, server)
        until = time.monotonic() + 3
        while not SOCKET.exists() and time.monotonic() < until and server.poll() is None:
            time.sleep(.005)
        if not SOCKET.exists():
            raise RuntimeError("Producer did not start")
        # Use the same pre-exec barrier for every profile, including the bare baseline.
        client = sp.Popen(["bash", "-c", 'read -r; exec "$0"', BIN / "md-unix-consumer"],
                          cwd=WORK, stdin=sp.PIPE, stdout=sp.DEVNULL, start_new_session=True)
        cleanup.callback(stop_target, client)
        with log.open("w") as err, output.open("w") as out:
            if name != "bare":
                obs = sp.Popen(command("-i", ".1", *PROFILES[name], client.pid),
                               stdout=out, stderr=err)
                cleanup.callback(stop_observer, obs)
                wait_ready(obs, log)
            # Open pidfd before starting the timer so this syscall is excluded from the measurement.
            fd = os.pidfd_open(client.pid)
            try:
                # Measure time until consumer exit, excluding BPF program load/attach.
                begin = time.monotonic_ns()
                client.stdin.write(b"\n")
                client.stdin.flush()
                ready = select.select([fd], [], [], 6)[0]
                elapsed = (time.monotonic_ns() - begin) / 1e6
            finally:
                os.close(fd)
            if not ready or client.wait():
                raise RuntimeError("Consumer failed")
            if server.wait(timeout=3):
                raise RuntimeError("Producer failed")
            if obs and obs.wait(timeout=4):
                raise RuntimeError(log.read_text())
        result = {"ms": elapsed, "updates_per_s": 100000 / elapsed}
        if obs:
            rows = validate(output)
            if name in ("app", "alerts", "block"):
                assert sum(r["messages"] for r in rows) == 100
            if name == "block":
                assert rows[-1]["observer_health"]["disk_active"]
            result["syscalls"] = sum(r["syscall_count"] for r in rows)
            result["alerts"] = sum(json.loads(l).get("event") == "slow_syscall"
                                   for l in output.read_text().splitlines())
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", default=5, type=int)
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("The number of trials must be positive")
    runs = {k: [] for k in PROFILES}
    rng = random.Random(42)
    with tempfile.TemporaryDirectory() as tmp:
        for _ in range(args.trials):
            # Shuffle profile order each round so cache warming does not bias the same profile.
            for k in rng.sample(list(PROFILES), len(PROFILES)):
                runs[k].append(trial(k, Path(tmp)))
    med = {k: statistics.median(r["ms"] for r in v) for k, v in runs.items()}
    result = {}
    for k in runs:
        result[k] = {"median_ms": med[k], "overhead_pct": (med[k] / med["bare"] - 1) * 100,
                     "runs": runs[k]}
        print(f"{k:8s} {med[k]:8.3f} ms  {result[k]['overhead_pct']:+7.1f}%")
    out = ROOT / "results/bonus"
    out.mkdir(exist_ok=True, parents=True)
    (out / "profiles.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
