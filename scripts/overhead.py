#!/usr/bin/env python3
"""Compară aceleași 100 de mesaje UNIX pe un consumator cu profiluri diferite."""
import argparse
import os, select
import json
from pathlib import Path
import random
import statistics
import subprocess as sp
import tempfile
import time

from check import ROOT, command, send_observer_signal, validate, wait_ready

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


def trial(name, tmp):
    # Nu interferăm cu altă rulare care folosește aceeași cale UNIX.
    if SOCKET.exists():
        raise RuntimeError(f"Socket ocupat: {SOCKET}")
    server = sp.Popen([BIN / "md-unix-producer"], cwd=WORK, stdout=sp.DEVNULL)
    client = obs = None
    log, output = tmp / "diag", tmp / "capture"
    try:
        until = time.monotonic() + 3
        while not SOCKET.exists() and time.monotonic() < until and server.poll() is None:
            time.sleep(.005)
        if not SOCKET.exists():
            raise RuntimeError("Producătorul nu a pornit")
        # Aceeași barieră înainte de exec pentru toate profilurile, inclusiv martorul.
        client = sp.Popen(["bash", "-c", 'read -r; exec "$0"', BIN / "md-unix-consumer"],
                          cwd=WORK, stdin=sp.PIPE, stdout=sp.DEVNULL)
        with log.open("w") as err, output.open("w") as out:
            if name != "bare":
                obs = sp.Popen(command("-i", ".1", *PROFILES[name], client.pid),
                               stdout=out, stderr=err)
                wait_ready(obs, log)
            # Deschidem pidfd înainte de pornirea cronometrului ca să nu măsurăm acest syscall.
            fd = os.pidfd_open(client.pid)
            try:
                # Măsurăm timpul până la ieșirea consumatorului, fără încărcarea eBPF.
                begin = time.monotonic_ns()
                client.stdin.write(b"\n")
                client.stdin.flush()
                ready = select.select([fd], [], [], 6)[0]
                elapsed = (time.monotonic_ns() - begin) / 1e6
            finally:
                os.close(fd)
            if not ready or client.wait():
                raise RuntimeError("Consumatorul a eșuat")
            if server.wait(timeout=3):
                raise RuntimeError("Producătorul a eșuat")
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
    finally:
        # Observerul rulează cu sudo (root), deci trebuie semnalizat prin sudo kill.
        if obs and obs.poll() is None:
            send_observer_signal(obs)
            obs.wait(timeout=3)
        killed_server = False
        for proc in (client, server):
            if proc and proc.poll() is None:
                if proc is server:
                    killed_server = True
                proc.terminate()
                proc.wait(timeout=3)
        # Dacă am omorât forțat serverul nostru, curățăm socketul rămas pe disc.
        if killed_server and SOCKET.exists():
            SOCKET.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", default=5, type=int)
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("Numărul de repetări trebuie să fie pozitiv")
    runs = {k: [] for k in PROFILES}
    rng = random.Random(42)
    with tempfile.TemporaryDirectory() as tmp:
        for _ in range(args.trials):
            # Alternăm ordinea pentru ca încălzirea cache-ului să nu avantajeze același profil.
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
