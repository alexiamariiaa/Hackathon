#!/usr/bin/env python3
"""Measure how much each bonus slows down the observed program, per kind of operation.

Run as root. The target times itself after the observer attached, so load and attach
time are excluded. The target runs on one CPU and the observer on another."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import random
import select
import statistics
import subprocess as sp
import sys
import tempfile

from check import ROOT, stop_observer, stop_target, wait_ready

LOAD = ROOT / "bazel-bin/observer/cost_load"
OPERATIONS = {"syscall": 400000, "io": 300000, "switch": 60000, "fault": 200000,
              "message": 2000}
QUIET = ["--stuck-ms", "0", "--stale-us", "0", "-t", "0"]
CONFIGS = {
    "bare": None,
    # Profiles, each one adding to the previous.
    "basic": ["--basic"],
    "sched": ["--profile", "sched"],
    "memory": ["--profile", "memory"],
    "details": ["-U", *QUIET],
    "uprobe": QUIET,
    "default": [],
    # One option at a time on top of the default.
    "alerts": ["-a", "100000"],
    "adaptive": ["--adaptive", "50"],
    "symbols": ["--symbols"],
    "block": ["--block"],
    "probe-cost": ["--probe-cost"],
    "trace": ["--trace"],
}
# The observer watches an idle process while the load runs unobserved next to it.
BYSTANDER = "bystander"


def trial(observer, config, operation, count, tmp):
    with ExitStack() as cleanup:
        def start(pin, n):
            p = sp.Popen(["taskset", "-c", pin, LOAD, operation, str(n)],
                         stdin=sp.PIPE, stdout=sp.PIPE, text=True, start_new_session=True)
            cleanup.callback(stop_target, p)
            return p
        load = start("1", count)
        # In bystander mode, give the idle watched process count=1 so it exits immediately once released.
        watched = start("0", 1) if config == BYSTANDER else load
        args = CONFIGS.get(config, [])
        obs = None
        log = tmp / "log"
        if args is not None:
            args = [tmp / "trace.json" if a == "--trace" else a for a in args]
            if "--trace" in CONFIGS.get(config, []):
                args.insert(0, "--trace")
            with log.open("w") as err, (tmp / "out").open("w") as out:
                obs = sp.Popen(["taskset", "-c", "0", observer, *args, str(watched.pid)],
                               stdout=out, stderr=err)
            cleanup.callback(stop_observer, obs)
            wait_ready(obs, log)
        result = {"ns": float(load.communicate(timeout=120)[0])}
        if obs:
            if watched is not load:
                watched.communicate(timeout=30)
            # Wait with a timeout via pidfd before calling os.wait4() so a stuck observer cannot hang forever.
            pfd = os.pidfd_open(obs.pid)
            try:
                if not select.select([pfd], [], [], 30)[0]:
                    raise RuntimeError(f"Observer timed out after target exit:\n{log.read_text()}")
            finally:
                os.close(pfd)
            _, status, usage = os.wait4(obs.pid, 0)
            obs.returncode = os.waitstatus_to_exitcode(status)
            if obs.returncode:
                raise RuntimeError(log.read_text())
            result["observer_cpu_ms"] = (usage.ru_utime + usage.ru_stime) * 1e3
            rows = [json.loads(l) for l in (tmp / "out").read_text().splitlines()]
            samples = [r for r in rows if "observer_health" in r]
            if samples and samples[-1]["observer_health"]["map_failures_total"]:
                raise RuntimeError("The observer lost map updates")
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", default=7, type=int)
    parser.add_argument("--observer", default=ROOT / "bazel-bin/observer/observer", type=Path)
    parser.add_argument("--output", default=ROOT / "results/bonus/cost.json", type=Path)
    parser.add_argument("--configs", nargs="*", default=[*CONFIGS, BYSTANDER])
    args = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit("scripts/bonus_cost.py must be run as root (for eBPF observer).")
    jobs = [(c, op) for c in args.configs for op in OPERATIONS]
    runs = {job: [] for job in jobs}
    rng = random.Random(42)
    with tempfile.TemporaryDirectory() as tmp:
        for _ in range(args.trials):
            # A new order each round spreads slow drift over every configuration.
            for config, op in rng.sample(jobs, len(jobs)):
                runs[config, op].append(trial(args.observer, config, op, OPERATIONS[op], Path(tmp)))
    result = {}
    print(f"{'ns/operation':12s}" + "".join(f"{op:>10s}" for op in OPERATIONS))
    for config in args.configs:
        row = result[config] = {}
        for op in OPERATIONS:
            r = runs[config, op]
            row[op] = {"median_ns": statistics.median(x["ns"] for x in r),
                       "min_ns": min(x["ns"] for x in r), "max_ns": max(x["ns"] for x in r)}
            if "observer_cpu_ms" in r[0]:
                row[op]["observer_cpu_ms"] = statistics.median(x["observer_cpu_ms"] for x in r)
        print(f"{config:12s}" + "".join(f"{row[op]['median_ns']:10.0f}" for op in OPERATIONS))
    args.output.parent.mkdir(exist_ok=True, parents=True)
    args.output.write_text(json.dumps({"trials": args.trials, "configs": result}, indent=2) + "\n")


if __name__ == "__main__":
    main()
