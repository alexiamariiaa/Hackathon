#!/bin/bash
# Usage: ./run.sh <workload> <ipc> [role]
#   workload: market-data | cpu-intensive | io-intensive
#   ipc:      shm | unix | net
#   role:     consumer (default) | producer
# Output:     results/<workload>-<ipc>-<role>.json (one JSON object per line)
#
# Environment:
#   TIMEOUT=<sec>  stop the workload after <sec> seconds (default: 0 = wait
#                  until both processes exit). Useful for workloads that
#                  never finish (e.g. a lost wakeup in cpu-intensive/shm).
#   OBSERVER_ARGS  extra observer options, e.g. "-a 2000" for slow-syscall
#                  alerts. RESULT_SUFFIX=-x writes results/<...>-x.json.
#   CPU_PRODUCER, CPU_CONSUMER  pin a process to a CPU list (taskset -c)
#
# The observed process is started stopped (SIGSTOP) and resumed only after
# the observer has attached, so short workloads are observed from their
# first system call instead of being missed entirely.

set -euo pipefail

usage() {
	echo "Usage: $0 <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer]" >&2
	exit 1
}

[ $# -ge 2 ] || usage
workload=$1
ipc=$2
role=${3:-consumer}
timeout_s=${TIMEOUT:-0}

case $workload in
market-data) prefix=md ;;
cpu-intensive) prefix=cpuint ;;
io-intensive) prefix=io ;;
*) usage ;;
esac

case $ipc in
shm) dir=shm ;;
unix) dir=unix-sock ;;
net) dir=net-sock ;;
*) usage ;;
esac

case $role in
consumer | producer) ;;
*) usage ;;
esac

sudo=sudo
[ "$(id -u)" -eq 0 ] && sudo=

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"
bazel build //... >/dev/null

bin=$root/bazel-bin
out=$root/results/$workload-$ipc-$role${RESULT_SUFFIX:-}.json
log=$root/results/$workload-$ipc-$role${RESULT_SUFFIX:-}.log
mkdir -p "$root/results"

pids=()
cleanup() {
	kill "${pids[@]}" 2>/dev/null || true
	# a stopped process would keep its SIGTERM pending forever
	kill -CONT "${pids[@]}" 2>/dev/null || true
	wait 2>/dev/null || true
}
trap cleanup EXIT

# Optional CPU pinning (taskset exec()s, so the PID is kept).
pin() {
	if [ -n "${1:-}" ]; then
		echo taskset -c "$1"
	fi
}

# Start a binary stopped; it keeps the same PID once resumed (exec).
start_stopped() {
	# shellcheck disable=SC2046
	$(pin "${2:-}") bash -c 'kill -STOP $$; exec "$0"' "$1" >/dev/null &
}

# Attach the observer to $1, wait until its programs are attached, resume $1.
observe_and_resume() {
	local target=$1 i

	# wait until the wrapper has actually stopped itself
	for i in $(seq 100); do
		[ "$(ps -o stat= -p "$target" 2>/dev/null | cut -c1)" = T ] && break
		sleep 0.01
	done

	: >"$log"
	# -s: the wrapper exec()s the workload; hold it until the uprobe is ready
	# shellcheck disable=SC2086 # OBSERVER_ARGS is a list of options
	$sudo "$bin/observer/observer" -s ${OBSERVER_ARGS:-} "$target" \
		>"$out" 2>"$log" &
	pids+=("$!")
	for i in $(seq 500); do
		grep -q Watching "$log" && break
		sleep 0.02
	done
	kill -CONT "$target"
}

# Workloads open their input files relative to the variant directory.
cd "$root/$workload/$dir"

producer_bin=$bin/$workload/$prefix-$ipc-producer
consumer_bin=$bin/$workload/$prefix-$ipc-consumer

cpu_p=${CPU_PRODUCER:-}
cpu_c=${CPU_CONSUMER:-}

if [ "$role" = producer ]; then
	start_stopped "$producer_bin" "$cpu_p"
	producer=$!
	pids+=("$producer")
	observe_and_resume "$producer"
	sleep 0.5
	# shellcheck disable=SC2046
	$(pin "$cpu_c") "$consumer_bin" >/dev/null &
	consumer=$!
	pids+=("$consumer")
else
	# shellcheck disable=SC2046
	$(pin "$cpu_p") "$producer_bin" >/dev/null &
	producer=$!
	pids+=("$producer")
	sleep 0.5
	start_stopped "$consumer_bin" "$cpu_c"
	consumer=$!
	pids+=("$consumer")
	observe_and_resume "$consumer"
fi

start=$SECONDS
while kill -0 "$consumer" 2>/dev/null || kill -0 "$producer" 2>/dev/null; do
	if [ "$timeout_s" -gt 0 ] && [ $((SECONDS - start)) -ge "$timeout_s" ]; then
		echo "Timeout after ${timeout_s}s, stopping the workload" >&2
		break
	fi
	sleep 0.2
done
# Let the observer emit the last interval.
sleep 1.5

echo "Observer output: $out ($(wc -l <"$out") samples)"
