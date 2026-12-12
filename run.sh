#!/bin/bash
# Usage: ./run.sh <workload> <ipc> [consumer|producer|both]
# TIMEOUT limits runtime; 0 waits for both processes to finish.
# OBSERVER_ARGS appends extra flags; RESULT_SUFFIX keeps previous captures intact.
# CPU_PRODUCER and CPU_CONSUMER pin the processes to specific CPU cores.
# We start the target stopped so even very short workloads are observed from the first syscall.

set -euo pipefail

usage() {
	echo "Usage: $0 <market-data|cpu-intensive|io-intensive> <shm|unix|net> [consumer|producer|both]" >&2
	exit 1
}

(( $# >= 2 && $# <= 3 )) || usage
workload=$1
ipc=$2
role=${3:-consumer}
timeout_s=${TIMEOUT:-0}
if ! [[ "$timeout_s" =~ ^[0-9]+$ ]]; then
	echo "TIMEOUT must be a nonnegative integer" >&2
	exit 1
fi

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
consumer | producer | both) ;;
*) usage ;;
esac

sudo=sudo
[ "$(id -u)" -eq 0 ] && sudo=

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"
export PATH="$HOME/.local/bin:$PATH"
bazel build //... >/dev/null

bin=$root/bazel-bin
out=$root/results/$workload-$ipc-$role${RESULT_SUFFIX:-}.json
log=$root/results/$workload-$ipc-$role${RESULT_SUFFIX:-}.log
mkdir -p "$root/results"

pids=()
observer_pid=
stop_workload() {
	if [ ${#pids[@]} -gt 0 ]; then
		kill "${pids[@]}" 2>/dev/null || true
		# A stopped process must be resumed with SIGCONT so it can handle SIGTERM.
		kill -CONT "${pids[@]}" 2>/dev/null || true
		wait "${pids[@]}" 2>/dev/null || true
		pids=()
	fi
}
cleanup() {
	stop_workload
	# The observer runs under sudo (root), so it must also be stopped via sudo.
	if [ -n "${observer_pid:-}" ]; then
		$sudo kill "$observer_pid" 2>/dev/null || true
	fi
	wait 2>/dev/null || true
}
trap 'exit 130' INT
trap 'exit 143' TERM
trap cleanup EXIT

# Always run in the background. Replace the function's shell so $! is the workload PID.
run_pinned() {
	local cpu=$1
	shift
	if [ -n "$cpu" ]; then
		exec taskset -c "$cpu" "$@"
	else
		exec "$@"
	fi
}

# The target pauses itself and execs the workload once the eBPF probes are attached.
start_stopped() {
	# Expand $$ and $0 only in the child shell.
	# shellcheck disable=SC2016
	run_pinned "${2:-}" bash -c 'kill -STOP $$; exec "$0"' "$1" >/dev/null &
}

# Resume the target only after the observer confirms its probes are active.
observe_and_resume() {
	local target i

	# Wait until the wrapper process actually enters stopped (T) state.
	for target in "$@"; do
		for ((i = 0; i < 100; i++)); do
			[ "$(ps -o stat= -p "$target" 2>/dev/null | cut -c1)" = T ] && break
			sleep 0.01
		done
		if [ "$(ps -o stat= -p "$target" 2>/dev/null | cut -c1)" != T ]; then
			echo "PID $target did not stop" >&2
			exit 1
		fi
	done
	: >"$log"
	# -s keeps the new binary paused after exec() until the uprobe is attached.
	local -a extra=()
	read -r -a extra <<<"${OBSERVER_ARGS:-}"
	$sudo "$bin/observer/observer" -s "${extra[@]}" "$@" \
		>"$out" 2>"$log" &
	observer_pid=$!
	for ((i = 0; i < 500; i++)); do
		grep -q "^Watching PID " "$log" && break
		kill -0 "$observer_pid" 2>/dev/null || break
		sleep 0.02
	done
	if ! grep -q "^Watching PID " "$log"; then
		echo "Observer did not start. See $log" >&2
		exit 1
	fi
	kill -CONT "$1"
	if [ "$#" -eq 2 ]; then
		sleep 0.5
		kill -CONT "$2"
	fi
}

# Input files are opened relative to the variant directory.
cd "$root/$workload/$dir"

producer_bin=$bin/$workload/$prefix-$ipc-producer
consumer_bin=$bin/$workload/$prefix-$ipc-consumer

cpu_p=${CPU_PRODUCER:-}
cpu_c=${CPU_CONSUMER:-}

if [ "$role" = both ]; then
	start_stopped "$producer_bin" "$cpu_p"
	producer=$!
	pids+=("$producer")
	start_stopped "$consumer_bin" "$cpu_c"
	consumer=$!
	pids+=("$consumer")
	observe_and_resume "$producer" "$consumer"
elif [ "$role" = producer ]; then
	start_stopped "$producer_bin" "$cpu_p"
	producer=$!
	pids+=("$producer")
	observe_and_resume "$producer"
	sleep 0.5
	run_pinned "$cpu_c" "$consumer_bin" >/dev/null &
	consumer=$!
	pids+=("$consumer")
else
	run_pinned "$cpu_p" "$producer_bin" >/dev/null &
	producer=$!
	pids+=("$producer")
	sleep 0.5
	start_stopped "$consumer_bin" "$cpu_c"
	consumer=$!
	pids+=("$consumer")
	observe_and_resume "$consumer"
fi

status=0
start=$SECONDS
while [ ${#pids[@]} -gt 0 ]; do
	# Detect either peer failing while the other is still blocked in IPC.
	for i in "${!pids[@]}"; do
		pid=${pids[i]}
		kill -0 "$pid" 2>/dev/null && continue
		unset 'pids[i]'
		if ! wait "$pid"; then
			echo "Workload process $pid failed" >&2
			status=1
			break
		fi
	done
	if [ "$status" -ne 0 ] || [ ${#pids[@]} -eq 0 ]; then
		break
	fi
	if [ "$timeout_s" -gt 0 ] && [ $((SECONDS - start)) -ge "$timeout_s" ]; then
		echo "Timeout after ${timeout_s}s, stopping the workload" >&2
		status=124
		break
	fi
	sleep 0.2
done
# Stop any remaining peer and let the observer flush its final sample.
stop_workload
wait "$observer_pid" || status=1
observer_pid=
test -s "$out"

echo "Observer output: $out ($(wc -l <"$out") records)"
if [ "$status" -ne 0 ]; then
	exit "$status"
fi
