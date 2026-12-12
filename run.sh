#!/bin/bash
# Usage: ./run.sh <workload> <ipc> [consumer|producer]
# TIMEOUT limits runtime; 0 waits for both processes to finish.
# OBSERVER_ARGS appends extra flags; RESULT_SUFFIX keeps previous captures intact.
# CPU_PRODUCER and CPU_CONSUMER pin the processes to specific CPU cores.
# We start the target stopped so even very short workloads are observed from the first syscall.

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
export PATH="$HOME/.local/bin:$PATH"
bazel build //... >/dev/null

bin=$root/bazel-bin
out=$root/results/$workload-$ipc-$role${RESULT_SUFFIX:-}.json
log=$root/results/$workload-$ipc-$role${RESULT_SUFFIX:-}.log
mkdir -p "$root/results"

pids=()
observer_pid=
cleanup() {
	if [ ${#pids[@]} -gt 0 ]; then
		kill "${pids[@]}" 2>/dev/null || true
		# A stopped process must be resumed with SIGCONT so it can handle SIGTERM.
		kill -CONT "${pids[@]}" 2>/dev/null || true
	fi
	# The observer runs under sudo (root), so it must also be stopped via sudo.
	if [ -n "${observer_pid:-}" ]; then
		$sudo kill "$observer_pid" 2>/dev/null || true
	fi
	wait 2>/dev/null || true
}
trap cleanup EXIT

# Use a helper function instead of command substitution to avoid word-splitting and globbing.
run_pinned() {
	local cpu=$1
	shift
	if [ -n "$cpu" ]; then
		taskset -c "$cpu" "$@"
	else
		"$@"
	fi
}

# The target pauses itself and execs the workload once the eBPF probes are attached.
start_stopped() {
	run_pinned "${2:-}" bash -c 'kill -STOP $$; exec "$0"' "$1" >/dev/null &
}

# Resume the target only after the observer confirms its probes are active.
observe_and_resume() {
	local target=$1 i

	# Wait until the wrapper process actually enters stopped (T) state.
	for i in $(seq 100); do
		[ "$(ps -o stat= -p "$target" 2>/dev/null | cut -c1)" = T ] && break
		sleep 0.01
	done

	if [ "$(ps -o stat= -p "$target" 2>/dev/null | cut -c1)" != T ]; then
		echo "Procesul nu a intrat în starea oprită" >&2
		exit 1
	fi
	: >"$log"
	# -s keeps the new binary paused after exec() until the uprobe is attached.
	local -a extra=()
	read -r -a extra <<<"${OBSERVER_ARGS:-}"
	$sudo "$bin/observer/observer" -s "${extra[@]}" "$target" \
		>"$out" 2>"$log" &
	observer_pid=$!
	for i in $(seq 500); do
		grep -q "^Watching PID " "$log" && break
		kill -0 "$observer_pid" 2>/dev/null || break
		sleep 0.02
	done
	if ! grep -q "^Watching PID " "$log"; then
		echo "Observerul nu a pornit. Vezi $log" >&2
		exit 1
	fi
	kill -CONT "$target"
}

# Input files are opened relative to the variant directory.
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

timed_out=0
start=$SECONDS
while kill -0 "$consumer" 2>/dev/null || kill -0 "$producer" 2>/dev/null; do
	if [ "$timeout_s" -gt 0 ] && [ $((SECONDS - start)) -ge "$timeout_s" ]; then
		echo "Timeout after ${timeout_s}s, stopping the workload" >&2
		kill "$consumer" "$producer" 2>/dev/null || true
		timed_out=1
		break
	fi
	sleep 0.2
done
# Always wait for the observer to flush its final sample before checking workload exit codes.
prod_rc=0
cons_rc=0
if [ "$timed_out" = 0 ]; then
	wait "$producer" || prod_rc=$?
	wait "$consumer" || cons_rc=$?
fi
wait "$observer_pid"
observer_pid=
if [ "$timed_out" = 0 ] && { [ "$prod_rc" -ne 0 ] || [ "$cons_rc" -ne 0 ]; }; then
	echo "Workload-ul a ieșit cu eroare (producer=$prod_rc, consumer=$cons_rc)" >&2
	exit 1
fi
test -s "$out"

echo "Observer output: $out ($(wc -l <"$out") records)"
