#!/bin/bash
# Compare eBPF observer overhead against strace and measure CPU placement effects.
# Results are stored separately from the 18 required runs.
set -euo pipefail

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"
export PATH=$HOME/.local/bin:$PATH
export LC_ALL=C
bazel build //... >/dev/null 2>&1

exp=$root/results/experiments
mkdir -p "$exp"
obs=$root/bazel-bin/observer/observer
sudo=sudo
[ "$(id -u)" -eq 0 ] && sudo=

now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.3f", b - a }'; }
median() { sort -n | awk '{ v[NR] = $1 } END { print v[int((NR + 1) / 2)] }'; }

hogs=()
opid=
stop_hogs() {
	[ ${#hogs[@]} -gt 0 ] || return 0
	kill "${hogs[@]}" 2>/dev/null || true
	wait "${hogs[@]}" 2>/dev/null || true
	hogs=()
}
cleanup() {
	stop_hogs
	if [ -n "${pid:-}" ]; then
		kill "$pid" 2>/dev/null || true
		kill -CONT "$pid" 2>/dev/null || true
	fi
	# Also stop the sudo-launched observer if the script is interrupted.
	if [ -n "${opid:-}" ]; then
		$sudo kill "$opid" 2>/dev/null || true
	fi
	wait 2>/dev/null || true
}
trap cleanup EXIT

# Busy loops compete with the target application on the same CPU core.
start_hogs() {
	local i
	for i in $(seq "$2"); do
		taskset -c "$1" bash -c 'while :; do :; done' &
		hogs+=("$!")
	done
}

# Measure tracing overhead on a short-syscall storm.
N=${N:-400000}
storm=(dd if=/dev/zero of=/dev/null bs=1 count="$N" status=none)
echo "== overhead: ${storm[*]} (2*$N syscalls)"

# Use the same SIGSTOP/SIGCONT wrapper for the bare baseline so the comparison is fair.
bare=()
for _ in 1 2 3; do
	bash -c 'kill -STOP $$; exec "$0" "$@"' "${storm[@]}" &
	pid=$!
	for _ in $(seq 200); do
		[ "$(ps -o stat= -p "$pid" 2>/dev/null | cut -c1)" = T ] && break
		sleep 0.01
	done
	[ "$(ps -o stat= -p "$pid" 2>/dev/null | cut -c1)" = T ] || exit 1
	s=$(now); kill -CONT "$pid"; wait "$pid"; e=$(now)
	bare+=("$(elapsed "$s" "$e")")
	pid=
done

ebpf=()
for k in 1 2 3; do
	bash -c 'kill -STOP $$; exec "$0" "$@"' "${storm[@]}" &
	pid=$!
	for _ in $(seq 200); do
		[ "$(ps -o stat= -p "$pid" 2>/dev/null | cut -c1)" = T ] && break
		sleep 0.01
	done
	[ "$(ps -o stat= -p "$pid" 2>/dev/null | cut -c1)" = T ] || exit 1
	log=$exp/overhead-observer.log
	: >"$log"
	$sudo "$obs" "$pid" >"$exp/overhead-observer-$k.json" 2>"$log" &
	opid=$!
	for _ in $(seq 500); do
		grep -q "^Watching PID" "$log" && break
		kill -0 "$opid" 2>/dev/null || break
		sleep 0.02
	done
	grep -q "^Watching PID" "$log" || { echo "Observer did not start" >&2; exit 1; }
	s=$(now); kill -CONT "$pid"; wait "$pid"; e=$(now)
	ebpf+=("$(elapsed "$s" "$e")")
	pid=
	wait "$opid"
	opid=
done

# Use a smaller batch for strace and normalize elapsed time per syscall.
SN=${STRACE_N:-20000}
strc=()
for _ in 1 2 3; do
	s=$(now)
	strace -c -o "$exp/overhead-strace.txt" \
		dd if=/dev/zero of=/dev/null bs=1 count="$SN" status=none
	e=$(now)
	strc+=("$(elapsed "$s" "$e")")
done

b=$(printf '%s\n' "${bare[@]}" | median)
o=$(printf '%s\n' "${ebpf[@]}" | median)
t=$(printf '%s\n' "${strc[@]}" | median)
awk -v n=$((2 * N)) -v sn=$((2 * SN)) -v b="$b" -v o="$o" -v t="$t" 'BEGIN {
	nb = b / n * 1e9; no = o / n * 1e9; nt = t / sn * 1e9
	printf "{\"syscalls\":%d,\"bare_s\":%.3f,\"ebpf_observer_s\":%.3f,", n, b, o
	printf "\"strace_syscalls\":%d,\"strace_s\":%.3f,", sn, t
	printf "\"bare_ns_per_syscall\":%.0f,\"ebpf_ns_per_syscall\":%.0f,", nb, no
	printf "\"strace_ns_per_syscall\":%.0f,", nt
	printf "\"ebpf_overhead_pct\":%.1f,\"strace_slowdown_x\":%.1f}\n", (no / nb - 1) * 100, nt / nb
}' | tee "$exp/overhead.json"

# Compare split cores, same core, and extra CPU contention (hogs).
run() { # name workload ipc [env...]
	local name=$1 w=$2 i=$3 out
	shift 3
	echo "== $name: $w $i $*"
	# Preserve the full error output if run.sh fails.
	if ! out=$(env "$@" OBSERVER_ARGS="-a 10000" RESULT_SUFFIX="-$name" TIMEOUT=180 \
		./run.sh "$w" "$i" consumer 2>&1); then
		echo "$out" >&2
		exit 1
	fi
	printf '%s\n' "$out" | grep -E 'Observer output|Timeout' || true
	mv "results/$w-$i-consumer-$name.json" "$exp/"
	rm -f "results/$w-$i-consumer-$name.log"
}

for w in market-data cpu-intensive; do
	run split "$w" unix CPU_PRODUCER=0 CPU_CONSUMER=1
	run samecpu "$w" unix CPU_PRODUCER=1 CPU_CONSUMER=1
	start_hogs 1 2
	run hogs "$w" unix CPU_PRODUCER=0 CPU_CONSUMER=1
	stop_hogs
done
echo EXPERIMENTS_DONE
