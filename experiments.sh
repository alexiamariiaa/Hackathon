#!/bin/bash
# Bonus experiments (new test scenarios, the workloads are not modified).
#
#   1. Observer overhead: a syscall storm (dd bs=1) run bare, under the
#      eBPF observer and under strace -c.
#   2. CPU placement / contention: workloads pinned on separate CPUs, on the
#      same CPU, and next to CPU hogs, observed through run.sh.
#
# Output: results/experiments/*.json, results/experiments/overhead.json
set -euo pipefail

root=$(cd "$(dirname "$0")" && pwd)
cd "$root"
export PATH=$HOME/.local/bin:$PATH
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
stop_hogs() {
	[ ${#hogs[@]} -eq 0 ] || kill "${hogs[@]}" 2>/dev/null || true
	hogs=()
}
trap stop_hogs EXIT

# start_hogs CPU COUNT: busy loops pinned on CPU (a new "cpu-hog" workload)
start_hogs() {
	local i
	for i in $(seq "$2"); do
		taskset -c "$1" bash -c 'while :; do :; done' &
		hogs+=("$!")
	done
}

# ---- 1. overhead -----------------------------------------------------------
N=${N:-400000}
storm=(dd if=/dev/zero of=/dev/null bs=1 count="$N" status=none)
echo "== overhead: ${storm[*]} (2*$N syscalls)"

bare=()
for _ in 1 2 3; do
	s=$(now); "${storm[@]}"; e=$(now)
	bare+=("$(elapsed "$s" "$e")")
done

ebpf=()
for k in 1 2 3; do
	bash -c 'kill -STOP $$; exec "$0" "$@"' "${storm[@]}" &
	pid=$!
	until [ "$(ps -o stat= -p "$pid" | cut -c1)" = T ]; do sleep 0.01; done
	log=$exp/overhead-observer.log
	$sudo "$obs" -o "$exp/overhead-observer-$k.json" "$pid" 2>"$log" &
	opid=$!
	until grep -q Watching "$log"; do sleep 0.02; done
	s=$(now); kill -CONT "$pid"; wait "$pid"; e=$(now)
	ebpf+=("$(elapsed "$s" "$e")")
	wait "$opid" 2>/dev/null || true
done

# strace stops the tracee twice per syscall: it is so slow here that it runs
# on a smaller storm; the comparison is per syscall.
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

# ---- 2. CPU placement and contention ----------------------------------------
run() { # name workload ipc [env...]
	local name=$1 w=$2 i=$3
	shift 3
	echo "== $name: $w $i $*"
	env "$@" OBSERVER_ARGS="-a 10000" RESULT_SUFFIX="-$name" TIMEOUT=180 \
		./run.sh "$w" "$i" consumer 2>&1 | grep -E 'Observer output|Timeout'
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
