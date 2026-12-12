#!/bin/bash
# Utilizare: ./run.sh <workload> <ipc> [consumer|producer]
# TIMEOUT limitează rularea. Zero așteaptă terminarea ambelor procese.
# OBSERVER_ARGS adaugă opțiuni. RESULT_SUFFIX păstrează capturile anterioare.
# CPU_PRODUCER și CPU_CONSUMER fixează procesele pe nucleele alese.
# Pornim ținta oprită ca să putem măsura și aplicațiile foarte scurte.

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
cleanup() {
	kill "${pids[@]}" 2>/dev/null || true
	# Un proces oprit trebuie reluat pentru a primi SIGTERM.
	kill -CONT "${pids[@]}" 2>/dev/null || true
	wait 2>/dev/null || true
}
trap cleanup EXIT

# taskset păstrează PID-ul la exec.
pin() {
	if [ -n "${1:-}" ]; then
		echo taskset -c "$1"
	fi
}

# Procesul va continua cu exec după atașarea sondelor.
start_stopped() {
	# shellcheck disable=SC2046
	$(pin "${2:-}") bash -c 'kill -STOP $$; exec "$0"' "$1" >/dev/null &
}

# Reluăm ținta doar după confirmarea că sondele sunt active.
observe_and_resume() {
	local target=$1 i

	# Verificăm starea înainte de a porni observerul.
	for i in $(seq 100); do
		[ "$(ps -o stat= -p "$target" 2>/dev/null | cut -c1)" = T ] && break
		sleep 0.01
	done

	if [ "$(ps -o stat= -p "$target" 2>/dev/null | cut -c1)" != T ]; then
		echo "Procesul nu a intrat în starea oprită" >&2
		exit 1
	fi
	: >"$log"
	# -s ține noul executabil oprit până se atașează uprobe.
	local -a extra
	read -r -a extra <<<"${OBSERVER_ARGS:-}"
	$sudo "$bin/observer/observer" -s "${extra[@]}" "$target" \
		>"$out" 2>"$log" &
	observer_pid=$!
	pids+=("$observer_pid")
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

# Fișierele de intrare sunt deschise relativ la directorul variantei.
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
# Așteptăm ultimul eșantion chiar și când intervalul depășește o secundă.
if [ "$timed_out" = 0 ]; then
	wait "$producer"
	wait "$consumer"
fi
wait "$observer_pid"
test -s "$out"

echo "Observer output: $out ($(wc -l <"$out") records)"
