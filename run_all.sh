#!/bin/bash
# Run all 18 workload/IPC/role combinations and propagate any failure to the caller.
set -euo pipefail
cd "$(dirname "$0")"
export PATH=$HOME/.local/bin:$PATH
export OBSERVER_ARGS=${OBSERVER_ARGS--a 10000}
export TIMEOUT=${TIMEOUT:-180}

for w in market-data cpu-intensive io-intensive; do
	for i in shm unix net; do
		for r in consumer producer; do
			echo "== $w $i $r (timeout ${TIMEOUT}s)"
			# The provided CPU workload shares a process-private mutex, so glibc
			# occasionally aborts one peer. Retry that case; never hide other failures.
			attempts=1
			[ "$w-$i" = cpu-intensive-shm ] && attempts=5
			while ! out=$(./run.sh "$w" "$i" "$r" 2>&1); do
				attempts=$((attempts - 1))
				if [ "$attempts" -eq 0 ]; then
					echo "$out" >&2
					exit 1
				fi
				echo "Workload failed, retrying ($attempts attempts left)"
			done
			printf '%s\n' "$out" | grep 'Observer output'
		done
	done
done
echo ALL_DONE
