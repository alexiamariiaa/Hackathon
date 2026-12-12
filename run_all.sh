#!/bin/bash
# Runs every workload/ipc/role combination through run.sh.
#   TIMEOUT        per run, seconds (default 180)
#   OBSERVER_ARGS  observer options (default: alerts for syscalls >= 10ms)
cd "$(dirname "$0")"
export PATH=$HOME/.local/bin:$PATH
export OBSERVER_ARGS=${OBSERVER_ARGS--a 10000}
for w in market-data cpu-intensive io-intensive; do
	for i in shm unix net; do
		for r in consumer producer; do
			t=${TIMEOUT:-180}
			# cpu-intensive/shm never finishes: the producer sleeps on a
			# futex the consumer never wakes (see REPORT.md).
			[ "$w-$i" = cpu-intensive-shm ] && t=30
			echo "== $w $i $r (timeout ${t}s)"
			TIMEOUT=$t ./run.sh "$w" "$i" "$r" 2>&1 |
				grep -E 'Observer output|Timeout'
		done
	done
done
echo ALL_DONE
