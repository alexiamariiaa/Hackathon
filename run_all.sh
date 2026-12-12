#!/bin/bash
# Runs every workload/ipc/role combination through run.sh.
cd "$(dirname "$0")"
export PATH=$HOME/.local/bin:$PATH
: "${TIMEOUT:=30}"
export TIMEOUT
for w in market-data cpu-intensive io-intensive; do
	for i in shm unix net; do
		for r in consumer producer; do
			echo "== $w $i $r"
			./run.sh "$w" "$i" "$r" 2>&1 | grep -E 'Observer output|Timeout'
		done
	done
done
echo ALL_DONE
