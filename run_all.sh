#!/bin/bash
# Rulează toate cele 18 combinații. O eroare trebuie să ajungă la apelant.
set -euo pipefail
cd "$(dirname "$0")"
export PATH=$HOME/.local/bin:$PATH
export OBSERVER_ARGS=${OBSERVER_ARGS--a 10000}
for w in market-data cpu-intensive io-intensive; do
	for i in shm unix net; do
		for r in consumer producer; do
			t=${TIMEOUT:-180}
			# Limităm cazul SHM în care mutexul poate bloca producătorul.
			[ "$w-$i" = cpu-intensive-shm ] && t=${SHM_TIMEOUT:-30}
			echo "== $w $i $r (timeout ${t}s)"
			# Capturăm ieșirea pentru a afișa eroarea completă dacă run.sh eșuează.
			if ! out=$(TIMEOUT=$t ./run.sh "$w" "$i" "$r" 2>&1); then
				echo "$out" >&2
				exit 1
			fi
			printf '%s\n' "$out" | grep -E 'Observer output|Timeout' || true
		done
	done
done
echo ALL_DONE
