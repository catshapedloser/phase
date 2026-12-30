#!/usr/bin/env bash
# Checks this copy of Phase: the guide, the examples, the apps, the command line tools, then the safety lists.
# Usage: ./test.sh [guide|apps|tools|safety]   No word runs them all. JOBS=2 uses fewer cores.
set -uo pipefail
cd "$(dirname "$0")"
part=${1:-all} jobs=${JOBS:-4} bad=0
cargo build --release --locked -q -p phase-cli || exit 1
export P=$PWD/target/release/phasec PHASE_THREADS=2

guide() { # every program in the guide builds, and every example checks
  ls docs/start/*.ph apps/first_30/*.ph apps/everyday_100/*.ph examples/*.ph examples/*/*.ph examples/*/*/*.ph 2>/dev/null |
    grep -v two_writers | xargs -P "$jobs" -I{} sh -c '"$P" check "$1" >/dev/null 2>&1 || echo "FAIL $1"' _ {}
  "$P" check examples/first/two_writers.ph >/dev/null 2>&1 && echo "FAIL examples/first/two_writers.ph should be refused"
}
one() { # build an app and run its own test
  a=$(grep -oE '"(--)?selftest"' "$1" | head -n 1 | tr -d '"'); w=$(mktemp -d)
  if timeout 150 "$P" build "$1" -o "$w/x" >"$w/out" 2>&1 </dev/null && (cd "$w" && timeout 60 ./x "$a" >"$w/out" 2>&1 </dev/null); then :; else echo "FAIL $1"; fi
  rm -rf "$w"
}
export -f one
apps() { grep -lE '"(--)?selftest"' apps/*/*.ph | xargs -P "$jobs" -I{} bash -c 'one {}'; }

for p in guide apps; do
  [ "$part" = all ] || [ "$part" = "$p" ] || continue
  out=$($p); if [ -z "$out" ]; then echo "$p: all pass"; else echo "$out"; bad=1; fi
done
if [ "$part" = all ] || [ "$part" = tools ]; then JOBS=$jobs tests/tools/run.sh || bad=1; fi
if [ "$part" = all ] || [ "$part" = safety ]; then
  cargo test --release --locked -q -p phase-cli --test safety_lists_e2e && echo "safety: no worse than known.txt" || bad=1
fi
exit $bad
