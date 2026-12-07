#!/usr/bin/env bash
# test-shard.sh: run one shard of a Go package's tests, so a suite too slow
# for one job (the integration suite under -race takes about 45 minutes per
# pass on a GitHub runner) is spread over several jobs that run at once.
#
# The package's tests, examples and fuzz targets are listed at run time
# (`go test -list`), sorted by name and dealt out round-robin: shard I of N
# takes names I, I+N, I+2N, ... Every name lands in exactly one shard, and a
# test added later is picked up without editing any list. Benchmarks are not
# run (go test runs none without -bench).
#
# Usage (from the package's directory):
#   scripts/test-shard.sh <index 1..N> <N> [go test flags...]
#
# Example: the second of four shards of the integration suite, race on:
#   cd integration && ../scripts/test-shard.sh 2 4 -race -count=1 -timeout 30m
#
# SHARD_LIST=1 prints the shard's names instead of running them.
set -euo pipefail
if [ $# -lt 2 ]; then
  echo "usage: $0 <index 1..N> <N> [go test flags...]" >&2
  exit 2
fi
index=$1
total=$2
shift 2
case "$index$total" in
*[!0-9]*)
  echo "test-shard: index and count must be numbers" >&2
  exit 2
  ;;
esac
if [ "$total" -lt 1 ] || [ "$index" -lt 1 ] || [ "$index" -gt "$total" ]; then
  echo "test-shard: need 1 <= index <= count (got $index of $total)" >&2
  exit 2
fi

all=$(go test -list . . | grep -E '^(Test|Example|Fuzz)' | LC_ALL=C sort)
if [ -z "$all" ]; then
  echo "test-shard: no tests in $(pwd)" >&2
  exit 1
fi
mine=$(printf '%s\n' "$all" | awk -v i="$index" -v n="$total" '(NR - 1) % n == i - 1')
if [ -z "$mine" ]; then
  echo "test-shard: shard $index of $total is empty ($(printf '%s\n' "$all" | wc -l) names)"
  exit 0
fi
echo "test-shard: shard $index of $total runs $(printf '%s\n' "$mine" | wc -l) of $(printf '%s\n' "$all" | wc -l) names"
if [ -n "${SHARD_LIST:-}" ]; then
  printf '%s\n' "$mine"
  exit 0
fi
# Anchored, so TestA never also runs TestAB; subtests follow their parent.
exec go test "$@" -run "^($(printf '%s\n' "$mine" | paste -sd '|' -))\$" .
