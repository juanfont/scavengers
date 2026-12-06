#!/bin/sh
# Usage: check-suite.sh <go test -json file> <expected count>
# Fails unless exactly that many top-level tests passed and none failed or
# were skipped, so a bad -run filter or a skipped suite cannot go green.
set -eu
file=$1
want=$2
count() {
	jq -s --arg a "$1" '[.[] | select(.Action == $a and .Test != null and (.Test | contains("/") | not))] | length' "$file"
}
pass=$(count pass)
skip=$(count skip)
fail=$(count fail)
echo "suite check: $pass passed, $skip skipped, $fail failed, want $want passed"
if [ "$pass" -ne "$want" ] || [ "$skip" -ne 0 ] || [ "$fail" -ne 0 ]; then
	echo "suite check failed" >&2
	exit 1
fi
