#!/usr/bin/env bash

set -u

PASS=0
FAIL=0

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT

pass() {
    echo "[PASS] $1"
    PASS=$((PASS + 1))
}

fail() {
    echo "[FAIL] $1"
    FAIL=$((FAIL + 1))
}

javac -d "$TEMP_DIR" \
    "$ROOT/SecurityLogGenerator.java" \
    "$ROOT/SecurityLogAnalyzer.java" || exit 1

cd "$TEMP_DIR" || exit 1

mkdir -p data/reference-logs

cp "$ROOT/data/reference-logs/distributed_attack.log" \
    data/reference-logs/ || exit 1

for count in 35 100 200 1000; do
    java SecurityLogGenerator "$count" > /dev/null || exit 1

    output=$(java SecurityLogAnalyzer data/generated-auth.log) || exit 1

    if grep -Fq "Loaded $count log lines." <<< "$output"; then
        pass "Analyzer loads all $count generated events"
    else
        fail "Analyzer loads all $count generated events"
    fi

    if grep -Fq "Skipped 0 malformed authentication entries." <<< "$output"; then
        pass "No malformed entries in $count generated events"
    else
        fail "No malformed entries in $count generated events"
    fi

    if grep -Fq "[ERROR]" <<< "$output"; then
        fail "Analyzer processes $count events without errors"
    else
        pass "Analyzer processes $count events without errors"
    fi
done

java SecurityLogGenerator 200 reference 12345 > /dev/null || exit 1

output=$(java SecurityLogAnalyzer data/generated-auth.log) || exit 1

for finding in \
    "Possible brute-force activity." \
    "Possible username enumeration." \
    "successfully logged in as deploy"; do

    if grep -Fq "$finding" <<< "$output"; then
        pass "Reference detection: $finding"
    else
        fail "Reference detection: $finding"
    fi
done

echo
echo "Results: $PASS passed, $FAIL failed."

if [ "$FAIL" -gt 0 ]; then
    exit 1
fi