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
    "$ROOT/SecurityLogAnalyzer.java" \
    "$ROOT/SecurityReport.java" \
    "$ROOT/CyberGuard.java" || exit 1

cd "$TEMP_DIR" || exit 1

mkdir -p data/reference-logs

cp "$ROOT/data/reference-logs/distributed_attack.log" \
    data/reference-logs/ || exit 1

cp -r "$ROOT/data/password-data" data/ || exit 1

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

# Test security report generation.

output=$(java SecurityReport data/generated-auth.log \
    reports/integration-report.txt) || exit 1

if [ -f reports/integration-report.txt ]; then
    pass "Security report is exported"
else
    fail "Security report is exported"
fi

check_output() {
    local name="$1"
    local expected="$2"
    local actual="$3"

    if grep -Fq "$expected" <<< "$actual"; then
        pass "$name"
    else
        fail "$name"
    fi
}

check_output "Report includes correct record count" \
    "Total log records: 200" "$output"

check_output "Report includes severity breakdown" \
    "3. SEVERITY BREAKDOWN" "$output"

check_output "Report includes recommendations" \
    "5. SECURITY RECOMMENDATIONS" "$output"

check_output "Report contains complete conclusion" \
    "END OF REPORT" "$output"


# Test main menu and input validation.

output=$(printf 'invalid\n9\n4\n' | java CyberGuard) || exit 1

check_output "Main menu launches successfully" \
    "CYBERGUARD TOOLKIT" "$output"

check_output "Main menu rejects invalid options" \
    "Invalid option." "$output"

check_output "Main menu exits successfully" \
    "Leaving CyberGuard" "$output"


# Test password assessment.

output=$(printf '1\nabc\n4\n' | java CyberGuard) || exit 1

check_output "Password checker identifies weak sample" \
    "Assessment: Weak" "$output"

output=$(printf '1\n' | java CyberGuard) || exit 1

pass "Password checker handles end of input"


# Test invalid generation input.

output=$(printf '2\n0\n4\n' | java CyberGuard) || exit 1

check_output "Generator rejects invalid record count" \
    "Enter a number between" "$output"


# Test existing file validation.

output=$(printf '3\n2\nmissing.log\n4\n' \
    | java CyberGuard) || exit 1

check_output "Main menu handles missing log files" \
    "Log file is missing or unreadable." "$output"


# Test temporary files and declined exports.

mkdir -p session-temp

output=$(printf '2\n200\nn\n3\n1\nn\n4\n' \
    | java -Djava.io.tmpdir="$TEMP_DIR/session-temp" CyberGuard) || exit 1

check_output "Main menu generates synthetic logs" \
    "Synthetic log ready for analysis." "$output"

check_output "Main menu analyzes generated logs" \
    "Total log records: 200" "$output"

check_output "Main menu generates complete reports" \
    "END OF REPORT" "$output"

if [ -z "$(find session-temp -type f -name 'cyberguard-auth-*.log' -print -quit)" ]; then
    pass "Temporary logs are removed on exit"
else
    fail "Temporary logs are removed on exit"
fi

if [ ! -d exports ]; then
    pass "Declined exports are not saved"
else
    fail "Declined exports are not saved"
fi


# Test permanent exports.

output=$(printf '2\n200\ny\n3\n1\ny\n4\n' \
    | java CyberGuard) || exit 1

saved_log=$(find exports -type f -name 'authentication_*.log' -print -quit)
saved_report=$(find exports -type f -name 'security_report_*.txt' -print -quit)

if [ -n "$saved_log" ] && [ -f "$saved_log" ]; then
    pass "Permanent log export is preserved"

    if [ "$(wc -l < "$saved_log")" -eq 200 ]; then
        pass "Exported log contains correct record count"
    else
        fail "Exported log contains correct record count"
    fi
else
    fail "Permanent log export is preserved"
    fail "Exported log contains correct record count"
fi

if [ -n "$saved_report" ] && [ -f "$saved_report" ]; then
    pass "Permanent report export is preserved"
else
    fail "Permanent report export is preserved"
fi


# Test analysis of an existing exported log.

if [ -n "$saved_log" ]; then
    output=$(printf '3\n2\n%s\nn\n4\n' "$saved_log" \
        | java CyberGuard) || exit 1

    check_output "Main menu analyzes existing log files" \
        "Total log records: 200" "$output"
else
    fail "Main menu analyzes existing log files"
fi

echo
echo "Results: $PASS passed, $FAIL failed."

if [ "$FAIL" -gt 0 ]; then
    exit 1
fi