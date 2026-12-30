#!/usr/bin/env bash

set -u

PASS=0
FAIL=0

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TEMP_DIR=$(mktemp -d)
trap 'rm -rf "$TEMP_DIR"' EXIT

LOG_FILE="data/generated-auth.log"

pass() {
    echo "[PASS] $1"
    PASS=$((PASS + 1))
}

fail() {
    echo "[FAIL] $1"
    FAIL=$((FAIL + 1))
}

# Compile into an isolated temporary directory.
javac -d "$TEMP_DIR" "$ROOT/SecurityLogGenerator.java" || exit 1
cd "$TEMP_DIR" || exit 1

mkdir -p data/reference-logs

cp "$ROOT/data/reference-logs/distributed_attack.log" \
    data/reference-logs/ || exit 1

# Test requested event counts.
for count in 1 3 10 34 35 44 45 46 100 200 1000; do
    if java SecurityLogGenerator "$count" > /dev/null &&
       [ -f "$LOG_FILE" ] &&
       [ "$(wc -l < "$LOG_FILE")" -eq "$count" ]; then
        pass "Generates exactly $count events"
    else
        fail "Generates exactly $count events"
    fi
done

# Test default event count.
if java SecurityLogGenerator > /dev/null &&
   [ "$(wc -l < "$LOG_FILE")" -eq 200 ]; then
    pass "Default generation produces 200 events"
else
    fail "Default generation produces 200 events"
fi

# Test invalid inputs and file preservation.
for input in 0 -100 abc 10.5; do
    before=$(sha256sum "$LOG_FILE")
    output=$(java SecurityLogGenerator "$input" 2>&1)
    after=$(sha256sum "$LOG_FILE")

    if [[ "$output" == *"[ERROR]"* ]] &&
       [ "$before" = "$after" ]; then
        pass "Rejects invalid input: $input"
    else
        fail "Rejects invalid input: $input"
    fi
done

# Test randomness between executions.
java SecurityLogGenerator 200 > /dev/null
first=$(sha256sum "$LOG_FILE")

java SecurityLogGenerator 200 > /dev/null
second=$(sha256sum "$LOG_FILE")

if [ "$first" != "$second" ]; then
    pass "Separate executions produce different datasets"
else
    fail "Separate executions produce different datasets"
fi

echo

# Generate a dataset for structural testing.
java SecurityLogGenerator 200 > /dev/null

# Test log formatting.
if grep -Eqv '^[A-Z][a-z]{2} [0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2} (web01|db01|gw01) (sshd|sudo)\[[0-9]+\]: .+$' "$LOG_FILE"; then
    fail "All log entries follow the expected format"
else
    pass "All log entries follow the expected format"
fi

# Test sequential process IDs.
if awk -F '[][]' '
    $2 != 1841 + NR { exit 1 }
' "$LOG_FILE"; then
    pass "Process IDs are sequential"
else
    fail "Process IDs are sequential"
fi

# Test chronological ordering.
if python3 - "$LOG_FILE" <<'PY'
import sys
from datetime import datetime

previous = None

with open(sys.argv[1]) as file:
    for line in file:
        timestamp = datetime.strptime(
            "2026 " + " ".join(line.split()[:3]),
            "%Y %b %d %H:%M:%S"
        )

        if previous is not None and timestamp < previous:
            sys.exit(1)

        previous = timestamp
PY
then
    pass "Log entries are chronologically ordered"
else
    fail "Log entries are chronologically ordered"
fi

# Test generated user identity properties.
java SecurityLogGenerator 44 random 12345 > /dev/null || exit 1

if python3 - "$LOG_FILE" <<'PY'
import sys
import re
import ipaddress

identities = {}

expected_users = {
    "admin", "root", "deploy",
    "ubuntu", "guest", "backup"
}

expected_hosts = {"web01", "db01", "gw01"}

allowed_networks = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24")
]

with open(sys.argv[1]) as file:
    for line in file:
        hostname = line.split()[3]

        match = re.search(
            r'(?:for |authenticating user )(\w+)(?: from)? ([\d.]+)',
            line
        )

        if not match:
            if "pam_unix(sshd:session)" in line or " sudo[" in line:
                continue

            sys.exit(1)

        username, source_ip = match.groups()

        if username not in expected_users:
            sys.exit(1)

        if hostname not in expected_hosts:
            sys.exit(1)

        address = ipaddress.ip_address(source_ip)

        if not any(address in net for net in allowed_networks):
            sys.exit(1)

        if username not in identities:
            identities[username] = {
                "hostnames": set(),
                "source_ips": set()
            }

        identity = identities[username]

        identity["hostnames"].add(hostname)
        identity["source_ips"].add(source_ip)

        if len(identity["hostnames"]) > 3:
            sys.exit(1)

        if len(identity["source_ips"]) > 3:
            sys.exit(1)

if not identities:
    sys.exit(1)
PY
then
    pass "Generated user identity properties are valid"
else
    fail "Generated user identity properties are valid"
fi

# Test activity profile selection.
profiles_valid=true

for i in {1..30}; do
    output=$(java SecurityLogGenerator 200)

    profile=$(echo "$output" | awk '/Activity profile:/ {print $3}')

    case "$profile" in
        NORMAL|LOW|MODERATE|HIGH|CRITICAL)
            ;;
        *)
            profiles_valid=false
            break
            ;;
    esac
done

if [ "$profiles_valid" = true ]; then
    pass "All generated activity profiles are valid"
else
    fail "All generated activity profiles are valid"
fi

# Test reproducible generation.
java SecurityLogGenerator 200 random 12345 > /dev/null
first=$(sha256sum "$LOG_FILE")

java SecurityLogGenerator 200 random 12345 > /dev/null
second=$(sha256sum "$LOG_FILE")

if [ "$first" = "$second" ]; then
    pass "Identical seeds produce identical datasets"
else
    fail "Identical seeds produce identical datasets"
fi

java SecurityLogGenerator 200 random 54321 > /dev/null
third=$(sha256sum "$LOG_FILE")

if [ "$first" != "$third" ]; then
    pass "Different seeds produce different datasets"
else
    fail "Different seeds produce different datasets"
fi

# Test reference-mode reporting.
output=$(java SecurityLogGenerator 200 reference 12345)

if grep -Fq "Activity profile: CRITICAL" <<< "$output" &&
   grep -Fq "Scenario count: 4" <<< "$output" &&
   [ "$(wc -l < "$LOG_FILE")" -eq 200 ]; then
    pass "Reference mode includes all four fixtures"
else
    fail "Reference mode includes all four fixtures"
fi

java SecurityLogGenerator 1000 random 12345 > /dev/null

opened=$(grep -c 'session opened' "$LOG_FILE")
closed=$(grep -c 'session closed' "$LOG_FILE")

if [ "$opened" -gt 0 ] && [ "$opened" -eq "$closed" ]; then
    pass "Session opening and closing counts match"
else
    fail "Session opening and closing counts match"
fi

if grep ' sudo\[' "$LOG_FILE" | grep -Eqv ']: (admin|root) :'; then
    fail "Administrative records belong to privileged users"
else
    pass "Administrative records belong to privileged users"
fi

if grep -q ' sudo\[' "$LOG_FILE"; then
    pass "Administrative records are generated"
else
    fail "Administrative records are generated"
fi

echo "Results: $PASS passed, $FAIL failed."

if [ "$FAIL" -gt 0 ]; then
    exit 1
fi