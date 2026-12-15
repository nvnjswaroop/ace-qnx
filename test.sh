#!/bin/sh
# test.sh -- ACE smoke test. Run on the QNX target, from the directory that
# contains ace_server and ace_client (after `make`).
#
#   ./test.sh [threads]
#
# Checks, in order:
#   1. the minimum 64 KB payload round-trips (PASS)
#   2. a 1 MiB payload round-trips (PASS)
#   3. three clients run at the same time, each with its own job id (3 x PASS)
#   4. the client fails cleanly when no server is running (10 s timeout message)
#
# Exit status 0 means every check passed.

set -u

THREADS=${1:-4}
SERVER=./ace_server
CLIENT=./ace_client
FAILS=0
SERVER_PID=""

say()  { printf '\n=== %s ===\n' "$1"; }
pass() { printf '  [ok]   %s\n' "$1"; }
fail() { printf '  [FAIL] %s\n' "$1"; FAILS=$((FAILS + 1)); }

start_server() {
    "$SERVER" "$THREADS" &
    SERVER_PID=$!
    sleep 1
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        echo "server failed to start" >&2
        exit 1
    fi
}

stop_server() {
    if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2>/dev/null; then
        kill -INT "$SERVER_PID" 2>/dev/null
        wait "$SERVER_PID" 2>/dev/null
    fi
    SERVER_PID=""
}

trap 'stop_server' EXIT INT TERM

command -v "$SERVER" >/dev/null 2>&1 || [ -x "$SERVER" ] || {
    echo "ace_server not found; run make first" >&2
    exit 1
}
[ -x "$CLIENT" ] || { echo "ace_client not found; run make first" >&2; exit 1; }

start_server
say "1. minimum payload (64 KB)"
if "$CLIENT" 65536 1 | tee /tmp/ace_t1.log | grep -q 'PASS'; then
    pass "64 KB round-trip"
else
    fail "64 KB round-trip"
fi

say "2. 1 MiB payload"
if "$CLIENT" 1048576 2 | tee /tmp/ace_t2.log | grep -q 'PASS'; then
    pass "1 MiB round-trip"
else
    fail "1 MiB round-trip"
fi

say "3. three concurrent clients"
rm -f /tmp/ace_c1.log /tmp/ace_c2.log /tmp/ace_c3.log
"$CLIENT" 262144 2 > /tmp/ace_c1.log 2>&1 &
C1=$!
"$CLIENT" 524288 2 > /tmp/ace_c2.log 2>&1 &
C2=$!
"$CLIENT" 786432 2 > /tmp/ace_c3.log 2>&1 &
C3=$!
wait $C1; R1=$?
wait $C2; R2=$?
wait $C3; R3=$?

if [ "$R1" -eq 0 ] && [ "$R2" -eq 0 ] && [ "$R3" -eq 0 ]; then
    pass "3 clients x 2 iterations, all PASS"
else
    fail "concurrent clients (exit codes: $R1 $R2 $R3)"
    tail -n 5 /tmp/ace_c1.log /tmp/ace_c2.log /tmp/ace_c3.log
fi
if grep -q PASS /tmp/ace_c1.log && grep -q PASS /tmp/ace_c2.log \
        && grep -q PASS /tmp/ace_c3.log; then
    pass "every client reported PASS"
else
    fail "a concurrent client did not report PASS"
fi

stop_server

say "4. no server running (10 s monotonic connect timeout)"
START=$(date +%s)
"$CLIENT" 65536 1 > /tmp/ace_t4.log 2>&1
RC=$?
END=$(date +%s)
ELAPSED=$((END - START))
if [ "$RC" -ne 0 ] && grep -q 'CANNOT CONNECT' /tmp/ace_t4.log; then
    pass "client reported CANNOT CONNECT and exited non-zero"
else
    fail "client did not report a clean connection failure"
fi
if [ "$ELAPSED" -ge 9 ] && [ "$ELAPSED" -le 13 ]; then
    pass "gave up after about 10 s (${ELAPSED}s)"
else
    fail "timeout was ${ELAPSED}s, expected about 10s"
fi

printf '\n'
if [ "$FAILS" -eq 0 ]; then
    echo "ALL SMOKE TESTS PASSED"
    exit 0
fi
echo "$FAILS SMOKE TEST(S) FAILED"
exit 1
