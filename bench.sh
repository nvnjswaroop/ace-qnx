#!/bin/sh
# bench.sh -- ACE throughput sweep. Run on the QNX target after `make`.
#
#   ./bench.sh                    # 4 MiB payload, 5 iterations, 1/2/4 threads
#   BYTES=16777216 ITERS=10 ./bench.sh
#   MODE=xor ./bench.sh           # the plain-XOR baseline for comparison
#
# For each thread count it starts a fresh server, runs one client and prints the
# numbers the client measured with CLOCK_MONOTONIC (so process startup and
# teardown are excluded from the throughput figure).
#
# Honest note: at the 64 KB minimum the fixed costs (message copy, event
# delivery, fetch round trip) dominate and extra threads will NOT help. The
# interesting numbers are at >= 4 MiB; see README "Known limitations".

set -u

SERVER=./ace_server
CLIENT=./ace_client
THREADS_LIST="1 2 4"
BYTES=${BYTES:-4194304}
ITERS=${ITERS:-5}
MODE=${MODE:-aes}
FAILS=0

for f in "$SERVER" "$CLIENT"; do
    [ -x "$f" ] || { echo "$f not found; run make first" >&2; exit 1; }
done

printf 'threads  bytes       iters  elapsed_ms  MiB/s   result\n'
printf '-------  ----------  -----  ----------  ------  ------\n'

for T in $THREADS_LIST; do
    "$SERVER" "$T" > /tmp/ace_bench_server.log 2>&1 &
    SRV=$!
    sleep 1

    LINE=$("$CLIENT" "$BYTES" "$ITERS" "$MODE" 2>/tmp/ace_bench_client.err | grep '^ACE_BENCH')
    kill -INT "$SRV" 2>/dev/null
    wait "$SRV" 2>/dev/null

    if [ -z "${LINE:-}" ]; then
        printf '%-7s  %-10s  %-5s  %-10s  %-6s  FAILED (no ACE_BENCH line)\n' \
            "$T" "$BYTES" "$ITERS" "-" "-"
        sed -n '1,5p' /tmp/ace_bench_client.err >&2
        FAILS=$((FAILS + 1))
        continue
    fi

    # ACE_BENCH bytes=... iters=... ms=... mib_s=... pass=... fail=...
    eval "${LINE#ACE_BENCH }"

    RESULT=PASS
    if [ "${fail:-1}" -ne 0 ] || [ "${pass:-0}" -ne "$ITERS" ]; then
        RESULT=FAIL
        FAILS=$((FAILS + 1))
    fi
    printf '%-7s  %-10s  %-5s  %-10s  %-6s  %s\n' \
        "$T" "$bytes" "$iters" "$ms" "$mib_s" "$RESULT"
done

printf '\nMiB/s = payload x iterations / wall time (1024-based), measured by the client.\n'
[ "$FAILS" -eq 0 ] || { echo "$FAILS benchmark run(s) failed" >&2; exit 1; }
exit 0
