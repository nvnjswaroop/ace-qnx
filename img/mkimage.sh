#!/bin/sh
# Build the ACE boot images from the .build.in templates.
#
# Runs from a clean clone: it copies the QNX runtime files it needs out of your
# SDP (they are not redistributed in this repository) and builds the two programs
# if they are missing.
#
# Three Windows/QNX quirks are handled so you do not have to:
#   1. mkifs ignores -r and then fails with "Host file 'X' not available" for
#      relative source paths, so the templates carry an @IMG@ token that we
#      replace with this directory's absolute path.
#   2. mkifs needs QNX_HOST / QNX_TARGET / QNX_CONFIGURATION as *native* paths.
#      Sourcing qnxsdp-env.sh in Git-Bash leaves them as /c/... paths, which
#      makes the licence check fail with "You don't have a valid license".
#   3. The dynamic loader must end up at /usr/lib/ldqnx-64.so.2 (that is the
#      PT_INTERP baked into the binaries); anywhere else and every program dies
#      with errno 83, which reads like a permissions problem and is not.
#
# Usage:  QNX_SDP=C:/path/to/qnx800 sh mkimage.sh [ace|ace_tty ...]
set -e
cd "$(dirname "$0")"

SDP=${QNX_SDP:-C:/Users/JYOTHI/qnx800}
HOME_WIN=$(cd "$HOME" && { pwd -W 2>/dev/null || pwd; })

export QNX_HOST="$SDP/host/win64/x86_64"
export QNX_TARGET="$SDP/target/qnx"
export QNX_CONFIGURATION="$HOME_WIN/.qnx"
export QNX_CONFIGURATION_EXCLUSIVE="$QNX_CONFIGURATION"
# PATH needs the POSIX form of the toolchain dir, while QNX_HOST stays native
HOST_BIN=$(cd "$SDP/host/win64/x86_64/usr/bin" 2>/dev/null && pwd)
export PATH="$HOST_BIN:$PATH"

echo "SDP        : $SDP"
echo "image root : $(pwd -W 2>/dev/null || pwd)"

# ---- stage the QNX runtime files out of the SDP (not committed) -------------
# native form (C:/...) on purpose: MSYS cp cannot resolve /c/... sources when the
# current directory lives under /tmp, which is exactly how a clone gets tested.
stage=$(cd "$SDP/target/qnx/x86_64" && { pwd -W 2>/dev/null || pwd; })
need() {                                   # need <local-name> <path-in-target>
    if [ ! -f "$1" ]; then
        cp "$stage/$2" "$1" || { echo "FATAL: $2 not found in $stage"; exit 1; }
        echo "staged     : $1"
    fi
}
need procnto-smp-instr boot/sys/procnto-smp-instr
need startup-x86       boot/sys/startup-x86
need devc-ser8250      sbin/devc-ser8250
need slay              bin/slay
need libc.so.6         lib/libc.so.6
need libgcc_s.so.1     lib/libgcc_s.so.1
need ldqnx-64.so.2     usr/lib/ldqnx-64.so.2

# ---- build the two programs if they are missing -----------------------------
if [ ! -f ace_server ] || [ ! -f ace_client ]; then
    if command -v qcc >/dev/null 2>&1; then
        echo "building   : ace_server, ace_client"
        qcc -Vgcc_ntox86_64 -O2 -g -Wall -Wextra -std=gnu11 -o ace_server ../server.c ../crypto.c
        qcc -Vgcc_ntox86_64 -O2 -g -Wall -Wextra -std=gnu11 -o ace_client ../client.c ../crypto.c
    else
        echo "FATAL: ace_server/ace_client are missing and qcc is not on PATH."
        echo "       Run build.bat (or source qnxsdp-env.sh) first, then re-run."
        exit 1
    fi
fi

if [ $# -eq 0 ]; then
    set -- ace ace_tty
fi

for n in "$@"; do
    sed "s|@IMG@|$(pwd -W 2>/dev/null || pwd)|g" "$n.build.in" > "$n.build"
    rm -f "$n.ifs"
    mkifs -r "$(pwd -W 2>/dev/null || pwd)" "$n.build" "$n.ifs"
    echo "built      : $n.ifs ($(wc -c < "$n.ifs") bytes)"
done
