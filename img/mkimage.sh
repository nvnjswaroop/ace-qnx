#!/bin/sh
# Build the ACE boot images from the .build.in templates.
#
# Two Windows/QNX quirks are handled here so you do not have to:
#   1. mkifs ignores -r and then fails with "Host file 'X' not available" for
#      relative source paths, so the templates carry an @IMG@ token that we
#      replace with this directory's absolute path.
#   2. mkifs needs QNX_HOST / QNX_TARGET / QNX_CONFIGURATION as *native* paths.
#      Sourcing qnxsdp-env.sh in Git-Bash leaves them as /c/... paths, which
#      makes the licence check fail with "You don't have a valid license".
#
# Usage:  QNX_SDP=C:/path/to/qnx800 sh mkimage.sh [ace|ace_tty ...]
set -e
cd "$(dirname "$0")"

# QNX SDP install root: override with the QNX_SDP environment variable
SDP=${QNX_SDP:-C:/Users/JYOTHI/qnx800}
HOME_WIN=$(cd "$HOME" && { pwd -W 2>/dev/null || pwd; })

export QNX_HOST="$SDP/host/win64/x86_64"
export QNX_TARGET="$SDP/target/qnx"
export QNX_CONFIGURATION="$HOME_WIN/.qnx"
export QNX_CONFIGURATION_EXCLUSIVE="$QNX_CONFIGURATION"
# PATH needs the POSIX form of the toolchain dir, while QNX_HOST stays native
HOST_BIN=$(cd "$SDP/host/win64/x86_64/usr/bin" 2>/dev/null && pwd)
export PATH="$HOST_BIN:$PATH"

IMG=$(pwd -W 2>/dev/null || pwd)
echo "SDP        : $SDP"
echo "image root : $IMG"

if [ $# -eq 0 ]; then
    set -- ace ace_tty
fi

for n in "$@"; do
    sed "s|@IMG@|$IMG|g" "$n.build.in" > "$n.build"
    rm -f "$n.ifs"
    mkifs -r "$IMG" "$n.build" "$n.ifs"
    echo "built $n.ifs ($(wc -c < "$n.ifs") bytes)"
done
