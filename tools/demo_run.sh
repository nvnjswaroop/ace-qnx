#!/bin/sh
# demo_run.sh -- drives the ACE interactive demo with paced keystrokes.
#
# Purpose: a screen recording needs no human hands. Boot the image, wait for the
# prompt, type "Hi." one character at a time, press Enter, let the ciphertext and
# PASS line appear, then exit cleanly (Ctrl-D, then Ctrl-A X to quit QEMU).
#
# Record your terminal while this runs:
#   Win+G (Game Bar) or OBS, window = the terminal
# Then:
#   sh tools/demo_run.sh
#
# Timings below assume QEMU software emulation (~30 s to the prompt). If your
# machine is faster, the characters still land at the prompt; if slower, raise BOOT.
set -e
cd "$(dirname "$0")/.."

BOOT=${BOOT:-30}          # seconds from launch to the "type>" prompt
QEMU=${QEMU:-"C:/Program Files/qemu/qemu-system-x86_64.exe"}

[ -f img/ace_tty.ifs ] || { echo "building image..."; (cd img && sh mkimage.sh ace_tty); }

echo "recording rehearsal: boot ${BOOT}s, then typing 'Hi.'"
{
    sleep "$BOOT"
    printf 'H'; sleep 0.18
    printf 'i'; sleep 0.18
    printf '.'; sleep 0.45
    # LF, not CR: when stdin is a pipe, CR alone is swallowed by QEMU's stdio
    # layer. A human keyboard sends CR, which the client also accepts -- both
    # paths are handled, this one is the one that works unattended.
    printf '\n'
    sleep 7                        # ciphertext, nonce, tag, PASS
    printf '\004'                  # Ctrl-D: client exits cleanly
    sleep 1
    printf '\001x'                 # Ctrl-A X: quit QEMU
} | "$QEMU" -cpu max -m 2G -smp 4 -kernel img/ace_tty.ifs -nographic -no-reboot
