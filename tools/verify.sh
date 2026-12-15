#!/bin/sh
# verify.sh -- reproduce what the QNX service printed, for any text you typed.
#
# Usage:
#   sh tools/verify.sh "hi"
#   sh tools/verify.sh "hello world"
#   sh tools/verify.sh "hi" 0000100300000001        # if your nonce line differs
#
# Prints the AES-256-CTR ciphertext of the text under the demo key. Because CTR
# is a stream cipher, the first N bytes of the output do not depend on the
# zero-padding the client adds, so this matches the hex on screen exactly.
#
# If the nonce on screen is not 0000100300000000, pass it as the second argument.
set -e
text=${1:?usage: verify.sh "<text>" [nonce-hex]}
nonce=${2:-0000100300000000}

case "$nonce" in
    *[!0-9a-fA-F]*) echo "nonce must be hex, e.g. 0000100300000000" >&2; exit 2 ;;
esac
if [ ${#nonce} -ne 16 ]; then
    echo "nonce must be 8 bytes (16 hex chars), got ${#nonce}" >&2
    exit 2
fi

printf '%s' "$text" \
  | openssl enc -aes-256-ctr \
      -K 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
      -iv "${nonce}0000000000000000" \
  | xxd -p | tr -d '\n'
echo
