# Re-run and test it yourself

Everything below was executed on this machine on 2026-11-27 and produced the
output shown. Total time from a clean state: about 3 minutes.

---

## 0. One-time prerequisites (already done on this machine)

| Thing | Where it is | How to confirm |
|---|---|---|
| QNX SDP 8.0.6 | `C:\Users\JYOTHI\qnx800` | `C:\Users\JYOTHI\qnx800\host\win64\x86_64\usr\bin\qcc.exe` exists |
| Licence key | `C:\Users\JYOTHI\.qnx\license\licenses` | `qlicense.exe -info` prints `SDK \| GPL Utils \| IDE` |
| QEMU 11.1.0 | `C:\Program Files\qemu\qemu-system-x86_64.exe` | `--version` prints `QEMU emulator version 11.1.0` |
| Project | `C:\Users\JYOTHI\ace` | `ace_server`, `ace_client`, `img\ace.ifs` present |

If the licence ever reports "You don't have a valid license" from Git-Bash but
works from cmd, it is the `$HOME` path problem, not the licence — see step 2.

---

## 1. Build the two binaries

Open **cmd.exe** (not Git-Bash) and run:

```
cd C:\Users\JYOTHI\ace
build.bat
```

Expected:

```
[1/2] ace_server
[2/2] ace_client
BUILD OK
```

`build.bat` calls `qnxsdp-env.bat` for you. Zero warnings is the pass condition —
if you see any, the source changed and something regressed.

---

## 2. (Only if you build from Git-Bash) fix the four path variables

Git-Bash sets `HOME=/c/Users/JYOTHI`, and `qnxsdp-env.sh` uses that to build
`QNX_CONFIGURATION`, which a native Windows `qcc.exe` cannot open. The symptom is
a bogus licence error. The fix:

```sh
source /c/Users/JYOTHI/qnx800/qnxsdp-env.sh
export QNX_HOST='C:/Users/JYOTHI/qnx800/host/win64/x86_64'
export QNX_TARGET='C:/Users/JYOTHI/qnx800/target/qnx'
export QNX_CONFIGURATION='C:/Users/JYOTHI/.qnx'
export QNX_CONFIGURATION_EXCLUSIVE='C:/Users/JYOTHI/.qnx'
export PATH="/c/Users/JYOTHI/qnx800/host/win64/x86_64/usr/bin:$PATH"
```

---

## 3. Run the host-side crypto proof (no QNX needed, 2 seconds)

```
cd C:\Users\JYOTHI\ace
qcc -Vgcc_ntox86_64 -O2 -Wall -Wextra -o crypto_selftest.exe crypto.c crypto_selftest.c
crypto_selftest.exe
```

Expected tail:

```
ALL CRYPTO TESTS PASSED
```

This is the NIST/RFC vector suite plus the segment-independence test. If this
fails, nothing else matters — the cipher is wrong.

---

## 4. Repack the bootable image

```
cd C:\Users\JYOTHI\ace\img
sh mkimage.sh
```

Expected:

```
SDP        : C:/Users/JYOTHI/qnx800
image root : C:/Users/JYOTHI/ace/img
built ace.ifs (2408516 bytes)
built ace_tty.ifs (2388036 bytes)
```

`mkimage.sh` exists because raw `mkifs` needs two things that are easy to get wrong
(see the two rules below); set `QNX_SDP` if your SDP is not at the default path. If
you do want to call `mkifs` by hand, these are the rules that bite:

* the build tag must be `[virtual=x86_64,multiboot]` (plain `elf` is rejected by
  QEMU: "Cannot load x86-64 image, give a 32bit one");
* the source paths inside `ace.build` must be **absolute Windows paths** — the
  `-r` search path is ignored on the Windows host, giving "Host file 'ace_server'
  not available".

Step 4 is only needed if you edited the C code or `ace.build`. `ace.ifs` in the
repo is already correct.

---

## 5. Boot it and watch the test run

```
"C:\Program Files\qemu\qemu-system-x86_64.exe" -cpu max -m 2G -smp 4 ^
    -kernel C:\Users\JYOTHI\ace\img\ace.ifs -nographic -no-reboot
```

`-smp 4` is not optional for the benchmark: with one vCPU the 2- and 4-thread
rows are meaningless.

The whole suite runs by itself (the startup script in `ace.build` drives it) and
finishes in roughly 90 seconds under emulation. You should see, in order:

```
[ace-server] AES-256-CTR + HMAC-SHA256 (built-in, no external deps)
[ace-server] 4 worker threads, up to 8 jobs, 16 segments/job
[ace-server] registered name "ace_encrypt" on channel 1
[client] connected to "ace_encrypt" (coid 1073741826) after 1 attempt(s), 5 ms
[ace-server] job 1049345 accepted: 65536 bytes, 16 segments of 4096 bytes
[client] job 1049345: PASS  65536 bytes, 16 segments, round-trip 103.2 ms, tag verified
...
[ace-server] 1 worker threads, up to 8 jobs, 16 segments/job
ACE_BENCH bytes=4194304 iters=5 ms=20648.02 mib_s=0.97 pass=5 fail=0
[ace-server] 2 worker threads, up to 8 jobs, 16 segments/job
ACE_BENCH bytes=4194304 iters=5 ms=16174.61 mib_s=1.24 pass=5 fail=0
[ace-server] 4 worker threads, up to 8 jobs, 16 segments/job
ACE_BENCH bytes=4194304 iters=5 ms=14105.20 mib_s=1.42 pass=5 fail=0
```

## 5b. Type your own text (interactive, live)

This is the demo where you give it `Hi.` and read back the ciphertext. It uses a
second, deliberately tiny image whose startup script ends in an interactive
client instead of the test suite:

```
cd C:\Users\JYOTHI\ace\img
mkifs -r C:/Users/JYOTHI/ace/img ace_tty.build ace_tty.ifs
"C:\Program Files\qemu\qemu-system-x86_64.exe" -cpu max -m 2G -smp 4 ^
    -kernel ace_tty.ifs -nographic -no-reboot
```

Run that in **your own terminal window** (cmd or PowerShell), not through another
program: QEMU's keyboard is whatever terminal started it, so if a background
process launched it you have nothing to type into.

Wait for the `type>` prompt, then type. Characters are echoed back by the client
(you will see them); one line = one encryption job. Ctrl-D ends it, Ctrl-A then X
quits QEMU.

```
type> Hi.
[client] plaintext      : "Hi."
[client] ciphertext(hex): 4ca812
[client] nonce         : 0000100300000000
[client] hmac tag      : 3a09ae929ad8a8476e61e5019dd2be39b3f6c1dd4e285210c778f163db53a766
[client] decrypted      : "Hi."
[client] job 1049345: PASS  65536 bytes, 16 segments, round-trip 344.8 ms, tag verified
```

Why the client echoes your keystrokes itself: on this image stdin is the raw serial
port with no tty line discipline, so nothing would echo otherwise and the console
would look frozen while the client waits.

Two things to understand about that output:

* Your 3 bytes are **padded to 65,536** because the server's contract (and the
  brief) requires a payload of at least 64 KB. The padding is encrypted too; only
  the first `text_len` bytes are shown.
* The ciphertext is **not** self-referential. Copy the key, nonce and plaintext
  into OpenSSL and it produces the same bytes:

```sh
printf 'Hi.' | openssl enc -aes-256-ctr \
    -K 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
    -iv 00001003000000000000000000000000 | xxd -p
# 4ca812   (identical)
```

The nonce is `pid || iteration`, so the same text on a later line gets a
different ciphertext (`Swaroop` on line 2 used nonce `...0001` and produced
`34161e2ddd6b46`, also matched by OpenSSL).

## 6. Pass/fail checklist

| Check | Pass looks like | Fail means |
|---|---|---|
| every job | `PASS ... tag verified` | `FAIL`, or `HMAC TAG MISMATCH`, or `PLAINTEXT MISMATCH at byte N` |
| event path | **no** line containing `falling back to a direct pulse` | the fallback ran: `MsgDeliverEvent` was refused (still works, but report it) |
| concurrency | three `PASS` lines interleaved from pids 8195/8196/8197 | only one client ever passes |
| early reply | `accepted` line appears **before** that job's `PASS` | you are looking at a synchronous server |
| shutdown | `[ace-server] shutting down` after each phase | hung process |
| benchmark | `mib_s` grows 1 -> 2 -> 4 threads | flat: the serial tail dominates (expected, see GUIDE.md §6) |

Exit QEMU with `Ctrl-A` then `X`.

---

## 7. Stop stray emulators

`process_manage kill` on the PTY session does **not** always take the QEMU child
with it. Always verify:

```
powershell -NoProfile -Command "(Get-Process qemu-system-x86_64 -ErrorAction SilentlyContinue | Measure-Object).Count"
```

`0` means clean. If it prints 2, one of the test phases is still alive; kill with
`Get-Process qemu-system-x86_64 | Stop-Process -Force`.

---

## 8. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `qcc: You don't have a valid license` from bash | `QNX_CONFIGURATION` is a POSIX path | step 2, or use `build.bat` |
| `Host file 'ace_server' not available` | relative source path in `ace.build` | absolute `C:/...` paths |
| `Cannot load x86-64 image, give a 32bit one` | `[virtual=x86_64,elf]` | use `multiboot` |
| `Unable to start "ace_server" (83)` | loader missing at `/usr/lib/ldqnx-64.so.2` | add it at that exact path |
| `Unable to start "echo" (2)` | `echo`/`sleep` are not binaries in a minimal image | don't use them; the client retries `name_open` instead |
| `ldd:FATAL: Could not load library libsecpol.so.1` | cosmetic: startup security policy not in the image | ignore, harmless |
| blank serial console | `devc-ser8250` missing from the image | include it and keep `-D8250..115200` |
| typed text appears but Enter does nothing | the console sends CR only; a CR-rejecting reader never ends the line | client accepts CR or LF (fixed); if you fork the client, accept both |
| QSTI image hangs at `QNX v1.2d Boot Loader: ....` | disk attached as virtio | boot it with `if=ide` |
| QSTI `login:` rejects everything | its PAM setup is broken (`ca-trust-init` timeout) | do not use QSTI; use `ace.ifs` |
