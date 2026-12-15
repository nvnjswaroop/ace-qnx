# Running ACE on QNX (Windows host, QEMU, no login)

This is the recipe that actually worked on 2026-11-27, QNX SDP 8.0.6 + QEMU 11.1.0
on Windows 11. It bypasses the QSTI image's login entirely: we build our own IFS
that runs `ace_server` and `ace_client` from the startup script and prints to the
serial console.

## 1. Build the binaries

```sh
# from C:\Users\JYOTHI\ace, in a shell where QNX env is set
build.bat
```

`build.bat` calls `qnxsdp-env.bat`, so it works from cmd.exe. From Git-Bash the
env script sets POSIX paths that the native `qcc.exe` cannot open — if you must
use bash, override them first:

```sh
source /c/Users/JYOTHI/qnx800/qnxsdp-env.sh
export QNX_HOST='C:/Users/JYOTHI/qnx800/host/win64/x86_64'
export QNX_TARGET='C:/Users/JYOTHI/qnx800/target/qnx'
export QNX_CONFIGURATION='C:/Users/JYOTHI/.qnx'
export QNX_CONFIGURATION_EXCLUSIVE='C:/Users/JYOTHI/.qnx'
export PATH="/c/Users/JYOTHI/qnx800/host/win64/x86_64/usr/bin:$PATH"
```

Without those four overrides `qcc` reports **"You don't have a valid license"** —
the licence is fine, it just cannot read `$HOME/.qnx` because `$HOME` is a POSIX path.

## 2. Stage the image contents

Copy into `img/`: `ace_server`, `ace_client`, and from
`<sdp>/target/qnx/x86_64/`:

```
boot/sys/procnto-smp-instr   boot/sys/startup-x86
sbin/devc-ser8250            bin/slay
lib/libc.so.6                lib/libgcc_s.so.1
usr/lib/ldqnx-64.so.2
```

The loader **must** land at `/usr/lib/ldqnx-64.so.2` (that is the PT_INTERP baked
into the binaries); putting it in `/proc/boot` makes every program fail with
error 83.

## 3. Build the IFS

```sh
mkifs -r /c/Users/JYOTHI/ace/img ace.build ace.ifs
```

Two Windows-specific traps:

* `[virtual=x86_64,multiboot]`, not `elf` — QEMU's `-kernel` only loads 32-bit
  images ("Cannot load x86-64 image, give a 32bit one").
* Image sources must be **absolute** Windows paths inside `ace.build`
  (`= C:/Users/.../ace_server`). The `-r` search path is effectively ignored on
  the Windows host, which shows up as "Host file 'ace_server' not available".
* `echo`, `sleep`, `printf` do not exist as binaries in a minimal image. The
  startup script therefore prints nothing of its own, and does not need `sleep`:
  `ace_client` retries `name_open()` for 10 s.

## 4. Boot

```sh
"/c/Program Files/qemu/qemu-system-x86_64.exe" \
    -cpu max -m 2G -smp 4 -kernel ace.ifs -nographic -no-reboot
```

`-smp 4` matters: with one vCPU the 2- and 4-thread rows are meaningless.
WHPX acceleration (`-accel whpx`) hangs this image at "Booting from ROM..", so it
runs under TCG (pure emulation) — which is why the absolute throughput numbers are
low. See DETAILS.md §11.

## 5. What a good run looks like

```
[ace-server] 4 worker threads, up to 8 jobs, 16 segments/job
[client] job 1049345: PASS  65536 bytes, 16 segments, round-trip 103.2 ms, tag verified
[client] job 2097921: PASS  262144 bytes, 16 segments, round-trip 391.0 ms, tag verified
...
[ace-server] connection 0 disconnected
[ace-server] shutting down
```

No `falling back to a direct pulse` line anywhere: that means the primary
`MsgDeliverEvent()` path worked, which is the one requirement that depended on
QNX version behaviour.

## 6. The QSTI image (alternative, blocked)

The QSC package `QNX SDP 8.0 Quick Start Target Image for QEMU` installs to
`<sdp>/images/qemu`; unpack with its own `unpack_qemu_image.sh`, boot with

```sh
qemu-system-x86_64 -m 2G -smp 4 -cpu max -drive file=disk-qemu,format=raw,if=ide -nographic
```

`if=ide` is required — the QNX boot loader cannot read a virtio disk (it hangs at
"QNX v1.2d Boot Loader: ...."). It boots to a `login:` prompt, but every
credential is rejected (`root`/`root`, `qnxuser`/`qnxuser`, empty) because the
image's PAM setup fails at boot (`---> Configuring PAM`, then `ca-trust-init`
timeout). SSH fails the same way. That is why this project builds its own IFS.
