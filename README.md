# ACE — asynchronous AES-256-CTR encryption on QNX Neutrino

A QNX service that **never makes its client wait**. The client gets an instant
`accepted`, a thread pool encrypts 16 segments in parallel, and completion arrives
as a `SIGEV_PULSE` kernel event instead of a blocking reply.

**Status:** runs on QNX 8.0.6 under QEMU — 20/20 round trips pass, three concurrent
clients, ciphertext reproduced byte-for-byte by OpenSSL.

---

## Try it

Needs: QNX SDP 8.0 (free for non-commercial use) and QEMU.

```sh
git clone https://github.com/nvnjswaroop/ace-qnx && cd ace-qnx
cd img && sh mkimage.sh          # stages the QNX runtime out of your SDP, builds, packs
"C:\Program Files\qemu\qemu-system-x86_64.exe" -cpu max -m 2G -smp 4 \
    -kernel ace_tty.ifs -nographic -no-reboot
```

Wait for `type>`, then type `Hi.` and press Enter:

```
type> Hi.
[client] ciphertext(hex): 4ca812
[client] hmac tag      : 3a09ae929ad8a8476e61e5019dd2be39b3f6c1dd4e285210c778f163db53a766
[client] job 1049345: PASS  65536 bytes, 16 segments, round-trip 84.3 ms, tag verified
```

`Ctrl-A` then `X` quits. That ciphertext is not self-referential — OpenSSL with the
same key and IV gives the same three bytes:

```sh
printf 'Hi.' | openssl enc -aes-256-ctr \
  -K 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  -iv 00001003000000000000000000000000 | xxd -p      # 4ca812
```

---

## What happens

```
  client                          server (4 workers)
  ------                          ------------------
  name_open  -------------------> name_attach
  MsgSendv(hdr + payload)  -----> MsgReadv (2-part IOV)
                                   claim slot, queue 16 segments
       <-------------------------  reply "accepted"     (before any crypto)
                                   [ pool encrypts segment i at counter i ]
                                   last worker: HMAC-SHA256, MsgDeliverEvent
  MsgReceivePulse <-------------  SIGEV_PULSE  (bounded by a 10 s deadline)
  MsgSendv(fetch)  ------------->  MsgReplyv(header + ciphertext)
  decrypt, compare, verify tag -> PASS / FAIL
```

Why parallel is safe: AES-256-CTR numbers its counter blocks, so segment *s* starts
at block `s × blocks_per_seg`. The ranges are disjoint, which makes the parallel
ciphertext byte-identical to a single-pass encryption. That identity is what the
client's verification proves.

---

## Measured (4 MiB × 5, QNX 8.0.6 under QEMU)

| workers | throughput | note |
|---|---|---|
| 1 | 0.97 – 1.00 MiB/s | stable across boots |
| 2 | 1.24 – 1.27 MiB/s | stable, this is the number to quote |
| 4 | 1.42 – 2.06 MiB/s | **noisy** — 4 emulated vCPUs contend for host cores |

Read these as **QEMU results, not AES results**. Fitting Amdahl's law to the two
stable rows gives a parallel fraction of ≈ 0.43, so the ceiling is ≈ 1.76× however
many workers are added: the HMAC tail and the payload copy are serial. Removing them
is the next project, and it is written down rather than hidden.

---

## Documentation

| File | Read it when |
|---|---|
| `RUN_AND_TEST.md` | you want to rebuild, re-run, and troubleshoot (pass/fail checklist + every error I hit) |
| `GUIDE.md` | you want the design argument: QNX primitives, CTR offset arithmetic, correctness, the Amdahl fit |
| `DETAILS.md` | you want the requirement-by-requirement checklist with file:line, the protocol tables, and the full self-review |
| `RECORD_DEMO.md` + `tools/demo_run.sh` | you want to record the demo — the script types the session for you |
| `img/RUN_ON_QNX.md` | the QNX/QEMU packaging recipe, including the dead ends |
| `art/ace_flow.html` | the pipeline as a generative animation — open it in a browser, no network needed |

## Requirements met

Ciphertext payloads of 64 KB–8 MB travel as multi-part IOVs; the client connects with
`name_open` only and its 10 s deadline is `CLOCK_MONOTONIC`; every return value is
checked; the pool runs behind a `PTHREAD_PRIO_INHERIT` mutex; completion is a
`SIGEV_PULSE` delivered by `MsgDeliverEvent` after an early reply. The full mapping,
with line numbers, is in `DETAILS.md` §7.

## Licence

MIT — see `LICENSE`. QNX binaries are **not** redistributed: `img/mkimage.sh` packs
them from your own SDP install.
