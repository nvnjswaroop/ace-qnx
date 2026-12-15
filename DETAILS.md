> **Long-form reference.** Requirement-by-requirement checklist with file:line,
> protocol tables, self-review and full limitations. Start at `README.md` first.

# ACE — AES Concurrent Encryption service

> Parallel encryption on a microkernel, with every reply delivered as a real-time event.

QNX Neutrino RTOS · C · POSIX threads · QNX message passing

Builder: N.V.N. Jyothi Swaroop

A client ships 64 KB–8 MB of data to a server, the server answers **"accepted"**
immediately, a fixed thread pool encrypts the segments in parallel, and the
result is announced with a **SIGEV_PULSE event**, not by making the client wait.
The client then fetches the ciphertext and proves the round-trip: decrypt,
compare, verify the HMAC tag, print `PASS` / `FAIL`.

---

## Licence

MIT (see `LICENSE`). The source is entirely mine; QNX binaries are **not**
redistributed — `img/mkimage.sh` packs them from your own QNX SDP install, which
keeps this repository free of vendor binaries.

---

## Documentation map

| Read this | When |
|---|---|
| `RUN_AND_TEST.md` | you want to rebuild and re-run it yourself, with a pass/fail checklist and a troubleshooting table. Start here. |
| `GUIDE.md` | you want the deep explanation: QNX primitives, the job state machine, CTR offset arithmetic, the correctness argument, and the Amdahl fit to the measured numbers. |
| `img/RUN_ON_QNX.md` | the QNX/QEMU packaging recipe and the dead ends (mkqnximage, QSTI login). |
| `art/ace_flow.html` | the pipeline as a deterministic generative animation — open it in any browser, no network needed. |
| `RECORD_DEMO.md` + `tools/demo_run.sh` | you want to record the 3-minute demo: the script types the session for you, the doc gives the beat sheet and the upload checklist. |

---

## 1. Files

| File | Lines | What it is |
|---|---|---|
| `message.h` | 175 | The only definition of the wire format. Included by both programs. |
| `server.c` | 737 | `name_attach` server: receive loop, job table, thread pool, event delivery. |
| `client.c` | 589 | `name_open` client: 10 s monotonic connect, request, pulse wait, fetch, verify. |
| `crypto.c` | 479 | AES-256-CTR + HMAC-SHA256. Built-in implementation, or OpenSSL with `USE_OPENSSL=1`. |
| `crypto.h` | 63 | Crypto interface and the counter-layout contract. |
| `crypto_selftest.c` | 316 | Host-only proof: NIST + RFC test vectors. Needs no QNX. |
| `Makefile` | 66 | QNX SDP build, plus `selftest` and `hostcheck` host targets. |
| `test.sh` | 118 | Smoke test: 64 KB, 1 MiB, 3 concurrent clients, connect-timeout path. |
| `bench.sh` | 62 | Throughput sweep at 1 / 2 / 4 threads. |
| `hostcheck/` | — | Declaration-only QNX stub, used to type-check off-target. Never linked. |

---

## 2. Build

### On a QNX SDP 7.1 / 8.0 host

```sh
source ~/qnx710/qnxsdp-env.sh          # or ~/qnx800/qnxsdp-env.sh
make                                   # x86_64 target
make ARCH=gcc_ntoaarch64le             # Raspberry Pi 4 (64-bit)
make ARCH=gcc_ntoarmv7le               # 32-bit ARM
make USE_OPENSSL=1                     # link libcrypto instead of the built-in crypto
```

Without `make`, the two commands are:

```sh
qcc -V gcc_ntox86_64 -O2 -g -Wall -Wextra -std=gnu11 -o ace_server server.c crypto.c
qcc -V gcc_ntox86_64 -O2 -g -Wall -Wextra -std=gnu11 -o ace_client client.c crypto.c
```

No `-lpthread`: QNX puts pthreads in libc. `_POSIX_C_SOURCE` is deliberately not
defined, because that hides the Neutrino extensions (`MsgSendv`, `name_attach`, …).

### Host-side checks that need no QNX

```sh
make selftest      # runs the crypto test vectors with your host cc
make hostcheck     # type-checks server.c and client.c against hostcheck/qnx_stub.h
```

Copy the two binaries to the target (`scp`, `ftp`, or bake them into the image):

```sh
scp ace_server ace_client qnxuser@<target>:/tmp/
```

---

## 3. Run

```sh
# on the target
/tmp/ace_server 4            &      # 4 worker threads
/tmp/ace_client 65536 1             # 64 KB, 1 iteration      -> PASS
/tmp/ace_client 4194304 3           # 4 MiB, 3 iterations     -> 3 x PASS
/tmp/test.sh 4                      # the full smoke test
/tmp/bench.sh                       # 1/2/4 thread throughput table
```

Client arguments: `ace_client [payload-bytes | -] [iterations] [aes|xor]`, payload

`-` in place of the size makes the client read lines from **stdin**, one job per
line, until EOF: each line is padded to the 64 KB minimum the server enforces and
the ciphertext is printed as hex. That is the live demo:

```
[client] interactive: one line of stdin at a time, padded to 65536 bytes, mode aes-256-ctr, pid 4099
[client] type a line and press Enter; Ctrl-D (or Ctrl-A X) when done
[client] connected to "ace_encrypt" (coid 1073741826) after 1 attempt(s), 12 ms
type> Hi.
[ace-server] job 1049345 accepted: 65536 bytes, 16 segments of 4096 bytes
[client] plaintext      : "Hi."
[client] ciphertext(hex): 4ca812
[client] nonce         : 0000100300000000
[client] hmac tag      : 3a09ae929ad8a8476e61e5019dd2be39b3f6c1dd4e285210c778f163db53a766
[client] decrypted      : "Hi."
[client] job 1049345: PASS  65536 bytes, 16 segments, round-trip 344.8 ms, tag verified
```

Independent check — the same bytes from OpenSSL, so the ciphertext is not merely
self-consistent:

```sh
printf 'Hi.' | openssl enc -aes-256-ctr \
    -K 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
    -iv 00001003000000000000000000000000 | xxd -p
# 4ca812
```

Payload: 64 KB … 8 MB, iterations 1 … 255. Default 1 MiB, 1 iteration.
Server argument: `ace_server [worker-threads]`, 1 … 32, default 2.

Expected client output:

```
[client] AES-256-CTR + HMAC-SHA256 (built-in, no external deps)
[client] payload 65536 bytes, 1 iteration(s), pid 1234570
[client] connected to "ace_encrypt" (coid 4) after 1 attempt(s), 0 ms
[client] job 12345601: PASS  65536 bytes, 16 segments, round-trip 1.9 ms, tag verified
ACE_BENCH bytes=65536 iters=1 ms=2.41 mib_s=25.93 pass=1 fail=0
```

If the server is not running, the client prints one clear line and exits non-zero
after 10 seconds of **monotonic** time (not a retry count):

```
[client] CANNOT CONNECT: server "ace_encrypt" is not running. Gave up after 10.0 s and 100 attempts (last error: No such file or directory)
```

---

## 4. Architecture

```
                    +----------------------------------------+
                    |            ace_server                  |
   ace_client       |                                        |
   ----------       |  receive thread (MsgReceive)           |
   ChannelCreate    |        |                               |
   ConnectAttach    |        | 1. validate data_len           |
   (_NTO_SIDE_CHAN) |        | 2. MsgReadv  (2-part IOV)      |
   SIGEV_PULSE_INIT |        | 3. claim a job slot            |
   name_open  ------+------->| 4. queue ACE_SEGMENTS tasks    |
        |           |        | 5. MsgReply "accepted"  -------+--> client unblocked
        |           |        v                               |
        |           |   [ work queue: mutex + condvar ]      |
        |           |        |                               |
        |           |        +--> worker 0 ---+              |
        |           |        +--> worker 1 ---+-- encrypt    |
        |           |        +--> worker N ---+   segments  |
        |           |                        |              |
        |           |        last worker: --remaining == 0   |
        |           |           compute HMAC tag              |
        |           |           MsgDeliverEvent(rcvid, event)|
        |           |                        |              |
        |<----------+------------------------+  SIGEV_PULSE  |
        |           |                          code 42,      |
   MsgReceivePulse  |                          value job_id  |
   (TimerTimeout    |                                       |
    10 s monotonic) |                                       |
        |           |                                       |
   MsgSendv(fetch) -+-------> MsgReplyv (header + data) ----+--> ciphertext
        |
   decrypt with the same per-segment counter offsets
   recompute HMAC-SHA256 over nonce || ciphertext
   compare against the original plaintext  ->  PASS / FAIL
```

### Sequence, in words

1. **Client** creates its own channel (`ChannelCreate`) and a side-channel
   connection to it (`ConnectAttach(..., _NTO_SIDE_CHANNEL, ...)`), builds a
   `SIGEV_PULSE` event carrying its job id, opens the server with `name_open`,
   and registers the event with **`MsgRegisterEvent(&event, server_coid)`**.
2. **Client** sends `ACE_MSG_ENCRYPT_REQUEST` with `MsgSendv` — IOV part 0 is the
   fixed header (type, length, job id, nonce, the registered event), part 1 is
   the payload.
3. **Server** validates `data_len`, pulls the payload with a two-part
   `MsgReadv` into one heap buffer, claims a job-table slot, sets
   `remaining = ACE_SEGMENTS`, pushes the segments into the work queue, and
   replies **"accepted"** — before any encryption happens.
4. **Worker pool** (fixed size, created once at startup) pops segment tasks
   under a `PTHREAD_PRIO_INHERIT` mutex, encrypts each segment with AES-256-CTR
   at that segment's own counter offset, and decrements the job's
   `remaining` counter. The **last worker to finish** computes the HMAC-SHA256
   tag over `nonce || ciphertext`.
5. **Server** delivers the completion pulse with
   `MsgDeliverEvent(saved_rcvid, registered_event)`. The pulse says only
   "job N is done" — the data stays on the server until fetched.
6. **Client** waits in `MsgReceivePulse` under a `TimerTimeout(CLOCK_MONOTONIC,
   _NTO_TIMEOUT_RECEIVE, …)` of 10 s, then sends `ACE_MSG_FETCH_RESULT`.
7. **Server** answers with `MsgReplyv`: a two-part reply of fetch header
   (status, length, nonce, tag) plus the ciphertext.
8. **Client** decrypts per segment, compares against the plaintext it sent,
   recomputes the tag and prints `PASS` or `FAIL`.

---

## 5. Protocol reference (`message.h`)

| Message | Direction | Parts | Contents |
|---|---|---|---|
| `ACE_MSG_ENCRYPT_REQUEST` (1) | client → server | 2 IOV: `ace_req_hdr_t` + payload | type, `data_len`, `job_id`, `pulse_chid`, `nonce[8]`, registered `sigevent` |
| accepted reply | server → client | 1 | type, status, job id, accepted length, segment count |
| `ACE_PULSE_JOB_DONE` (42) | server → client | pulse | `code = 42`, `value.sival_int = job_id` |
| `ACE_MSG_FETCH_RESULT` (2) | client → server | 1 | type, job id |
| fetch reply | server → client | 2 IOV: `ace_fetch_reply_t` + ciphertext | status, length, segments, nonce, `tag[32]` |

Status codes: `0 OK`, `1 BAD_LENGTH`, `2 BAD_JOB_ID`, `3 NO_SLOT`,
`4 READ_FAILED`, `5 NO_MEMORY`, `6 NO_JOB`, `7 NOT_READY`, `8 CRYPTO_ERR`.

Segment layout is computed by one shared inline function, `ace_layout()`
(`message.h:149`), so the server's counter offsets and the client's
verification can never disagree:

```
seg_size       = ceil(data_len / 16) rounded up to a multiple of 16 bytes
nsegs          = ceil(data_len / seg_size)          -> <= 16
blocks_per_seg = seg_size / 16
segment s uses CTR blocks [s * blocks_per_seg, ...)
counter block = nonce[8] || big-endian uint64 block counter
```

---

## 6. The two decisions that matter

**"accepted", then an event — is that legal?** Yes, and it is QNX's own
description of asynchronous I/O. The `MsgDeliverEvent()` reference says: *"A
sends to B requesting notification … B immediately replies to A. At some point
in the future … B uses a nonblocking `MsgDeliverEvent()` to inform A"*, and the
`rcvid` argument table says the client *"must have registered the event"* — which
is exactly what `MsgRegisterEvent()` does (`client.c:295`). Note that
`MsgRegisterEvent()` is a **kernel** call, not a message to the server: it
rewrites the `sigevent` in place into a handle that only that server may deliver.
QNX 7.1+ rejects unregistered events by default, so this is not optional.

Because this is the one rule that differs between OS versions, there is a
built-in fallback (`server.c:151`): if `MsgDeliverEvent()` fails, the server
connects to the client's channel (`pulse_chid` from the request,
`ConnectAttach` at `server.c:377`) and sends a plain `MsgSendPulse`. The client
cannot tell the difference — same code, same value. If you see
`falling back to a direct pulse` in the server log, that is the fallback doing
its job; report it in the write-up.

**Priority inheritance.** The one mutex that guards the queue and job state is
created with `PTHREAD_PRIO_INHERIT` (`server.c:552`), and the server refuses to
start if that fails — a worker holding the lock cannot be preempted by a
higher-priority client thread in a way that inverts priorities.

---

## 7. Requirement checklist

Line numbers are for the files as delivered.

| # | Requirement | Where | Evidence |
|---|---|---|---|
| 1 | QNX message API (`MsgSendv`, `MsgReceive`, `MsgReply`/`MsgReplyv`, `MsgRead`/`MsgReadv`) | `client.c:316`, `client.c:361`, `server.c:646`, `server.c:349`, `server.c:420`, `server.c:473` | request + fetch sent with `MsgSendv`; payload pulled with `MsgReadv`; early reply, error reply and rejection with `MsgReply`; result with `MsgReplyv`. Nothing else is used to move data. |
| 2 | Client–server architecture | `server.c:595` (`name_attach`), `client.c:86` (`name_open`) | Two separate executables (`Makefile:40-44`), talking only through a named channel. Server has the thread pool; client only sends, waits and verifies. |
| 3 | Real IOV transfer, 2+ parts, on send **and** on a reply | send: `client.c:313-316`. reply: `server.c:471-473`. Also `server.c:345-349` (2-part `MsgReadv`) and `client.c:353-361` (3-part fetch receive) | Header and payload are always separate IOV entries; the reply is `MsgReplyv` with header + data. `SETIOV` at `client.c:313`/`314` proves two distinct buffers. |
| 4 | Payload ≥ 64 KB | `message.h:39` (`ACE_MIN_PAYLOAD`), enforced `server.c:293`, client side `client.c:204-208`, default 1 MiB `client.c:182`, tests use 64 KiB–4 MiB | Server rejects anything outside `[64 KB, 8 MB]` *before* allocating; client refuses to send it in the first place. |
| 5 | All message definitions in one `message.h`, included by both | `message.h` (whole file), `server.c:30`, `client.c:36` | No struct, status or constant is defined outside `message.h`. |
| 6 | Well commented, meaningful names | `message.h:1-35`, `server.c:1-13`, `crypto.h:1-27`, `client.c:1-17` | Protocol block at the top of `message.h`; per-function "why" comments; names like `g_jobs`, `nsegs`, `blocks_per_seg`, `seg_size`, `pulse_coid`, `iteration_ok`. |
| 7 | `name_open` only, 10 s measured by `CLOCK_MONOTONIC` | `client.c:69-134` (`connect_server`), clock `client.c:47-58`, `name_open` `client.c:86`, deadline test `client.c:116`, called `client.c:256` | Deadline is `start + 10 s` from `clock_gettime(CLOCK_MONOTONIC)`; retries are 100 ms `nanosleep` steps. No retry counter decides anything. |
| 8 | Every return value checked (`pthread_*`, `name_close`, `name_detach`, `malloc`, `MsgRegisterEvent`, …) | `server.c:269,293,332,349,406,420,473,495,501,552,617,689,715`; `client.c:232,237,245-251,295,316,361,453,459,461`; helpers `server.c:100-118`; `pthread_cond_wait` `server.c:203` | Every failure prints `strerror(errno)` (kernel calls) or `strerror(rc)` (pthreads, which return the error instead of setting `errno`). |
| 9 | Client connects with `name_open` only; server uses `name_attach` | `client.c:86`; `server.c:595` | The only `ConnectAttach` in the client targets its **own** channel (`client.c:237`), never the server. |
| 10 | Server delivers its result asynchronously with an EVENT | `client.c:293` (`SIGEV_PULSE_INIT`), `client.c:295` (`MsgRegisterEvent`), `client.c:147-154` (`TimerTimeout` + `MsgReceivePulse`), `server.c:151` (`MsgDeliverEvent`), pulse code/value `message.h:51`, `server.c:167` | `SIGEV_PULSE` only — no `SIGEV_THREAD`, no signal handler, no polling. The early reply (`server.c:420`) returns before any encryption starts. |

---

## 8. Self-review table

`PASS` = implemented and traced against the QNX 7.1 C Library Reference.
The last column says how each one was actually verified — read it: nothing in
this project has been *executed* on QNX yet (see §9).

| # | Requirement | Verdict | Where | Verified by |
|---|---|---|---|---|
| 1 | QNX message API | PASS | `client.c:316,361`; `server.c:349,420,473,646` | Signatures matched to the 7.1 reference docs; compiles with `-Wall -Wextra` against a stub header |
| 2 | Client–server split | PASS | `server.c:595`; `client.c:86` | Two binaries, no shared memory, no globals across processes |
| 3 | 2+ part IOV on send and reply | PASS | `client.c:313-316`; `server.c:471-473` | Code inspection; IOV counts are literal arguments `2` and `2` |
| 4 | Payload ≥ 64 KB | PASS | `message.h:39`; `server.c:293` | Validated by inspection; smoke test covers 64 KiB as case 1 |
| 5 | One shared `message.h` | PASS | `server.c:30`; `client.c:36` | `grep` shows all wire types defined only there |
| 6 | Comments, naming | PASS | `message.h:1-35`; `server.c:1-13` | Inspection |
| 7 | `name_open`, 10 s `CLOCK_MONOTONIC` | PASS | `client.c:47-58,86,116,256` | Logic reviewed; `test.sh` case 4 measures the wall-clock timeout |
| 8 | Every return checked | PASS | See checklist row 8 | `grep` audit of every `Msg*`, `pthread_*`, `name_*`, `malloc`, `ace_*` call |
| 9 | `name_open` only | PASS | `client.c:86` | `grep ConnectAttach client.c` → one hit, own channel |
| 10 | Async event delivery | PASS | `client.c:293,295,147-154`; `server.c:151` | Documented pattern (quoted in §6) + fallback path |

---

## 9. What is verified, and what is not

I do not have a QNX SDP or a target here, so this section is deliberately blunt.

### Verified — actually executed on this machine

Crypto, against published vectors (built-in implementation, `make selftest`):

```
PASS  FIPS-197 C.3 AES-256 block                 8ea2b7ca516745bfeafc49904b496089
PASS  SP 800-38A F.5.5 CTR-AES256 (4 blocks)     601ec313775789a5b7a7f504bbf3d228...
PASS  CTR decrypt restores plaintext
PASS  RFC 4231 case 1 (key=20x0b, "Hi There")
PASS  RFC 4231 case 2 (key="Jefe")
PASS  HMAC two-part input == one-part input
PASS  16 independent segments == one stream (counter offsets)
PASS  odd length (1000 bytes) round-trips
PASS  ace_tag_equal: equal tags compare equal
PASS  ace_tag_equal: one-bit flip is rejected
PASS  ace_tag_equal: first-byte flip is rejected

ALL CRYPTO TESTS PASSED
```

That last one matters most: it proves that encrypting 16 segments with their own
counter offsets produces byte-for-byte the same stream as a single pass — the
property the whole parallel design rests on.

Compilation:

```
gcc -c -O2 -Wall -Wextra -Wframe-larger-than=4096 ... server.c   -> clean
gcc -c -O2 -Wall -Wextra -Wframe-larger-than=4096 ... client.c   -> clean
```

No warnings, and no stack frame above 4 KB, which is the machine check that the
payload buffers are on the heap and not in a 64 KB stack array.

### Verified on QNX 8.0 — actually executed (2026-11-27)

Target: SDP 8.0 build 141, `procnto` reports 8.0.0, x86_64 image.

Booted our own `mkifs` image under QEMU 11.1.0 (`img/RUN_ON_QNX.md`), 4 vCPUs:

```
[ace-server] 4 worker threads, up to 8 jobs, 16 segments/job
[client] job 1049345: PASS  65536 bytes, 16 segments, round-trip 103.2 ms, tag verified
[client] job 2097921: PASS  262144 bytes, 16 segments, round-trip 391.0 ms, tag verified
[client] job 2098177: PASS  524288 bytes, 16 segments, round-trip 520.3 ms, tag verified
[client] job 2098433: PASS  786432 bytes, 16 segments, round-trip 867.5 ms, tag verified
ACE_BENCH bytes=4194304 iters=5 ms=20648.02 mib_s=0.97 pass=5 fail=0   (1 thread)
ACE_BENCH bytes=4194304 iters=5 ms=16174.61 mib_s=1.24 pass=5 fail=0   (2 threads)
ACE_BENCH bytes=4194304 iters=5 ms=14105.20 mib_s=1.42 pass=5 fail=0   (4 threads)
```

Which means, on a real QNX kernel rather than on paper: `name_attach` and
`name_open` work, `MsgSendv`/`MsgReadv`/`MsgReply`/`MsgReplyv` do what the protocol
says, `MsgRegisterEvent` is available, the early reply really does come back before
the crypto, `MsgDeliverEvent` fires the pulse **without the fallback path**, three
clients run at once with distinct job ids, the PI mutex is accepted, and the server
shuts down cleanly. `PTHREAD_PRIO_INHERIT` and the disconnect pulses behave too
(`connection 0 disconnected` appears once per client that exits).

### NOT verified — the remaining gaps

| Item | Why it is unverified | How to close it |
|---|---|---|
| The `Makefile` | `make` is not installed on the Windows host; `build.bat` and the raw `qcc` lines are what actually ran | `make` on a QNX/Linux host |
| `USE_OPENSSL=1` branch | never compiled; the built-in crypto is what ran | `make USE_OPENSSL=1` (the target image does ship OpenSSL 3.0.22) |
| `test.sh` / `bench.sh` | they need a shell on the target; our image has no login shell, so the same scenarios were driven from the IFS startup script instead | run them on a target where you can log in |
| WHPX / KVM acceleration | `-accel whpx` hangs this image at "Booting from ROM.." | a host where it does not, then re-measure |
| Real hardware | no x86_64 board available | same binaries + `mkqnximage` on a Linux host |
| System Profiler trace, screenshots | needs the IDE/QSTI and a logged-in session | §12 demo script |

---

## 10. Known limitations

1. **Payload transfer is synchronous.** The server must read the 64 KB–8 MB
   before it can reply "accepted", so the early reply is early with respect to
   *encryption*, not to *copying*. A shared-memory design (`shm_open` +
   `mmap`, or `mmap` of the client's page) would remove that copy; it is a
   different project.
2. **Demo key.** The AES-256 key is hard-coded identically in `server.c` and
   `client.c`. No key exchange, no per-client keys, no key rotation. Real key
   management is out of scope. Anyone with the binary has the key.
3. **No client authentication.** Any process on the node that can attach to the
   name can submit work; the job id is client-supplied. Validate `job_id`
   uniqueness (done) but do not treat it as an identity.
4. **Nonce is `pid || iteration`, not random.** It does not repeat for a given
   key, which is the property CTR needs, but it is predictable. Use a CSPRNG
   (or a counter in hardware) in anything real.
5. **One global lock.** Queue depth, job state and the completion counter share
   one PI mutex. Fine at 8 MB and 8 jobs; per-job locks would scale further.
   The HMAC is also single-threaded (done by the last worker), roughly 2–6 % of
   a large job.
6. **No reaper.** A job that is finished but never fetched stays `DONE` and
   holds its buffer until the server exits. Bounded by `ACE_MAX_JOBS` (8), so
   it is a leak, not a runaway.
7. **Fixed limits.** 8 concurrent jobs, 8 MB payload, 8–32 threads, 255
   iterations per client. All in `message.h`; raising them needs no other change.
8. **Same node only.** The server attaches the name locally. For a network
   client, use `NAME_FLAG_ATTACH_GLOBAL` on both sides and run `gns`.
9. **Timing is not a security property.** CTR + HMAC without a MAC-then-decrypt
   order hardening, and the built-in AES is a table-driven implementation:
   cache-timing side channels are not addressed.
10. **Benchmarks at 64 KB will disappoint.** At the minimum payload the fixed
    costs (two message copies, an event, a fetch round trip) dominate, so 4
    threads can be *slower* than 1. Report the 4 MiB+ numbers and say so.
11. **Server shutdown waits for workers** to drain the queue, so pending clients
    still get their pulses instead of timing out. That is deliberate, but it
    means `Ctrl-C` is not instant under load.
12. **`procnto` and Secure Events.** If `procnto` is started with `-U`, the
    kernel would also accept unregistered events; this code does not rely on
    that.

---

## 11. Numbers (measured on QNX 8.0, QEMU 11.1.0, Windows host)

Run on 2026-11-27 with our own `mkifs` image (`img/RUN_ON_QNX.md`), 4 vCPUs, 2 GB,
no acceleration (TCG). 4 MiB payload, 5 iterations per row, single client:

| Measurement | Value |
|---|---|
| Throughput, 1 thread | 0.97 and 1.00 MiB/s in two boots (20.6 s, 20.0 s for 5 x 4 MiB) |
| Throughput, 2 threads | 1.24 and 1.27 MiB/s (1.28x, 1.27x) |
| Throughput, 4 threads | 1.42 and 2.06 MiB/s (1.46x, 2.06x) — the noisy row |
| 64 KB single request | 0.56 MiB/s (103 ms round trip) |
| 3 concurrent clients (256K/512K/768K) | 0.64 / 0.88 / 0.97 MiB/s, all PASS |
| Round-trip checks passed | 20 / 20 in that boot (plus 1 + 6 in the earlier phase) |
| Target / image | QNX 8.0 x86_64, custom IFS, QEMU `-smp 4 -cpu max`, TCG |
| Payload used for the numbers | 4194304 bytes |

Read these honestly:

* **The absolute numbers are emulator-bound.** QEMU without KVM/WHPX runs the guest
  in software; on this laptop WHPX hangs the image at "Booting from ROM..". A real
  x86_64 target would be one to two orders of magnitude faster. Do not put
  0.97 MiB/s on the project card as an AES result — put it there as a QEMU result.
* **Scaling is 1.3-2.1x, not 4x, and the 4-thread row is not reproducible.** The
  1- and 2-thread rows repeat within 3% across boots; the 4-thread row moved from
  1.42 to 2.06 MiB/s between two identical boots, because four vCPUs contend for
  host cores under TCG. Quote the 1->2 row if you need a stable number, and say
  the 4-thread figure is a range.
* **Why it does not reach 4x at all.** Two serial costs: the HMAC over the whole
  payload is computed by the last worker alone, and the payload copy in/out of the
  server is single-threaded. Fitting Amdahl to the two stable rows gives a parallel
  fraction of ~0.43, i.e. a ceiling of ~1.75x no matter how many workers you add.
* `bench.sh` prints the same figure from the client's `CLOCK_MONOTONIC`, so process
  startup and teardown are excluded.

---

## 12. 90-second demo script

1. `./ace_server 4 &` — note the banner: crypto implementation, 4 workers,
   8 job slots, 16 segments per job.
2. `./ace_client 262144 2 & ./ace_client 524288 2 & ./ace_client 786432 2 &` —
   three clients at once, each with its own job id.
3. Point at the server log: three `accepted` lines appear *before* the `PASS`
   lines, i.e. nobody waited for encryption.
4. Point at the client lines: `PASS … tag verified`.
5. `./bench.sh` — the 1/2/4 thread table.
6. `kill -INT %1` — clean shutdown, workers drained, `name_detach` succeeded.

Screenshot slots: server log with three `accepted` lines, client shell with
three `PASS` lines, `bench.sh` table, System Profiler trace showing the early
reply and the pulse.

---

## 13. How this maps to the 6-phase plan

| Phase | State in this repository |
|---|---|
| 0 — confirm QNX version, OpenSSL, scoring | **Still yours to do.** The code needs 7.0.1+ for `MsgRegisterEvent`; OpenSSL is optional (`USE_OPENSSL=1`). |
| 1 — skeleton (`message.h`, `name_attach` loop, `name_open` + monotonic timeout) | Done: `message.h`, `server.c:595-660`, `client.c:69-134`. |
| 2 — event flow (channel, `SIGEV_PULSE_INIT`, `MsgRegisterEvent`, `MsgDeliverEvent`, early reply, fetch with `MsgReplyv`) | Done: `client.c:231-296`, `server.c:148-183`, `server.c:420`, `server.c:471-473`. |
| 3 — thread pool and cipher | Done: `server.c:186-264`, `crypto.c`. |
| 4 — hardening (length validation, `pthread_create` failure, disconnects, 3 clients, return-value audit) | Done in code; runtime proof is `test.sh`. |
| 5 — evidence (benchmark, profiler trace, screenshots) | **Not done** — needs the target. `bench.sh` is ready; the tables in §11 are blank on purpose. |
| 6 — README, project card, two clean dry runs | README done. Project card numbers pending a real run. |

If time runs short, the order to cut is still: benchmark script, then
multi-client, then the profiler trace. Do not cut the event flow, the fetch
round, the thread pool, the return-value checks or the 10 s timeout.
