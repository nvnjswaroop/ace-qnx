## Inspiration

In a real-time system, the expensive thing is rarely the computation. It is the
waiting. A client that hands 4 MB to an encryption server and blocks until the
answer returns has handed control of its own deadline to somebody else's queue,
and every client standing behind that job inherits the delay.

We wanted to know whether a QNX service could do better than that: acknowledge the
work immediately, encrypt it in parallel, and announce completion with a kernel
event instead of making the caller poll or wait. Not "faster encryption" — a
different *shape* of interaction.

## What it does

One client, one server, one honest round trip:

| Step | What happens |
|---|---|
| Client sends | header + payload in a **2-part `MsgSendv`** (64 KB to 8 MB) |
| Server replies | **"accepted" immediately**, before any crypto runs |
| Server works | **4 worker threads** encrypt **16 AES-256-CTR segments** in parallel |
| Server signals | the last worker fires a **`SIGEV_PULSE`** to the client's saved rcvid |
| Client fetches | ciphertext in a **multi-part `MsgReplyv`**, then decrypts, compares, verifies the HMAC tag |
| Result | `PASS ... tag verified` — or a specific, explainable failure |

The client's wait for the connection and for the completion pulse are both bounded
by `CLOCK_MONOTONIC` deadlines rather than retry counts, so a missing or slow server
produces a definite error instead of a hang.

### Why the shape matters

For a payload of \(n\) bytes, let \(t_{\text{copy}}\) be the cost of moving it into
the server and \(t_{\text{crypt}}(n)\) the cost of encrypting it. A conventional
blocking server makes the client wait

$$
T_{\text{blocking}}(n) = t_{\text{copy}}(n) + t_{\text{crypt}}(n),
$$

so the client's latency grows with the work it asked for. ACE splits that sum:

$$
T_{\text{ack}} = t_{\text{copy}}(n), \qquad
T_{\text{result}} = T_{\text{ack}} + t_{\text{crypt}}(n) + t_{\text{pulse}},
$$

which does not make the result arrive sooner, but does make **acknowledgement
independent of encryption time**, and lets the client decide what to do while the
work happens. The pulse term \(t_{\text{pulse}}\) is a kernel event delivery, not a
scheduling round trip.

## How we built it

**IPC.** The server publishes with `name_attach("ace_encrypt")`; the client finds it
with `name_open()` only, retrying against a 10-second monotonic deadline. The payload
arrives through `MsgReadv` into a heap buffer — never a 64 KB stack array, which is
enforced at compile time with `-Wframe-larger-than=4096`.

**The event path is the interesting part.** The client creates its own channel,
registers a pulse event with `MsgRegisterEvent()` — a kernel call that rewrites the
`sigevent` in place into a handle only that server may deliver — and ships the
registered handle inside the request header. The server replies *first*, then calls
`MsgDeliverEvent()` with the saved rcvid when the work finishes. This is QNX's
documented asynchronous-IO pattern, and it is legal precisely because secure events
are bound to the connection rather than to the message. The server keeps a
`ConnectAttach` + `MsgSendPulse` fallback in case a kernel build refuses unregistered
delivery.

**The pool.** A fixed thread count (a server argument) waits on a condition variable
behind a mutex created with `PTHREAD_PRIO_INHERIT`; the server refuses to start if the
OS declines it. Jobs fan out into 16 tasks; each worker decrements a
remaining-segment counter under the mutex, and the thread that observes zero finishes
the job.

**The crypto.** AES-256-CTR over a counter block

$$
\mathrm{CB}_s(i) = \mathrm{nonce}_{64} \;\|\; \mathrm{BE64}\!\left(sB + i\right),
\qquad B = \frac{\text{seg\_size}}{16},
$$

so segment \(s\) covers counter blocks \(\left[sB,\;(s+1)B\right)\) and the keystream
for block \(j\) is \(E_k(\mathrm{CB}(j))\). Because those half-open intervals are
disjoint for distinct \(s\), the ciphertext of segment \(s\),

$$
C\!\left[sB + i\right] = P\!\left[sB + i\right] \oplus E_k\!\left(\mathrm{CB}_s(i)\right),
$$

is byte-identical to what a single-pass encryption of the whole buffer would
produce. **That identity is what licenses the parallelism** — without it the client
could not decrypt a segment-parallel result.

Integrity is an HMAC-SHA256 over the nonce *and* the ciphertext,

$$
\tau = \mathrm{HMAC}_{k}\!\left(\mathrm{nonce} \;\|\; C\right),
$$

which binds metadata to data (otherwise whoever can influence the cleartext nonce
can shift the keystream undetected). Comparison is constant-time.

**The boot.** The demo runs from a custom `mkifs` image that starts the server and an
interactive client directly — no login, no PAM, no network, no file transfer. QEMU
boots it with `-kernel`, and you are typing at a working prompt in about thirty
seconds.

## Challenges we ran into

**The vendor quickstart image was a dead end.** It boots only with an IDE disk
(virtio hangs the QNX loader), and then every login is refused — `root`, `qnxuser`,
empty — because its PAM setup times out at boot (`ca-trust-init`). We stopped
fighting it and built our own IFS, which turned out to be faster and more
reproducible than the "supported" path.

**`mkifs` on a Windows host has three sharp edges.** The build tag must be
`multiboot`, not `elf`, or QEMU refuses the image; source paths inside the build file
must be absolute, because `-r` is effectively ignored on that host; and the dynamic
loader must be installed at exactly `/usr/lib/ldqnx-64.so.2` — anywhere else and every
binary dies with errno 83, which reads like a permissions problem and is not.

**Ordering in the event path is load-bearing.** `MsgRegisterEvent()` mutates the
`sigevent` in place. Register it *after* packing the header and you ship a broken
handle; the client then waits for a pulse that can never arrive.

**A raw serial console is not a terminal.** Enter arrives as CR alone, and nothing
echoes what you type, so a perfectly healthy prompt looks frozen. The client now
echoes keystrokes itself and accepts either CR or LF.

**The number we wanted was not the number we got.** Our first benchmark said 1.46×
at four threads. A second, identical boot said 2.06×. We report the range and say
which row is trustworthy, because quoting the pretty one would have been a lie.

## Accomplishments that we are proud of

- Every round trip in the suite passed — **20/20 in a single boot** — including
  **three concurrent clients** with distinct job ids.
- The primary `MsgDeliverEvent` path worked on QNX 8.0.6: the server log never printed
  its fallback line, so the asynchronous pattern was validated on a real kernel, not
  on paper.
- The ciphertext is **independently verifiable**: `openssl enc -aes-256-ctr` with the
  same key and the IV `nonce ‖ 0` reproduces `4ca812` for `Hi.`, exactly what the QNX
  service returned. A demo that only agrees with itself proves nothing.
- We measured our own ceiling instead of hiding it (next section).

## What we learned: the ceiling is real, and it is measurable

Throughput on 4 MiB payloads, 5 iterations per row, QNX 8.0.6 under QEMU (software
emulation, no KVM/WHPX):

| workers | run A | run B |
|---|---|---|
| 1 | 0.97 MiB/s | 1.00 MiB/s |
| 2 | 1.24 MiB/s | 1.27 MiB/s |
| 4 | 1.42 MiB/s | 2.06 MiB/s |

Amdahl's law says the speedup with \(N\) workers and parallel fraction \(p\) is

$$
S(N) = \frac{1}{(1-p) + \dfrac{p}{N}},
$$

and inverting the **stable** rows (1 → 2 threads, which repeat within 3% across
boots) gives

$$
p = \frac{1 - 1/S(2)}{1 - 1/2} \approx 0.43
\;\;\Longrightarrow\;\;
S(\infty) = \frac{1}{1-p} \approx 1.76\times .
$$

So **no thread count will save us**: at most 1.76× is available while the parallel
fraction is 0.43. The two serial costs are visible in the code — the HMAC is computed
once, by the last worker, over the entire payload, and the payload copy in and out of
the server is single-threaded. The four-thread row ranges from \(1.46\times\) to
\(2.06\times\) between identical boots because four emulated vCPUs contend for host
cores, which is also why we quote the 1 → 2 row when we need a number we trust.

The lesson is not that ACE is slow. It is that *on an emulator the ratio is a property
of the design and the throughput is a property of the host* — and that an Amdahl fit
tells you where the next factor of two actually lives.

## What's next

The measured ceiling points directly at the next two changes: move the payload into
shared memory (`shm_open` + `mmap`) to remove both copies and the single-threaded
scatter/gather, and reduce the tag to four independent segment tags combined at fetch
time. Neither is exotic; both were simply larger than the time we had. After that:
per-client keys, a resource-manager interface instead of a private protocol, and a run
on real x86_64 hardware rather than QEMU.

## Built with

QNX SDP 8.0.6 · C (gnu11) · POSIX threads · QNX native message passing and secure
events · `mkifs` custom boot image · QEMU 11.1.0 on Windows · OpenSSL as an
independent oracle for the ciphertext.

## Try it

**Repository:** [github.com/nvnjswaroop/ace-qnx](https://github.com/nvnjswaroop/ace-qnx) — source, build
instructions and the full test suite.

```sh
# needs: QNX SDP 8.0 (free for non-commercial use) + QEMU
git clone https://github.com/nvnjswaroop/ace-qnx && cd ace-qnx
build.bat                     # qcc: builds ace_server + ace_client
cd img && sh mkimage.sh       # packs the bootable image (set QNX_SDP if needed)
"C:\Program Files\qemu\qemu-system-x86_64.exe" -cpu max -m 2G -smp 4 \
    -kernel ace_tty.ifs -nographic -no-reboot
```

Type `Hi.` and you get `4ca812` back with a verified HMAC tag; Ctrl-A X quits. The
full suite, the one-line rebuild, and a troubleshooting table covering every error
above are in `RUN_AND_TEST.md`; the design argument and the measurements are in
`GUIDE.md`.

---

### How this maps to the judging criteria

| Criterion | Evidence |
|---|---|
| **Technological implementation** | Real QNX IPC on a real kernel: `name_attach`/`name_open`, multi-part IOVs, secure events, `MsgDeliverEvent` after an early reply, PI mutex, custom boot image. Builds with `qcc` and zero warnings; every return value is checked. |
| **Design** | A complete interaction, not a function call: instant acknowledgement, bounded waits, event-driven completion, hex ciphertext at a prompt, PASS/FAIL with a reason. The failure paths are designed too — timeouts, rejected lengths, tag mismatch, vanished clients. |
| **Potential impact** | Encryption sits in the path of every telemetry upload, OTA update and sensor log in a vehicle or medical device. Blocking that path is how deadlines get missed; acknowledging and notifying is how a real-time system keeps its guarantee. The measured ceiling tells an adopter exactly where the next 2× is. |
| **Innovation** | The novelty is not AES — it is the completion discipline: a secure event registered per job, a reply sent before the work, and proof of the whole path against an independent oracle. The segment-offset counter arithmetic is what makes the parallel split byte-identical to a serial one. |

---

**[ACE on GitHub](https://github.com/nvnjswaroop/ace-qnx)** · MIT licensed · QNX SDP 8.0.6 · verified on QEMU
