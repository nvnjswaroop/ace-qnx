# ACE — an academic guide

*AES Concurrent Encryption service on QNX Neutrino: design, correctness, and a
measured performance analysis.*

---

## Abstract

Encrypting a large buffer inside a message-passing server creates a tension: the
client wants an acknowledgement immediately, but the data is not ready until the
work is done. ACE resolves this with three mechanisms used together — an early
reply that acknowledges *acceptance* rather than completion, a fixed worker pool
that encrypts independent counter-mode segments in parallel, and a
`SIGEV_PULSE` event delivered by the server when the last segment finishes. The
client verifies the result end to end (decrypt, compare, check an HMAC-SHA256
tag) so that every reported success is evidence about the whole path, not just
about a function return value.

Measured on QNX 8.0.6 under QEMU, the implementation passes 20/20 round-trip
checks across 64 KB–4 MiB payloads and three concurrent clients. Parallel
efficiency is 1.46x at four threads, and an Amdahl fit to the measurements shows
why: only 42.9% of the work is parallel, so the architectural ceiling is 1.75x
regardless of thread count. The serial residue — a single-threaded HMAC over the
whole payload, and the single-threaded message copy — is identified, quantified,
and left as documented future work rather than papered over.

---

## 1. Problem

A real-time system must not make a client wait for work it did not ask to wait
for. The naive encrypt-server does exactly that:

```
client --send(data)--> server --[encrypt 4 MiB]--> reply
```

The client is blocked for the entire encryption. Two things are wrong with that:

1. **Latency coupling.** The client's responsiveness is now a function of payload
   size and of every other client in the queue.
2. **Head-of-line blocking.** With one receive thread, one large job stops every
   small job behind it.

The requirement, therefore, is not "encrypt quickly". It is: *acknowledge
immediately, do the work concurrently, and notify when done* — without the client
polling, and without the server ever blocking on a client that may have died.

---

## 2. Background: the QNX primitives this design leans on

**Channels and connections.** A server owns a channel (`ChannelCreate`, or the
one created by `name_attach`). A client gets a connection to it with `name_open`,
which returns a connection id (`coid`) valid only in the client's address space.

**Receive ids.** `MsgReceive` returns an `rcvid`. It is not a handle to data; it
is a handle to *a blocked sender*. While the message is unreplied, the server may
read more of it (`MsgReadv`) and may deliver an event into the sender's context
(`MsgDeliverEvent`). `MsgReply` or `MsgReplyv` closes it.

**IOVs.** `MsgSendv`/`MsgReadv`/`MsgReplyv` take arrays of `iov_t`. The kernel
gathers or scatters across them, so a header and a payload never need to be
adjacent in memory — which is why a 4 MiB payload does not require a 4 MiB
contiguous send buffer on either side.

**sigevent and pulses.** A `struct sigevent` describes a notification. `SIGEV_PULSE`
is the cheapest: it posts a small fixed-size message (code + 32-bit value) to a
channel. Pulses are asynchronous, coalescing, and do not require a thread to
block on them until one is expected.

**Secure events.** `MsgRegisterEvent(&event, coid)` is a *kernel* call, not a
message to the server. It rewrites the caller's `sigevent` in place into a handle
that only the named server may deliver. From QNX 7.1 onward, unregistered events
are rejected by default, so the registration is not a nicety — it is the
precondition for the whole event path. It is also what makes the asynchronous
pattern legal: because the registration is bound to the *connection*, the server
may deliver the event after it has already replied to the request.

**Priority inheritance.** When a low-priority worker holds a lock a high-priority
thread needs, the worker inherits the waiter's priority for the duration
(`PTHREAD_PRIO_INHERIT`). Without it, a shared queue turns priority into
suggestion. ACE creates its one mutex with PI and refuses to start if the OS
declines.

---

## 3. Architecture

```
   client                                  server
   ------                                  ------
   ChannelCreate           own channel
   ConnectAttach(_NTO_SIDE_CHANNEL)         name_attach("ace_encrypt")
   SIGEV_PULSE_INIT(job_id)                 MsgReceive  <-- loop
   name_open  --------------------------->  validate data_len
   MsgRegisterEvent(event, coid)            MsgReadv(2-part IOV) -> heap buffer
   MsgSendv(hdr + payload, 2 IOVs) ------>  claim job slot, enqueue 16 segments
                          <--------------   MsgReply "accepted"  (early)
                                            [ worker pool: mutex + condvar ]
                                              encrypt segment i at counter offset i
                                              --remaining; last one computes HMAC
   MsgReceivePulse  <---------------------  MsgDeliverEvent(rcvid, event)
   (TimerTimeout 10 s)
   MsgSendv(fetch)  --------------------->  MsgReplyv(hdr + ciphertext, 2 IOVs)
   decrypt, memcmp, HMAC verify -> PASS/FAIL
```

The client never blocks on encryption; it blocks on *notification*, with a
deadline. The server never blocks on a client; it holds no unreplied rcvids after
acceptance, which is why a client that dies mid-job cannot wedge it.

---

## 4. The job lifecycle

```
FREE -> ACCEPTING -> QUEUED -> RUNNING -> DONE -> FETCHING -> FREE
```

Every transition except `RUNNING` happens under a single mutex. The states exist
to answer three questions unambiguously:

* **May I take this slot?** only `FREE`.
* **May I hand out this result?** only `DONE`.
* **May I free this buffer?** only from `FETCHING` (the reply has been copied) or
  from `FREE`-ward transitions that own the slot.

Each slot carries a monotonically increasing `serial`. It exists for one race: if
event delivery fails because the client vanished, the server wants to retire the
slot — but by then the client may have fetched the result and the slot may have
been reused. Comparing `serial` before retiring makes that decision safe.

---

## 5. Cryptography

### 5.1 AES-256-CTR with per-segment counter offsets

CTR mode turns a block cipher into a stream cipher: for counter block *C*, the
keystream is *E_k(C)*, and ciphertext is plaintext XOR keystream. It is its own
inverse, which is why encryption and decryption share one function.

The parallel trick is that counter blocks can be *numbered*, not merely chained.
Given a 16-byte counter block made of `nonce[8] || BE64(block_index)`, segment *s*
of a job may start at any block index, so segments are independent. ACE gives
segment *s* the range

```
[s * blocks_per_seg, (s+1) * blocks_per_seg)
blocks_per_seg = seg_size / 16
```

Ranges of distinct segments are disjoint by construction, so the ciphertext is
byte-identical to a single-pass encryption of the whole buffer (the host self-test
asserts exactly this over 16 segments). That identity is what licenses the
parallelism; without it, per-segment work would produce a different stream and the
client could not decrypt.

Two engineering details matter. Segment size is rounded up to a whole 16-byte
block so a segment never straddles a counter boundary. And the nonce never
repeats for a given key: ACE derives it from `pid || iteration`, which is
deterministic and non-repeating but *not* unpredictable — a deliberate,
documented simplification (a production system needs a CSPRNG, since CTR's
confidentiality collapses on counter reuse).

### 5.2 HMAC-SHA256 over `nonce || ciphertext`

Encryption alone gives no integrity: CTR is malleable, and a flipped ciphertext
bit is a flipped plaintext bit. The HMAC is computed over the nonce *and* the
ciphertext, binding metadata to data — otherwise an attacker who can influence the
nonce (it travels in the clear) could shift the keystream without detection.

The tag is computed once, after all segments complete, by the worker that
decrements the counter to zero. Tag comparison is constant-time
(`ace_tag_equal`), because a byte-wise `memcmp` leaks the length of the matching
prefix.

### 5.3 What the client's verification actually proves

The client decrypts with the same key and the same offset schedule — not with the
returned plaintext — compares against what it sent, and recomputes the tag. A
`PASS` therefore means *the whole path* was consistent: IOV gathering, counter
arithmetic, threading, event delivery, and reply scattering. It does not prove
confidentiality against a hostile server (the client shares the key); it proves
correctness, which is the property a demo can honestly claim.

---

## 6. Performance: what the numbers say and why

### 6.1 Measurements

QNX 8.0.6, 4 vCPUs, 2 GiB, QEMU 11.1.0 **without** hardware acceleration (TCG),
4 MiB payload, 5 iterations per row:

| threads | throughput | speedup | wall time for 5 x 4 MiB |
|---|---|---|---|
| 1 | 0.97 MiB/s | 1.00x | 20.65 s |
| 2 | 1.24 MiB/s | 1.28x | 16.17 s |
| 4 | 1.42 MiB/s | 1.46x | 14.11 s |

### 6.2 An Amdahl fit, not an excuse

Amdahl's law: with parallel fraction *p* and *N* workers,
`S(N) = 1 / ((1-p) + p/N)`. Inverting the two measurements:

```
p(2 threads) = 0.4355
p(4 threads) = 0.4225           mean p ≈ 0.429
ceiling (N -> infinity) = 1 / (1-p) = 1.75x
predicted S(4) = 0.678  vs measured 0.683
```

The model fits to within 1%, which means the numbers are *explained* rather than
merely observed. Two serial costs account for the 57% that does not parallelise:

1. **The HMAC over the whole payload**, computed by one worker after the last
   segment. For a 4 MiB job this is a second full pass over the data.
2. **The message copy** in (`MsgReadv` into the server buffer) and out
   (`MsgReplyv` into the client's IOVs), both single-threaded by construction.

So the honest statement is not "ACE scales to 4 threads". It is: *the segment
fan-out is correct and contributes its share; the architecture's parallel
fraction is 43%, and that is the ceiling until the tag and the copy are addressed.*

### 6.3 What this costs on emulation, and what it does not

Absolute throughput of ~1 MiB/s is an artefact of software emulation. The
*relative* measurements are still informative because the same emulator bills both
the parallel and the serial work; the ratio is a property of the design, the
constant is a property of the host.

### 6.4 Cheap ways to raise the ceiling (all out of scope here)

* **Parallel HMAC.** HMAC-SHA256 is inherently serial over a message, but the tag
  can be reduced to four independent segment tags combined at fetch time, at the
  cost of a slightly weaker (still standard) construction such as a Merkle tree.
* **Shared memory payload.** `shm_open` + `mmap` removes both copies and the
  single-threaded scatter/gather entirely. This is the real fix; everything else
  is a fraction.
* **Threads beyond 4** buy nothing while `p = 0.43`.

---

## 7. Correctness argument (informal)

**(C1) Data integrity across the parallel split.** Segments occupy disjoint
counter ranges (§5.1); the host self-test asserts byte-equality against a
single-pass encryption, so no segment can corrupt another's keystream.

**(C2) Exactly-once completion.** `remaining` is decremented under the mutex; only
the worker that observes zero proceeds to tag and deliver. `remaining` cannot
underflow because each task is popped exactly once, and popping happens under the
same mutex as the decrement.

**(C3) No use-after-free of a result.** A slot leaves `DONE` only via
`FETCHING`; `slot_release` runs after `MsgReplyv` has returned, i.e. after the
kernel copied the data. A late event-delivery failure cannot free a slot that has
been fetched, because the `serial` guard rejects the mismatch.

**(C4) No wedge on a dead client.** The server holds no unreplied rcvid, so no
client death can block it; the fallback connection (`ConnectAttach` to the
client's channel) is optional and its failure is not fatal.

**(C5) Bounded waiting.** The client's connect and result waits are both
`CLOCK_MONOTONIC` deadlines (10 s), not retry counts, so a slow or absent server
produces a definite, explainable failure rather than an unbounded hang.

The one thing *not* proved is liveness under a malicious peer: a client may
request a job and never fetch it, consuming a slot (§9).

---

## 8. Threats to validity

* **Emulator, not silicon.** No KVM/WHPX: the guest runs on TCG (WHPX hangs this
  image at "Booting from ROM.."). Absolute numbers are not transferable to
  hardware.
* **Single machine, single run per row.** Five iterations per row smooth
  startup effects but do not establish confidence intervals.
* **No profiler trace.** The serial/parallel split is inferred from Amdahl's law
  and from the code's structure, not from System Profiler counters.
* **One target image.** A self-built minimal IFS; a full QSTI image would add
  services and change the noise floor.
* **Crypto not constant-time.** Table-driven AES; no cache-timing hardening.

---

## 9. Limitations

1. Payload transfer is synchronous; only the encryption is asynchronous.
2. Hard-coded demo key, no key exchange, no per-client keys.
3. No client authentication — any process on the node may submit work.
4. Nonce is `pid || iteration`, not a CSPRNG.
5. One global mutex for queue and job state; per-job locks would scale further.
6. HMAC is single-threaded (the measured bottleneck).
7. No reaper: a DONE job whose client never fetches holds its buffer until exit.
8. Fixed limits: 8 jobs, 8 MiB, 16 segments, 32 threads.
9. Same-node only (local `name_attach`); global needs `NAME_FLAG_ATTACH_GLOBAL` +
   `gns`.
10. Console login on the vendor QSTI image is broken on this host (PAM), which is
    why the demo builds its own IFS.

---

## 10. Related work, in one paragraph each

**Asynchronous I/O in QNX resource managers.** The canonical pattern is
`iov_t`-based `resmgr_msgreadv` + `SIGEV_PULSE`, used by io-pkt and by storage
drivers for completion notification. ACE is a distilled version of that pattern
without the resource-manager scaffolding.

**Thread-pool servers.** A fixed pool behind a condition variable is the standard
answer to per-request threads; the interesting part here is not the pool but the
*completion* rule: a per-job counter rather than a per-job thread, so a job's
parallelism is bounded by the pool, not by the client's luck.

**CTR-mode parallel encryption.** Counter mode's independence property is the
reason disk and network stacks can parallelise encryption at all; the per-segment
offset schedule used here is the same idea at a smaller scale.

---

## 11. References

1. QNX Software Development Platform 8.0, *C Library Reference*: `MsgSendv`,
   `MsgReceive`, `MsgReadv`, `MsgReplyv`, `MsgDeliverEvent`, `MsgRegisterEvent`,
   `TimerTimeout`, `ChannelCreate`, `ConnectAttach`, `name_attach`, `name_open`.
2. QNX *System Architecture Guide*, "Interprocess Communication" (events, pulses,
   synchronous vs asynchronous messaging).
3. QNX *Programmer's Guide*, "Writing a Resource Manager" (IOV patterns).
4. NIST FIPS-197, *Advanced Encryption Standard*.
5. NIST SP 800-38A, *Recommendation for Block Cipher Modes of Operation* (CTR,
   Appendix F.5.5 test vectors).
6. RFC 2104, *HMAC: Keyed-Hashing for Message Authentication*.
7. RFC 4231, *Identifiers and Test Vectors for HMAC-SHA-2*.
8. G. M. Amdahl, "Validity of the single processor approach to achieving large
   scale computing capabilities", AFIPS 1967.
9. QNX *Utilities Reference*: `mkifs`, `mkqnximage`.
