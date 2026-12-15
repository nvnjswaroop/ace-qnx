# Recording the demo (under 3:00, one take, no hands)

Devpost: the video must show the project **functioning on the target**, be public on
YouTube, and judges are **not required to watch past three minutes**. So the first
60 seconds have to carry the whole claim.

`tools/demo_run.sh` types the demo for you, so you can record with both hands free.

---

## Before you record

1. Terminal font at least **16 pt** (the hex has to be readable on a phone).
2. Run it once as a rehearsal, then clear the scrollback so the take starts clean:
   `cd C:\Users\JYOTHI\ace && sh tools/demo_run.sh`
3. Two terminals side by side, full screen, nothing else on the desktop:
   - **left**: the demo
   - **right**: the OpenSSL cross-check (you paste it at 0:55)

## The one command

```sh
cd C:\Users\JYOTHI\ace
sh tools/demo_run.sh
```

It waits 30 s for the prompt, types `Hi.` one character at a time, presses Enter,
waits for the result, then exits the client (Ctrl-D) and QEMU (Ctrl-A X) by itself.

If your machine boots faster, the characters simply arrive at the prompt early; if it
is slower, run `BOOT=45 sh tools/demo_run.sh`.

---

## Beat sheet

| time | on screen | say (about 2 words/second) |
|---|---|---|
| 0:00–0:07 | title card: **ACE — asynchronous encryption on QNX Neutrino** | "This is ACE. A QNX service that encrypts without ever making the client wait." |
| 0:07–0:30 | boot log scrolling | "It's booting a real QNX 8.0.6 kernel under QEMU — these warnings are the emulated board, not the program. The server registers a name; the client finds it with `name_open` only." |
| 0:30–0:45 | `type> Hi.` appears, then the result block | "I'll send three bytes. The server replies *accepted* immediately — before any crypto — then a worker pool encrypts sixteen segments in parallel and fires a pulse when the last one finishes." |
| 0:45–1:00 | ciphertext, nonce, tag, PASS | "Back comes the ciphertext, the nonce, and an HMAC tag. The client decrypts and compares, so PASS means the whole path was correct: the IOV gather, the segment counters, the event delivery." |
| 1:00–1:40 | right terminal: paste the openssl line | "And it isn't self-referential — the same key and nonce through OpenSSL gives the same three bytes. `4ca812` both ways." |
| 1:40–2:15 | `GUIDE.md` §6 table, or `art/ace_flow.html` | "On 4 MiB jobs it's 1.27 MiB per second at two threads, and 1.42 to 2.06 at four. Those are QEMU numbers, not silicon." |
| 2:15–2:45 | same table, pointer on the Amdahl numbers | "The honest part: fitting Amdahl's law gives a parallel fraction of 0.43, so the ceiling is 1.76× no matter how many threads I add. The HMAC tail and the payload copy are serial — that's the next two changes." |
| 2:45–2:55 | repo URL on screen | "Source, build instructions, and the whole test suite are at github.com/nvnjswaroop/ace-qnx. Clone it, run `mkimage.sh`, and type something." |

## The OpenSSL line (right terminal, paste verbatim)

```sh
printf 'Hi.' | openssl enc -aes-256-ctr \
  -K 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f \
  -iv 00001003000000000000000000000000 | xxd -p
```

Expected: `4ca812` — the same bytes the QNX service just printed.

The IV is the **nonce from your screen** followed by eight zero bytes. The nonce is
`pid || iteration`, and the demo client is normally pid 4099, which prints as
`00001003`. If your run shows a different nonce, swap it in — otherwise the two
terminals will disagree on camera and the whole point of the beat is lost.


---

## Capture

| option | how |
|---|---|
| **Game Bar (simplest)** | `Win+G` → Capture → record the terminal window |
| OBS | window capture, 1080p30, record to `demo.mp4` |
| ffmpeg | `ffmpeg -f gdigrab -framerate 30 -i title="ACE demo" -c:v libx264 -pix_fmt yuv420p -crf 23 demo.mp4` (whole screen; press `q` to stop) |

## Upload checklist

- [ ] length **under 3:00** (hard limit — judges may stop at 3:00)
- [ ] the ciphertext is legible on screen at 1080p
- [ ] the repo URL appears at least once
- [ ] there is **sound** — even plain narration; silence reads as a broken upload
- [ ] YouTube visibility **public or unlisted**, never private
- [ ] title: `ACE — asynchronous AES-256-CTR encryption on QNX Neutrino`

## If something goes wrong on camera

| symptom | cause | recover |
|---|---|---|
| prompt hangs after typing | you typed CR into a pipe rather than the console | type into the window; it is a real keyboard, CR works |
| `TIMEOUT: no completion pulse` | server not started yet | restart; the client retries `name_open` for 10 s |
| the take shows my earlier runs | scrollback not cleared | clear the terminal, re-run |
