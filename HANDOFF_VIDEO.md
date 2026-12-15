# Handoff: recording the ACE demo video

For whoever is recording. Everything you need is on this machine; the project
types itself, so your job is to start the recording and read the script.

**What the project is, in one sentence:** it's an encryption service for a
real-time operating system (QNX). The trick is that the program asking for
encryption never has to wait — it gets an instant "accepted", the encryption
happens in parallel in the background, and the answer arrives as an event.

---

## 1. Set up the window (2 minutes)

1. Open **cmd** (press `Win`, type `cmd`, Enter).
2. Right-click the title bar → **Properties** → **Font** → size **16** or bigger
   (the hex output has to be readable on a phone). OK.
3. Make the window big — most of the screen — and clear it by typing `cls`.
4. Close everything else you don't want filmed (chats, browser tabs, your name
   in a corner if you care).

## 2. Record

1. Press **`Win + Alt + R`** to start recording the window that's in front.
   (That's Windows Game Bar. A red dot appears. If nothing happens, open the Xbox
   Game Bar with `Win + G` and hit the record button, or use OBS if you have it.)
2. Say your first line (below), then run the demo.

## 3. Run it

Type this and press Enter:

```
cd C:\Users\JYOTHI\ace
sh tools/demo_run.sh
```

Then **stop touching the keyboard**. It waits about 30 seconds, types `Hi.` by
itself, presses Enter, prints the ciphertext, and quits on its own. Just talk
over it.

When it comes back to the prompt, paste this line (it's one command, keep it
exactly as is) and press Enter:

```
printf 'Hi.' | openssl enc -aes-256-ctr -K 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f -iv 00001003000000000000000000000000 | xxd -p
```

It prints `4ca812` — the same three bytes the QNX service just printed. That's
the money shot. Hold for two seconds, then press `Win + Alt + R` again to stop.

**Before you stop:** check that `4ca812` appears twice on screen. If the two
differ, look at the line starting `[client] nonce` — it should read
`0000100300000000`. If it reads something else, the last digits in the openssl
command must change to match it, followed by sixteen zeros: e.g. for nonce
`0000100300000001`, use `-iv 00001003000000010000000000000000`. Re-run the demo
once from a fresh `cls` and paste with the corrected value. Don't ship a video
where the two numbers disagree.

---

## 4. Voice-over script

Read it calmly. Each block is one paragraph. The times are when it should be
happening on screen — don't rush to catch up, a couple of seconds of silence is
better than talking fast.

**0:00 – start, before you run anything**
> This is ACE. It's an encryption service for QNX Neutrino, a real-time operating
> system. The problem it solves is simple: in a real-time system, waiting is the
> expensive part. So this service never makes the caller wait.

**0:05 – as you start the demo, boot text scrolling**
> It's booting a real QNX kernel inside QEMU, on this laptop. The warnings
> scrolling past are the emulated hardware, not the program. The server registers
> a name, and the client finds it with name_open — nothing else.

**0:35 – the prompt appears, then it types `Hi.` by itself**
> Watch the prompt. I'm sending three bytes. The server replies "accepted"
> immediately — before it has encrypted anything — then a pool of four threads
> splits the data into sixteen segments and encrypts them in parallel. When the
> last one finishes, the server fires a pulse: that's the completion signal.

**1:00 – the ciphertext, nonce, tag, PASS lines**
> Back comes the ciphertext, the nonce it used, and an HMAC tag. The client then
> decrypts the result and compares it to what it sent, so PASS means the entire
> path was correct: the message passing, the parallel split, the event delivery.

**1:25 – you paste the openssl command**
> And it isn't marking its own homework. Same key, same nonce, through OpenSSL —
> and OpenSSL prints the same three bytes. Two independent implementations, one
> answer.

**1:50 – the numbers (point at them, or scroll to the README on screen)**
> On four-megabyte payloads it moves about one point three megabytes a second at
> two threads. These are emulator numbers, not hardware numbers — that matters.

**2:10 – the honest part**
> The honest part: fitting Amdahl's law to the measurements gives a parallel
> fraction of about zero point four three. That means the ceiling is one point
> seven six times, however many threads are added — because the final checksum
> and the data copy are still serial. Knowing where your ceiling is, and saying
> it out loud, is worth more than a bigger number.

**2:35 – close**
> The source, the build steps, and the full test suite are on GitHub at
> github dot com slash nvnjswaroop slash ace hyphen qnx. Clone it, run one script,
> and type something.

**Length target: 2:30–2:50.** Anything under 3:00 is fine. Don't pad.

---

## 5. Upload

1. Go to **YouTube** → Create → Upload video → pick the recording.
2. Title: `ACE — asynchronous AES-256-CTR encryption on QNX Neutrino`
3. Visibility: **Public**. Not unlisted, not private — Devpost rejects both.
4. Wait until it finishes processing, then open the link in a private window to
   confirm it plays and is public.
5. Send back **the video URL**. That's the only thing needed.

## If something goes wrong

| what you see | what to do |
|---|---|
| prompt sits there doing nothing | you typed into the wrong window; click the cmd window and re-run |
| `TIMEOUT: no completion pulse` | the server hadn't started yet; re-run once, it's a cold-start race |
| OpenSSL prints nothing | the command got mangled by a line break; paste it as one single line |
| recording is silent | Game Bar sometimes doesn't capture audio — check with a 10-second test first |
| you froze mid-sentence | stop, `cls`, record again. Nobody watches the first attempt. |
