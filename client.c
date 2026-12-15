/*
 * client.c -- ACE (AES Concurrent Encryption service), QNX Neutrino client.
 *
 * Flow per request (see message.h for the wire format):
 *
 *   ChannelCreate + ConnectAttach(_NTO_SIDE_CHANNEL)   own pulse channel
 *   SIGEV_PULSE_INIT                                   pulse + job id
 *   name_open (retried for up to 10 s, CLOCK_MONOTONIC) server connection
 *   MsgRegisterEvent                                   let the server fire it
 *   MsgSendv(header + payload, 2 parts)                 request; server replies
 *                                                       "accepted" immediately
 *   TimerTimeout + MsgReceivePulse                      wait <= 10 s for the
 *                                                       "job N is done" pulse
 *   MsgSendv(fetch) / receive 3 parts                   header + ciphertext
 *   decrypt, compare, check the HMAC tag               PASS / FAIL
 *
 * usage: client [payload-bytes] [iterations]
 */
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/neutrino.h>
#include <sys/siginfo.h>     /* struct sigevent (QNX "sigevent" reference) */
#include <sys/uio.h>

#include "crypto.h"
#include "message.h"

/* Same demo key as the server: real key management is out of scope. */
static const uint8_t g_key[ACE_CRYPTO_KEY_LEN] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};

/* Monotonic nanoseconds. All timeouts use this, never a retry count. */
static int64_t mono_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) == -1) {
        int e = errno;

        fprintf(stderr, "[client] clock_gettime(CLOCK_MONOTONIC): %s (%d)\n",
                strerror(e), e);
        return -1;
    }
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static void log_errno(const char *what)
{
    int e = errno;

    fprintf(stderr, "[client] %s: %s (%d)\n", what, strerror(e), e);
}

/*
 * Connect with name_open(), retrying until a CLOCK_MONOTONIC deadline.
 * name_open() does not block while the server is absent: it fails with ENOENT,
 * so the retry loop plus the monotonic clock is what implements "10 seconds".
 */
static int connect_server(const char *name, int timeout_s)
{
    const int64_t timeout_ns = (int64_t)timeout_s * 1000000000LL;
    int64_t start = mono_ns();
    int64_t deadline;
    unsigned attempts = 0;
    int announced = 0;

    if (start < 0)
        return -1;
    deadline = start + timeout_ns;

    for (;;) {
        int coid = name_open(name, 0);
        int e;
        int64_t now;

        if (coid != -1) {
            printf("[client] connected to \"%s\" (coid %d) after %u attempt(s), "
                   "%.0f ms\n",
                   name, coid, attempts + 1,
                   (double)(mono_ns() - start) / 1.0e6);
            return coid;
        }
        e = errno;
        attempts++;

        /* ENOENT/ESRCH: the name is not registered (yet). Anything else is a
         * real failure and retrying will not help. */
        if (e != ENOENT && e != ESRCH) {
            fprintf(stderr,
                    "[client] name_open(\"%s\") failed: %s (%d) -- giving up\n",
                    name, strerror(e), e);
            return -1;
        }
        if (!announced) {
            printf("[client] waiting up to %d s for \"%s\" to be registered...\n",
                   timeout_s, name);
            announced = 1;
        }
        now = mono_ns();
        if (now < 0)
            return -1;
        if (now >= deadline) {
            fprintf(stderr,
                    "[client] CANNOT CONNECT: server \"%s\" is not running. "
                    "Gave up after %.1f s and %u attempts (last error: %s)\n",
                    name, (double)(now - start) / 1.0e9, attempts, strerror(e));
            return -1;
        }
        {
            struct timespec nap;

            nap.tv_sec = 0;
            nap.tv_nsec = 100 * 1000 * 1000;      /* 100 ms */
            if (nanosleep(&nap, NULL) == -1 && errno != EINTR) {
                log_errno("nanosleep");
                return -1;
            }
        }
    }
}

/* Wait for the completion pulse, bounded by ACE_RESULT_TIMEOUT_S. */
static int wait_for_pulse(int chid, uint32_t job_id)
{
    struct _pulse pulse;
    uint64_t ntime = (uint64_t)ACE_RESULT_TIMEOUT_S * 1000000000ULL;
    int rc;

    /* NULL notify = SIGEV_UNBLOCK, the documented TimerTimeout default: the
     * blocked MsgReceivePulse() simply returns ETIMEDOUT at the deadline.
     * Chosen over a SIGEV_UNBLOCK_INIT event because that macro is not part
     * of the printed sigevent reference, and pass-NULL is the documented
     * equivalent. No thread is ever spawned by the timeout. */
    if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, NULL,
                     &ntime, NULL) == -1) {
        log_errno("TimerTimeout");
        return -1;
    }

    memset(&pulse, 0, sizeof pulse);
    rc = MsgReceivePulse(chid, &pulse, sizeof pulse, NULL);
    if (rc == -1) {
        int e = errno;

        if (e == ETIMEDOUT)
            fprintf(stderr,
                    "[client] TIMEOUT: no completion pulse for job %u within "
                    "%d s\n", job_id, ACE_RESULT_TIMEOUT_S);
        else
            fprintf(stderr, "[client] MsgReceivePulse: %s (%d)\n",
                    strerror(e), e);
        return -1;
    }
    if (pulse.code != ACE_PULSE_JOB_DONE) {
        fprintf(stderr, "[client] unexpected pulse code %d (wanted %d)\n",
                pulse.code, ACE_PULSE_JOB_DONE);
        return -1;
    }
    if (pulse.value.sival_int != (int)job_id) {
        fprintf(stderr, "[client] pulse is for job %d, expected %u\n",
                pulse.value.sival_int, job_id);
        return -1;
    }
    return 0;
}

/* Read one line from stdin, echoing it back.
 *
 * Needed because on this image stdin is the raw serial port, with no tty line
 * discipline: nothing echoes what you type unless we do it ourselves. Without
 * this the console looks frozen while the client is happily waiting for input.
 * Returns the number of bytes, or -1 at EOF. */
static int read_line_echo(char *buf, size_t cap)
{
    size_t n = 0;

    for (;;) {
        char c;
        ssize_t r = read(STDIN_FILENO, &c, 1);

        if (r <= 0) {                       /* EOF / error */
            if (n == 0)
                return -1;
            break;
        }
        /* Enter arrives as CR alone on a raw serial console, and as LF (or both)
         * from a terminal or a pipe. Either one ends the line; a leftover LF
         * just becomes an empty line, which the caller skips. */
        if (c == '\r' || c == '\n') {
            putchar('\n');
            fflush(stdout);
            break;
        }
        if (c == 0x7f || c == 0x08) {        /* backspace */
            if (n > 0) {
                n--;
                fputs("\b \b", stdout);
                fflush(stdout);
            }
            continue;
        }
        if (n + 1 < cap) {
            buf[n++] = c;
            putchar(c);
            fflush(stdout);
        }
    }
    buf[n] = '\0';
    return (int)n;
}

int main(int argc, char **argv)
{
    uint32_t len = 1024u * 1024u;         /* 1 MiB default */
    unsigned iterations = 1;
    uint8_t mode = ACE_MODE_AES;          /* xor is the benchmark baseline */
    int chid, self_coid, server_coid;
    uint8_t *plain = NULL, *cipher = NULL, *dec = NULL;
    uint32_t job_base;
    unsigned pass = 0, fail = 0;
    int64_t t_start, t_end;
    int rc = EXIT_FAILURE;
    int stdin_mode = 0;                   /* '-' : one line from stdin */
    uint32_t text_len = 0;                /* real bytes of that line */

    if (argc > 4) {
        fprintf(stderr, "usage: %s [payload-bytes >= %u | -] [iterations] [aes|xor]\n"
                        "       '-' reads one line from stdin, pads it to %u bytes\n",
                argv[0], ACE_MIN_PAYLOAD, ACE_MIN_PAYLOAD);
        return EXIT_FAILURE;
    }
    if (argc > 1) {
        if (strcmp(argv[1], "-") == 0) {
            /* interactive: one line of text, padded to the server's minimum */
            stdin_mode = 1;
            len = ACE_MIN_PAYLOAD;
        } else {
            char *end = NULL;
            unsigned long v = strtoul(argv[1], &end, 10);

            if (end == argv[1] || *end != '\0' || v > 0xFFFFFFFFul) {
                fprintf(stderr, "bad payload size '%s'\n", argv[1]);
                return EXIT_FAILURE;
            }
            if (v < ACE_MIN_PAYLOAD) {
                fprintf(stderr, "payload must be at least %u bytes (got %lu)\n",
                        ACE_MIN_PAYLOAD, v);
                return EXIT_FAILURE;
            }
            if (v > ACE_MAX_PAYLOAD) {
                fprintf(stderr, "payload must be at most %u bytes (server limit)\n",
                        ACE_MAX_PAYLOAD);
                return EXIT_FAILURE;
            }
            len = (uint32_t)v;
        }
    }
    if (argc > 2) {
        char *end = NULL;
        unsigned long v = strtoul(argv[2], &end, 10);

        if (end == argv[2] || *end != '\0' || v < 1 || v > 255) {
            fprintf(stderr, "iterations must be 1..255\n");
            return EXIT_FAILURE;
        }
        iterations = (unsigned)v;
    }
    if (argc > 3) {
        if (strcmp(argv[3], "xor") == 0) {
            mode = ACE_MODE_XOR;
        } else if (strcmp(argv[3], "aes") != 0) {
            fprintf(stderr, "mode must be 'aes' (default) or 'xor' (baseline)\n");
            return EXIT_FAILURE;
        }
    }

    printf("[client] %s\n", ace_crypto_impl_name());
    if (stdin_mode) {
        printf("[client] interactive: one line of stdin at a time, padded to "
               "%u bytes, mode aes-256-ctr, pid %d\n", len, (int)getpid());
        printf("[client] type a line and press Enter; Ctrl-D (or Ctrl-A X) "
               "when done\n");
    } else {
        printf("[client] payload %u bytes, %u iteration(s), mode %s, pid %d\n",
               len, iterations,
               mode == ACE_MODE_XOR ? "xor-baseline" : "aes-256-ctr",
               (int)getpid());
    }

    /* ---- our own channel, used only to receive pulses ---- */
    chid = ChannelCreate(0);
    if (chid == -1) {
        log_errno("ChannelCreate");
        return EXIT_FAILURE;
    }
    self_coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    if (self_coid == -1) {
        log_errno("ConnectAttach(own channel)");
        (void)ChannelDestroy(chid);
        return EXIT_FAILURE;
    }

    /* ---- heap buffers, never 64 KB+ stack arrays ---- */
    plain = malloc(len);
    cipher = malloc(len);
    dec = malloc(len);
    if (plain == NULL || cipher == NULL || dec == NULL) {
        log_errno("malloc(payload buffers)");
        goto cleanup;
    }
    if (stdin_mode) {
        /* '-' mode: a line is read per iteration, zero-padded to the minimum
         * the server accepts. The padding is real payload and is encrypted. */
        memset(plain, 0, len);
        iterations = 0xFFFFFFFFu;         /* until EOF */
    } else {
        for (uint32_t i = 0; i < len; i++)
            plain[i] = (uint8_t)(i * 31u + 7u);
    }

    /* ---- connect (name_open only, 10 s monotonic budget) ---- */
    server_coid = connect_server(ACE_SERVER_NAME, ACE_CONNECT_TIMEOUT_S);
    if (server_coid == -1)
        goto cleanup;

    /* Job ids only have to be unique among live jobs, so pid + iteration is
     * enough for up to 255 iterations per process, and distinct per client. */
    job_base = ((uint32_t)getpid() & 0xFFFFu) << 8;

    t_start = mono_ns();
    if (t_start < 0)
        goto cleanup_server;

    for (unsigned it = 0; it < iterations; it++) {
        uint32_t job_id = job_base + it + 1;
        struct sigevent event;
        ace_req_hdr_t hdr;
        ace_acc_reply_t acc;
        ace_fetch_req_t freq;
        ace_fetch_reply_t frep;
        uint32_t seg_size = 0, nsegs = 0;
        uint64_t blocks_per_seg = 0;
        uint8_t tag[ACE_CRYPTO_TAG_LEN];
        int64_t t0 = mono_ns();
        int iteration_ok = 1;

        if (stdin_mode) {
            int got;

            memset(plain, 0, len);
            fputs("type> ", stdout);
            fflush(stdout);
            got = read_line_echo((char *)plain, len);
            if (got < 0)
                break;                    /* EOF: nothing left to encrypt */
            text_len = (uint32_t)strlen((char *)plain);
            while (text_len > 0 && (plain[text_len - 1] == '\n' ||
                                    plain[text_len - 1] == '\r'))
                plain[--text_len] = 0;
            if (text_len == 0)
                continue;                 /* empty line */
            /* the round-trip clock must not include the user's typing */
            t0 = mono_ns();
        }
        memset(&hdr, 0, sizeof hdr);
        memset(&acc, 0, sizeof acc);
        memset(&freq, 0, sizeof freq);
        memset(&frep, 0, sizeof frep);
        memset(cipher, 0, len);

        /* Nonce: pid || iteration. Never repeats for this key. */
        for (int i = 0; i < 4; i++) {
            hdr.nonce[i]     = (uint8_t)((uint32_t)getpid() >> (24 - 8 * i));
            hdr.nonce[4 + i] = (uint8_t)(it >> (24 - 8 * i));
        }

        /* SIGEV_PULSE_INT_INIT, not SIGEV_PULSE_INIT: the job id must land in
         * sigev_value.sival_int with the SIVAL_INT flag, because the pulse
         * check below compares pulse.value.sival_int against it. The plain
         * macro stores the value in sival_ptr, which only compares equal on
         * little-endian targets by accident. (QNX 7.0+; see "sigevent".) */
        SIGEV_PULSE_INT_INIT(&event, self_coid, ACE_PULSE_PRIO,
                             ACE_PULSE_JOB_DONE, (int)job_id);
        if (MsgRegisterEvent(&event, server_coid) == -1) {
            log_errno("MsgRegisterEvent");
            iteration_ok = 0;
            goto next_iteration;
        }

        hdr.type = ACE_MSG_ENCRYPT_REQUEST;
        hdr.data_len = len;
        hdr.job_id = job_id;
        hdr.pulse_chid = (uint32_t)chid;
        hdr.mode = mode;
        hdr.event = event;                 /* registered handle */

        /* ---- request: 2-part IOV on the send, small reply ---- */
        {
            iov_t siov[2];
            iov_t riov[1];
            long sret;

            SETIOV(&siov[0], &hdr, sizeof hdr);
            SETIOV(&siov[1], plain, len);
            SETIOV(&riov[0], &acc, sizeof acc);
            sret = MsgSendv(server_coid, siov, 2, riov, 1);
            if (sret == -1) {
                log_errno("MsgSendv(encrypt request)");
                iteration_ok = 0;
                goto next_iteration;
            }
        }
        if (acc.status != ACE_STAT_OK) {
            fprintf(stderr, "[client] server rejected job %u, status %u (%s)\n",
                    job_id, acc.status,
                    acc.status == ACE_STAT_BAD_LENGTH ? "payload size" :
                    acc.status == ACE_STAT_BAD_JOB_ID ? "job id in use" :
                    acc.status == ACE_STAT_NO_SLOT ? "server busy" :
                    acc.status == ACE_STAT_NO_MEMORY ? "server out of memory" :
                    acc.status == ACE_STAT_BAD_MODE ? "bad cipher mode" :
                    acc.status == ACE_STAT_CRYPTO_ERR ? "server crypto failure" :
                    "see enum ace_status");
            iteration_ok = 0;
            goto next_iteration;
        }
        if (acc.job_id != job_id || acc.data_len != len) {
            fprintf(stderr, "[client] accepted reply mismatch: job %u/%u, "
                            "%u/%u bytes\n", acc.job_id, job_id, acc.data_len,
                    len);
            iteration_ok = 0;
            goto next_iteration;
        }

        /* ---- wait for the event (bounded, monotonic) ---- */
        if (wait_for_pulse(chid, job_id) == -1) {
            iteration_ok = 0;
            goto next_iteration;
        }

        /* ---- fetch: 3-part receive IOV (header + two data halves) ---- */
        freq.type = ACE_MSG_FETCH_RESULT;
        freq.job_id = job_id;
        {
            iov_t siov[1];
            iov_t riov[3];
            size_t half = len / 2u;
            long sret;

            SETIOV(&siov[0], &freq, sizeof freq);
            SETIOV(&riov[0], &frep, sizeof frep);
            SETIOV(&riov[1], cipher, half);
            SETIOV(&riov[2], cipher + half, (size_t)len - half);
            sret = MsgSendv(server_coid, siov, 1, riov, 3);
            if (sret == -1) {
                log_errno("MsgSendv(fetch result)");
                iteration_ok = 0;
                goto next_iteration;
            }
        }
        if (frep.status != ACE_STAT_OK) {
            fprintf(stderr, "[client] fetch failed, status %u\n", frep.status);
            iteration_ok = 0;
            goto next_iteration;
        }
        if (frep.job_id != job_id || frep.data_len != len ||
            memcmp(frep.nonce, hdr.nonce, ACE_CRYPTO_NONCE_LEN) != 0) {
            fprintf(stderr, "[client] fetch reply header mismatch (job %u, "
                            "%u bytes, nonce %s)\n",
                    frep.job_id, frep.data_len,
                    memcmp(frep.nonce, hdr.nonce, ACE_CRYPTO_NONCE_LEN) == 0
                        ? "match" : "DIFFERENT");
            iteration_ok = 0;
            goto next_iteration;
        }

        /* ---- decrypt exactly the way the server encrypted ---- */
        ace_layout(len, &seg_size, &nsegs, &blocks_per_seg);
        memcpy(dec, cipher, len);
        for (uint32_t s = 0; s < nsegs; s++) {
            size_t off = (size_t)s * (size_t)seg_size;
            size_t n = (off + (size_t)seg_size <= (size_t)len)
                           ? (size_t)seg_size
                           : (size_t)(len - off);

            if (mode == ACE_MODE_XOR) {
                ace_xor_stream(g_key, sizeof g_key, dec + off, n,
                               (uint64_t)s * blocks_per_seg);
            } else if (ace_ctr_crypt(g_key, frep.nonce,
                                     (uint64_t)s * blocks_per_seg,
                                     dec + off, n) != 0) {
                fprintf(stderr, "[client] ace_ctr_crypt(segment %u) failed\n", s);
                iteration_ok = 0;
                goto next_iteration;
            }
        }

        /* ---- integrity tag and plaintext comparison ---- */
        if (ace_hmac_sha256(g_key, sizeof g_key, frep.nonce,
                            ACE_CRYPTO_NONCE_LEN, cipher, len, tag) != 0) {
            fprintf(stderr, "[client] ace_hmac_sha256 failed\n");
            iteration_ok = 0;
            goto next_iteration;
        }
        if (!ace_tag_equal(tag, frep.tag)) {
            fprintf(stderr, "[client] job %u: HMAC TAG MISMATCH\n", job_id);
            iteration_ok = 0;
        }
        if (memcmp(dec, plain, len) != 0) {
            size_t bad = 0;

            while (bad < len && dec[bad] == plain[bad])
                bad++;
            fprintf(stderr, "[client] job %u: PLAINTEXT MISMATCH at byte %zu\n",
                    job_id, bad);
            iteration_ok = 0;
        }

        if (stdin_mode) {
            printf("[client] plaintext      : \"%.*s\"\n", (int)text_len,
                   (const char *)plain);
            printf("[client] ciphertext(hex): ");
            for (uint32_t i = 0; i < text_len; i++)
                printf("%02x", cipher[i]);
            printf("\n[client] nonce         : ");
            for (int i = 0; i < ACE_CRYPTO_NONCE_LEN; i++)
                printf("%02x", frep.nonce[i]);
            printf("\n[client] hmac tag      : ");
            for (int i = 0; i < ACE_CRYPTO_TAG_LEN; i++)
                printf("%02x", frep.tag[i]);
            printf("\n[client] decrypted      : \"%.*s\"\n", (int)text_len,
                   (const char *)dec);
        }

next_iteration:
        {
            int64_t t1 = mono_ns();

            if (iteration_ok) {
                pass++;
                printf("[client] job %u: PASS  %u bytes, %u segments, "
                       "round-trip %.1f ms, tag verified\n",
                       job_id, len, nsegs,
                       (t1 > 0 && t0 > 0) ? (double)(t1 - t0) / 1.0e6 : -1.0);
            } else {
                fail++;
                printf("[client] job %u: FAIL\n", job_id);
            }
        }
    }

    t_end = mono_ns();
    if (t_end > 0 && t_start > 0) {
        double ms = (double)(t_end - t_start) / 1.0e6;
        double mib = (double)len * (double)iterations / (1024.0 * 1024.0);
        double mib_s = (ms > 0.0) ? (mib / (ms / 1000.0)) : 0.0;

        /* Machine-readable line for bench.sh */
        printf("ACE_BENCH bytes=%u iters=%u ms=%.2f mib_s=%.2f pass=%u fail=%u\n",
               len, iterations, ms, mib_s, pass, fail);
    }
    rc = (fail == 0 && pass == iterations) ? EXIT_SUCCESS : EXIT_FAILURE;

cleanup_server:
    if (name_close(server_coid) == -1)
        log_errno("name_close");
cleanup:
    free(plain);
    free(cipher);
    free(dec);
    if (ConnectDetach(self_coid) == -1)
        log_errno("ConnectDetach(self channel)");
    if (ChannelDestroy(chid) == -1)
        log_errno("ChannelDestroy");
    return rc;
}
