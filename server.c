/*
 * server.c -- ACE (AES Concurrent Encryption service), QNX Neutrino server.
 *
 * Responsibilities
 *   1. register the name "ace_encrypt" (name_attach) and receive messages
 *   2. accept a job: validate, pull the payload with a two-part MsgReadv,
 *      hand out an early MsgReply("accepted"), queue the segments
 *   3. encrypt the segments on a fixed worker pool (mutex + condvar, PI mutex)
 *   4. when the last segment of a job finishes, compute the HMAC tag and fire
 *      the client's event with MsgDeliverEvent (SIGEV_PULSE, "job N is done")
 *   5. answer MSG_FETCH_RESULT with a two-part MsgReplyv (header + ciphertext)
 *
 * Build: qcc -V gcc_ntox86_64 ... (see Makefile)
 */
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/neutrino.h>
#include <sys/siginfo.h>     /* struct sigevent (QNX "sigevent" reference) */
#include <sys/uio.h>

#include "crypto.h"
#include "message.h"

/* ------------------------------------------------------------------ */
/*  Job table and work queue                                          */
/* ------------------------------------------------------------------ */

#define ACE_QUEUE_LEN (ACE_MAX_JOBS * ACE_SEGMENTS)

typedef enum {
    JOB_FREE = 0,   /* slot available                                    */
    JOB_ACCEPTING,  /* claimed by the receive thread, payload arriving   */
    JOB_QUEUED,     /* segments in the queue, nothing running yet        */
    JOB_RUNNING,    /* at least one worker is on it                      */
    JOB_DONE,       /* fully encrypted, tag computed, event delivered    */
    JOB_FETCHING    /* a fetch is copying the result out                 */
} job_state_t;

typedef struct {
    job_state_t     state;
    uint32_t        serial;         /* bumped on every accept: guards against
                                       "delivery failed" retiring a slot that
                                       has since been reused                 */
    uint32_t        job_id;         /* client supplied                       */
    uint32_t        len;            /* payload bytes                         */
    uint32_t        nsegs;
    uint32_t        seg_size;
    uint32_t        remaining;      /* segments not yet finished             */
    uint64_t        blocks_per_seg; /* CTR counter stride per segment        */
    uint8_t         mode;           /* ACE_MODE_AES / ACE_MODE_XOR           */
    int             err;            /* a worker's crypto call failed         */
    uint8_t         nonce[ACE_CRYPTO_NONCE_LEN];
    uint8_t         tag[ACE_CRYPTO_TAG_LEN];
    uint8_t        *data;           /* heap payload, never a stack array     */
    int             rcvid;          /* saved receive id, for MsgDeliverEvent */
    struct sigevent event;          /* client's registered pulse handle      */
    int             pulse_coid;     /* fallback: connection to client channel */
} job_t;

typedef struct {
    uint16_t job;                   /* index into g_jobs                     */
    uint16_t seg;                   /* segment number                        */
} task_t;

static job_t              g_jobs[ACE_MAX_JOBS];
static task_t             g_queue[ACE_QUEUE_LEN];
static unsigned           g_qhead, g_qtail, g_qcount;
static uint32_t           g_serial;
static pthread_mutex_t    g_lock;       /* protects all of the above         */
static pthread_cond_t     g_work;       /* signalled when tasks are queued   */
static volatile sig_atomic_t g_stop;
static int                g_self_coid = -1;
static const uint8_t      g_key[ACE_CRYPTO_KEY_LEN] = {
    /* Demo key only. Real key management is out of scope -- see README. */
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};

static void log_errno(const char *what)
{
    int e = errno;

    fprintf(stderr, "[ace-server] %s: %s (%d)\n", what, strerror(e), e);
}

/*
 * Mutex helpers. POSIX thread functions return their error number instead of
 * setting errno, so every call is checked here once instead of 40 times
 * inline; a failure is a bug, but it is logged rather than silently ignored.
 */
static void lock_jobs(const char *where)
{
    int rc = pthread_mutex_lock(&g_lock);

    if (rc != 0)
        fprintf(stderr, "[ace-server] %s: pthread_mutex_lock: %s (%d)\n",
                where, strerror(rc), rc);
}

static void unlock_jobs(const char *where)
{
    int rc = pthread_mutex_unlock(&g_lock);

    if (rc != 0)
        fprintf(stderr, "[ace-server] %s: pthread_mutex_unlock: %s (%d)\n",
                where, strerror(rc), rc);
}

/* Release a slot: free the payload, drop the fallback connection. Caller
 * holds g_lock. */
static void slot_release(job_t *j)
{
    free(j->data);
    j->data = NULL;
    if (j->pulse_coid != -1) {
        if (ConnectDetach(j->pulse_coid) == -1)
            log_errno("ConnectDetach(fallback pulse coid)");
        j->pulse_coid = -1;
    }
    j->state = JOB_FREE;
    j->job_id = 0;
}

/* ------------------------------------------------------------------ */
/*  Event delivery                                                     */
/* ------------------------------------------------------------------ */

/*
 * Primary path: MsgDeliverEvent() with the rcvid saved at MsgReceive time and
 * the client's registered event. Replying early does not invalidate this --
 * QNX's own async-IO description (C Library Reference, MsgDeliverEvent) is
 * exactly this pattern: "B immediately replies to A ... B uses a nonblocking
 * MsgDeliverEvent() to inform A".
 *
 * Fallback path: if this QNX version refuses it, the server connects to the
 * client's own channel (the client put its chid in the request) and sends a
 * plain pulse. Same code and value, so the client cannot tell the difference.
 */
static void deliver_done(int rcvid, const struct sigevent *event, int pulse_coid,
                         uint32_t job_id, uint32_t serial, job_t *j)
{
    if (MsgDeliverEvent(rcvid, event) == 0)
        return;

    {
        int e = errno;

        fprintf(stderr,
                "[ace-server] job %u: MsgDeliverEvent failed: %s (%d); "
                "falling back to a direct pulse\n",
                job_id, strerror(e), e);
        if (e != ESRCH && e != EINVAL && e != EPERM)
            fprintf(stderr, "[ace-server] note: unexpected error for "
                            "MsgDeliverEvent, see README 'Known limitations'\n");
    }

    if (pulse_coid != -1 &&
        MsgSendPulse(pulse_coid, ACE_PULSE_PRIO, ACE_PULSE_JOB_DONE,
                     (int)job_id) == 0)
        return;

    if (pulse_coid != -1)
        log_errno("MsgSendPulse(fallback)");

    /* The client is gone. Retire the slot so a crashed client cannot leak it,
     * but only if nobody has fetched or reused it in the meantime. */
    lock_jobs("deliver");
    if (j->state == JOB_DONE && j->serial == serial)
        slot_release(j);
    unlock_jobs("deliver");
}

/* ------------------------------------------------------------------ */
/*  Worker pool                                                       */
/* ------------------------------------------------------------------ */

static void *worker_main(void *arg)
{
    const unsigned me = (unsigned)(uintptr_t)arg;

    for (;;) {
        task_t t;
        job_t *j;
        size_t off, n;
        uint64_t ctr;
        int last = 0, rc = 0;
        uint32_t job_id, serial;
        int rcvid, pulse_coid;
        struct sigevent event;
        uint32_t len;

        lock_jobs("worker-wait");
        while (g_qcount == 0 && !g_stop) {
            rc = pthread_cond_wait(&g_work, &g_lock);
            if (rc != 0)
                fprintf(stderr, "[ace-server] worker %u: pthread_cond_wait: %s (%d)\n",
                        me, strerror(rc), rc);
        }
        if (g_qcount == 0 && g_stop) {          /* shutdown and nothing left */
            unlock_jobs("worker-exit");
            break;
        }
        t = g_queue[g_qhead];
        g_qhead = (g_qhead + 1u) % ACE_QUEUE_LEN;
        g_qcount--;
        j = &g_jobs[t.job];
        j->state = JOB_RUNNING;
        unlock_jobs("worker-take");

        /* ---- encrypt this segment, no lock held ---- */
        off = (size_t)t.seg * (size_t)j->seg_size;
        n = (off + (size_t)j->seg_size <= (size_t)j->len)
                ? (size_t)j->seg_size
                : (size_t)(j->len - off);
        ctr = (uint64_t)t.seg * j->blocks_per_seg;
        /* AES is the default and only secure mode; XOR is a benchmark floor. */
        if (j->mode == ACE_MODE_XOR)
            ace_xor_stream(g_key, sizeof g_key, j->data + off, n, ctr);
        else
            rc = ace_ctr_crypt(g_key, j->nonce, ctr, j->data + off, n);

        /* ---- last worker to finish the job does the completion work ---- */
        lock_jobs("worker-done");
        if (rc != 0)
            j->err = 1;
        last = (--j->remaining == 0);
        if (!last) {
            unlock_jobs("worker-done");
            continue;
        }
        /* Snapshot what the delivery needs *before* publishing JOB_DONE, so a
         * client that fetches immediately cannot pull the slot out from under
         * the delivery path. */
        job_id = j->job_id;
        serial = j->serial;
        rcvid = j->rcvid;
        pulse_coid = j->pulse_coid;
        len = j->len;
        memcpy(&event, &j->event, sizeof event);
        unlock_jobs("worker-done");

        /* The tag covers nonce || ciphertext, computed once, off the lock. */
        if (ace_hmac_sha256(g_key, sizeof g_key, j->nonce, ACE_CRYPTO_NONCE_LEN,
                            j->data, len, j->tag) != 0) {
            fprintf(stderr, "[ace-server] job %u: ace_hmac_sha256 failed\n", job_id);
            j->err = 1;
        }

        lock_jobs("worker-publish");
        j->state = JOB_DONE;
        unlock_jobs("worker-publish");

        deliver_done(rcvid, &event, pulse_coid, job_id, serial, j);
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/*  Message handlers                                                  */
/* ------------------------------------------------------------------ */

static void reply_error(int rcvid, ace_acc_reply_t *rep)
{
    if (MsgReply(rcvid, EOK, rep, sizeof *rep) == -1)
        log_errno("MsgReply(rejection)");
}

static void accept_request(int rcvid, const ace_req_hdr_t *hdr,
                           const struct _msg_info *info)
{
    ace_acc_reply_t rep;
    uint32_t seg_size = 0, nsegs = 0;
    uint64_t blocks_per_seg = 0;
    int slot = -1;
    job_t *j;

    memset(&rep, 0, sizeof rep);
    rep.type = ACE_MSG_ENCRYPT_REQUEST;
    rep.job_id = hdr->job_id;

    /* ---- validation first: never trust data_len or mode ---- */
    if (hdr->mode != ACE_MODE_AES && hdr->mode != ACE_MODE_XOR) {
        fprintf(stderr, "[ace-server] rejected job %u: unknown mode %u\n",
                hdr->job_id, hdr->mode);
        rep.status = ACE_STAT_BAD_MODE;
        reply_error(rcvid, &rep);
        return;
    }
    if (hdr->job_id == 0) {
        fprintf(stderr, "[ace-server] rejected: job_id 0\n");
        rep.status = ACE_STAT_BAD_JOB_ID;
        reply_error(rcvid, &rep);
        return;
    }
    if (hdr->data_len < ACE_MIN_PAYLOAD || hdr->data_len > ACE_MAX_PAYLOAD) {
        fprintf(stderr,
                "[ace-server] rejected job %u: data_len %u outside [%u, %u]\n",
                hdr->job_id, hdr->data_len, ACE_MIN_PAYLOAD, ACE_MAX_PAYLOAD);
        rep.status = ACE_STAT_BAD_LENGTH;
        reply_error(rcvid, &rep);
        return;
    }

    lock_jobs("accept-claim");
    for (unsigned i = 0; i < ACE_MAX_JOBS; i++) {
        if (g_jobs[i].state != JOB_FREE && g_jobs[i].job_id == hdr->job_id) {
            unlock_jobs("accept-claim");
            fprintf(stderr, "[ace-server] rejected job %u: id already in use\n",
                    hdr->job_id);
            rep.status = ACE_STAT_BAD_JOB_ID;
            reply_error(rcvid, &rep);
            return;
        }
        if (slot < 0 && g_jobs[i].state == JOB_FREE)
            slot = (int)i;
    }
    if (slot < 0) {
        unlock_jobs("accept-claim");
        fprintf(stderr, "[ace-server] rejected job %u: all %u slots busy\n",
                hdr->job_id, (unsigned)ACE_MAX_JOBS);
        rep.status = ACE_STAT_NO_SLOT;
        reply_error(rcvid, &rep);
        return;
    }
    j = &g_jobs[slot];
    memset(j, 0, sizeof *j);
    j->state = JOB_ACCEPTING;
    j->job_id = hdr->job_id;
    j->pulse_coid = -1;
    j->serial = ++g_serial;
    unlock_jobs("accept-claim");

    /* ---- payload: one heap buffer, read with a two-part IOV ---- */
    j->data = malloc(hdr->data_len);
    if (j->data == NULL) {
        log_errno("malloc(payload)");
        lock_jobs("accept-nomem");
        slot_release(j);
        unlock_jobs("accept-nomem");
        rep.status = ACE_STAT_NO_MEMORY;
        reply_error(rcvid, &rep);
        return;
    }
    {
        iov_t   riov[2];
        size_t  half = hdr->data_len / 2u;
        ssize_t got;

        SETIOV(&riov[0], j->data, half);
        SETIOV(&riov[1], j->data + half, (size_t)hdr->data_len - half);
        got = MsgReadv(rcvid, riov, 2, sizeof(ace_req_hdr_t));
        if (got != (ssize_t)hdr->data_len) {
            fprintf(stderr,
                    "[ace-server] job %u: MsgReadv got %zd of %u bytes: %s\n",
                    hdr->job_id, got, hdr->data_len,
                    (got == -1) ? strerror(errno) : "short read");
            lock_jobs("accept-read");
            slot_release(j);
            unlock_jobs("accept-read");
            rep.status = ACE_STAT_READ_FAILED;
            reply_error(rcvid, &rep);
            return;
        }
    }

    /* ---- bookkeeping and queueing ---- */
    ace_layout(hdr->data_len, &seg_size, &nsegs, &blocks_per_seg);
    j->len = hdr->data_len;
    j->seg_size = seg_size;
    j->nsegs = nsegs;
    j->blocks_per_seg = blocks_per_seg;
    j->remaining = nsegs;
    j->mode = (uint8_t)hdr->mode;
    j->rcvid = rcvid;
    j->event = hdr->event;
    memcpy(j->nonce, hdr->nonce, ACE_CRYPTO_NONCE_LEN);

    /* Fallback delivery path: our own connection into the client's channel. */
    if (hdr->pulse_chid > 0 && info->pid > 0) {
        int coid = ConnectAttach(0, info->pid, (int)hdr->pulse_chid,
                                 _NTO_SIDE_CHANNEL, 0);

        if (coid == -1)
            log_errno("ConnectAttach(fallback pulse coid, optional)");
        else
            j->pulse_coid = coid;
    }

    lock_jobs("accept-queue");
    if (g_qcount + nsegs > ACE_QUEUE_LEN) {   /* cannot happen, but cheap */
        unlock_jobs("accept-queue");
        fprintf(stderr, "[ace-server] job %u: work queue would overflow\n",
                hdr->job_id);
        lock_jobs("accept-queue-release");
        slot_release(j);
        unlock_jobs("accept-queue-release");
        rep.status = ACE_STAT_NO_SLOT;
        reply_error(rcvid, &rep);
        return;
    }
    for (uint32_t s = 0; s < nsegs; s++) {
        g_queue[g_qtail].job = (uint16_t)slot;
        g_queue[g_qtail].seg = (uint16_t)s;
        g_qtail = (g_qtail + 1u) % ACE_QUEUE_LEN;
        g_qcount++;
    }
    j->state = JOB_QUEUED;
    {
        int rc = pthread_cond_broadcast(&g_work);

        if (rc != 0)
            fprintf(stderr, "[ace-server] pthread_cond_broadcast: %s (%d)\n",
                    strerror(rc), rc);
    }
    unlock_jobs("accept-queue");

    /* ---- early reply: the client is unblocked before any crypto happens --- */
    rep.status = ACE_STAT_OK;
    rep.data_len = hdr->data_len;
    rep.segments = nsegs;
    printf("[ace-server] job %u accepted: %u bytes, %u segments of %u bytes\n",
           hdr->job_id, hdr->data_len, nsegs, seg_size);
    if (MsgReply(rcvid, EOK, &rep, sizeof rep) == -1)
        log_errno("MsgReply(accepted)");
}

static void serve_fetch(int rcvid, const ace_fetch_req_t *fr)
{
    ace_fetch_reply_t rep;
    job_t *j = NULL;
    int exists = 0;
    uint8_t *data;
    uint32_t data_len;

    memset(&rep, 0, sizeof rep);
    rep.type = ACE_MSG_FETCH_RESULT;
    rep.job_id = fr->job_id;

    lock_jobs("fetch-look");
    for (unsigned i = 0; i < ACE_MAX_JOBS; i++) {
        job_t *c = &g_jobs[i];

        if (c->state == JOB_FREE || c->job_id != fr->job_id)
            continue;
        exists = 1;
        if (c->state == JOB_DONE) {
            j = c;
            break;
        }
    }
    if (j == NULL) {
        unlock_jobs("fetch-look");
        rep.status = exists ? ACE_STAT_NOT_READY : ACE_STAT_NO_JOB;
        fprintf(stderr, "[ace-server] fetch of job %u: %s\n", fr->job_id,
                exists ? "not finished yet" : "unknown job id");
        if (MsgReply(rcvid, EOK, &rep, sizeof rep) == -1)
            log_errno("MsgReply(fetch error)");
        return;
    }
    j->state = JOB_FETCHING;
    rep.status = j->err ? ACE_STAT_CRYPTO_ERR : ACE_STAT_OK;
    rep.data_len = j->len;
    rep.segments = j->nsegs;
    memcpy(rep.nonce, j->nonce, sizeof rep.nonce);
    memcpy(rep.tag, j->tag, sizeof rep.tag);
    data = j->data;
    data_len = j->len;
    unlock_jobs("fetch-look");

    /* Two-part reply: fixed header + ciphertext, gathered by the kernel. */
    {
        iov_t riov[2];

        SETIOV(&riov[0], &rep, sizeof rep);
        SETIOV(&riov[1], data, data_len);
        if (MsgReplyv(rcvid, EOK, riov, 2) == -1)
            log_errno("MsgReplyv(fetch result)");
    }

    lock_jobs("fetch-release");
    slot_release(j);
    unlock_jobs("fetch-release");
}

static void handle_message(int rcvid, const ace_req_hdr_t *hdr,
                           const struct _msg_info *info)
{
    switch (hdr->type) {
    case ACE_MSG_ENCRYPT_REQUEST:
        accept_request(rcvid, hdr, info);
        break;
    case ACE_MSG_FETCH_RESULT:
        serve_fetch(rcvid, (const ace_fetch_req_t *)hdr);
        break;
    default:
        /* name_open() sends _IO_CONNECT when the global name service is up. */
        if (hdr->type == _IO_CONNECT) {
            if (MsgReply(rcvid, EOK, NULL, 0) == -1)
                log_errno("MsgReply(_IO_CONNECT)");
            break;
        }
        fprintf(stderr, "[ace-server] unknown message type %u from pid %d\n",
                hdr->type, (int)info->pid);
        if (MsgError(rcvid, ENOSYS) == -1)
            log_errno("MsgError(ENOSYS)");
        break;
    }
}

/* ------------------------------------------------------------------ */
/*  Startup / shutdown                                                */
/* ------------------------------------------------------------------ */

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
    /* Wake the receive loop if it is blocked in MsgReceive(). */
    if (g_self_coid != -1)
        (void)MsgSendPulse(g_self_coid, ACE_PULSE_PRIO, ACE_PULSE_SHUTDOWN, 0);
}

int main(int argc, char **argv)
{
    name_attach_t *attach;
    unsigned nthreads = 2;
    pthread_t *tids;
    pthread_mutexattr_t mattr;
    struct sigaction sa;
    int rc;
    int status = EXIT_FAILURE;

    if (argc > 1) {
        char *end = NULL;
        long v = strtol(argv[1], &end, 10);

        if (end == argv[1] || *end != '\0' || v < 1 || v > 32) {
            fprintf(stderr, "usage: %s [worker-threads 1..32]\n", argv[0]);
            return EXIT_FAILURE;
        }
        nthreads = (unsigned)v;
    }

    printf("[ace-server] %s\n", ace_crypto_impl_name());
    printf("[ace-server] %u worker threads, up to %u jobs, %u segments/job\n",
           nthreads, (unsigned)ACE_MAX_JOBS, (unsigned)ACE_SEGMENTS);

    /* ---- synchronisation primitives ---- */
    rc = pthread_mutexattr_init(&mattr);
    if (rc != 0) {
        fprintf(stderr, "[ace-server] pthread_mutexattr_init: %s (%d)\n",
                strerror(rc), rc);
        return EXIT_FAILURE;
    }
    rc = pthread_mutexattr_setprotocol(&mattr, PTHREAD_PRIO_INHERIT);
    if (rc != 0) {
        fprintf(stderr,
                "[ace-server] pthread_mutexattr_setprotocol(PTHREAD_PRIO_INHERIT):"
                " %s (%d) -- this build requires priority inheritance\n",
                strerror(rc), rc);
        (void)pthread_mutexattr_destroy(&mattr);
        return EXIT_FAILURE;
    }
    rc = pthread_mutex_init(&g_lock, &mattr);
    if (rc != 0) {
        fprintf(stderr, "[ace-server] pthread_mutex_init: %s (%d)\n",
                strerror(rc), rc);
        (void)pthread_mutexattr_destroy(&mattr);
        return EXIT_FAILURE;
    }
    rc = pthread_mutexattr_destroy(&mattr);
    if (rc != 0)
        fprintf(stderr, "[ace-server] pthread_mutexattr_destroy: %s (%d)\n",
                strerror(rc), rc);

    rc = pthread_cond_init(&g_work, NULL);
    if (rc != 0) {
        fprintf(stderr, "[ace-server] pthread_cond_init: %s (%d)\n",
                strerror(rc), rc);
        (void)pthread_mutex_destroy(&g_lock);
        return EXIT_FAILURE;
    }

    /* ---- signal handling: clean shutdown on Ctrl-C ---- */
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);            /* cannot fail for a zeroed set */
    if (sigaction(SIGINT, &sa, NULL) == -1) {
        log_errno("sigaction(SIGINT)");
        goto cleanup_sync;
    }
    if (sigaction(SIGTERM, &sa, NULL) == -1) {
        log_errno("sigaction(SIGTERM)");
        goto cleanup_sync;
    }

    /* ---- name registration ---- */
    attach = name_attach(NULL, ACE_SERVER_NAME, 0);
    if (attach == NULL) {
        log_errno("name_attach(\"" ACE_SERVER_NAME "\") -- is another server"
                  " already running?");
        goto cleanup_sync;
    }
    printf("[ace-server] registered name \"%s\" on channel %d\n",
           ACE_SERVER_NAME, attach->chid);

    g_self_coid = ConnectAttach(0, 0, attach->chid, _NTO_SIDE_CHANNEL, 0);
    if (g_self_coid == -1) {
        log_errno("ConnectAttach(self channel)");
        goto cleanup_name;
    }

    /* ---- worker pool ---- */
    tids = calloc(nthreads, sizeof *tids);
    if (tids == NULL) {
        log_errno("calloc(thread ids)");
        goto cleanup_self;
    }
    for (unsigned i = 0; i < nthreads; i++) {
        rc = pthread_create(&tids[i], NULL, worker_main, (void *)(uintptr_t)i);
        if (rc != 0) {
            fprintf(stderr, "[ace-server] pthread_create(%u): %s (%d)\n",
                    i, strerror(rc), rc);
            /* Ask the workers that did start to leave, then join them. */
            g_stop = 1;
            lock_jobs("startup-fail");
            (void)pthread_cond_broadcast(&g_work);
            unlock_jobs("startup-fail");
            for (unsigned k = 0; k < i; k++)
                if (pthread_join(tids[k], NULL) != 0)
                    log_errno("pthread_join(startup failure)");
            free(tids);
            goto cleanup_self;
        }
    }
    status = EXIT_SUCCESS;

    /* ---- receive loop ---- */
    for (;;) {
        union {
            ace_req_hdr_t hdr;
            struct _pulse pulse;
        } in;
        struct _msg_info info;
        int rcvid;

        memset(&in, 0, sizeof in);
        memset(&info, 0, sizeof info);
        rcvid = MsgReceive(attach->chid, &in, sizeof in.hdr, &info);
        if (rcvid == -1) {
            int e = errno;

            if (e == EINTR) {
                if (g_stop)
                    break;
                continue;
            }
            fprintf(stderr, "[ace-server] MsgReceive: %s (%d)\n", strerror(e), e);
            status = EXIT_FAILURE;
            break;
        }
        if (rcvid == 0) {                       /* pulse on our own channel */
            switch (in.pulse.code) {
            case ACE_PULSE_SHUTDOWN:
                goto shutdown;
            case _PULSE_CODE_DISCONNECT:
                /* A client vanished. We hold no unsent replies, so there is
                 * nothing to wake up here; the fallback coid of any job it
                 * owned dies with that job (documented limitation: such a
                 * job stays in the table until the server exits). */
                printf("[ace-server] connection %d disconnected\n",
                       (int)in.pulse.value.sival_int);
                break;
            case _PULSE_CODE_UNBLOCK:
                break;                          /* we never leave sends held */
            default:
                printf("[ace-server] unexpected pulse code %d\n", in.pulse.code);
                break;
            }
            continue;
        }
        handle_message(rcvid, &in.hdr, &info);
    }

shutdown:
    printf("[ace-server] shutting down\n");
    g_stop = 1;
    lock_jobs("shutdown");
    (void)pthread_cond_broadcast(&g_work);
    unlock_jobs("shutdown");
    for (unsigned i = 0; i < nthreads; i++) {
        rc = pthread_join(tids[i], NULL);
        if (rc != 0)
            fprintf(stderr, "[ace-server] pthread_join(%u): %s (%d)\n",
                    i, strerror(rc), rc);
    }
    free(tids);
    {
        unsigned leaked = 0;

        lock_jobs("shutdown-jobs");
        for (unsigned i = 0; i < ACE_MAX_JOBS; i++) {
            if (g_jobs[i].state != JOB_FREE && g_jobs[i].data != NULL) {
                leaked++;
                slot_release(&g_jobs[i]);
            }
        }
        unlock_jobs("shutdown-jobs");
        if (leaked > 0)
            printf("[ace-server] released %u job(s) still holding data\n", leaked);
    }

cleanup_self:
    if (ConnectDetach(g_self_coid) == -1)
        log_errno("ConnectDetach(self channel)");
    g_self_coid = -1;
cleanup_name:
    if (name_detach(attach, 0) == -1)
        log_errno("name_detach");
cleanup_sync:
    if (pthread_cond_destroy(&g_work) != 0)
        log_errno("pthread_cond_destroy");
    if (pthread_mutex_destroy(&g_lock) != 0)
        log_errno("pthread_mutex_destroy");

    return status;
}
