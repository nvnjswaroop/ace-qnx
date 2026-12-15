/*
 * message.h -- ACE (AES Concurrent Encryption service)
 *
 * The single source of truth for the client<->server wire format. Both
 * server.c and client.c include this file and nothing else defines message
 * layouts, so the two processes can never drift apart.
 *
 * Protocol (all messages are QNX Neutrino messages on channel "ace_encrypt"):
 *
 *  1. client -> server : ACE_MSG_ENCRYPT_REQUEST
 *        IOV part 0: ace_req_hdr_t          (fixed header, carries the sigevent)
 *        IOV part 1: plaintext              (>= 64 KB, up to ACE_MAX_PAYLOAD)
 *     server -> client : ace_acc_reply_t     (early "accepted" reply)
 *
 *  2. server -> client : SIGEV_PULSE, code ACE_PULSE_JOB_DONE, value = job_id
 *     delivered with MsgDeliverEvent() once every segment is encrypted.
 *
 *  3. client -> server : ACE_MSG_FETCH_RESULT (one part: ace_fetch_req_t)
 *     server -> client : MsgReplyv with two parts
 *        IOV part 0: ace_fetch_reply_t      (status, len, nonce, HMAC tag)
 *        IOV part 1: ciphertext
 */
#ifndef ACE_MESSAGE_H
#define ACE_MESSAGE_H

#include <stdint.h>
/* struct sigevent and the SIGEV_*_INIT macros live here (see the QNX
 * "sigevent" C Library Reference page). sys/neutrino.h pulls this in too,
 * but message.h must stand alone for the hostcheck build. */
#include <sys/siginfo.h>

#include "crypto.h"

/* ---------------------------------------------------------------- */
/*  Tunables                                                         */
/* ---------------------------------------------------------------- */

/* Name registered by name_attach() / opened by name_open(). */
#define ACE_SERVER_NAME        "ace_encrypt"

/* Payload limits. ACE_MIN_PAYLOAD is the hackathon's "at least 64 KB". */
#define ACE_MIN_PAYLOAD        (64u * 1024u)
#define ACE_MAX_PAYLOAD        (8u * 1024u * 1024u)   /* hard server limit */

/* Segments per job: the unit of parallel work. Fixed so that every payload
 * size gets the same amount of parallelism, including the 64 KB minimum. */
#define ACE_SEGMENTS           16u

/* Simultaneous in-flight jobs. Must be >= the number of concurrent clients
 * you want to support; 3 clients is the requirement, 8 gives headroom. */
#define ACE_MAX_JOBS           8u

/* Client-chosen pulse code (any positive value; <= 0 is reserved by the OS). */
#define ACE_PULSE_JOB_DONE     42
/* Server-private pulse code used to wake the receive loop on SIGINT. */
#define ACE_PULSE_SHUTDOWN     43

/* Pulse priority. A fixed value is used instead of SIGEV_PULSE_PRIO_INHERIT
 * because the event is delivered by a *different* process (the server), so
 * "inherit" would mean the server's worker priority, not the client's.
 * Change this knob if your target runs pulses at a different priority range. */
#define ACE_PULSE_PRIO         10

/* Timeouts, both measured on CLOCK_MONOTONIC (see client.c). */
#define ACE_CONNECT_TIMEOUT_S  10
#define ACE_RESULT_TIMEOUT_S   10

/* ---------------------------------------------------------------- */
/*  Status codes (uint16_t in the reply headers)                     */
/* ---------------------------------------------------------------- */
enum ace_status {
    ACE_STAT_OK          = 0,  /* accepted / result ready                  */
    ACE_STAT_BAD_LENGTH  = 1,  /* data_len outside [MIN, MAX]              */
    ACE_STAT_BAD_JOB_ID  = 2,  /* job id in use, or zero                   */
    ACE_STAT_NO_SLOT     = 3,  /* all ACE_MAX_JOBS slots busy              */
    ACE_STAT_READ_FAILED = 4,  /* MsgReadv returned a short payload        */
    ACE_STAT_NO_MEMORY   = 5,  /* malloc failed                            */
    ACE_STAT_NO_JOB      = 6,  /* fetch: unknown job id                    */
    ACE_STAT_NOT_READY   = 7,  /* fetch: job still encrypting              */
    ACE_STAT_CRYPTO_ERR  = 8,  /* encryption failed inside a worker        */
    ACE_STAT_BAD_MODE    = 9   /* request asked for an unknown cipher mode  */
};

/* ---------------------------------------------------------------- */
/*  Message types                                                   */
/* ---------------------------------------------------------------- */
#define ACE_MSG_ENCRYPT_REQUEST 1u
#define ACE_MSG_FETCH_RESULT    2u

/* Cipher mode per request. AES is the default and the only secure one; the
 * XOR baseline exists purely for benchmark comparison (spec: "keep a plain
 * XOR mode only as a baseline"). */
#define ACE_MODE_AES            0u
#define ACE_MODE_XOR            1u

/* ---------------------------------------------------------------- */
/*  Message layouts                                                 */
/* ---------------------------------------------------------------- */

/*
 * Request: part 0 of a two-part MsgSendv.
 *
 * `event` is the client's SIGEV_PULSE sigevent *after* MsgRegisterEvent() has
 * turned it into a kernel handle. The server only passes it back to
 * MsgDeliverEvent() and never inspects it (see message.h notes in README).
 *
 * `pulse_chid` is the client's own channel. It is not needed by the primary
 * event path; it exists so the server can fall back to a direct
 * ConnectAttach()+MsgSendPulse() if a QNX version refuses MsgDeliverEvent()
 * on an already-replied rcvid.
 */
typedef struct ace_req_hdr {
    uint16_t        type;        /* ACE_MSG_ENCRYPT_REQUEST                    */
    uint16_t        reserved;    /* 0                                          */
    uint32_t        data_len;    /* payload byte count, >= ACE_MIN_PAYLOAD     */
    uint32_t        job_id;      /* client chosen, echoed in the completion pulse */
    uint32_t        pulse_chid;  /* client channel for the fallback pulse path  */
    uint8_t         mode;        /* ACE_MODE_AES / ACE_MODE_XOR                 */
    uint8_t         nonce[ACE_CRYPTO_NONCE_LEN]; /* CTR nonce, client chosen    */
    struct sigevent event;       /* registered SIGEV_PULSE handle               */
} ace_req_hdr_t;

/* Early reply to ACE_MSG_ENCRYPT_REQUEST. */
typedef struct ace_acc_reply {
    uint16_t type;               /* ACE_MSG_ENCRYPT_REQUEST (echo)             */
    uint16_t status;             /* enum ace_status                            */
    uint32_t job_id;             /* echo                                       */
    uint32_t data_len;           /* bytes accepted (0 when status != OK)       */
    uint32_t segments;           /* segments this job was split into           */
} ace_acc_reply_t;

/* Fetch request: the whole message, one part. */
typedef struct ace_fetch_req {
    uint16_t type;               /* ACE_MSG_FETCH_RESULT                       */
    uint16_t reserved;
    uint32_t job_id;
} ace_fetch_req_t;

/* Fetch reply part 0; part 1 of the MsgReplyv is the ciphertext itself. */
typedef struct ace_fetch_reply {
    uint16_t type;               /* ACE_MSG_FETCH_RESULT (echo)                */
    uint16_t status;             /* enum ace_status                            */
    uint32_t job_id;
    uint32_t data_len;           /* ciphertext length                          */
    uint32_t segments;
    uint8_t  nonce[ACE_CRYPTO_NONCE_LEN];
    uint8_t  tag[ACE_CRYPTO_TAG_LEN];   /* HMAC-SHA256 over nonce||ciphertext  */
} ace_fetch_reply_t;

/* ---------------------------------------------------------------- */
/*  Segment layout -- shared maths, one implementation               */
/* ---------------------------------------------------------------- */

/*
 * Split a payload into ACE_SEGMENTS block-aligned segments. Both sides call
 * this, so the server's counter offsets and the client's verification always
 * agree. seg_size is rounded up to a whole AES block so that a segment never
 * straddles a counter block boundary; nsegs is therefore <= ACE_SEGMENTS.
 */
static inline void ace_layout(uint32_t data_len, uint32_t *seg_size,
                              uint32_t *nsegs, uint64_t *blocks_per_seg)
{
    uint32_t s = (data_len + ACE_SEGMENTS - 1u) / ACE_SEGMENTS;

    s = (s + 15u) & ~15u;                 /* round up to 16 bytes */
    if (s == 0)
        s = 16;
    *seg_size = s;
    *nsegs = (data_len + s - 1u) / s;
    if (*nsegs == 0)
        *nsegs = 1;
    *blocks_per_seg = s / 16u;
}

#endif /* ACE_MESSAGE_H */
