/*
 * hostcheck/qnx_stub.h -- declarations only, for `gcc -fsyntax-only` on a
 * non-QNX host. This is NOT part of the QNX build and is never compiled into
 * the binaries; it exists so that argument counts, struct field names and
 * typos in server.c/client.c are caught off-target. The real prototypes come
 * from the QNX SDP headers (verified against the QNX 7.1 C Library Reference).
 */
#ifndef ACE_QNX_STUB_H
#define ACE_QNX_STUB_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC 1
#endif

typedef struct {
    void  *iov_base;
    size_t iov_len;
} iov_t;

#define SETIOV(iov, addr, len) \
    do { (iov)->iov_base = (void *)(addr); (iov)->iov_len = (size_t)(len); } while (0)

union sigval {
    int   sival_int;
    void *sival_ptr;
};

#define SIGEV_PULSE    1
#define SIGEV_UNBLOCK  2

struct sigevent {
    int             sigev_notify;
    int             sigev_signo;
    union sigval    sigev_value;
    int             sigev_coid;
    int             sigev_priority;
    short           sigev_code;
};

#define SIGEV_PULSE_INIT(ev, c, p, co, v)                 \
    do {                                                  \
        (ev)->sigev_notify   = SIGEV_PULSE;               \
        (ev)->sigev_coid     = (c);                       \
        (ev)->sigev_priority = (p);                       \
        (ev)->sigev_code     = (co);                      \
        (ev)->sigev_value.sival_int = (v);                \
    } while (0)

#define SIGEV_UNBLOCK_INIT(ev) do { (ev)->sigev_notify = SIGEV_UNBLOCK; } while (0)

/* Real QNX also sets SIGEV_FLAG_SIVAL_INT in sigev_notify; the stub has no
 * flag bits to set, so only the sival_int storage difference matters here. */
#define SIGEV_PULSE_INT_INIT(ev, c, p, co, v)             \
    do {                                                  \
        (ev)->sigev_notify   = SIGEV_PULSE;               \
        (ev)->sigev_coid     = (c);                       \
        (ev)->sigev_priority = (p);                       \
        (ev)->sigev_code     = (co);                      \
        (ev)->sigev_value.sival_int = (v);                \
    } while (0)

struct _pulse {
    uint16_t     type;
    uint16_t     subtype;
    int8_t       code;
    uint8_t      zero[3];
    union sigval value;
    int32_t      scoid;
};

struct _msg_info {
    uint32_t pid;
    uint32_t tid;
    int32_t  chid;
    int32_t  scoid;
    int32_t  coid;
    int32_t  msglen;
    int32_t  srcmsglen;
    int32_t  dstmsglen;
    uint32_t flags;
    uint16_t priority;
};

#define _NTO_SIDE_CHANNEL        0x80000000u
#define _NTO_TIMEOUT_RECEIVE     0x0001
#define _PULSE_CODE_DISCONNECT   (-33)
#define _PULSE_CODE_UNBLOCK      (-32)
#define _IO_CONNECT              0x10

typedef struct {
    void *dpp;
    int   chid;
    int   mntid;
    int   zero[2];
} name_attach_t;

/* QNX returns EOK (0) from message functions; the host's errno.h has no EOK. */
#ifndef EOK
#define EOK 0
#endif

/* The host's <signal.h> may not be POSIX; these exist on QNX Neutrino. */
struct sigaction {
    void (*sa_handler)(int);
    unsigned long sa_mask;
    int sa_flags;
};
int sigemptyset(unsigned long *set);
int sigaction(int sig, const struct sigaction *act, struct sigaction *oldact);

/* kernel calls */
int     MsgReceive(int chid, void *msg, size_t bytes, struct _msg_info *info);
int     MsgReceivePulse(int chid, void *pulse, size_t bytes,
                        struct _msg_info *info);
int     MsgReply(int rcvid, long status, const void *msg, size_t bytes);
int     MsgReplyv(int rcvid, long status, const iov_t *riov, size_t rparts);
int     MsgReadv(int rcvid, const iov_t *riov, size_t rparts, size_t offset);
int     MsgError(int rcvid, int err);
long    MsgSendv(int coid, const iov_t *siov, size_t sparts,
                 const iov_t *riov, size_t rparts);
int     MsgSendPulse(int coid, int priority, int code, int value);
int     MsgDeliverEvent(int rcvid, const struct sigevent *event);
int     MsgRegisterEvent(struct sigevent *event, int coid);
int     ChannelCreate(unsigned flags);
int     ChannelDestroy(int chid);
int     ConnectAttach(uint32_t nd, pid_t pid, int chid, unsigned index,
                      int flags);
int     ConnectDetach(int coid);
int     TimerTimeout(clockid_t id, int flags, const struct sigevent *notify,
                     const uint64_t *ntime, uint64_t *otime);

/* name service */
name_attach_t *name_attach(void *dpp, const char *path, unsigned flags);
int            name_detach(name_attach_t *att, unsigned flags);
int            name_open(const char *name, int flags);
int            name_close(int coid);

#endif /* ACE_QNX_STUB_H */
