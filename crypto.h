/*
 * crypto.h -- ACE (AES Concurrent Encryption service)
 *
 * Thin crypto layer: AES-256-CTR (encrypt == decrypt) plus HMAC-SHA256 for
 * integrity. Two implementations live in crypto.c, selected at build time:
 *
 *   default        : self-contained AES-256 + SHA-256 (no external deps, works
 *                    on any QNX SDP target image, even one without OpenSSL)
 *   -DACE_USE_OPENSSL : libcrypto EVP + HMAC, if OpenSSL is in your image
 *
 * Counter layout (shared contract between client and server):
 *   128-bit counter block = nonce[8] || big-endian uint64 block counter
 *   Segment `s` of a job starts its counter at  s * blocks_per_seg, where
 *   blocks_per_seg = seg_size / 16 and seg_size comes from ace_layout().
 *   Because every segment owns a disjoint block range, segments can be
 *   encrypted independently, in any order, by any thread.
 */
#ifndef ACE_CRYPTO_H
#define ACE_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define ACE_CRYPTO_KEY_LEN   32   /* AES-256 key, also the HMAC key size used */
#define ACE_CRYPTO_NONCE_LEN  8   /* fixed half of the counter block          */
#define ACE_CRYPTO_TAG_LEN   32   /* HMAC-SHA256 output                       */

/*
 * Encrypt or decrypt `len` bytes in place. Returns 0 on success, -1 on
 * failure (errno set where the implementation can set it).
 */
int ace_ctr_crypt(const uint8_t key[ACE_CRYPTO_KEY_LEN],
                  const uint8_t nonce[ACE_CRYPTO_NONCE_LEN],
                  uint64_t block_counter,
                  uint8_t *buf, size_t len);

/*
 * BENCHMARK BASELINE ONLY -- not a secure mode, never the default. Byte i of
 * the stream is key[(block_offset*16 + i) % key_len], so a segment streamed
 * at its own block_offset is independent of position, exactly like the CTR
 * segments. Its cost is the memcpy floor of the machine, which is the point.
 */
void ace_xor_stream(const uint8_t *key, size_t key_len,
                    uint8_t *buf, size_t len, uint64_t block_offset);

/*
 * HMAC-SHA256 over the logical concatenation of a[0..alen) and b[0..blen).
 * Two parts because the server tags (nonce || ciphertext) without copying the
 * multi-megabyte payload into a temporary buffer. Returns 0 on success.
 */
int ace_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *a, size_t alen,
                    const uint8_t *b, size_t blen,
                    uint8_t tag[ACE_CRYPTO_TAG_LEN]);

/* Constant-time comparison of two tags. Returns 1 if equal, 0 otherwise. */
int ace_tag_equal(const uint8_t a[ACE_CRYPTO_TAG_LEN],
                  const uint8_t b[ACE_CRYPTO_TAG_LEN]);

/* Which implementation got compiled in, for the startup banner. */
const char *ace_crypto_impl_name(void);

#endif /* ACE_CRYPTO_H */
