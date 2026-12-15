/*
 * crypto_selftest.c -- host-side proof for crypto.c.
 *
 * Runs on any POSIX/Win32 box with a C compiler; it needs nothing from QNX:
 *
 *     cc -O2 -Wall -Wextra -o crypto_selftest crypto.c crypto_selftest.c
 *     ./crypto_selftest
 *
 * Vectors: NIST SP 800-38A F.5.5 (CTR-AES256), FIPS-197 C.3 (AES-256 block),
 * RFC 4231 (HMAC-SHA256), plus the segment-independence property that the
 * server's per-segment counter offsets rely on.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"

static int g_fail;

static void hex(const uint8_t *p, size_t n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i]     = digits[p[i] >> 4];
        out[2 * i + 1] = digits[p[i] & 0x0f];
    }
    out[2 * n] = '\0';
}

static void unhex(const char *s, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        sscanf(s + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void check(const char *what, const uint8_t *got, const char *want_hex,
                  size_t len)
{
    char g[2 * 256 + 1];
    hex(got, len, g);
    if (strcmp(g, want_hex) == 0) {
        printf("  PASS  %-42s %s\n", what, g);
    } else {
        printf("  FAIL  %-42s\n        got  %s\n        want %s\n", what, g,
               want_hex);
        g_fail++;
    }
}

static void check_true(const char *what, int cond)
{
    printf("  %s  %s\n", cond ? "PASS" : "FAIL", what);
    if (!cond)
        g_fail++;
}

/* FIPS-197 appendix C.3: AES-256 single block. Encrypting 16 zero bytes in
 * CTR mode with counter = nonce||ctr yields E(counter block) directly. */
static void test_aes256_block(void)
{
    uint8_t key[32], nonce[8], buf[16] = { 0 };
    char out[33];

    unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
          key, 32);
    /* counter block 00112233445566778899aabbccddeeff */
    unhex("0011223344556677", nonce, 8);
    if (ace_ctr_crypt(key, nonce, 0x8899aabbccddeeffull, buf, 16) != 0) {
        printf("  FAIL  aes256 block: ace_ctr_crypt returned error\n");
        g_fail++;
        return;
    }
    hex(buf, 16, out);
    check("FIPS-197 C.3 AES-256 block", buf,
          "8ea2b7ca516745bfeafc49904b496089", 16);
}

/* NIST SP 800-38A F.5.5: CTR-AES256.Encrypt */
static void test_ctr_aes256(void)
{
    uint8_t key[32], nonce[8], buf[64];
    uint8_t orig[64];

    unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
          key, 32);
    unhex("f0f1f2f3f4f5f6f7", nonce, 8);
    unhex("6bc1bee22e409f96e93d7e117393172a"
          "ae2d8a571e03ac9c9eb76fac45af8e51"
          "30c81c46a35ce411e5fbc1191a0a52ef"
          "f69f2445df4f9b17ad2b417be66c3710", buf, 64);
    memcpy(orig, buf, 64);

    if (ace_ctr_crypt(key, nonce, 0xf8f9fafbfcfdfeffull, buf, 64) != 0) {
        printf("  FAIL  CTR-AES256: ace_ctr_crypt returned error\n");
        g_fail++;
        return;
    }
    check("SP 800-38A F.5.5 CTR-AES256 (4 blocks)", buf,
          "601ec313775789a5b7a7f504bbf3d228"
          "f443e3ca4d62b59aca84e990cacaf5c5"
          "2b0930daa23de94ce87017ba2d84988d"
          "dfc9c58db67aada613c2dd08457941a6", 64);

    /* CTR is its own inverse */
    if (ace_ctr_crypt(key, nonce, 0xf8f9fafbfcfdfeffull, buf, 64) != 0) {
        printf("  FAIL  CTR round-trip: ace_ctr_crypt returned error\n");
        g_fail++;
        return;
    }
    check_true("CTR decrypt restores plaintext", memcmp(buf, orig, 64) == 0);
}

/* RFC 4231 HMAC-SHA256 test cases 1 and 2. */
static void test_hmac(void)
{
    uint8_t key[64], data[64], tag[32];
    char text[128];
    char taghex[65];
    char want[512];

    /* case 1: key = 20 x 0x0b, data = "Hi There" */
    memset(key, 0x0b, 20);
    if (ace_hmac_sha256(key, 20, (const uint8_t *)"Hi There", 8, NULL, 0, tag) != 0) {
        printf("  FAIL  HMAC case 1 returned error\n");
        g_fail++;
        return;
    }
    hex(tag, 32, taghex);
    snprintf(want, sizeof want,
             "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    check_true("RFC 4231 case 1 (key=20x0b, \"Hi There\")",
               strcmp(taghex, want) == 0);
    if (strcmp(taghex, want) != 0)
        printf("        got %s\n", taghex);

    /* case 2: key = "Jefe" */
    if (ace_hmac_sha256((const uint8_t *)"Jefe", 4,
                        (const uint8_t *)"what do ya want for nothing?", 28,
                        NULL, 0, tag) != 0) {
        printf("  FAIL  HMAC case 2 returned error\n");
        g_fail++;
        return;
    }
    hex(tag, 32, taghex);
    check_true("RFC 4231 case 2 (key=\"Jefe\")",
               strcmp(taghex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0);
    if (strcmp(taghex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") != 0)
        printf("        got %s\n", taghex);

    /* two-part input must equal the same bytes hashed as one part:
     * this is the property the server uses to tag (nonce || ciphertext). */
    memset(key, 0xaa, 32);
    memset(data, 0xdd, 50);
    {
        uint8_t t_split[32], t_whole[32];

        if (ace_hmac_sha256(key, 32, data, 3, data + 3, 47, t_split) != 0 ||
            ace_hmac_sha256(key, 32, data, 50, NULL, 0, t_whole) != 0) {
            printf("  FAIL  HMAC split-input returned error\n");
            g_fail++;
            return;
        }
        check_true("HMAC two-part input == one-part input",
                   memcmp(t_split, t_whole, 32) == 0);
    }

    (void)text;
}

/* The property the whole parallel design depends on: encrypting a buffer
 * segment by segment, each with its own counter base, must produce exactly
 * the same bytes as encrypting it as one stream. */
static void test_segment_independence(void)
{
    enum { LEN = 64 * 1024, SEGS = 16 };
    uint8_t key[32], nonce[8];
    uint8_t *whole = malloc(LEN);
    uint8_t *part = malloc(LEN);
    uint32_t seg_size = 4096;                 /* LEN / SEGS, block aligned */
    uint64_t blocks_per_seg = seg_size / 16;

    if (whole == NULL || part == NULL) {
        printf("  FAIL  segment test: out of memory\n");
        g_fail++;
        free(whole);
        free(part);
        return;
    }
    for (int i = 0; i < LEN; i++)
        whole[i] = (uint8_t)(i * 31 + 7);
    memcpy(part, whole, LEN);
    memset(key, 0x11, sizeof key);
    memset(nonce, 0x22, sizeof nonce);

    if (ace_ctr_crypt(key, nonce, 0, whole, LEN) != 0) {
        printf("  FAIL  segment test: whole-buffer encrypt failed\n");
        g_fail++;
        free(whole);
        free(part);
        return;
    }
    for (uint32_t s = 0; s < SEGS; s++) {
        if (ace_ctr_crypt(key, nonce, (uint64_t)s * blocks_per_seg,
                          part + (size_t)s * seg_size, seg_size) != 0) {
            printf("  FAIL  segment test: segment %u failed\n", s);
            g_fail++;
            free(whole);
            free(part);
            return;
        }
    }
    check_true("16 independent segments == one stream (counter offsets)",
               memcmp(whole, part, LEN) == 0);

    /* and an odd length (not a multiple of 16) must still round-trip */
    {
        uint8_t *odd = malloc(1000);
        uint8_t *copy = malloc(1000);

        if (odd == NULL || copy == NULL) {
            printf("  FAIL  odd-length test: out of memory\n");
            g_fail++;
        } else {
            for (int i = 0; i < 1000; i++)
                odd[i] = (uint8_t)i;
            memcpy(copy, odd, 1000);
            if (ace_ctr_crypt(key, nonce, 0, odd, 1000) != 0 ||
                ace_ctr_crypt(key, nonce, 0, odd, 1000) != 0) {
                printf("  FAIL  odd-length round trip errored\n");
                g_fail++;
            } else {
                check_true("odd length (1000 bytes) round-trips",
                           memcmp(odd, copy, 1000) == 0);
            }
            free(odd);
            free(copy);
        }
    }
    free(whole);
    free(part);
}

/* The baseline mode must obey the same segment-independence rule as CTR,
 * or a benchmark comparison would be measuring two different workloads. */
static void test_xor_baseline(void)
{
    enum { LEN = 64 * 1024, SEGS = 16 };
    uint8_t key[32], *whole = malloc(LEN), *part = malloc(LEN),
            *orig = malloc(LEN);

    if (whole == NULL || part == NULL || orig == NULL) {
        printf("  FAIL  xor baseline: out of memory\n");
        g_fail++;
        free(whole);
        free(part);
        free(orig);
        return;
    }
    for (int i = 0; i < LEN; i++)
        orig[i] = (uint8_t)(i * 13 + 5);
    memcpy(whole, orig, LEN);
    memcpy(part, orig, LEN);
    memset(key, 0x5c, sizeof key);

    ace_xor_stream(key, sizeof key, whole, LEN, 0);
    for (uint32_t s = 0; s < SEGS; s++)
        ace_xor_stream(key, sizeof key, part + (size_t)s * 4096, 4096,
                       (uint64_t)s * 256u);
    check_true("XOR baseline: 16 independent segments == one stream",
               memcmp(whole, part, LEN) == 0);

    ace_xor_stream(key, sizeof key, part, LEN, 0);    /* self-inverse */
    check_true("XOR baseline: round-trip restores plaintext",
               memcmp(part, orig, LEN) == 0);
    free(whole);
    free(part);
    free(orig);
}

static void test_tag_equal(void)
{
    uint8_t a[32], b[32];

    memset(a, 0x5a, 32);
    memcpy(b, a, 32);
    check_true("ace_tag_equal: equal tags compare equal", ace_tag_equal(a, b) == 1);
    b[31] ^= 0x01;
    check_true("ace_tag_equal: one-bit flip is rejected", ace_tag_equal(a, b) == 0);
    b[31] ^= 0x01;
    b[0] ^= 0x80;
    check_true("ace_tag_equal: first-byte flip is rejected", ace_tag_equal(a, b) == 0);
}

int main(void)
{
    printf("ACE crypto self-test -- %s\n", ace_crypto_impl_name());

    test_aes256_block();
    test_ctr_aes256();
    test_hmac();
    test_segment_independence();
    test_xor_baseline();
    test_tag_equal();

    if (g_fail == 0) {
        printf("\nALL CRYPTO TESTS PASSED\n");
        return EXIT_SUCCESS;
    }
    printf("\n%d CRYPTO TEST(S) FAILED\n", g_fail);
    return EXIT_FAILURE;
}
