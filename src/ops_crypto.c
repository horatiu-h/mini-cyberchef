/* mini-cyberchef: symmetric ciphers (AES, DES, 3DES, Blowfish, RC4, ChaCha20, Salsa20),
 * block cipher modes, OpenSSL `enc` compatible container, Fernet, bcrypt and JWT signing. */
#define _GNU_SOURCE
#include "hash.h"
#include "mcc.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

void evp_bytes_to_key(const hash_alg *h, const uint8_t *pw, size_t pwlen, const uint8_t *salt, size_t slen,
                      uint32_t iters, uint8_t *out, size_t outlen);

/* ======================= AES ======================= */
static uint8_t SBOX[256], INV_SBOX[256];

static uint8_t xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b));
}

static uint8_t gmul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b) {
        if (b & 1)
            r ^= a;
        a = xtime(a);
        b >>= 1;
    }
    return r;
}

static void aes_tables(void)
{
    static int done;
    if (done)
        return;
    /* multiplicative inverse via exponentiation by 3 (generator) */
    uint8_t p = 1, q = 1;
    do {
        p = p ^ (uint8_t)(p << 1) ^ (uint8_t)((p & 0x80) ? 0x1B : 0); /* p *= 3 */
        q ^= (uint8_t)(q << 1); /* q /= 3 */
        q ^= (uint8_t)(q << 2);
        q ^= (uint8_t)(q << 4);
        if (q & 0x80)
            q ^= 0x09;
        uint8_t x = q ^ (uint8_t)((q << 1) | (q >> 7)) ^ (uint8_t)((q << 2) | (q >> 6)) ^
                    (uint8_t)((q << 3) | (q >> 5)) ^ (uint8_t)((q << 4) | (q >> 4));
        SBOX[p] = x ^ 0x63;
    } while (p != 1);
    SBOX[0] = 0x63;
    for (int i = 0; i < 256; i++)
        INV_SBOX[SBOX[i]] = (uint8_t)i;
    done = 1;
}

typedef struct {
    uint8_t rk[240];
    int nr;
} aes_ctx;

static void aes_setkey(aes_ctx *c, const uint8_t *key, size_t klen)
{
    aes_tables();
    int nk = (int)klen / 4;
    c->nr = nk + 6;
    memcpy(c->rk, key, klen);
    uint8_t rcon = 1;
    for (int i = nk; i < 4 * (c->nr + 1); i++) {
        uint8_t t[4];
        memcpy(t, c->rk + 4 * (i - 1), 4);
        if (i % nk == 0) {
            uint8_t u = t[0];
            t[0] = SBOX[t[1]] ^ rcon;
            t[1] = SBOX[t[2]];
            t[2] = SBOX[t[3]];
            t[3] = SBOX[u];
            rcon = xtime(rcon);
        } else if (nk > 6 && i % nk == 4) {
            for (int k = 0; k < 4; k++)
                t[k] = SBOX[t[k]];
        }
        for (int k = 0; k < 4; k++)
            c->rk[4 * i + k] = c->rk[4 * (i - nk) + k] ^ t[k];
    }
}

static void aes_encrypt_block(const void *vc, const uint8_t *in, uint8_t *out)
{
    const aes_ctx *c = vc;
    uint8_t s[16];
    for (int i = 0; i < 16; i++)
        s[i] = in[i] ^ c->rk[i];
    for (int r = 1; r <= c->nr; r++) {
        uint8_t t[16];
        for (int i = 0; i < 16; i++) /* SubBytes + ShiftRows */
            t[i] = SBOX[s[(i + 4 * (i % 4)) % 16]];
        if (r != c->nr) {
            for (int col = 0; col < 4; col++) {
                uint8_t *a = t + 4 * col;
                uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], x = a0 ^ a1 ^ a2 ^ a3;
                a[0] ^= x ^ xtime(a0 ^ a1);
                a[1] ^= x ^ xtime(a1 ^ a2);
                a[2] ^= x ^ xtime(a2 ^ a3);
                a[3] ^= x ^ xtime(a3 ^ a0);
            }
        }
        for (int i = 0; i < 16; i++)
            s[i] = t[i] ^ c->rk[16 * r + i];
    }
    memcpy(out, s, 16);
}

static void aes_decrypt_block(const void *vc, const uint8_t *in, uint8_t *out)
{
    const aes_ctx *c = vc;
    uint8_t s[16];
    for (int i = 0; i < 16; i++)
        s[i] = in[i] ^ c->rk[16 * c->nr + i];
    for (int r = c->nr - 1; r >= 0; r--) {
        uint8_t t[16];
        for (int i = 0; i < 16; i++) /* InvShiftRows + InvSubBytes */
            t[(i + 4 * (i % 4)) % 16] = INV_SBOX[s[i]];
        for (int i = 0; i < 16; i++)
            t[i] ^= c->rk[16 * r + i];
        if (r) {
            for (int col = 0; col < 4; col++) {
                uint8_t *a = t + 4 * col;
                uint8_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
                a[0] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
                a[1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
                a[2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
                a[3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
            }
        }
        memcpy(s, t, 16);
    }
    memcpy(out, s, 16);
}

/* ======================= DES / 3DES ======================= */
static const uint8_t DES_IP[64] = {58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
                                   62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
                                   57, 49, 41, 33, 25, 17, 9,  1, 59, 51, 43, 35, 27, 19, 11, 3,
                                   61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7};
static const uint8_t DES_E[48] = {32, 1,  2,  3,  4,  5,  4,  5,  6,  7,  8,  9,  8,  9,  10, 11,
                                  12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21,
                                  22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1};
static const uint8_t DES_P[32] = {16, 7, 20, 21, 29, 12, 28, 17, 1,  15, 23, 26, 5,  18, 31, 10,
                                  2,  8, 24, 14, 32, 27, 3,  9,  19, 13, 30, 6,  22, 11, 4,  25};
static const uint8_t DES_PC1[56] = {57, 49, 41, 33, 25, 17, 9,  1,  58, 50, 42, 34, 26, 18,
                                    10, 2,  59, 51, 43, 35, 27, 19, 11, 3,  60, 52, 44, 36,
                                    63, 55, 47, 39, 31, 23, 15, 7,  62, 54, 46, 38, 30, 22,
                                    14, 6,  61, 53, 45, 37, 29, 21, 13, 5,  28, 20, 12, 4};
static const uint8_t DES_PC2[48] = {14, 17, 11, 24, 1,  5,  3,  28, 15, 6,  21, 10, 23, 19, 12, 4,
                                    26, 8,  16, 7,  27, 20, 13, 2,  41, 52, 31, 37, 47, 55, 30, 40,
                                    51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32};
static const uint8_t DES_SHIFTS[16] = {1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1};
static const uint8_t DES_S[8][64] = {
    {14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13},
    {15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9},
    {10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12},
    {7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14},
    {2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3},
    {12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13},
    {4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12},
    {13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11},
};

typedef struct {
    uint64_t sk[16];
} des_key;

typedef struct {
    des_key k[3];
    int triple;
} des_ctx;

static uint64_t permute(uint64_t in, const uint8_t *tab, int n, int inbits)
{
    uint64_t out = 0;
    for (int i = 0; i < n; i++)
        out = (out << 1) | ((in >> (inbits - tab[i])) & 1);
    return out;
}

static void des_keysched(des_key *k, const uint8_t *key)
{
    uint64_t kk = 0;
    for (int i = 0; i < 8; i++)
        kk = (kk << 8) | key[i];
    uint64_t cd = permute(kk, DES_PC1, 56, 64);
    uint32_t c = (uint32_t)(cd >> 28) & 0x0FFFFFFF, d = (uint32_t)cd & 0x0FFFFFFF;
    for (int r = 0; r < 16; r++) {
        for (int s = 0; s < DES_SHIFTS[r]; s++) {
            c = ((c << 1) | (c >> 27)) & 0x0FFFFFFF;
            d = ((d << 1) | (d >> 27)) & 0x0FFFFFFF;
        }
        k->sk[r] = permute((uint64_t)c << 28 | d, DES_PC2, 48, 56);
    }
}

static uint64_t des_crypt64(const des_key *k, uint64_t blk, int dec)
{
    uint64_t ip = permute(blk, DES_IP, 64, 64);
    uint32_t l = (uint32_t)(ip >> 32), r = (uint32_t)ip;
    for (int i = 0; i < 16; i++) {
        uint64_t e = permute(r, DES_E, 48, 32) ^ k->sk[dec ? 15 - i : i];
        uint32_t s = 0;
        for (int j = 0; j < 8; j++) {
            int six = (int)(e >> (42 - 6 * j)) & 63;
            int row = ((six & 0x20) >> 4) | (six & 1), col = (six >> 1) & 15;
            s = (s << 4) | DES_S[j][row * 16 + col];
        }
        uint32_t f = (uint32_t)permute(s, DES_P, 32, 32);
        uint32_t t = r;
        r = l ^ f;
        l = t;
    }
    uint64_t pre = (uint64_t)r << 32 | l;
    /* final permutation = inverse of IP */
    uint64_t out = 0;
    for (int i = 0; i < 64; i++)
        if (pre >> (63 - i) & 1)
            out |= 1ULL << (64 - DES_IP[i]);
    return out;
}

static uint64_t ld64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | p[i];
    return v;
}

static void st64(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

static void des_enc_block(const void *vc, const uint8_t *in, uint8_t *out)
{
    const des_ctx *c = vc;
    uint64_t b = ld64(in);
    if (c->triple) {
        b = des_crypt64(&c->k[0], b, 0);
        b = des_crypt64(&c->k[1], b, 1);
        b = des_crypt64(&c->k[2], b, 0);
    } else {
        b = des_crypt64(&c->k[0], b, 0);
    }
    st64(out, b);
}

static void des_dec_block(const void *vc, const uint8_t *in, uint8_t *out)
{
    const des_ctx *c = vc;
    uint64_t b = ld64(in);
    if (c->triple) {
        b = des_crypt64(&c->k[2], b, 1);
        b = des_crypt64(&c->k[1], b, 0);
        b = des_crypt64(&c->k[0], b, 1);
    } else {
        b = des_crypt64(&c->k[0], b, 1);
    }
    st64(out, b);
}

/* ======================= Blowfish ======================= */
/* P-array and S-boxes are the hex digits of pi; computed once with Machin's formula. */
#define PI_WORDS 1042
static uint32_t PI_HEX[PI_WORDS];

static void big_div_small(uint32_t *x, int n, uint32_t d)
{
    uint64_t rem = 0;
    for (int i = 0; i < n; i++) {
        uint64_t cur = (rem << 32) | x[i];
        x[i] = (uint32_t)(cur / d);
        rem = cur % d;
    }
}

static void big_addsub(uint32_t *acc, const uint32_t *t, int n, int sub)
{
    uint64_t carry = 0;
    for (int i = n - 1; i >= 0; i--) {
        if (!sub) {
            uint64_t s = (uint64_t)acc[i] + t[i] + carry;
            acc[i] = (uint32_t)s;
            carry = s >> 32;
        } else {
            uint64_t s = (uint64_t)acc[i] - t[i] - carry;
            acc[i] = (uint32_t)s;
            carry = (s >> 32) & 1;
        }
    }
}

static int big_is_zero(const uint32_t *x, int n)
{
    for (int i = 0; i < n; i++)
        if (x[i])
            return 0;
    return 1;
}

static void atan_inv(uint32_t *acc, int n, uint32_t x, uint32_t mul, int neg)
{
    /* acc += (neg ? -1 : 1) * mul * atan(1/x), fixed point with limb 0 = integer part */
    uint32_t *pw = xcalloc((size_t)n, 4), *term = xmalloc((size_t)n * 4);
    pw[0] = mul;
    big_div_small(pw, n, x); /* mul / x */
    uint32_t x2 = x * x;
    for (uint32_t k = 0; !big_is_zero(pw, n); k++) {
        memcpy(term, pw, (size_t)n * 4);
        big_div_small(term, n, 2 * k + 1);
        big_addsub(acc, term, n, (int)(k & 1) ^ neg);
        big_div_small(pw, n, x2);
    }
    free(pw);
    free(term);
}

static void pi_init(void)
{
    static int done;
    if (done)
        return;
    int n = PI_WORDS + 4;
    uint32_t *acc = xcalloc((size_t)n, 4);
    atan_inv(acc, n, 5, 16, 0);
    atan_inv(acc, n, 239, 4, 1);
    memcpy(PI_HEX, acc + 1, PI_WORDS * 4);
    free(acc);
    done = 1;
}

typedef struct {
    uint32_t P[18], S[4][256];
} bf_ctx;

static uint32_t bf_f(const bf_ctx *c, uint32_t x)
{
    return ((c->S[0][x >> 24] + c->S[1][(x >> 16) & 0xFF]) ^ c->S[2][(x >> 8) & 0xFF]) + c->S[3][x & 0xFF];
}

static void bf_encipher(const bf_ctx *c, uint32_t *xl, uint32_t *xr)
{
    uint32_t l = *xl, r = *xr;
    for (int i = 0; i < 16; i++) {
        l ^= c->P[i];
        r ^= bf_f(c, l);
        uint32_t t = l;
        l = r;
        r = t;
    }
    uint32_t t = l;
    l = r;
    r = t;
    r ^= c->P[16];
    l ^= c->P[17];
    *xl = l;
    *xr = r;
}

static void bf_decipher(const bf_ctx *c, uint32_t *xl, uint32_t *xr)
{
    uint32_t l = *xl, r = *xr;
    for (int i = 17; i > 1; i--) {
        l ^= c->P[i];
        r ^= bf_f(c, l);
        uint32_t t = l;
        l = r;
        r = t;
    }
    uint32_t t = l;
    l = r;
    r = t;
    r ^= c->P[1];
    l ^= c->P[0];
    *xl = l;
    *xr = r;
}

static uint32_t stream_word(const uint8_t *d, size_t n, size_t *j)
{
    uint32_t w = 0;
    for (int k = 0; k < 4; k++) {
        w = (w << 8) | (n ? d[*j] : 0);
        if (n)
            *j = (*j + 1) % n;
    }
    return w;
}

static void bf_init_state(bf_ctx *c)
{
    pi_init();
    memcpy(c->P, PI_HEX, sizeof c->P);
    memcpy(c->S, PI_HEX + 18, sizeof c->S);
}

static void bf_expand(bf_ctx *c, const uint8_t *key, size_t klen, const uint8_t *salt, size_t slen)
{
    size_t j = 0, sj = 0;
    for (int i = 0; i < 18; i++)
        c->P[i] ^= stream_word(key, klen, &j);
    uint32_t l = 0, r = 0;
    for (int i = 0; i < 18; i += 2) {
        if (slen) {
            l ^= stream_word(salt, slen, &sj);
            r ^= stream_word(salt, slen, &sj);
        }
        bf_encipher(c, &l, &r);
        c->P[i] = l;
        c->P[i + 1] = r;
    }
    for (int s = 0; s < 4; s++)
        for (int i = 0; i < 256; i += 2) {
            if (slen) {
                l ^= stream_word(salt, slen, &sj);
                r ^= stream_word(salt, slen, &sj);
            }
            bf_encipher(c, &l, &r);
            c->S[s][i] = l;
            c->S[s][i + 1] = r;
        }
}

static void bf_setkey(bf_ctx *c, const uint8_t *key, size_t klen)
{
    bf_init_state(c);
    bf_expand(c, key, klen, NULL, 0);
}

static void bf_enc_block(const void *vc, const uint8_t *in, uint8_t *out)
{
    uint32_t l = (uint32_t)in[0] << 24 | (uint32_t)in[1] << 16 | (uint32_t)in[2] << 8 | in[3];
    uint32_t r = (uint32_t)in[4] << 24 | (uint32_t)in[5] << 16 | (uint32_t)in[6] << 8 | in[7];
    bf_encipher(vc, &l, &r);
    st64(out, (uint64_t)l << 32 | r);
}

static void bf_dec_block(const void *vc, const uint8_t *in, uint8_t *out)
{
    uint32_t l = (uint32_t)in[0] << 24 | (uint32_t)in[1] << 16 | (uint32_t)in[2] << 8 | in[3];
    uint32_t r = (uint32_t)in[4] << 24 | (uint32_t)in[5] << 16 | (uint32_t)in[6] << 8 | in[7];
    bf_decipher(vc, &l, &r);
    st64(out, (uint64_t)l << 32 | r);
}

/* ======================= block cipher modes ======================= */
typedef void (*blockfn)(const void *ctx, const uint8_t *in, uint8_t *out);
typedef struct {
    const void *ctx;
    size_t bs;
    blockfn enc, dec;
} cipher_t;

enum { M_ECB, M_CBC, M_CFB, M_OFB, M_CTR, M_GCM };
static const char *const MODES[] = {"ECB", "CBC", "CFB", "OFB", "CTR", "GCM", NULL};

static void ctr_inc(uint8_t *ctr, size_t bs, size_t from)
{
    for (size_t i = bs; i > from; i--)
        if (++ctr[i - 1])
            break;
}

static void mode_crypt(const cipher_t *c, int mode, int decrypt, const uint8_t *iv, const uint8_t *in, size_t n,
                       buf_t *out, int padding)
{
    size_t bs = c->bs;
    uint8_t prev[16], tmp[16], ks[16];
    memcpy(prev, iv, bs);
    if (mode == M_ECB || mode == M_CBC) {
        if (!decrypt) {
            size_t padn = padding ? bs - n % bs : 0;
            if (!padding && n % bs)
                fail("input length must be a multiple of %zu bytes when padding is off", bs);
            size_t total = n + padn;
            for (size_t i = 0; i < total; i += bs) {
                uint8_t blk[16];
                for (size_t k = 0; k < bs; k++)
                    blk[k] = i + k < n ? in[i + k] : (uint8_t)padn;
                if (mode == M_CBC)
                    for (size_t k = 0; k < bs; k++)
                        blk[k] ^= prev[k];
                c->enc(c->ctx, blk, tmp);
                memcpy(prev, tmp, bs);
                buf_put(out, tmp, bs);
            }
        } else {
            if (n % bs)
                fail("ciphertext length %zu is not a multiple of the block size %zu (wrong input format?)", n, bs);
            size_t start = out->n;
            for (size_t i = 0; i < n; i += bs) {
                c->dec(c->ctx, in + i, tmp);
                if (mode == M_CBC)
                    for (size_t k = 0; k < bs; k++)
                        tmp[k] ^= prev[k];
                memcpy(prev, in + i, bs);
                buf_put(out, tmp, bs);
            }
            if (padding && n) {
                uint8_t p = out->p[out->n - 1];
                int ok = p >= 1 && p <= bs && out->n - start >= p;
                for (size_t k = 0; ok && k < p; k++)
                    if (out->p[out->n - 1 - k] != p)
                        ok = 0;
                if (!ok)
                    fail("bad padding: wrong key/IV, or the data is not PKCS#7 padded (try padding=false)");
                out->n -= p;
            }
        }
        return;
    }
    for (size_t i = 0; i < n; i += bs) {
        size_t k = n - i < bs ? n - i : bs;
        if (mode == M_CTR) {
            c->enc(c->ctx, prev, ks);
            ctr_inc(prev, bs, 0);
        } else if (mode == M_OFB) {
            c->enc(c->ctx, prev, ks);
            memcpy(prev, ks, bs);
        } else { /* CFB (full block) */
            c->enc(c->ctx, prev, ks);
        }
        for (size_t j = 0; j < k; j++)
            tmp[j] = in[i + j] ^ ks[j];
        if (mode == M_CFB)
            memcpy(prev, decrypt ? in + i : tmp, k);
        buf_put(out, tmp, k);
    }
}

/* ---------- GCM ---------- */
static void gf128_mul(uint8_t *x, const uint8_t *y)
{
    uint8_t z[16] = {0}, v[16];
    memcpy(v, y, 16);
    for (int i = 0; i < 128; i++) {
        if (x[i / 8] >> (7 - i % 8) & 1)
            for (int k = 0; k < 16; k++)
                z[k] ^= v[k];
        int lsb = v[15] & 1;
        for (int k = 15; k > 0; k--)
            v[k] = (uint8_t)(v[k] >> 1 | v[k - 1] << 7);
        v[0] >>= 1;
        if (lsb)
            v[0] ^= 0xE1;
    }
    memcpy(x, z, 16);
}

static void ghash_blocks(uint8_t *y, const uint8_t *h, const uint8_t *d, size_t n)
{
    for (size_t i = 0; i < n; i += 16) {
        size_t k = n - i < 16 ? n - i : 16;
        for (size_t j = 0; j < k; j++)
            y[j] ^= d[i + j];
        gf128_mul(y, h);
    }
}

static void gcm_crypt(const aes_ctx *a, const uint8_t *iv, size_t ivlen, const uint8_t *aad, size_t aadlen,
                      const uint8_t *in, size_t n, int decrypt, buf_t *out, uint8_t tag[16])
{
    uint8_t H[16] = {0}, J0[16] = {0}, ctr[16], ks[16], y[16] = {0}, lens[16];
    aes_encrypt_block(a, H, H);
    if (ivlen == 12) {
        memcpy(J0, iv, 12);
        J0[15] = 1;
    } else {
        ghash_blocks(J0, H, iv, ivlen);
        memset(lens, 0, 16);
        st64(lens + 8, (uint64_t)ivlen * 8);
        ghash_blocks(J0, H, lens, 16);
    }
    memcpy(ctr, J0, 16);
    size_t start = out->n;
    for (size_t i = 0; i < n; i += 16) {
        ctr_inc(ctr, 16, 12);
        aes_encrypt_block(a, ctr, ks);
        size_t k = n - i < 16 ? n - i : 16;
        for (size_t j = 0; j < k; j++)
            buf_putc(out, in[i + j] ^ ks[j]);
    }
    const uint8_t *ct = decrypt ? in : out->p + start;
    ghash_blocks(y, H, aad, aadlen);
    ghash_blocks(y, H, ct, n);
    st64(lens, (uint64_t)aadlen * 8);
    st64(lens + 8, (uint64_t)n * 8);
    ghash_blocks(y, H, lens, 16);
    aes_encrypt_block(a, J0, ks);
    for (int i = 0; i < 16; i++)
        tag[i] = y[i] ^ ks[i];
}

/* ======================= shared argument handling ======================= */
/* Crypto key/IV arguments: an unprefixed value made only of hex digits (even length) is read as hex,
 * like CyberChef's default "Hex" key format; anything else is UTF-8 text. Use utf8: to force text. */
static void crypto_bytes(const args_t *a, int i, buf_t *out)
{
    const char *s = arg_str(a, i, "");
    if (strchr(s, ':') || !*s) {
        parse_bytes_spec(s, out);
        return;
    }
    size_t n = strlen(s);
    int hex = n % 2 == 0;
    for (size_t k = 0; k < n && hex; k++)
        if (!isxdigit((unsigned char)s[k]))
            hex = 0;
    if (hex) {
        buf_clear(out);
        hex_decode_lenient((const uint8_t *)s, n, out);
    } else {
        parse_bytes_spec(s, out);
    }
}

static void decode_input(const buf_t *in, const char *fmt, buf_t *out)
{
    if (streq_ci(fmt, "hex")) {
        /* allow separators and 0x prefixes, but refuse text that is clearly not hex instead of
         * silently decoding it to nothing */
        for (size_t i = 0; i < in->n; i++) {
            uint8_t c = in->p[i];
            if (!isxdigit(c) && !isspace(c) && !strchr(":,;-x\\", c))
                fail("input is not hex (byte %zu is '%c'); pass the input format argument, e.g. Raw", i,
                     c >= 0x20 && c < 0x7F ? c : '?');
        }
        hex_decode_lenient(in->p, in->n, out);
    } else if (streq_ci(fmt, "base64"))
        b64_decode(in->p, in->n, out, NULL, 0);
    else if (streq_ci(fmt, "raw") || streq_ci(fmt, "latin1") || streq_ci(fmt, "utf8"))
        buf_put(out, in->p, in->n);
    else
        fail("input format must be Raw, Hex or Base64");
}

static void encode_output(const uint8_t *p, size_t n, const char *fmt, buf_t *out)
{
    if (streq_ci(fmt, "hex"))
        hex_encode(p, n, out, "", 0);
    else if (streq_ci(fmt, "base64"))
        b64_encode(p, n, out, NULL);
    else if (streq_ci(fmt, "raw") || streq_ci(fmt, "latin1") || streq_ci(fmt, "utf8"))
        buf_put(out, p, n);
    else
        fail("output format must be Raw, Hex or Base64");
}

typedef enum { C_AES, C_DES, C_3DES, C_BF } cipher_kind;

static void block_cipher_op(const buf_t *in, buf_t *out, const args_t *a, cipher_kind kind, int decrypt)
{
    buf_t key, iv, data, res, aad, tagb;
    buf_init(&key);
    buf_init(&iv);
    buf_init(&data);
    buf_init(&res);
    buf_init(&aad);
    buf_init(&tagb);
    crypto_bytes(a, 0, &key);
    crypto_bytes(a, 1, &iv);
    int mode = arg_choice(a, 2, kind == C_BF ? "CBC" : "CBC", MODES);
    const char *ifmt = arg_str(a, 3, decrypt ? "Hex" : "Raw");
    const char *ofmt = arg_str(a, 4, decrypt ? "Raw" : "Hex");
    int padding = 1;
    aes_ctx aes;
    des_ctx des;
    bf_ctx *bf = NULL;
    cipher_t c;
    if (kind == C_AES) {
        if (key.n != 16 && key.n != 24 && key.n != 32)
            fail("AES key must be 16, 24 or 32 bytes (got %zu). Unprefixed all-hex keys are read as hex; use utf8:... for text",
                 key.n);
        aes_setkey(&aes, key.p, key.n);
        c = (cipher_t){&aes, 16, aes_encrypt_block, aes_decrypt_block};
        if (mode == M_GCM) {
            arg_bytes(a, decrypt ? 6 : 5, "", &aad);
            if (decrypt)
                crypto_bytes(a, 5, &tagb);
        } else {
            padding = arg_bool(a, 5, 1);
        }
    } else if (kind == C_BF) {
        if (key.n < 4 || key.n > 56)
            fail("Blowfish key must be 4..56 bytes (got %zu)", key.n);
        bf = xmalloc(sizeof *bf);
        bf_setkey(bf, key.p, key.n);
        c = (cipher_t){bf, 8, bf_enc_block, bf_dec_block};
        padding = arg_bool(a, 5, 1);
    } else {
        memset(&des, 0, sizeof des);
        if (kind == C_DES) {
            if (key.n != 8)
                fail("DES key must be 8 bytes (got %zu)", key.n);
            des_keysched(&des.k[0], key.p);
        } else {
            if (key.n != 16 && key.n != 24)
                fail("Triple DES key must be 16 or 24 bytes (got %zu)", key.n);
            des.triple = 1;
            des_keysched(&des.k[0], key.p);
            des_keysched(&des.k[1], key.p + 8);
            des_keysched(&des.k[2], key.n == 24 ? key.p + 16 : key.p);
        }
        c = (cipher_t){&des, 8, des_enc_block, des_dec_block};
        padding = arg_bool(a, 5, 1);
    }
    if (mode == M_GCM && kind != C_AES)
        fail("GCM is only available for AES");
    if (mode != M_ECB && mode != M_GCM && iv.n != c.bs) {
        if (iv.n == 0)
            fail("an IV of %zu bytes is required for %s mode", c.bs, MODES[mode]);
        fail("IV must be %zu bytes (got %zu)", c.bs, iv.n);
    }
    if (mode == M_ECB) {
        buf_clear(&iv);
        for (size_t k = 0; k < c.bs; k++)
            buf_putc(&iv, 0);
    }
    decode_input(in, ifmt, &data);
    if (mode == M_GCM) {
        if (!iv.n)
            fail("GCM needs an IV (12 bytes recommended)");
        uint8_t tag[16];
        size_t n = data.n;
        if (decrypt && !tagb.n) { /* tag appended to the ciphertext */
            if (n < 16)
                fail("ciphertext too short to contain a GCM tag");
            n -= 16;
            buf_put(&tagb, data.p + n, 16);
        }
        gcm_crypt(&aes, iv.p, iv.n, aad.p, aad.n, data.p, n, decrypt, &res, tag);
        if (decrypt) {
            if (tagb.n != 16 || memcmp(tag, tagb.p, 16))
                fail("GCM authentication failed (wrong key, IV, AAD or tag)");
        } else {
            buf_put(&res, tag, 16); /* ciphertext || tag */
        }
    } else {
        mode_crypt(&c, mode, decrypt, iv.p, data.p, data.n, &res, padding);
    }
    encode_output(res.p, res.n, ofmt, out);
    free(bf);
    buf_free(&key);
    buf_free(&iv);
    buf_free(&data);
    buf_free(&res);
    buf_free(&aad);
    buf_free(&tagb);
}

static void op_aes_encrypt(const buf_t *in, buf_t *out, const args_t *a) { block_cipher_op(in, out, a, C_AES, 0); }
static void op_aes_decrypt(const buf_t *in, buf_t *out, const args_t *a) { block_cipher_op(in, out, a, C_AES, 1); }
static void op_des_encrypt(const buf_t *in, buf_t *out, const args_t *a) { block_cipher_op(in, out, a, C_DES, 0); }
static void op_des_decrypt(const buf_t *in, buf_t *out, const args_t *a) { block_cipher_op(in, out, a, C_DES, 1); }
static void op_3des_encrypt(const buf_t *in, buf_t *out, const args_t *a) { block_cipher_op(in, out, a, C_3DES, 0); }
static void op_3des_decrypt(const buf_t *in, buf_t *out, const args_t *a) { block_cipher_op(in, out, a, C_3DES, 1); }
static void op_bf_encrypt(const buf_t *in, buf_t *out, const args_t *a) { block_cipher_op(in, out, a, C_BF, 0); }
static void op_bf_decrypt(const buf_t *in, buf_t *out, const args_t *a) { block_cipher_op(in, out, a, C_BF, 1); }

/* ======================= stream ciphers ======================= */
static void rc4_core(const uint8_t *key, size_t kl, const uint8_t *in, size_t n, buf_t *out, size_t drop)
{
    uint8_t S[256];
    for (int i = 0; i < 256; i++)
        S[i] = (uint8_t)i;
    for (int i = 0, j = 0; i < 256; i++) {
        j = (j + S[i] + key[i % kl]) & 255;
        uint8_t t = S[i];
        S[i] = S[j];
        S[j] = t;
    }
    int i = 0, j = 0;
    for (size_t k = 0; k < drop + n; k++) {
        i = (i + 1) & 255;
        j = (j + S[i]) & 255;
        uint8_t t = S[i];
        S[i] = S[j];
        S[j] = t;
        if (k >= drop)
            buf_putc(out, in[k - drop] ^ S[(S[i] + S[j]) & 255]);
    }
}

static void rc4_op(const buf_t *in, buf_t *out, const args_t *a, int with_drop)
{
    buf_t key, data, res;
    buf_init(&key);
    buf_init(&data);
    buf_init(&res);
    arg_bytes(a, 0, "", &key);
    if (!key.n)
        fail("a passphrase/key is required");
    decode_input(in, arg_str(a, 1, "Latin1"), &data);
    long long drop = with_drop ? arg_int(a, 3, 768) : 0;
    if (drop < 0)
        fail("drop must be >= 0");
    rc4_core(key.p, key.n, data.p, data.n, &res, (size_t)drop);
    encode_output(res.p, res.n, arg_str(a, 2, "Latin1"), out);
    buf_free(&key);
    buf_free(&data);
    buf_free(&res);
}

static void op_rc4(const buf_t *in, buf_t *out, const args_t *a) { rc4_op(in, out, a, 0); }
static void op_rc4_drop(const buf_t *in, buf_t *out, const args_t *a) { rc4_op(in, out, a, 1); }

#define QR(a, b, c, d)                                                                                                 \
    a += b, d ^= a, d = (d << 16) | (d >> 16), c += d, b ^= c, b = (b << 12) | (b >> 20), a += b, d ^= a,             \
    d = (d << 8) | (d >> 24), c += d, b ^= c, b = (b << 7) | (b >> 25)

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void chacha_block(const uint32_t in[16], uint8_t out[64], int rounds)
{
    uint32_t x[16];
    memcpy(x, in, 64);
    for (int i = 0; i < rounds; i += 2) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++) {
        uint32_t v = x[i] + in[i];
        out[4 * i] = (uint8_t)v;
        out[4 * i + 1] = (uint8_t)(v >> 8);
        out[4 * i + 2] = (uint8_t)(v >> 16);
        out[4 * i + 3] = (uint8_t)(v >> 24);
    }
}

static void op_chacha(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t key, nonce, data;
    buf_init(&key);
    buf_init(&nonce);
    buf_init(&data);
    crypto_bytes(a, 0, &key);
    crypto_bytes(a, 1, &nonce);
    long long counter = arg_int(a, 2, 0);
    long long rounds = arg_int(a, 3, 20);
    decode_input(in, arg_str(a, 4, "Hex"), &data);
    if (key.n != 32 && key.n != 16)
        fail("key must be 16 or 32 bytes (got %zu)", key.n);
    if (nonce.n != 8 && nonce.n != 12)
        fail("nonce must be 8 or 12 bytes (got %zu)", nonce.n);
    if (rounds != 8 && rounds != 12 && rounds != 20)
        fail("rounds must be 8, 12 or 20");
    uint32_t st[16];
    const char *sigma = key.n == 32 ? "expand 32-byte k" : "expand 16-byte k";
    for (int i = 0; i < 4; i++)
        st[i] = le32((const uint8_t *)sigma + 4 * i);
    for (int i = 0; i < 8; i++)
        st[4 + i] = le32(key.p + 4 * (key.n == 32 ? i : i % 4));
    uint64_t ctr = (uint64_t)counter;
    buf_t res;
    buf_init(&res);
    for (size_t i = 0; i < data.n; i += 64) {
        if (nonce.n == 12) {
            st[12] = (uint32_t)ctr;
            for (int k = 0; k < 3; k++)
                st[13 + k] = le32(nonce.p + 4 * k);
        } else {
            st[12] = (uint32_t)ctr;
            st[13] = (uint32_t)(ctr >> 32);
            st[14] = le32(nonce.p);
            st[15] = le32(nonce.p + 4);
        }
        uint8_t ks[64];
        chacha_block(st, ks, (int)rounds);
        size_t k = data.n - i < 64 ? data.n - i : 64;
        for (size_t j = 0; j < k; j++)
            buf_putc(&res, data.p[i + j] ^ ks[j]);
        ctr++;
    }
    encode_output(res.p, res.n, arg_str(a, 5, "Raw"), out);
    buf_free(&key);
    buf_free(&nonce);
    buf_free(&data);
    buf_free(&res);
}

static void salsa_core(uint32_t x[16], int rounds)
{
#define RL(v, c) (((v) << (c)) | ((v) >> (32 - (c))))
    for (int i = 0; i < rounds; i += 2) {
        x[4] ^= RL(x[0] + x[12], 7);   x[8] ^= RL(x[4] + x[0], 9);
        x[12] ^= RL(x[8] + x[4], 13);  x[0] ^= RL(x[12] + x[8], 18);
        x[9] ^= RL(x[5] + x[1], 7);    x[13] ^= RL(x[9] + x[5], 9);
        x[1] ^= RL(x[13] + x[9], 13);  x[5] ^= RL(x[1] + x[13], 18);
        x[14] ^= RL(x[10] + x[6], 7);  x[2] ^= RL(x[14] + x[10], 9);
        x[6] ^= RL(x[2] + x[14], 13);  x[10] ^= RL(x[6] + x[2], 18);
        x[3] ^= RL(x[15] + x[11], 7);  x[7] ^= RL(x[3] + x[15], 9);
        x[11] ^= RL(x[7] + x[3], 13);  x[15] ^= RL(x[11] + x[7], 18);
        x[1] ^= RL(x[0] + x[3], 7);    x[2] ^= RL(x[1] + x[0], 9);
        x[3] ^= RL(x[2] + x[1], 13);   x[0] ^= RL(x[3] + x[2], 18);
        x[6] ^= RL(x[5] + x[4], 7);    x[7] ^= RL(x[6] + x[5], 9);
        x[4] ^= RL(x[7] + x[6], 13);   x[5] ^= RL(x[4] + x[7], 18);
        x[11] ^= RL(x[10] + x[9], 7);  x[8] ^= RL(x[11] + x[10], 9);
        x[9] ^= RL(x[8] + x[11], 13);  x[10] ^= RL(x[9] + x[8], 18);
        x[12] ^= RL(x[15] + x[14], 7); x[13] ^= RL(x[12] + x[15], 9);
        x[14] ^= RL(x[13] + x[12], 13); x[15] ^= RL(x[14] + x[13], 18);
    }
#undef RL
}

static void op_salsa20(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t key, nonce, data, res;
    buf_init(&key);
    buf_init(&nonce);
    buf_init(&data);
    buf_init(&res);
    crypto_bytes(a, 0, &key);
    crypto_bytes(a, 1, &nonce);
    long long counter = arg_int(a, 2, 0);
    long long rounds = arg_int(a, 3, 20);
    decode_input(in, arg_str(a, 4, "Hex"), &data);
    if (key.n != 32 && key.n != 16)
        fail("key must be 16 or 32 bytes");
    if (nonce.n != 8)
        fail("nonce must be 8 bytes");
    const char *sigma = key.n == 32 ? "expand 32-byte k" : "expand 16-byte k";
    uint32_t st[16];
    st[0] = le32((const uint8_t *)sigma);
    st[5] = le32((const uint8_t *)sigma + 4);
    st[10] = le32((const uint8_t *)sigma + 8);
    st[15] = le32((const uint8_t *)sigma + 12);
    for (int i = 0; i < 4; i++) {
        st[1 + i] = le32(key.p + 4 * i);
        st[11 + i] = le32(key.p + (key.n == 32 ? 16 : 0) + 4 * i);
    }
    st[6] = le32(nonce.p);
    st[7] = le32(nonce.p + 4);
    uint64_t ctr = (uint64_t)counter;
    for (size_t i = 0; i < data.n; i += 64) {
        st[8] = (uint32_t)ctr;
        st[9] = (uint32_t)(ctr >> 32);
        uint32_t x[16];
        memcpy(x, st, sizeof x);
        salsa_core(x, (int)rounds);
        uint8_t ks[64];
        for (int k = 0; k < 16; k++) {
            uint32_t v = x[k] + st[k];
            ks[4 * k] = (uint8_t)v;
            ks[4 * k + 1] = (uint8_t)(v >> 8);
            ks[4 * k + 2] = (uint8_t)(v >> 16);
            ks[4 * k + 3] = (uint8_t)(v >> 24);
        }
        size_t k = data.n - i < 64 ? data.n - i : 64;
        for (size_t j = 0; j < k; j++)
            buf_putc(&res, data.p[i + j] ^ ks[j]);
        ctr++;
    }
    encode_output(res.p, res.n, arg_str(a, 5, "Raw"), out);
    buf_free(&key);
    buf_free(&nonce);
    buf_free(&data);
    buf_free(&res);
}

/* ======================= OpenSSL `enc` compatible ======================= */
typedef struct {
    const char *name;
    cipher_kind kind;
    size_t keylen, ivlen;
    int mode;
} ossl_cipher;

static const ossl_cipher OSSL[] = {
    {"aes-128-cbc", C_AES, 16, 16, M_CBC}, {"aes-192-cbc", C_AES, 24, 16, M_CBC}, {"aes-256-cbc", C_AES, 32, 16, M_CBC},
    {"aes-128-ecb", C_AES, 16, 0, M_ECB},  {"aes-192-ecb", C_AES, 24, 0, M_ECB},  {"aes-256-ecb", C_AES, 32, 0, M_ECB},
    {"aes-128-ctr", C_AES, 16, 16, M_CTR}, {"aes-192-ctr", C_AES, 24, 16, M_CTR}, {"aes-256-ctr", C_AES, 32, 16, M_CTR},
    {"aes-128-cfb", C_AES, 16, 16, M_CFB}, {"aes-192-cfb", C_AES, 24, 16, M_CFB}, {"aes-256-cfb", C_AES, 32, 16, M_CFB},
    {"aes-128-ofb", C_AES, 16, 16, M_OFB}, {"aes-192-ofb", C_AES, 24, 16, M_OFB}, {"aes-256-ofb", C_AES, 32, 16, M_OFB},
    {"des-ede3-cbc", C_3DES, 24, 8, M_CBC}, {"des-cbc", C_DES, 8, 8, M_CBC},     {"bf-cbc", C_BF, 16, 8, M_CBC},
    {NULL, C_AES, 0, 0, 0},
};

static void openssl_op(const buf_t *in, buf_t *out, const args_t *a, int decrypt)
{
    buf_t pw, data, res;
    buf_init(&pw);
    buf_init(&data);
    buf_init(&res);
    arg_bytes(a, 0, "", &pw);
    const char *cname = arg_str(a, 1, "aes-256-cbc");
    static const char *const kdfs[] = {"pbkdf2", "evp", NULL};
    int kdf = arg_choice(a, 2, "pbkdf2", kdfs);
    long long iters = arg_int(a, 3, kdf == 0 ? 10000 : 1);
    const char *md = arg_str(a, 4, "SHA256");
    if (!pw.n)
        fail("a passphrase is required");
    const ossl_cipher *oc = NULL;
    for (int i = 0; OSSL[i].name; i++)
        if (streq_ci(OSSL[i].name, cname))
            oc = &OSSL[i];
    if (!oc)
        fail("unsupported cipher '%s' (aes-{128,192,256}-{cbc,ecb,ctr,cfb,ofb}, des-ede3-cbc, des-cbc, bf-cbc)", cname);
    const hash_alg *h = hash_find(md);
    if (!h)
        fail("unknown digest '%s'", md);
    if (iters < 1)
        fail("iterations must be >= 1");
    uint8_t salt[8];
    const uint8_t *body;
    size_t blen;
    if (decrypt) {
        /* accept raw or base64 ("U2FsdGVkX1...") input */
        if (in->n >= 16 && !memcmp(in->p, "Salted__", 8)) {
            buf_put(&data, in->p, in->n);
        } else {
            b64_decode(in->p, in->n, &data, NULL, 0);
            if (data.n < 16 || memcmp(data.p, "Salted__", 8))
                fail("input is not OpenSSL salted data (missing 'Salted__' header)");
        }
        memcpy(salt, data.p + 8, 8);
        body = data.p + 16;
        blen = data.n - 16;
    } else {
        rand_bytes(salt, 8);
        body = in->p;
        blen = in->n;
    }
    uint8_t keyiv[64];
    size_t need = oc->keylen + oc->ivlen;
    if (kdf == 0)
        pbkdf2(h, pw.p, pw.n, salt, 8, (uint32_t)iters, keyiv, need);
    else
        evp_bytes_to_key(h, pw.p, pw.n, salt, 8, (uint32_t)iters, keyiv, need);
    aes_ctx aes;
    des_ctx des;
    bf_ctx *bf = NULL;
    cipher_t c;
    memset(&des, 0, sizeof des);
    if (oc->kind == C_AES) {
        aes_setkey(&aes, keyiv, oc->keylen);
        c = (cipher_t){&aes, 16, aes_encrypt_block, aes_decrypt_block};
    } else if (oc->kind == C_BF) {
        bf = xmalloc(sizeof *bf);
        bf_setkey(bf, keyiv, oc->keylen);
        c = (cipher_t){bf, 8, bf_enc_block, bf_dec_block};
    } else {
        des.triple = oc->kind == C_3DES;
        for (int k = 0; k < (des.triple ? 3 : 1); k++)
            des_keysched(&des.k[k], keyiv + 8 * k);
        c = (cipher_t){&des, 8, des_enc_block, des_dec_block};
    }
    uint8_t iv[16] = {0};
    memcpy(iv, keyiv + oc->keylen, oc->ivlen);
    if (!decrypt) {
        buf_puts(out, "Salted__");
        buf_put(out, salt, 8);
    }
    mode_crypt(&c, oc->mode, decrypt, iv, body, blen, decrypt ? out : &res, 1);
    if (!decrypt)
        buf_put(out, res.p, res.n);
    free(bf);
    buf_free(&pw);
    buf_free(&data);
    buf_free(&res);
}

static void op_openssl_encrypt(const buf_t *in, buf_t *out, const args_t *a) { openssl_op(in, out, a, 0); }
static void op_openssl_decrypt(const buf_t *in, buf_t *out, const args_t *a) { openssl_op(in, out, a, 1); }

/* ======================= Fernet ======================= */
static void op_fernet_decrypt(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t key, tok;
    buf_init(&key);
    buf_init(&tok);
    const char *ks = arg_str(a, 0, "");
    b64_decode((const uint8_t *)ks, strlen(ks), &key, NULL, 0);
    if (key.n != 32)
        fail("Fernet key must be 32 bytes, URL-safe base64 encoded");
    b64_decode(in->p, in->n, &tok, NULL, 0);
    if (tok.n < 1 + 8 + 16 + 32 || tok.p[0] != 0x80)
        fail("not a valid Fernet token");
    const hash_alg *h = hash_find("SHA256");
    uint8_t mac[32];
    hmac_compute(h, key.p, 16, tok.p, tok.n - 32, mac);
    if (memcmp(mac, tok.p + tok.n - 32, 32))
        fail("Fernet HMAC verification failed (wrong key or modified token)");
    aes_ctx aes;
    aes_setkey(&aes, key.p + 16, 16);
    cipher_t c = {&aes, 16, aes_encrypt_block, aes_decrypt_block};
    mode_crypt(&c, M_CBC, 1, tok.p + 9, tok.p + 25, tok.n - 25 - 32, out, 1);
    buf_free(&key);
    buf_free(&tok);
}

static void op_fernet_encrypt(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t key, tok;
    buf_init(&key);
    buf_init(&tok);
    const char *ks = arg_str(a, 0, "");
    b64_decode((const uint8_t *)ks, strlen(ks), &key, NULL, 0);
    if (key.n != 32)
        fail("Fernet key must be 32 bytes, URL-safe base64 encoded");
    uint8_t iv[16];
    rand_bytes(iv, 16);
    uint64_t ts = (uint64_t)time(NULL);
    buf_putc(&tok, 0x80);
    for (int i = 7; i >= 0; i--)
        buf_putc(&tok, (int)((ts >> (8 * i)) & 0xFF));
    buf_put(&tok, iv, 16);
    aes_ctx aes;
    aes_setkey(&aes, key.p + 16, 16);
    cipher_t c = {&aes, 16, aes_encrypt_block, aes_decrypt_block};
    mode_crypt(&c, M_CBC, 0, iv, in->p, in->n, &tok, 1);
    uint8_t mac[32];
    hmac_compute(hash_find("SHA256"), key.p, 16, tok.p, tok.n, mac);
    buf_put(&tok, mac, 32);
    b64_encode(tok.p, tok.n, out, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=");
    buf_free(&key);
    buf_free(&tok);
}

static void op_generate_fernet_key(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)in;
    (void)a;
    uint8_t k[32];
    rand_bytes(k, 32);
    b64_encode(k, 32, out, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=");
}

/* ======================= bcrypt ======================= */
static const char BCRYPT_B64[] = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

static void bcrypt_b64_encode(const uint8_t *d, size_t n, buf_t *out)
{
    size_t i = 0;
    while (i < n) {
        uint32_t c1 = d[i++];
        buf_putc(out, BCRYPT_B64[c1 >> 2]);
        c1 = (c1 & 3) << 4;
        if (i >= n) {
            buf_putc(out, BCRYPT_B64[c1]);
            break;
        }
        uint32_t c2 = d[i++];
        c1 |= c2 >> 4;
        buf_putc(out, BCRYPT_B64[c1]);
        c1 = (c2 & 0x0f) << 2;
        if (i >= n) {
            buf_putc(out, BCRYPT_B64[c1]);
            break;
        }
        c2 = d[i++];
        c1 |= c2 >> 6;
        buf_putc(out, BCRYPT_B64[c1]);
        buf_putc(out, BCRYPT_B64[c2 & 0x3f]);
    }
}

static int bcrypt_b64_decode(const char *s, uint8_t *out, size_t outlen)
{
    size_t o = 0;
    int v[4];
    while (o < outlen) {
        for (int k = 0; k < 4; k++) {
            const char *q = *s ? strchr(BCRYPT_B64, *s) : NULL;
            v[k] = q ? (int)(q - BCRYPT_B64) : -1;
            if (*s)
                s++;
        }
        if (v[0] < 0 || v[1] < 0)
            return -1;
        out[o++] = (uint8_t)(v[0] << 2 | (v[1] & 0x30) >> 4);
        if (o >= outlen || v[2] < 0)
            break;
        out[o++] = (uint8_t)((v[1] & 0x0f) << 4 | (v[2] & 0x3c) >> 2);
        if (o >= outlen || v[3] < 0)
            break;
        out[o++] = (uint8_t)((v[2] & 0x03) << 6 | v[3]);
    }
    return 0;
}

static void bcrypt_hash(const uint8_t *pw, size_t pwlen, int cost, const uint8_t salt[16], const char *ver, buf_t *out)
{
    uint8_t key[73];
    if (pwlen > 72)
        pwlen = 72;
    memcpy(key, pw, pwlen);
    key[pwlen] = 0;
    size_t klen = pwlen + 1;
    if (klen > 72)
        klen = 72;
    bf_ctx *c = xmalloc(sizeof *c);
    bf_init_state(c);
    bf_expand(c, key, klen, salt, 16);
    uint64_t rounds = 1ULL << cost;
    for (uint64_t r = 0; r < rounds; r++) {
        bf_expand(c, key, klen, NULL, 0);
        bf_expand(c, salt, 16, NULL, 0);
    }
    uint32_t ctext[6];
    const char *magic = "OrpheanBeholderScryDoubt";
    for (int i = 0; i < 6; i++)
        ctext[i] = (uint32_t)(uint8_t)magic[4 * i] << 24 | (uint32_t)(uint8_t)magic[4 * i + 1] << 16 |
                   (uint32_t)(uint8_t)magic[4 * i + 2] << 8 | (uint8_t)magic[4 * i + 3];
    for (int i = 0; i < 64; i++)
        for (int j = 0; j < 6; j += 2)
            bf_encipher(c, &ctext[j], &ctext[j + 1]);
    uint8_t raw[24];
    for (int i = 0; i < 6; i++) {
        raw[4 * i] = (uint8_t)(ctext[i] >> 24);
        raw[4 * i + 1] = (uint8_t)(ctext[i] >> 16);
        raw[4 * i + 2] = (uint8_t)(ctext[i] >> 8);
        raw[4 * i + 3] = (uint8_t)ctext[i];
    }
    buf_printf(out, "$%s$%02d$", ver, cost);
    bcrypt_b64_encode(salt, 16, out);
    bcrypt_b64_encode(raw, 23, out);
    free(c);
}

static void op_bcrypt(const buf_t *in, buf_t *out, const args_t *a)
{
    long long cost = arg_int(a, 0, 10);
    if (cost < 4 || cost > 20)
        fail("rounds (cost) must be 4..20");
    uint8_t salt[16];
    const char *salt_s = arg_str(a, 1, "");
    if (*salt_s) {
        if (strlen(salt_s) < 22 || bcrypt_b64_decode(salt_s, salt, 16))
            fail("salt must be 22 bcrypt-base64 characters");
    } else {
        rand_bytes(salt, 16);
    }
    bcrypt_hash(in->p, in->n, (int)cost, salt, "2b", out);
}

static void op_bcrypt_compare(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *hash = arg_str(a, 0, "");
    if (strlen(hash) != 60 || hash[0] != '$' || hash[3] != '$' || hash[6] != '$')
        fail("expected a 60 character bcrypt hash like $2b$10$...");
    char ver[3] = {hash[1], hash[2], 0};
    int cost = (hash[4] - '0') * 10 + (hash[5] - '0');
    uint8_t salt[16];
    if (bcrypt_b64_decode(hash + 7, salt, 16))
        fail("invalid salt in hash");
    buf_t calc;
    buf_init(&calc);
    bcrypt_hash(in->p, in->n, cost, salt, ver, &calc);
    int match = calc.n == 60 && !memcmp(calc.p, hash, 60);
    buf_puts(out, match ? "Match: true" : "Match: false");
    buf_free(&calc);
}

/* ======================= JWT ======================= */
static void b64url(const uint8_t *p, size_t n, buf_t *out)
{
    b64_encode(p, n, out, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");
}

static const hash_alg *jwt_hash(const char *alg)
{
    if (streq_ci(alg, "HS256"))
        return hash_find("SHA256");
    if (streq_ci(alg, "HS384"))
        return hash_find("SHA384");
    if (streq_ci(alg, "HS512"))
        return hash_find("SHA512");
    fail("only HS256, HS384 and HS512 are supported");
}

static void op_jwt_sign(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t key;
    buf_init(&key);
    arg_bytes(a, 0, "", &key);
    const char *alg = arg_str(a, 1, "HS256");
    const hash_alg *h = jwt_hash(alg);
    char hdr[64];
    snprintf(hdr, sizeof hdr, "{\"alg\":\"%s\",\"typ\":\"JWT\"}", alg);
    /* compact the payload JSON (drop whitespace outside strings) */
    buf_t payload;
    buf_init(&payload);
    int instr = 0;
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        if (instr) {
            buf_putc(&payload, c);
            if (c == '\\' && i + 1 < in->n)
                buf_putc(&payload, in->p[++i]);
            else if (c == '"')
                instr = 0;
        } else if (!isspace(c)) {
            buf_putc(&payload, c);
            if (c == '"')
                instr = 1;
        }
    }
    b64url((const uint8_t *)hdr, strlen(hdr), out);
    buf_putc(out, '.');
    b64url(payload.p, payload.n, out);
    uint8_t mac[64];
    hmac_compute(h, key.p, key.n, out->p, out->n, mac);
    buf_putc(out, '.');
    b64url(mac, h->digest_len, out);
    buf_free(&key);
    buf_free(&payload);
}

static void op_jwt_verify(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t key, hdr, sig;
    buf_init(&key);
    buf_init(&hdr);
    buf_init(&sig);
    arg_bytes(a, 0, "", &key);
    size_t n = in->n;
    while (n && isspace(in->p[n - 1]))
        n--;
    const uint8_t *d1 = memchr(in->p, '.', n);
    const uint8_t *d2 = d1 ? memchr(d1 + 1, '.', n - (size_t)(d1 + 1 - in->p)) : NULL;
    if (!d2)
        fail("input is not a JWT (header.payload.signature)");
    b64_decode(in->p, (size_t)(d1 - in->p), &hdr, NULL, 0);
    const char *alg = strstr(buf_cstr(&hdr), "\"alg\"");
    char an[8] = "HS256";
    if (alg) {
        const char *q = strchr(alg + 5, '"');
        if (q) {
            size_t k = 0;
            q++;
            while (q[k] && q[k] != '"' && k < 7) {
                an[k] = q[k];
                k++;
            }
            an[k] = 0;
        }
    }
    const hash_alg *h = jwt_hash(an);
    uint8_t mac[64];
    hmac_compute(h, key.p, key.n, in->p, (size_t)(d2 - in->p), mac);
    b64_decode(d2 + 1, n - (size_t)(d2 + 1 - in->p), &sig, NULL, 0);
    if (sig.n != h->digest_len || memcmp(sig.p, mac, sig.n))
        fail("JWT signature is INVALID");
    buf_t pl;
    buf_init(&pl);
    b64_decode(d1 + 1, (size_t)(d2 - d1 - 1), &pl, NULL, 0);
    buf_put(out, pl.p, pl.n);
    buf_free(&pl);
    buf_free(&key);
    buf_free(&hdr);
    buf_free(&sig);
}

const op_def ops_crypto[] = {
    {"aes_encrypt", NULL, "Encryption / Encoding",
     "key iv [mode=CBC|ECB|CFB|OFB|CTR|GCM] [input=Raw|Hex|Base64] [output=Hex|Raw|Base64] [padding=true | GCM: aad]",
     "AES-128/192/256 encrypt (PKCS#7 padding; GCM output = ciphertext||tag). All-hex keys are read as hex", op_aes_encrypt},
    {"aes_decrypt", NULL, "Encryption / Encoding",
     "key iv [mode=CBC|ECB|CFB|OFB|CTR|GCM] [input=Hex|Raw|Base64] [output=Raw|Hex|Base64] [padding=true | GCM: tag aad]",
     "AES decrypt (GCM: tag argument, or the last 16 bytes of the input)", op_aes_decrypt},
    {"des_encrypt", NULL, "Encryption / Encoding", "key iv [mode=CBC|ECB|CFB|OFB|CTR] [input=Raw] [output=Hex] [padding=true]",
     "DES encrypt", op_des_encrypt},
    {"des_decrypt", NULL, "Encryption / Encoding", "key iv [mode=CBC] [input=Hex] [output=Raw] [padding=true]", "DES decrypt", op_des_decrypt},
    {"triple_des_encrypt", "3des_encrypt", "Encryption / Encoding", "key(16/24 bytes) iv [mode=CBC] [input=Raw] [output=Hex] [padding=true]",
     "Triple DES (EDE) encrypt", op_3des_encrypt},
    {"triple_des_decrypt", "3des_decrypt", "Encryption / Encoding", "key iv [mode=CBC] [input=Hex] [output=Raw] [padding=true]",
     "Triple DES (EDE) decrypt", op_3des_decrypt},
    {"blowfish_encrypt", NULL, "Encryption / Encoding", "key iv [mode=CBC] [input=Raw] [output=Hex] [padding=true]", "Blowfish encrypt", op_bf_encrypt},
    {"blowfish_decrypt", NULL, "Encryption / Encoding", "key iv [mode=CBC] [input=Hex] [output=Raw] [padding=true]", "Blowfish decrypt", op_bf_decrypt},
    {"rc4", NULL, "Encryption / Encoding", "passphrase [input=Latin1|Hex|Base64] [output=Latin1|Hex|Base64]", "RC4 stream cipher", op_rc4},
    {"rc4_drop", NULL, "Encryption / Encoding", "passphrase [input=Latin1] [output=Latin1] [drop=768]", "RC4 discarding the first N keystream bytes", op_rc4_drop},
    {"chacha", "chacha20", "Encryption / Encoding", "key nonce [counter=0] [rounds=20] [input=Hex|Raw|Base64] [output=Raw|Hex|Base64]",
     "ChaCha stream cipher (8 byte or 12 byte nonce)", op_chacha},
    {"salsa20", NULL, "Encryption / Encoding", "key nonce [counter=0] [rounds=20] [input=Hex] [output=Raw]", "Salsa20 stream cipher", op_salsa20},
    {"openssl_encrypt", "openssl_enc", "Encryption / Encoding",
     "passphrase [cipher=aes-256-cbc] [kdf=pbkdf2|evp] [iterations=10000] [digest=SHA256]",
     "Encrypt like `openssl enc -<cipher> -pbkdf2 -iter N -md sha256` (raw 'Salted__' output)", op_openssl_encrypt},
    {"openssl_decrypt", "openssl_dec", "Encryption / Encoding",
     "passphrase [cipher=aes-256-cbc] [kdf=pbkdf2|evp] [iterations=10000] [digest=SHA256]",
     "Decrypt `openssl enc` output (raw or base64). Old OpenSSL without -pbkdf2: kdf=evp digest=MD5 or SHA256", op_openssl_decrypt},
    {"fernet_encrypt", NULL, "Encryption / Encoding", "key(url-safe base64)", "Fernet token encrypt", op_fernet_encrypt},
    {"fernet_decrypt", NULL, "Encryption / Encoding", "key(url-safe base64)", "Fernet token decrypt (verifies the HMAC)", op_fernet_decrypt},
    {"generate_fernet_key", NULL, "Encryption / Encoding", "", "Random Fernet key", op_generate_fernet_key},
    {"bcrypt", NULL, "Hashing", "[rounds=10] [salt(22 chars)=random]", "bcrypt password hash ($2b$)", op_bcrypt},
    {"bcrypt_compare", NULL, "Hashing", "hash", "Check the input password against a bcrypt hash", op_bcrypt_compare},
    {"jwt_sign", NULL, "Encryption / Encoding", "key [algorithm=HS256|HS384|HS512]", "Sign a JSON payload as a JWT (HMAC)", op_jwt_sign},
    {"jwt_verify", NULL, "Encryption / Encoding", "key", "Verify an HMAC JWT and output its payload", op_jwt_verify},
    {NULL, NULL, NULL, NULL, NULL, NULL},
};
