/* mini-cyberchef: hash function implementations, HMAC and PBKDF2 */
#define _GNU_SOURCE
#include "hash.h"
#include "mcc.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#define ROL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
#define ROL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

static uint32_t ld32le(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t ld32be(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t ld64be(const uint8_t *p) { return (uint64_t)ld32be(p) << 32 | ld32be(p + 4); }
static uint64_t ld64le(const uint8_t *p) { return (uint64_t)ld32le(p) | (uint64_t)ld32le(p + 4) << 32; }
static void st32le(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }
static void st32be(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static void st64be(uint8_t *p, uint64_t v) { st32be(p, (uint32_t)(v >> 32)); st32be(p + 4, (uint32_t)v); }
static void st64le(uint8_t *p, uint64_t v) { st32le(p, (uint32_t)v); st32le(p + 4, (uint32_t)(v >> 32)); }

/* ======================= generic Merkle-Damgard (64-byte block) ======================= */
typedef void (*compress32)(uint32_t *h, const uint8_t *blk);

static void md_update(md_ctx *c, const uint8_t *p, size_t n, compress32 f)
{
    c->len += n;
    while (n) {
        size_t k = 64 - c->blen;
        if (k > n)
            k = n;
        memcpy(c->buf + c->blen, p, k);
        c->blen += k;
        p += k;
        n -= k;
        if (c->blen == 64) {
            f(c->h, c->buf);
            c->blen = 0;
        }
    }
}

static void md_final(md_ctx *c, compress32 f, int be_len)
{
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80;
    md_update(c, &pad, 1, f);
    uint8_t z = 0;
    while (c->blen != 56)
        md_update(c, &z, 1, f);
    uint8_t L[8];
    if (be_len)
        st64be(L, bits);
    else
        st64le(L, bits);
    md_update(c, L, 8, f);
}

/* ---------- MD4 ---------- */
static void md4_compress(uint32_t *h, const uint8_t *blk)
{
    uint32_t X[16], a = h[0], b = h[1], c = h[2], d = h[3];
    for (int i = 0; i < 16; i++)
        X[i] = ld32le(blk + 4 * i);
#define F4(x, y, z) (((x) & (y)) | (~(x) & (z)))
#define G4(x, y, z) (((x) & (y)) | ((x) & (z)) | ((y) & (z)))
#define H4(x, y, z) ((x) ^ (y) ^ (z))
    static const int s1[4] = {3, 7, 11, 19}, s2[4] = {3, 5, 9, 13}, s3[4] = {3, 9, 11, 15};
    static const int o2[16] = {0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15};
    static const int o3[16] = {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15};
    for (int i = 0; i < 16; i++) {
        uint32_t t = a + F4(b, c, d) + X[i];
        t = ROL32(t, s1[i % 4]);
        a = d, d = c, c = b, b = t;
    }
    for (int i = 0; i < 16; i++) {
        uint32_t t = a + G4(b, c, d) + X[o2[i]] + 0x5A827999u;
        t = ROL32(t, s2[i % 4]);
        a = d, d = c, c = b, b = t;
    }
    for (int i = 0; i < 16; i++) {
        uint32_t t = a + H4(b, c, d) + X[o3[i]] + 0x6ED9EBA1u;
        t = ROL32(t, s3[i % 4]);
        a = d, d = c, c = b, b = t;
    }
    h[0] += a, h[1] += b, h[2] += c, h[3] += d;
}

/* ---------- MD5 ---------- */
static uint32_t md5_K[64];
static void md5_compress(uint32_t *h, const uint8_t *blk)
{
    static const int r[64] = {7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9,  14, 20, 5, 9,
                              14, 20, 5, 9,  14, 20, 5, 9,  14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                              4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};
    uint32_t X[16], a = h[0], b = h[1], c = h[2], d = h[3];
    for (int i = 0; i < 16; i++)
        X[i] = ld32le(blk + 4 * i);
    for (int i = 0; i < 64; i++) {
        uint32_t f;
        int g;
        if (i < 16) {
            f = (b & c) | (~b & d);
            g = i;
        } else if (i < 32) {
            f = (d & b) | (~d & c);
            g = (5 * i + 1) % 16;
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (3 * i + 5) % 16;
        } else {
            f = c ^ (b | ~d);
            g = (7 * i) % 16;
        }
        uint32_t t = d;
        d = c;
        c = b;
        uint32_t x = a + f + md5_K[i] + X[g];
        b = b + ROL32(x, r[i]);
        a = t;
    }
    h[0] += a, h[1] += b, h[2] += c, h[3] += d;
}

/* ---------- SHA-1 ---------- */
static void sha1_compress(uint32_t *h, const uint8_t *blk)
{
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = ld32be(blk + 4 * i);
    for (int i = 16; i < 80; i++) {
        uint32_t t = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        w[i] = ROL32(t, 1);
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        uint32_t t = ROL32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = ROL32(b, 30);
        b = a;
        a = t;
    }
    h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e;
}

/* ---------- SHA-2 ---------- */
static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL,
    0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL, 0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL, 0x983e5152ee66dfabULL,
    0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL,
    0x53380d139d95b3dfULL, 0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL, 0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL,
    0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL, 0xca273eceea26619cULL,
    0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL, 0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

static void sha256_compress(uint32_t *h, const uint8_t *blk)
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ld32be(blk + 4 * i);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + (uint32_t)(K512[i] >> 32) + w[i];
        uint32_t S0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        hh = g, g = f, f = e, e = d + t1, d = c, c = b, b = a, a = t1 + t2;
    }
    h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e, h[5] += f, h[6] += g, h[7] += hh;
}

static void sha512_compress(uint64_t *h, const uint8_t *blk)
{
    uint64_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = ld64be(blk + 8 * i);
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = ROR64(w[i - 15], 1) ^ ROR64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = ROR64(w[i - 2], 19) ^ ROR64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = ROR64(e, 14) ^ ROR64(e, 18) ^ ROR64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = hh + S1 + ch + K512[i] + w[i];
        uint64_t S0 = ROR64(a, 28) ^ ROR64(a, 34) ^ ROR64(a, 39);
        uint64_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + mj;
        hh = g, g = f, f = e, e = d + t1, d = c, c = b, b = a, a = t1 + t2;
    }
    h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e, h[5] += f, h[6] += g, h[7] += hh;
}

/* ---------- RIPEMD-160 ---------- */
static void rmd160_compress(uint32_t *h, const uint8_t *blk)
{
    static const uint8_t R1[80] = {0, 1, 2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15, 7,  4,  13, 1,
                                   10, 6, 15, 3,  12, 0,  9,  5,  2,  14, 11, 8,  3,  10, 14, 4,  9,  15, 8,  1,
                                   2,  7, 0,  6,  13, 11, 5,  12, 1,  9,  11, 10, 0,  8,  12, 4,  13, 3,  7,  15,
                                   14, 5, 6,  2,  4,  0,  5,  9,  7,  12, 2,  10, 14, 1,  3,  8,  11, 6,  15, 13};
    static const uint8_t R2[80] = {5,  14, 7,  0, 9, 2,  11, 4,  13, 6,  15, 8,  1,  10, 3,  12, 6,  11, 3,  7,
                                   0,  13, 5,  10, 14, 15, 8,  12, 4,  9,  1,  2,  15, 5,  1,  3,  7,  14, 6,  9,
                                   11, 8,  12, 2,  10, 0,  4,  13, 8,  6,  4,  1,  3,  11, 15, 0,  5,  12, 2,  13,
                                   9,  7,  10, 14, 12, 15, 10, 4,  1,  5,  8,  7,  6,  2,  13, 14, 0,  3,  9,  11};
    static const uint8_t S1[80] = {11, 14, 15, 12, 5,  8,  7,  9,  11, 13, 14, 15, 6,  7,  9,  8,  7,  6,  8,  13,
                                   11, 9,  7,  15, 7,  12, 15, 9,  11, 7,  13, 12, 11, 13, 6,  7,  14, 9,  13, 15,
                                   14, 8,  13, 6,  5,  12, 7,  5,  11, 12, 14, 15, 14, 15, 9,  8,  9,  14, 5,  6,
                                   8,  6,  5,  12, 9,  15, 5,  11, 6,  8,  13, 12, 5,  12, 13, 14, 11, 8,  5,  6};
    static const uint8_t S2[80] = {8,  9,  9,  11, 13, 15, 15, 5,  7,  7,  8,  11, 14, 14, 12, 6,  9,  13, 15, 7,
                                   12, 8,  9,  11, 7,  7,  12, 7,  6,  15, 13, 11, 9,  7,  15, 11, 8,  6,  6,  14,
                                   12, 13, 5,  14, 13, 13, 7,  5,  15, 5,  8,  11, 14, 14, 6,  14, 6,  9,  12, 9,
                                   12, 5,  15, 8,  8,  5,  12, 9,  12, 5,  14, 6,  8,  13, 6,  5,  15, 13, 11, 11};
    static const uint32_t KL[5] = {0, 0x5A827999u, 0x6ED9EBA1u, 0x8F1BBCDCu, 0xA953FD4Eu};
    static const uint32_t KR[5] = {0x50A28BE6u, 0x5C4DD124u, 0x6D703EF3u, 0x7A6D76E9u, 0};
    uint32_t X[16];
    for (int i = 0; i < 16; i++)
        X[i] = ld32le(blk + 4 * i);
    uint32_t al = h[0], bl = h[1], cl = h[2], dl = h[3], el = h[4];
    uint32_t ar = al, br = bl, cr = cl, dr = dl, er = el;
    for (int j = 0; j < 80; j++) {
        int rnd = j / 16;
        uint32_t fl, fr;
        switch (rnd) {
        case 0: fl = bl ^ cl ^ dl; fr = br ^ (cr | ~dr); break;
        case 1: fl = (bl & cl) | (~bl & dl); fr = (br & dr) | (cr & ~dr); break;
        case 2: fl = (bl | ~cl) ^ dl; fr = (br | ~cr) ^ dr; break;
        case 3: fl = (bl & dl) | (cl & ~dl); fr = (br & cr) | (~br & dr); break;
        default: fl = bl ^ (cl | ~dl); fr = br ^ cr ^ dr; break;
        }
        uint32_t t = al + fl + X[R1[j]] + KL[rnd];
        t = ROL32(t, S1[j]) + el;
        al = el, el = dl, dl = ROL32(cl, 10), cl = bl, bl = t;
        t = ar + fr + X[R2[j]] + KR[rnd];
        t = ROL32(t, S2[j]) + er;
        ar = er, er = dr, dr = ROL32(cr, 10), cr = br, br = t;
    }
    uint32_t t = h[1] + cl + dr;
    h[1] = h[2] + dl + er;
    h[2] = h[3] + el + ar;
    h[3] = h[4] + al + br;
    h[4] = h[0] + bl + cr;
    h[0] = t;
}

/* ---------- SM3 ---------- */
static void sm3_compress(uint32_t *h, const uint8_t *blk)
{
    uint32_t W[68], W1[64];
    for (int i = 0; i < 16; i++)
        W[i] = ld32be(blk + 4 * i);
    for (int j = 16; j < 68; j++) {
        uint32_t x = W[j - 16] ^ W[j - 9] ^ ROL32(W[j - 3], 15);
        uint32_t p1 = x ^ ROL32(x, 15) ^ ROL32(x, 23);
        W[j] = p1 ^ ROL32(W[j - 13], 7) ^ W[j - 6];
    }
    for (int j = 0; j < 64; j++)
        W1[j] = W[j] ^ W[j + 4];
    uint32_t A = h[0], B = h[1], C = h[2], D = h[3], E = h[4], F = h[5], G = h[6], H = h[7];
    for (int j = 0; j < 64; j++) {
        uint32_t T = j < 16 ? 0x79cc4519u : 0x7a879d8au;
        int sh = j % 32;
        uint32_t Tr = sh ? ROL32(T, sh) : T;
        uint32_t a12 = ROL32(A, 12);
        uint32_t ss1 = a12 + E + Tr;
        ss1 = ROL32(ss1, 7);
        uint32_t ss2 = ss1 ^ a12;
        uint32_t ff = j < 16 ? A ^ B ^ C : (A & B) | (A & C) | (B & C);
        uint32_t gg = j < 16 ? E ^ F ^ G : (E & F) | (~E & G);
        uint32_t tt1 = ff + D + ss2 + W1[j];
        uint32_t tt2 = gg + H + ss1 + W[j];
        D = C;
        C = ROL32(B, 9);
        B = A;
        A = tt1;
        H = G;
        G = ROL32(F, 19);
        F = E;
        E = tt2 ^ ROL32(tt2, 9) ^ ROL32(tt2, 17);
    }
    h[0] ^= A, h[1] ^= B, h[2] ^= C, h[3] ^= D, h[4] ^= E, h[5] ^= F, h[6] ^= G, h[7] ^= H;
}

/* ---------- wrappers for the 32-bit family ---------- */
#define MD32_ALG(NAME, COMPRESS, BE, NWORDS, OUTWORDS, ...)                                                            \
    static void NAME##_init(void *v)                                                                               \
    {                                                                                                              \
        static const uint32_t iv[] = {__VA_ARGS__};                                                                \
        md_ctx *c = v;                                                                                             \
        memset(c, 0, sizeof *c);                                                                                   \
        memcpy(c->h, iv, sizeof iv);                                                                               \
    }                                                                                                              \
    static void NAME##_update(void *v, const uint8_t *p, size_t n) { md_update(v, p, n, COMPRESS); }               \
    static void NAME##_final(void *v, uint8_t *out)                                                                \
    {                                                                                                              \
        md_ctx *c = v;                                                                                             \
        md_final(c, COMPRESS, BE);                                                                                 \
        for (int i = 0; i < (OUTWORDS); i++) {                                                                     \
            if (BE)                                                                                                \
                st32be(out + 4 * i, c->h[i]);                                                                      \
            else                                                                                                   \
                st32le(out + 4 * i, c->h[i]);                                                                      \
        }                                                                                                          \
    }

MD32_ALG(md4, md4_compress, 0, 4, 4, 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u)
MD32_ALG(md5, md5_compress, 0, 4, 4, 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u)
MD32_ALG(sha1, sha1_compress, 1, 5, 5, 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u)
MD32_ALG(sha224, sha256_compress, 1, 8, 7, 0xc1059ed8u, 0x367cd507u, 0x3070dd17u, 0xf70e5939u, 0xffc00b31u, 0x68581511u,
         0x64f98fa7u, 0xbefa4fa4u)
MD32_ALG(sha256, sha256_compress, 1, 8, 8, 0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu,
         0x1f83d9abu, 0x5be0cd19u)
MD32_ALG(rmd160, rmd160_compress, 0, 5, 5, 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u)
MD32_ALG(sm3, sm3_compress, 1, 8, 8, 0x7380166fu, 0x4914b2b9u, 0x172442d7u, 0xda8a0600u, 0xa96f30bcu, 0x163138aau,
         0xe38dee4du, 0xb0fb0e4eu)

/* ---------- SHA-512 family ---------- */
static void s512_update(void *v, const uint8_t *p, size_t n)
{
    sha512_ctx *c = v;
    c->len += n;
    while (n) {
        size_t k = 128 - c->blen;
        if (k > n)
            k = n;
        memcpy(c->buf + c->blen, p, k);
        c->blen += k;
        p += k;
        n -= k;
        if (c->blen == 128) {
            sha512_compress(c->h, c->buf);
            c->blen = 0;
        }
    }
}

static void s512_finish(sha512_ctx *c, uint8_t *out, size_t outlen)
{
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80, z = 0;
    uint64_t hi = c->len >> 61;
    s512_update(c, &pad, 1);
    while (c->blen != 112)
        s512_update(c, &z, 1);
    uint8_t L[16];
    st64be(L, hi);
    st64be(L + 8, bits);
    s512_update(c, L, 16);
    uint8_t full[64];
    for (int i = 0; i < 8; i++)
        st64be(full + 8 * i, c->h[i]);
    memcpy(out, full, outlen);
}

#define S512_ALG(NAME, OUTLEN, ...)                                                                                    \
    static void NAME##_init(void *v)                                                                               \
    {                                                                                                              \
        static const uint64_t iv[8] = {__VA_ARGS__};                                                               \
        sha512_ctx *c = v;                                                                                         \
        memset(c, 0, sizeof *c);                                                                                   \
        memcpy(c->h, iv, sizeof iv);                                                                               \
    }                                                                                                              \
    static void NAME##_final(void *v, uint8_t *out) { s512_finish(v, out, OUTLEN); }

S512_ALG(sha512, 64, 0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
         0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL)
S512_ALG(sha384, 48, 0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
         0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL, 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL)
S512_ALG(sha512_224, 28, 0x8C3D37C819544DA2ULL, 0x73E1996689DCD4D6ULL, 0x1DFAB7AE32FF9C82ULL, 0x679DD514582F9FCFULL,
         0x0F6D2B697BD44DA8ULL, 0x77E36F7304C48942ULL, 0x3F9D85A86A1D36C8ULL, 0x1112E6AD91D692A1ULL)
S512_ALG(sha512_256, 32, 0x22312194FC2BF72CULL, 0x9F555FA3C84C64C2ULL, 0x2393B86B6F53B151ULL, 0x963877195940EABDULL,
         0x96283EE2A88EFFE3ULL, 0xBE5E1E2553863992ULL, 0x2B0199FC2C85B8AAULL, 0x0EB72DDC81C52CA2ULL)

/* ======================= Keccak / SHA-3 / SHAKE ======================= */
static void keccakf(uint64_t st[25])
{
    static const uint64_t rc[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL, 0x8000000080008000ULL,
        0x000000000000808BULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008AULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
        0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800AULL, 0x800000008000000AULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
    static const int rotc[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
    static const int piln[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
    uint64_t bc[5], t;
    for (int r = 0; r < 24; r++) {
        for (int i = 0; i < 5; i++)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ ROL64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5)
                st[j + i] ^= t;
        }
        t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = piln[i];
            bc[0] = st[j];
            st[j] = ROL64(t, rotc[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++)
                bc[i] = st[j + i];
            for (int i = 0; i < 5; i++)
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= rc[r];
    }
}

void keccak_init(keccak_ctx *c, size_t rate, uint8_t dsbyte, size_t outlen)
{
    memset(c, 0, sizeof *c);
    c->rate = rate;
    c->ds = dsbyte;
    c->outlen = outlen;
}

void keccak_update(keccak_ctx *c, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        c->st[c->pos / 8] ^= (uint64_t)p[i] << (8 * (c->pos % 8));
        if (++c->pos == c->rate) {
            keccakf(c->st);
            c->pos = 0;
        }
    }
}

void keccak_final(keccak_ctx *c, uint8_t *out, size_t outlen)
{
    c->st[c->pos / 8] ^= (uint64_t)c->ds << (8 * (c->pos % 8));
    c->st[(c->rate - 1) / 8] ^= 0x80ULL << (8 * ((c->rate - 1) % 8));
    keccakf(c->st);
    size_t pos = 0;
    for (size_t i = 0; i < outlen; i++) {
        if (pos == c->rate) {
            keccakf(c->st);
            pos = 0;
        }
        out[i] = (uint8_t)(c->st[pos / 8] >> (8 * (pos % 8)));
        pos++;
    }
}

#define KECCAK_ALG(NAME, BITS, DS)                                                                                     \
    static void NAME##_init(void *v) { keccak_init(v, 200 - 2 * ((BITS) / 8), DS, (BITS) / 8); }                   \
    static void NAME##_update(void *v, const uint8_t *p, size_t n) { keccak_update(v, p, n); }                     \
    static void NAME##_final(void *v, uint8_t *out) { keccak_final(v, out, (BITS) / 8); }

KECCAK_ALG(sha3_224, 224, 0x06)
KECCAK_ALG(sha3_256, 256, 0x06)
KECCAK_ALG(sha3_384, 384, 0x06)
KECCAK_ALG(sha3_512, 512, 0x06)
KECCAK_ALG(keccak224, 224, 0x01)
KECCAK_ALG(keccak256, 256, 0x01)
KECCAK_ALG(keccak384, 384, 0x01)
KECCAK_ALG(keccak512, 512, 0x01)

static void shake128_init(void *v) { keccak_init(v, 168, 0x1F, 32); }
static void shake256_init(void *v) { keccak_init(v, 136, 0x1F, 64); }
static void shake128_final(void *v, uint8_t *out) { keccak_final(v, out, 32); }
static void shake256_final(void *v, uint8_t *out) { keccak_final(v, out, 64); }

/* ======================= BLAKE2b / BLAKE2s ======================= */
static const uint8_t BLAKE2_SIGMA[12][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}, {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}, {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}, {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}, {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
};

static const uint64_t B2B_IV[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
                                   0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                                   0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
static const uint32_t B2S_IV[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                   0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};

static void b2b_compress(blake2b_ctx *c, int last)
{
    uint64_t v[16], m[16];
    for (int i = 0; i < 8; i++) {
        v[i] = c->h[i];
        v[i + 8] = B2B_IV[i];
    }
    v[12] ^= c->t[0];
    v[13] ^= c->t[1];
    if (last)
        v[14] = ~v[14];
    for (int i = 0; i < 16; i++)
        m[i] = ld64le(c->b + 8 * i);
#define B2B_G(a, b, c_, d, x, y)                                                                                       \
    do {                                                                                                           \
        v[a] = v[a] + v[b] + x;                                                                                    \
        v[d] = ROR64(v[d] ^ v[a], 32);                                                                             \
        v[c_] = v[c_] + v[d];                                                                                      \
        v[b] = ROR64(v[b] ^ v[c_], 24);                                                                            \
        v[a] = v[a] + v[b] + y;                                                                                    \
        v[d] = ROR64(v[d] ^ v[a], 16);                                                                             \
        v[c_] = v[c_] + v[d];                                                                                      \
        v[b] = ROR64(v[b] ^ v[c_], 63);                                                                            \
    } while (0)
    for (int r = 0; r < 12; r++) {
        const uint8_t *s = BLAKE2_SIGMA[r];
        B2B_G(0, 4, 8, 12, m[s[0]], m[s[1]]);
        B2B_G(1, 5, 9, 13, m[s[2]], m[s[3]]);
        B2B_G(2, 6, 10, 14, m[s[4]], m[s[5]]);
        B2B_G(3, 7, 11, 15, m[s[6]], m[s[7]]);
        B2B_G(0, 5, 10, 15, m[s[8]], m[s[9]]);
        B2B_G(1, 6, 11, 12, m[s[10]], m[s[11]]);
        B2B_G(2, 7, 8, 13, m[s[12]], m[s[13]]);
        B2B_G(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; i++)
        c->h[i] ^= v[i] ^ v[i + 8];
}

void blake2b_init_key(blake2b_ctx *c, size_t outlen, const uint8_t *key, size_t keylen)
{
    memset(c, 0, sizeof *c);
    memcpy(c->h, B2B_IV, sizeof B2B_IV);
    c->h[0] ^= 0x01010000ULL ^ ((uint64_t)keylen << 8) ^ outlen;
    c->outlen = outlen;
    if (keylen) {
        blake2b_update(c, key, keylen);
        c->c = 128;
    }
}

void blake2b_update(blake2b_ctx *c, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (c->c == 128) {
            c->t[0] += c->c;
            if (c->t[0] < c->c)
                c->t[1]++;
            b2b_compress(c, 0);
            c->c = 0;
        }
        c->b[c->c++] = p[i];
    }
}

void blake2b_final(blake2b_ctx *c, uint8_t *out)
{
    c->t[0] += c->c;
    if (c->t[0] < c->c)
        c->t[1]++;
    while (c->c < 128)
        c->b[c->c++] = 0;
    b2b_compress(c, 1);
    for (size_t i = 0; i < c->outlen; i++)
        out[i] = (uint8_t)(c->h[i >> 3] >> (8 * (i & 7)));
}

static void b2s_compress(blake2s_ctx *c, int last)
{
    uint32_t v[16], m[16];
    for (int i = 0; i < 8; i++) {
        v[i] = c->h[i];
        v[i + 8] = B2S_IV[i];
    }
    v[12] ^= c->t[0];
    v[13] ^= c->t[1];
    if (last)
        v[14] = ~v[14];
    for (int i = 0; i < 16; i++)
        m[i] = ld32le(c->b + 4 * i);
#define B2S_G(a, b, c_, d, x, y)                                                                                       \
    do {                                                                                                           \
        v[a] = v[a] + v[b] + x;                                                                                    \
        v[d] = ROR32(v[d] ^ v[a], 16);                                                                             \
        v[c_] = v[c_] + v[d];                                                                                      \
        v[b] = ROR32(v[b] ^ v[c_], 12);                                                                            \
        v[a] = v[a] + v[b] + y;                                                                                    \
        v[d] = ROR32(v[d] ^ v[a], 8);                                                                              \
        v[c_] = v[c_] + v[d];                                                                                      \
        v[b] = ROR32(v[b] ^ v[c_], 7);                                                                             \
    } while (0)
    for (int r = 0; r < 10; r++) {
        const uint8_t *s = BLAKE2_SIGMA[r];
        B2S_G(0, 4, 8, 12, m[s[0]], m[s[1]]);
        B2S_G(1, 5, 9, 13, m[s[2]], m[s[3]]);
        B2S_G(2, 6, 10, 14, m[s[4]], m[s[5]]);
        B2S_G(3, 7, 11, 15, m[s[6]], m[s[7]]);
        B2S_G(0, 5, 10, 15, m[s[8]], m[s[9]]);
        B2S_G(1, 6, 11, 12, m[s[10]], m[s[11]]);
        B2S_G(2, 7, 8, 13, m[s[12]], m[s[13]]);
        B2S_G(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; i++)
        c->h[i] ^= v[i] ^ v[i + 8];
}

void blake2s_init_key(blake2s_ctx *c, size_t outlen, const uint8_t *key, size_t keylen)
{
    memset(c, 0, sizeof *c);
    memcpy(c->h, B2S_IV, sizeof B2S_IV);
    c->h[0] ^= 0x01010000u ^ ((uint32_t)keylen << 8) ^ (uint32_t)outlen;
    c->outlen = outlen;
    if (keylen) {
        blake2s_update(c, key, keylen);
        c->c = 64;
    }
}

void blake2s_update(blake2s_ctx *c, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (c->c == 64) {
            c->t[0] += (uint32_t)c->c;
            if (c->t[0] < c->c)
                c->t[1]++;
            b2s_compress(c, 0);
            c->c = 0;
        }
        c->b[c->c++] = p[i];
    }
}

void blake2s_final(blake2s_ctx *c, uint8_t *out)
{
    c->t[0] += (uint32_t)c->c;
    if (c->t[0] < c->c)
        c->t[1]++;
    while (c->c < 64)
        c->b[c->c++] = 0;
    b2s_compress(c, 1);
    for (size_t i = 0; i < c->outlen; i++)
        out[i] = (uint8_t)(c->h[i >> 2] >> (8 * (i & 3)));
}

#define B2B_ALG(BITS)                                                                                                  \
    static void blake2b##BITS##_init(void *v) { blake2b_init_key(v, (BITS) / 8, NULL, 0); }                       \
    static void blake2b##BITS##_update(void *v, const uint8_t *p, size_t n) { blake2b_update(v, p, n); }          \
    static void blake2b##BITS##_final(void *v, uint8_t *o) { blake2b_final(v, o); }
#define B2S_ALG(BITS)                                                                                                  \
    static void blake2s##BITS##_init(void *v) { blake2s_init_key(v, (BITS) / 8, NULL, 0); }                       \
    static void blake2s##BITS##_update(void *v, const uint8_t *p, size_t n) { blake2s_update(v, p, n); }          \
    static void blake2s##BITS##_final(void *v, uint8_t *o) { blake2s_final(v, o); }
B2B_ALG(512)
B2B_ALG(384)
B2B_ALG(256)
B2B_ALG(160)
B2S_ALG(256)
B2S_ALG(224)
B2S_ALG(160)
B2S_ALG(128)

/* ======================= registry ======================= */
static void init_tables(void)
{
    static int done;
    if (done)
        return;
    for (int i = 0; i < 64; i++)
        md5_K[i] = (uint32_t)(fabs(sin((double)(i + 1))) * 4294967296.0);
    done = 1;
}

#define H(NAME, STR, DLEN, BLEN, CTX) {STR, DLEN, BLEN, sizeof(CTX), NAME##_init, NAME##_update, NAME##_final}
#define H512(NAME, STR, DLEN) {STR, DLEN, 128, sizeof(sha512_ctx), NAME##_init, s512_update, NAME##_final}
#define HK(NAME, STR, DLEN, RATE) {STR, DLEN, RATE, sizeof(keccak_ctx), NAME##_init, NAME##_update, NAME##_final}

static const hash_alg HASHES[] = {
    H(md4, "MD4", 16, 64, md_ctx),
    H(md5, "MD5", 16, 64, md_ctx),
    H(sha1, "SHA1", 20, 64, md_ctx),
    H(sha224, "SHA224", 28, 64, md_ctx),
    H(sha256, "SHA256", 32, 64, md_ctx),
    H512(sha384, "SHA384", 48),
    H512(sha512, "SHA512", 64),
    H512(sha512_224, "SHA512/224", 28),
    H512(sha512_256, "SHA512/256", 32),
    HK(sha3_224, "SHA3-224", 28, 144),
    HK(sha3_256, "SHA3-256", 32, 136),
    HK(sha3_384, "SHA3-384", 48, 104),
    HK(sha3_512, "SHA3-512", 64, 72),
    HK(keccak224, "Keccak-224", 28, 144),
    HK(keccak256, "Keccak-256", 32, 136),
    HK(keccak384, "Keccak-384", 48, 104),
    HK(keccak512, "Keccak-512", 64, 72),
    {"SHAKE128", 32, 168, sizeof(keccak_ctx), shake128_init, sha3_256_update, shake128_final},
    {"SHAKE256", 64, 136, sizeof(keccak_ctx), shake256_init, sha3_256_update, shake256_final},
    H(rmd160, "RIPEMD160", 20, 64, md_ctx),
    H(sm3, "SM3", 32, 64, md_ctx),
    H(blake2b512, "BLAKE2b-512", 64, 128, blake2b_ctx),
    H(blake2b384, "BLAKE2b-384", 48, 128, blake2b_ctx),
    H(blake2b256, "BLAKE2b-256", 32, 128, blake2b_ctx),
    H(blake2b160, "BLAKE2b-160", 20, 128, blake2b_ctx),
    H(blake2s256, "BLAKE2s-256", 32, 64, blake2s_ctx),
    H(blake2s224, "BLAKE2s-224", 28, 64, blake2s_ctx),
    H(blake2s160, "BLAKE2s-160", 20, 64, blake2s_ctx),
    H(blake2s128, "BLAKE2s-128", 16, 64, blake2s_ctx),
    {NULL, 0, 0, 0, NULL, NULL, NULL},
};

static int name_eq_loose(const char *a, const char *b)
{
    /* compare ignoring case and the characters - _ / space */
    for (;;) {
        while (*a == '-' || *a == '_' || *a == ' ' || *a == '/')
            a++;
        while (*b == '-' || *b == '_' || *b == ' ' || *b == '/')
            b++;
        if (!*a || !*b)
            return !*a && !*b;
        char x = *a >= 'A' && *a <= 'Z' ? (char)(*a + 32) : *a;
        char y = *b >= 'A' && *b <= 'Z' ? (char)(*b + 32) : *b;
        if (x != y)
            return 0;
        a++, b++;
    }
}

const hash_alg *hash_find(const char *name)
{
    init_tables();
    for (int i = 0; HASHES[i].name; i++)
        if (name_eq_loose(HASHES[i].name, name))
            return &HASHES[i];
    static const struct {
        const char *alias, *name;
    } aliases[] = {{"SHA-1", "SHA1"},  {"SHA2-256", "SHA256"}, {"SHA2-512", "SHA512"}, {"SHA3", "SHA3-512"},
                   {"RIPEMD", "RIPEMD160"}, {"RIPEMD-160", "RIPEMD160"}, {"BLAKE2b", "BLAKE2b-512"},
                   {"BLAKE2s", "BLAKE2s-256"}, {"Keccak", "Keccak-512"}, {NULL, NULL}};
    for (int i = 0; aliases[i].alias; i++)
        if (name_eq_loose(aliases[i].alias, name))
            return hash_find(aliases[i].name);
    return NULL;
}

void hash_list_names(buf_t *out)
{
    for (int i = 0; HASHES[i].name; i++) {
        if (i)
            buf_puts(out, ", ");
        buf_puts(out, HASHES[i].name);
    }
}

const hash_alg *hash_at(int i)
{
    init_tables();
    return HASHES[i].name ? &HASHES[i] : NULL;
}

void hash_compute(const hash_alg *h, const uint8_t *p, size_t n, uint8_t *out)
{
    void *ctx = xmalloc(h->ctx_size);
    h->init(ctx);
    h->update(ctx, p, n);
    h->final(ctx, out);
    free(ctx);
}

void hmac_compute(const hash_alg *h, const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t *out)
{
    size_t B = h->block_len;
    uint8_t *k0 = xcalloc(B, 1), *pad = xmalloc(B), inner[64];
    if (klen > B)
        hash_compute(h, key, klen, k0);
    else if (klen)
        memcpy(k0, key, klen);
    void *ctx = xmalloc(h->ctx_size);
    for (size_t i = 0; i < B; i++)
        pad[i] = k0[i] ^ 0x36;
    h->init(ctx);
    h->update(ctx, pad, B);
    h->update(ctx, msg, mlen);
    h->final(ctx, inner);
    for (size_t i = 0; i < B; i++)
        pad[i] = k0[i] ^ 0x5c;
    h->init(ctx);
    h->update(ctx, pad, B);
    h->update(ctx, inner, h->digest_len);
    h->final(ctx, out);
    free(ctx);
    free(k0);
    free(pad);
}

void pbkdf2(const hash_alg *h, const uint8_t *pw, size_t pwlen, const uint8_t *salt, size_t slen, uint32_t iters,
            uint8_t *out, size_t outlen)
{
    size_t dl = h->digest_len;
    uint8_t *msg = xmalloc(slen + 4), U[64], T[64];
    if (slen)
        memcpy(msg, salt, slen);
    for (uint32_t blk = 1; outlen; blk++) {
        st32be(msg + slen, blk);
        hmac_compute(h, pw, pwlen, msg, slen + 4, U);
        memcpy(T, U, dl);
        for (uint32_t it = 1; it < iters; it++) {
            hmac_compute(h, pw, pwlen, U, dl, U);
            for (size_t k = 0; k < dl; k++)
                T[k] ^= U[k];
        }
        size_t take = outlen < dl ? outlen : dl;
        memcpy(out, T, take);
        out += take;
        outlen -= take;
    }
    free(msg);
}

/* ======================= generic CRC ======================= */
static uint64_t reflect(uint64_t v, int w)
{
    uint64_t r = 0;
    for (int i = 0; i < w; i++)
        if (v >> i & 1)
            r |= 1ULL << (w - 1 - i);
    return r;
}

uint64_t crc_generic(const crc_params *p, const uint8_t *d, size_t n)
{
    int w = p->width;
    uint64_t mask = w == 64 ? ~0ULL : (1ULL << w) - 1;
    uint64_t table[256];
    if (p->refin) {
        uint64_t rpoly = reflect(p->poly, w);
        for (int i = 0; i < 256; i++) {
            uint64_t c = (uint64_t)i;
            for (int k = 0; k < 8; k++)
                c = c & 1 ? (c >> 1) ^ rpoly : c >> 1;
            table[i] = c;
        }
        uint64_t crc = reflect(p->init, w);
        for (size_t i = 0; i < n; i++)
            crc = table[(crc ^ d[i]) & 0xFF] ^ (crc >> 8);
        if (!p->refout)
            crc = reflect(crc, w);
        return (crc ^ p->xorout) & mask;
    }
    if (w >= 8) {
        uint64_t top = 1ULL << (w - 1);
        for (int i = 0; i < 256; i++) {
            uint64_t c = (uint64_t)i << (w - 8);
            for (int k = 0; k < 8; k++)
                c = c & top ? (c << 1) ^ p->poly : c << 1;
            table[i] = c & mask;
        }
        uint64_t crc = p->init & mask;
        for (size_t i = 0; i < n; i++)
            crc = (table[((crc >> (w - 8)) ^ d[i]) & 0xFF] ^ (crc << 8)) & mask;
        if (p->refout)
            crc = reflect(crc, w);
        return (crc ^ p->xorout) & mask;
    }
    /* widths below 8: bitwise */
    uint64_t crc = p->init & mask, top = 1ULL << (w - 1);
    for (size_t i = 0; i < n; i++)
        for (int b = 7; b >= 0; b--) {
            int bit = (int)((d[i] >> b) & 1) ^ (int)((crc & top) != 0);
            crc = (crc << 1) & mask;
            if (bit)
                crc ^= p->poly;
        }
    if (p->refout)
        crc = reflect(crc, w);
    return (crc ^ p->xorout) & mask;
}

static const crc_params CRCS[] = {
    {"CRC-32", 32, 0x04C11DB7, 0xFFFFFFFF, 1, 1, 0xFFFFFFFF},
    {"CRC-32C", 32, 0x1EDC6F41, 0xFFFFFFFF, 1, 1, 0xFFFFFFFF},
    {"CRC-32/BZIP2", 32, 0x04C11DB7, 0xFFFFFFFF, 0, 0, 0xFFFFFFFF},
    {"CRC-32/MPEG-2", 32, 0x04C11DB7, 0xFFFFFFFF, 0, 0, 0},
    {"CRC-32/CKSUM", 32, 0x04C11DB7, 0, 0, 0, 0xFFFFFFFF},
    {"CRC-32/JAMCRC", 32, 0x04C11DB7, 0xFFFFFFFF, 1, 1, 0},
    {"CRC-32/XFER", 32, 0x000000AF, 0, 0, 0, 0},
    {"CRC-32Q", 32, 0x814141AB, 0, 0, 0, 0},
    {"CRC-16/ARC", 16, 0x8005, 0, 1, 1, 0},
    {"CRC-16/CCITT-FALSE", 16, 0x1021, 0xFFFF, 0, 0, 0},
    {"CRC-16/IBM-3740", 16, 0x1021, 0xFFFF, 0, 0, 0},
    {"CRC-16/XMODEM", 16, 0x1021, 0, 0, 0, 0},
    {"CRC-16/KERMIT", 16, 0x1021, 0, 1, 1, 0},
    {"CRC-16/MODBUS", 16, 0x8005, 0xFFFF, 1, 1, 0},
    {"CRC-16/X-25", 16, 0x1021, 0xFFFF, 1, 1, 0xFFFF},
    {"CRC-16/USB", 16, 0x8005, 0xFFFF, 1, 1, 0xFFFF},
    {"CRC-16/MAXIM", 16, 0x8005, 0, 1, 1, 0xFFFF},
    {"CRC-16/DNP", 16, 0x3D65, 0, 1, 1, 0xFFFF},
    {"CRC-16/GENIBUS", 16, 0x1021, 0xFFFF, 0, 0, 0xFFFF},
    {"CRC-16/BUYPASS", 16, 0x8005, 0, 0, 0, 0},
    {"CRC-16/DECT-X", 16, 0x0589, 0, 0, 0, 0},
    {"CRC-8", 8, 0x07, 0, 0, 0, 0},
    {"CRC-8/MAXIM", 8, 0x31, 0, 1, 1, 0},
    {"CRC-8/CDMA2000", 8, 0x9B, 0xFF, 0, 0, 0},
    {"CRC-8/DARC", 8, 0x39, 0, 1, 1, 0},
    {"CRC-8/WCDMA", 8, 0x9B, 0, 1, 1, 0},
    {"CRC-8/ROHC", 8, 0x07, 0xFF, 1, 1, 0},
    {"CRC-8/I-CODE", 8, 0x1D, 0xFD, 0, 0, 0},
    {"CRC-8/ITU", 8, 0x07, 0, 0, 0, 0x55},
    {"CRC-8/EBU", 8, 0x1D, 0xFF, 1, 1, 0},
    {"CRC-24/OPENPGP", 24, 0x864CFB, 0xB704CE, 0, 0, 0},
    {"CRC-64/ECMA-182", 64, 0x42F0E1EBA9EA3693ULL, 0, 0, 0, 0},
    {"CRC-64/XZ", 64, 0x42F0E1EBA9EA3693ULL, ~0ULL, 1, 1, ~0ULL},
    {"CRC-64/GO-ISO", 64, 0x000000000000001BULL, ~0ULL, 1, 1, ~0ULL},
    {"CRC-64/WE", 64, 0x42F0E1EBA9EA3693ULL, ~0ULL, 0, 0, ~0ULL},
    {"CRC-5/USB", 5, 0x05, 0x1F, 1, 1, 0x1F},
    {"CRC-4/ITU", 4, 0x3, 0, 1, 1, 0},
    {NULL, 0, 0, 0, 0, 0, 0},
};

const crc_params *crc_find(const char *name)
{
    for (int i = 0; CRCS[i].name; i++)
        if (name_eq_loose(CRCS[i].name, name))
            return &CRCS[i];
    if (name_eq_loose(name, "CRC32"))
        return &CRCS[0];
    if (name_eq_loose(name, "CRC16"))
        return crc_find("CRC-16/ARC");
    return NULL;
}

const crc_params *crc_at(int i)
{
    return CRCS[i].name ? &CRCS[i] : NULL;
}

uint64_t crc64_xz(uint64_t crc, const uint8_t *p, size_t n)
{
    static uint64_t table[256];
    static int init;
    if (!init) {
        for (int i = 0; i < 256; i++) {
            uint64_t c = (uint64_t)i;
            for (int k = 0; k < 8; k++)
                c = c & 1 ? (c >> 1) ^ 0xC96C5795D7870F42ULL : c >> 1;
            table[i] = c;
        }
        init = 1;
    }
    crc = ~crc;
    for (size_t i = 0; i < n; i++)
        crc = table[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
    return ~crc;
}
