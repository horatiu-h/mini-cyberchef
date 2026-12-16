/* mini-cyberchef: hashing, checksums, HMAC and key derivation operations */
#define _GNU_SOURCE
#include "hash.h"
#include "mcc.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void out_digest(buf_t *out, const uint8_t *d, size_t n, const char *fmt)
{
    if (streq_ci(fmt, "hex"))
        hex_encode(d, n, out, "", 0);
    else if (streq_ci(fmt, "base64"))
        b64_encode(d, n, out, NULL);
    else if (streq_ci(fmt, "raw"))
        buf_put(out, d, n);
    else
        fail("output format must be Hex, Base64 or Raw");
}

static void digest_named(const buf_t *in, buf_t *out, const char *name, const char *fmt)
{
    const hash_alg *h = hash_find(name);
    if (!h)
        fail("unknown hash '%s'", name);
    uint8_t d[64];
    hash_compute(h, in->p, in->n, d);
    out_digest(out, d, h->digest_len, fmt);
}

static void op_md4(const buf_t *in, buf_t *out, const args_t *a) { (void)a; digest_named(in, out, "MD4", "hex"); }
static void op_md5(const buf_t *in, buf_t *out, const args_t *a) { (void)a; digest_named(in, out, "MD5", "hex"); }
static void op_sm3(const buf_t *in, buf_t *out, const args_t *a) { (void)a; digest_named(in, out, "SM3", "hex"); }

static void op_sha1(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    digest_named(in, out, "SHA1", "hex");
}

static void op_sha2(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *size = arg_str(a, 0, "256");
    char name[32];
    snprintf(name, sizeof name, "SHA%s", size);
    if (!hash_find(name))
        fail("size must be 224, 256, 384, 512, 512/224 or 512/256");
    digest_named(in, out, name, "hex");
}

static void op_sha224(const buf_t *in, buf_t *out, const args_t *a) { (void)a; digest_named(in, out, "SHA224", "hex"); }
static void op_sha256(const buf_t *in, buf_t *out, const args_t *a) { (void)a; digest_named(in, out, "SHA256", "hex"); }
static void op_sha384(const buf_t *in, buf_t *out, const args_t *a) { (void)a; digest_named(in, out, "SHA384", "hex"); }
static void op_sha512(const buf_t *in, buf_t *out, const args_t *a) { (void)a; digest_named(in, out, "SHA512", "hex"); }

static void op_sha3(const buf_t *in, buf_t *out, const args_t *a)
{
    long long size = arg_int(a, 0, 512);
    char name[32];
    snprintf(name, sizeof name, "SHA3-%lld", size);
    if (!hash_find(name))
        fail("size must be 224, 256, 384 or 512");
    digest_named(in, out, name, "hex");
}

static void op_keccak(const buf_t *in, buf_t *out, const args_t *a)
{
    long long size = arg_int(a, 0, 512);
    char name[32];
    snprintf(name, sizeof name, "Keccak-%lld", size);
    if (!hash_find(name))
        fail("size must be 224, 256, 384 or 512");
    digest_named(in, out, name, "hex");
}

static void op_shake(const buf_t *in, buf_t *out, const args_t *a)
{
    long long cap = arg_int(a, 0, 256);
    long long size = arg_int(a, 1, 512);
    if (cap != 128 && cap != 256)
        fail("capacity must be 128 or 256");
    if (size <= 0 || size % 8 || size > 1 << 20)
        fail("size must be a positive multiple of 8 bits");
    keccak_ctx c;
    keccak_init(&c, cap == 128 ? 168 : 136, 0x1F, (size_t)size / 8);
    keccak_update(&c, in->p, in->n);
    uint8_t *d = xmalloc((size_t)size / 8);
    keccak_final(&c, d, (size_t)size / 8);
    hex_encode(d, (size_t)size / 8, out, "", 0);
    free(d);
}

static void op_ripemd(const buf_t *in, buf_t *out, const args_t *a)
{
    long long size = arg_int(a, 0, 160);
    if (size != 160)
        fail("only RIPEMD-160 is implemented");
    digest_named(in, out, "RIPEMD160", "hex");
}

static void op_blake2b(const buf_t *in, buf_t *out, const args_t *a)
{
    long long size = arg_int(a, 0, 512);
    const char *fmt = arg_str(a, 1, "Hex");
    buf_t key;
    buf_init(&key);
    arg_bytes(a, 2, "", &key);
    if (size < 8 || size > 512 || size % 8)
        fail("size must be a multiple of 8 between 8 and 512");
    if (key.n > 64)
        fail("key must be at most 64 bytes");
    blake2b_ctx c;
    uint8_t d[64];
    blake2b_init_key(&c, (size_t)size / 8, key.p, key.n);
    blake2b_update(&c, in->p, in->n);
    blake2b_final(&c, d);
    out_digest(out, d, (size_t)size / 8, fmt);
    buf_free(&key);
}

static void op_blake2s(const buf_t *in, buf_t *out, const args_t *a)
{
    long long size = arg_int(a, 0, 256);
    const char *fmt = arg_str(a, 1, "Hex");
    buf_t key;
    buf_init(&key);
    arg_bytes(a, 2, "", &key);
    if (size < 8 || size > 256 || size % 8)
        fail("size must be a multiple of 8 between 8 and 256");
    if (key.n > 32)
        fail("key must be at most 32 bytes");
    blake2s_ctx c;
    uint8_t d[32];
    blake2s_init_key(&c, (size_t)size / 8, key.p, key.n);
    blake2s_update(&c, in->p, in->n);
    blake2s_final(&c, d);
    out_digest(out, d, (size_t)size / 8, fmt);
    buf_free(&key);
}

static void op_hash(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *name = arg_str(a, 0, "SHA256");
    const char *fmt = arg_str(a, 1, "Hex");
    if (!hash_find(name)) {
        buf_t names;
        buf_init(&names);
        hash_list_names(&names);
        fail("unknown hash '%s'. Available: %s", name, buf_cstr(&names));
    }
    digest_named(in, out, name, fmt);
}

static void op_hmac(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t key;
    buf_init(&key);
    arg_bytes(a, 0, "", &key);
    const char *name = arg_str(a, 1, "SHA256");
    const char *fmt = arg_str(a, 2, "Hex");
    const hash_alg *h = hash_find(name);
    if (!h)
        fail("unknown hash '%s'", name);
    if (!strncasecmp(h->name, "SHAKE", 5))
        fail("HMAC with SHAKE is not supported");
    uint8_t d[64];
    hmac_compute(h, key.p, key.n, in->p, in->n, d);
    out_digest(out, d, h->digest_len, fmt);
    buf_free(&key);
}

static void print_crc(buf_t *out, const crc_params *p, uint64_t v)
{
    int digits = (p->width + 3) / 4;
    buf_printf(out, "%0*llx", digits, (unsigned long long)v);
}

static void op_crc(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *name = arg_str(a, 0, "CRC-32");
    const crc_params *p = crc_find(name);
    if (!p) {
        buf_t names;
        buf_init(&names);
        for (int i = 0; crc_at(i); i++) {
            if (i)
                buf_puts(&names, ", ");
            buf_puts(&names, crc_at(i)->name);
        }
        fail("unknown CRC '%s'. Available: %s", name, buf_cstr(&names));
    }
    print_crc(out, p, crc_generic(p, in->p, in->n));
}

static void op_crc32(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    buf_printf(out, "%08x", crc32_update(0, in->p, in->n));
}

static void op_crc16(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    const crc_params *p = crc_find("CRC-16/ARC");
    print_crc(out, p, crc_generic(p, in->p, in->n));
}

static void op_crc8(const buf_t *in, buf_t *out, const args_t *a)
{
    const crc_params *p = crc_find(arg_str(a, 0, "CRC-8"));
    if (!p || p->width != 8)
        fail("unknown CRC-8 variant");
    print_crc(out, p, crc_generic(p, in->p, in->n));
}

static void op_adler32(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    uint32_t s1 = 1, s2 = 0;
    for (size_t i = 0; i < in->n; i++) {
        s1 = (s1 + in->p[i]) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    buf_printf(out, "%08x", s2 << 16 | s1);
}

static void op_fletcher8(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    uint32_t x = 0, y = 0;
    for (size_t i = 0; i < in->n; i++) {
        x = (x + in->p[i]) % 0xf;
        y = (y + x) % 0xf;
    }
    buf_printf(out, "%02x", (y << 4) | x);
}

static void op_fletcher16(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    uint32_t x = 0, y = 0;
    for (size_t i = 0; i < in->n; i++) {
        x = (x + in->p[i]) % 0xff;
        y = (y + x) % 0xff;
    }
    buf_printf(out, "%04x", (y << 8) | x);
}

static void op_fletcher32(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    uint32_t x = 0, y = 0;
    for (size_t i = 0; i < in->n; i++) {
        x = (x + in->p[i]) % 0xffff;
        y = (y + x) % 0xffff;
    }
    buf_printf(out, "%08x", (y << 16) | x);
}

static void op_fletcher64(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    uint64_t x = 0, y = 0;
    for (size_t i = 0; i < in->n; i++) {
        x = (x + in->p[i]) % 0xffffffffULL;
        y = (y + x) % 0xffffffffULL;
    }
    buf_printf(out, "%016llx", (unsigned long long)((y << 32) | x));
}

static void op_all_hashes(const buf_t *in, buf_t *out, const args_t *a)
{
    int names = arg_bool(a, 0, 1);
    uint8_t d[64];
    for (int i = 0; hash_at(i); i++) {
        const hash_alg *h = hash_at(i);
        hash_compute(h, in->p, in->n, d);
        if (names)
            buf_printf(out, "%-12s ", h->name);
        hex_encode(d, h->digest_len, out, "", 0);
        buf_putc(out, '\n');
    }
    if (names)
        buf_puts(out, "\nChecksums:\n");
    static const char *const crcs[] = {"CRC-8", "CRC-16/ARC", "CRC-32", "CRC-32C", "CRC-64/XZ", NULL};
    for (int i = 0; crcs[i]; i++) {
        const crc_params *p = crc_find(crcs[i]);
        if (names)
            buf_printf(out, "%-12s ", p->name);
        print_crc(out, p, crc_generic(p, in->p, in->n));
        buf_putc(out, '\n');
    }
    if (names)
        buf_printf(out, "%-12s ", "Adler-32");
    args_t none = {0, NULL};
    op_adler32(in, out, &none);
    buf_putc(out, '\n');
}

static void op_analyse_hash(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    size_t st = 0, en = in->n;
    while (st < en && isspace(in->p[st]))
        st++;
    while (en > st && isspace(in->p[en - 1]))
        en--;
    for (size_t i = st; i < en; i++)
        if (!isxdigit(in->p[i]))
            fail("input is not a hexadecimal hash");
    size_t bits = (en - st) * 4;
    buf_printf(out, "Hash length: %zu\nByte length: %zu\nBit length:  %zu\n\nBased on the length, this hash could have been generated by one of the following hashing functions:\n",
               en - st, (en - st) / 2, bits);
    static const struct {
        size_t bits;
        const char *names;
    } t[] = {
        {32, "CRC-32\nAdler-32\nFletcher-32"},
        {64, "CRC-64\nFletcher-64\nMySQL323\nSipHash-2-4"},
        {128, "MD5\nMD4\nMD2\nNTLM (MD4 of UTF-16LE)\nRIPEMD-128\nBLAKE2s-128\nSHAKE128 (truncated)\nTiger-128"},
        {160, "SHA-1\nRIPEMD-160\nBLAKE2b-160\nBLAKE2s-160\nTiger-160\nHAS-160"},
        {192, "Tiger\nHAVAL-192"},
        {224, "SHA-224\nSHA-512/224\nSHA3-224\nKeccak-224\nBLAKE2s-224\nHAVAL-224"},
        {256, "SHA-256\nSHA-512/256\nSHA3-256\nKeccak-256 (Ethereum)\nBLAKE2b-256\nBLAKE2s-256\nBLAKE3\nSM3\nRIPEMD-256\nGOST R 34.11-94\nSHAKE128\nHAVAL-256"},
        {320, "RIPEMD-320"},
        {384, "SHA-384\nSHA3-384\nKeccak-384\nBLAKE2b-384"},
        {512, "SHA-512\nSHA3-512\nKeccak-512\nBLAKE2b-512\nWhirlpool\nSHAKE256\nStreebog-512"},
        {0, NULL},
    };
    int found = 0;
    for (int i = 0; t[i].names; i++)
        if (t[i].bits == bits) {
            buf_puts(out, t[i].names);
            found = 1;
        }
    if (!found)
        buf_puts(out, "(no common hash function has this length)");
}

static void op_pbkdf2(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t pw, salt;
    buf_init(&pw);
    buf_init(&salt);
    (void)in;
    arg_bytes(a, 0, "", &pw);
    long long bits = arg_int(a, 1, 128);
    long long iters = arg_int(a, 2, 1);
    const char *hn = arg_str(a, 3, "SHA1");
    arg_bytes(a, 4, "", &salt);
    const hash_alg *h = hash_find(hn);
    if (!h)
        fail("unknown hash '%s'", hn);
    if (bits <= 0 || bits % 8 || bits > 1 << 16)
        fail("key size must be a positive multiple of 8 bits");
    if (iters < 1 || iters > 100000000)
        fail("iterations must be 1..100000000");
    if (!pw.n)
        buf_put(&pw, in->p, in->n); /* use input as passphrase when none given */
    size_t n = (size_t)bits / 8;
    uint8_t *k = xmalloc(n);
    pbkdf2(h, pw.p, pw.n, salt.p, salt.n, (uint32_t)iters, k, n);
    hex_encode(k, n, out, "", 0);
    free(k);
    buf_free(&pw);
    buf_free(&salt);
}

/* OpenSSL EVP_BytesToKey */
void evp_bytes_to_key(const hash_alg *h, const uint8_t *pw, size_t pwlen, const uint8_t *salt, size_t slen,
                      uint32_t iters, uint8_t *out, size_t outlen);
void evp_bytes_to_key(const hash_alg *h, const uint8_t *pw, size_t pwlen, const uint8_t *salt, size_t slen,
                      uint32_t iters, uint8_t *out, size_t outlen)
{
    uint8_t d[64];
    size_t dl = 0;
    void *ctx = xmalloc(h->ctx_size);
    int first = 1;
    while (outlen) {
        h->init(ctx);
        if (!first)
            h->update(ctx, d, dl);
        h->update(ctx, pw, pwlen);
        if (slen)
            h->update(ctx, salt, slen);
        h->final(ctx, d);
        dl = h->digest_len;
        for (uint32_t i = 1; i < iters; i++)
            hash_compute(h, d, dl, d);
        size_t take = outlen < dl ? outlen : dl;
        memcpy(out, d, take);
        out += take;
        outlen -= take;
        first = 0;
    }
    free(ctx);
}

static void op_evp(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t pw, salt;
    buf_init(&pw);
    buf_init(&salt);
    arg_bytes(a, 0, "", &pw);
    long long bits = arg_int(a, 1, 128);
    long long iters = arg_int(a, 2, 1);
    const char *hn = arg_str(a, 3, "SHA1");
    arg_bytes(a, 4, "", &salt);
    const hash_alg *h = hash_find(hn);
    if (!h)
        fail("unknown hash '%s'", hn);
    if (bits <= 0 || bits % 8 || bits > 1 << 16)
        fail("key size must be a positive multiple of 8 bits");
    if (iters < 1)
        fail("iterations must be >= 1");
    if (!pw.n)
        buf_put(&pw, in->p, in->n);
    size_t n = (size_t)bits / 8;
    uint8_t *k = xmalloc(n);
    evp_bytes_to_key(h, pw.p, pw.n, salt.p, salt.n, (uint32_t)iters, k, n);
    hex_encode(k, n, out, "", 0);
    free(k);
    buf_free(&pw);
    buf_free(&salt);
}

/* ---------- scrypt (RFC 7914) ---------- */
static void salsa20_8(uint32_t B[16])
{
    uint32_t x[16];
    memcpy(x, B, sizeof x);
#define R(a, b) (((a) << (b)) | ((a) >> (32 - (b))))
    for (int i = 0; i < 8; i += 2) {
        x[4] ^= R(x[0] + x[12], 7);   x[8] ^= R(x[4] + x[0], 9);
        x[12] ^= R(x[8] + x[4], 13);  x[0] ^= R(x[12] + x[8], 18);
        x[9] ^= R(x[5] + x[1], 7);    x[13] ^= R(x[9] + x[5], 9);
        x[1] ^= R(x[13] + x[9], 13);  x[5] ^= R(x[1] + x[13], 18);
        x[14] ^= R(x[10] + x[6], 7);  x[2] ^= R(x[14] + x[10], 9);
        x[6] ^= R(x[2] + x[14], 13);  x[10] ^= R(x[6] + x[2], 18);
        x[3] ^= R(x[15] + x[11], 7);  x[7] ^= R(x[3] + x[15], 9);
        x[11] ^= R(x[7] + x[3], 13);  x[15] ^= R(x[11] + x[7], 18);
        x[1] ^= R(x[0] + x[3], 7);    x[2] ^= R(x[1] + x[0], 9);
        x[3] ^= R(x[2] + x[1], 13);   x[0] ^= R(x[3] + x[2], 18);
        x[6] ^= R(x[5] + x[4], 7);    x[7] ^= R(x[6] + x[5], 9);
        x[4] ^= R(x[7] + x[6], 13);   x[5] ^= R(x[4] + x[7], 18);
        x[11] ^= R(x[10] + x[9], 7);  x[8] ^= R(x[11] + x[10], 9);
        x[9] ^= R(x[8] + x[11], 13);  x[10] ^= R(x[9] + x[8], 18);
        x[12] ^= R(x[15] + x[14], 7); x[13] ^= R(x[12] + x[15], 9);
        x[14] ^= R(x[13] + x[12], 13); x[15] ^= R(x[14] + x[13], 18);
    }
#undef R
    for (int i = 0; i < 16; i++)
        B[i] += x[i];
}

static void blockmix(uint32_t *B, uint32_t *Y, size_t r)
{
    uint32_t X[16];
    memcpy(X, &B[(2 * r - 1) * 16], 64);
    for (size_t i = 0; i < 2 * r; i++) {
        for (int k = 0; k < 16; k++)
            X[k] ^= B[i * 16 + k];
        salsa20_8(X);
        memcpy(&Y[i * 16], X, 64);
    }
    for (size_t i = 0; i < r; i++)
        memcpy(&B[i * 16], &Y[(2 * i) * 16], 64);
    for (size_t i = 0; i < r; i++)
        memcpy(&B[(i + r) * 16], &Y[(2 * i + 1) * 16], 64);
}

static void op_scrypt(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t pw, salt;
    buf_init(&pw);
    buf_init(&salt);
    arg_bytes(a, 0, "", &pw);
    arg_bytes(a, 1, "", &salt);
    long long N = arg_int(a, 2, 16384), r = arg_int(a, 3, 8), p = arg_int(a, 4, 1), klen = arg_int(a, 5, 64);
    if (!pw.n)
        buf_put(&pw, in->p, in->n);
    if (N < 2 || (N & (N - 1)) || N > (1 << 24))
        fail("N must be a power of 2 (2..2^24)");
    if (r < 1 || r > 64 || p < 1 || p > 64 || klen < 1 || klen > 4096)
        fail("invalid r, p or key length");
    const hash_alg *h = hash_find("SHA256");
    size_t blen = 128 * (size_t)r;
    uint8_t *B = xmalloc((size_t)p * blen);
    pbkdf2(h, pw.p, pw.n, salt.p, salt.n, 1, B, (size_t)p * blen);
    uint32_t *X = xmalloc(blen), *Y = xmalloc(blen), *V = xmalloc((size_t)N * blen);
    for (long long i = 0; i < p; i++) {
        uint8_t *Bi = B + (size_t)i * blen;
        for (size_t k = 0; k < blen / 4; k++)
            X[k] = (uint32_t)Bi[4 * k] | (uint32_t)Bi[4 * k + 1] << 8 | (uint32_t)Bi[4 * k + 2] << 16 | (uint32_t)Bi[4 * k + 3] << 24;
        for (long long j = 0; j < N; j++) {
            memcpy(V + (size_t)j * blen / 4, X, blen);
            blockmix(X, Y, (size_t)r);
        }
        for (long long j = 0; j < N; j++) {
            uint64_t idx = X[(2 * r - 1) * 16] & (uint64_t)(N - 1);
            uint32_t *Vj = V + idx * blen / 4;
            for (size_t k = 0; k < blen / 4; k++)
                X[k] ^= Vj[k];
            blockmix(X, Y, (size_t)r);
        }
        for (size_t k = 0; k < blen / 4; k++) {
            Bi[4 * k] = (uint8_t)X[k];
            Bi[4 * k + 1] = (uint8_t)(X[k] >> 8);
            Bi[4 * k + 2] = (uint8_t)(X[k] >> 16);
            Bi[4 * k + 3] = (uint8_t)(X[k] >> 24);
        }
    }
    uint8_t *dk = xmalloc((size_t)klen);
    pbkdf2(h, pw.p, pw.n, B, (size_t)p * blen, 1, dk, (size_t)klen);
    hex_encode(dk, (size_t)klen, out, "", 0);
    free(dk);
    free(B);
    free(X);
    free(Y);
    free(V);
    buf_free(&pw);
    buf_free(&salt);
}

/* NTLM hash = MD4(UTF-16LE(password)) */
static void op_ntlm(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    buf_t u;
    buf_init(&u);
    for (size_t i = 0; i < in->n;) {
        size_t l;
        uint32_t cp = utf8_decode(in->p + i, in->n - i, &l);
        if (cp > 0xFFFF) {
            cp -= 0x10000;
            uint16_t hi = (uint16_t)(0xD800 + (cp >> 10)), lo = (uint16_t)(0xDC00 + (cp & 0x3FF));
            buf_putc(&u, hi & 0xFF);
            buf_putc(&u, hi >> 8);
            buf_putc(&u, lo & 0xFF);
            buf_putc(&u, lo >> 8);
        } else {
            buf_putc(&u, (int)(cp & 0xFF));
            buf_putc(&u, (int)(cp >> 8));
        }
        i += l;
    }
    digest_named(&u, out, "MD4", "hex");
    buf_free(&u);
}

const op_def ops_hash[] = {
    {"md4", NULL, "Hashing", "", "MD4 digest (hex)", op_md4},
    {"md5", NULL, "Hashing", "", "MD5 digest (hex)", op_md5},
    {"sha1", NULL, "Hashing", "", "SHA-1 digest (hex)", op_sha1},
    {"sha2", NULL, "Hashing", "[size=256|224|384|512|512/224|512/256]", "SHA-2 digest (hex)", op_sha2},
    {"sha224", NULL, "Hashing", "", "SHA-224 digest (hex)", op_sha224},
    {"sha256", NULL, "Hashing", "", "SHA-256 digest (hex)", op_sha256},
    {"sha384", NULL, "Hashing", "", "SHA-384 digest (hex)", op_sha384},
    {"sha512", NULL, "Hashing", "", "SHA-512 digest (hex)", op_sha512},
    {"sha3", NULL, "Hashing", "[size=512|384|256|224]", "SHA-3 digest (hex)", op_sha3},
    {"keccak", NULL, "Hashing", "[size=512|384|256|224]", "Original Keccak digest, as used by Ethereum (hex)", op_keccak},
    {"shake", NULL, "Hashing", "[capacity=256|128] [size_bits=512]", "SHAKE extendable-output function (hex)", op_shake},
    {"ripemd", "ripemd160", "Hashing", "[size=160]", "RIPEMD-160 digest (hex)", op_ripemd},
    {"sm3", NULL, "Hashing", "", "SM3 digest (hex)", op_sm3},
    {"blake2b", NULL, "Hashing", "[size=512] [output=Hex|Base64|Raw] [key='']", "BLAKE2b digest, optionally keyed", op_blake2b},
    {"blake2s", NULL, "Hashing", "[size=256] [output=Hex|Base64|Raw] [key='']", "BLAKE2s digest, optionally keyed", op_blake2s},
    {"hash", "digest", "Hashing", "[algorithm=SHA256] [output=Hex|Base64|Raw]", "Any supported hash by name", op_hash},
    {"hmac", NULL, "Hashing", "key [hash=SHA256] [output=Hex|Base64|Raw]", "Keyed-hash message authentication code", op_hmac},
    {"ntlm", "nt_hash", "Hashing", "", "NTLM hash (MD4 of the UTF-16LE password)", op_ntlm},
    {"crc_checksum", "crc", "Hashing", "[algorithm=CRC-32|CRC-32C|CRC-16/ARC|CRC-16/MODBUS|CRC-8|CRC-64/XZ|...]",
     "Any of ~37 parameterised CRC algorithms", op_crc},
    {"crc32_checksum", "crc32", "Hashing", "", "CRC-32 (IEEE, as in zip/gzip/png)", op_crc32},
    {"crc16_checksum", "crc16", "Hashing", "", "CRC-16/ARC", op_crc16},
    {"crc8_checksum", "crc8", "Hashing", "[variant=CRC-8]", "CRC-8", op_crc8},
    {"adler32_checksum", "adler32", "Hashing", "", "Adler-32 checksum", op_adler32},
    {"fletcher8_checksum", "fletcher8", "Hashing", "", "Fletcher-8 checksum", op_fletcher8},
    {"fletcher16_checksum", "fletcher16", "Hashing", "", "Fletcher-16 checksum", op_fletcher16},
    {"fletcher32_checksum", "fletcher32", "Hashing", "", "Fletcher-32 checksum", op_fletcher32},
    {"fletcher64_checksum", "fletcher64", "Hashing", "", "Fletcher-64 checksum", op_fletcher64},
    {"generate_all_hashes", "all_hashes", "Hashing", "[include_names=true]", "Every supported hash and checksum of the input", op_all_hashes},
    {"analyse_hash", "analyze_hash", "Hashing", "", "Guess which algorithms produce a hash of this length", op_analyse_hash},
    {"derive_pbkdf2_key", "pbkdf2", "Hashing", "passphrase [key_size_bits=128] [iterations=1] [hash=SHA1] [salt='']",
     "PBKDF2 key derivation (hex). Empty passphrase = use the input", op_pbkdf2},
    {"derive_evp_key", "evp_bytes_to_key", "Hashing", "passphrase [key_size_bits=128] [iterations=1] [hash=SHA1] [salt='']",
     "OpenSSL EVP_BytesToKey derivation (hex)", op_evp},
    {"scrypt", NULL, "Hashing", "passphrase salt [N=16384] [r=8] [p=1] [key_length=64]", "scrypt key derivation (hex)", op_scrypt},
    {NULL, NULL, NULL, NULL, NULL, NULL},
};
