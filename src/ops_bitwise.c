/* mini-cyberchef: bitwise operations and classical ciphers */
#define _GNU_SOURCE
#include "mcc.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ======================= bitwise with key ======================= */
typedef uint8_t (*bitfn)(uint8_t o, uint8_t k);

static uint8_t f_xor(uint8_t o, uint8_t k) { return o ^ k; }
static uint8_t f_add(uint8_t o, uint8_t k) { return (uint8_t)(o + k); }
static uint8_t f_sub(uint8_t o, uint8_t k) { return (uint8_t)(o - k); }
static uint8_t f_and(uint8_t o, uint8_t k) { return o & k; }
static uint8_t f_or(uint8_t o, uint8_t k) { return o | k; }

/* Mirrors CyberChef's bitOp(): schemes Standard, Input differential, Output differential, Cascade */
static void bit_op(const uint8_t *in, size_t n, buf_t *out, const uint8_t *key0, size_t klen, bitfn f,
                   int null_preserving, int scheme)
{
    uint8_t zero = 0;
    uint8_t *key = xmalloc(klen ? klen : 1);
    if (klen)
        memcpy(key, key0, klen);
    else {
        key[0] = zero;
        klen = 1;
    }
    buf_reserve(out, n);
    for (size_t i = 0; i < n; i++) {
        uint8_t k = key[i % klen];
        if (scheme == 3)
            k = i + 1 < n ? in[i + 1] : 0;
        uint8_t o = in[i];
        int preserve = null_preserving && (o == 0 || o == k);
        uint8_t x = preserve ? o : f(o, k);
        out->p[out->n++] = x;
        if (scheme == 1 && !preserve)
            key[i % klen] = o;
        else if (scheme == 2 && !preserve)
            key[i % klen] = x;
    }
    free(key);
}

static const char *const schemes[] = {"Standard", "Input differential", "Output differential", "Cascade", NULL};

static void keyed(const buf_t *in, buf_t *out, const args_t *a, bitfn f, int has_scheme)
{
    buf_t key;
    buf_init(&key);
    arg_bytes(a, 0, "", &key);
    int scheme = has_scheme ? arg_choice(a, 1, "Standard", schemes) : 0;
    int np = has_scheme ? arg_bool(a, 2, 0) : 0;
    bit_op(in->p, in->n, out, key.p, key.n, f, np, scheme);
    buf_free(&key);
}

static void op_xor(const buf_t *in, buf_t *out, const args_t *a) { keyed(in, out, a, f_xor, 1); }
static void op_add(const buf_t *in, buf_t *out, const args_t *a) { keyed(in, out, a, f_add, 0); }
static void op_sub(const buf_t *in, buf_t *out, const args_t *a) { keyed(in, out, a, f_sub, 0); }
static void op_and(const buf_t *in, buf_t *out, const args_t *a) { keyed(in, out, a, f_and, 0); }
static void op_or(const buf_t *in, buf_t *out, const args_t *a) { keyed(in, out, a, f_or, 0); }

static void op_not(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    buf_reserve(out, in->n);
    for (size_t i = 0; i < in->n; i++)
        out->p[out->n++] = (uint8_t)~in->p[i];
}

static void put_visible(buf_t *out, const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        buf_putc(out, (p[i] >= 0x20 && p[i] < 0x7F) ? p[i] : '.');
}

static void op_xor_brute_force(const buf_t *in, buf_t *out, const args_t *a)
{
    long long klen = arg_int(a, 0, 1);
    long long slen = arg_int(a, 1, 100);
    long long soff = arg_int(a, 2, 0);
    int scheme = arg_choice(a, 3, "Standard", schemes);
    int np = arg_bool(a, 4, 0);
    int print_key = arg_bool(a, 5, 1);
    int out_hex = arg_bool(a, 6, 0);
    const char *crib = arg_str(a, 7, "");
    if (klen < 1 || klen > 2)
        fail("key length must be 1 or 2");
    size_t off = soff < 0 ? 0 : (size_t)soff;
    if (off > in->n)
        off = in->n;
    size_t len = slen <= 0 ? in->n - off : (size_t)slen;
    if (len > in->n - off)
        len = in->n - off;
    buf_t res;
    buf_init(&res);
    size_t nkeys = klen == 1 ? 256 : 65536;
    int first = 1;
    for (size_t k = 0; k < nkeys; k++) {
        uint8_t key[2] = {(uint8_t)(klen == 1 ? k : k >> 8), (uint8_t)k};
        buf_clear(&res);
        bit_op(in->p + off, len, &res, key, (size_t)klen, f_xor, np, scheme);
        if (*crib) {
            buf_cstr(&res);
            if (!memmem(res.p, res.n, crib, strlen(crib))) {
                /* case-insensitive fallback */
                int found = 0;
                size_t cl = strlen(crib);
                for (size_t i = 0; i + cl <= res.n && !found; i++)
                    if (!strncasecmp((char *)res.p + i, crib, cl))
                        found = 1;
                if (!found)
                    continue;
            }
        }
        if (!first)
            buf_putc(out, '\n');
        first = 0;
        if (print_key) {
            if (klen == 1)
                buf_printf(out, "Key = %02x: ", key[0]);
            else
                buf_printf(out, "Key = %02x%02x: ", key[0], key[1]);
        }
        if (out_hex)
            hex_encode(res.p, res.n, out, "", 0);
        else
            put_visible(out, res.p, res.n);
    }
    buf_free(&res);
}

static void op_bit_shift_left(const buf_t *in, buf_t *out, const args_t *a)
{
    long long amt = arg_int(a, 0, 1);
    if (amt < 0 || amt > 8)
        fail("amount must be 0..8");
    for (size_t i = 0; i < in->n; i++)
        buf_putc(out, (in->p[i] << amt) & 0xFF);
}

static void op_bit_shift_right(const buf_t *in, buf_t *out, const args_t *a)
{
    long long amt = arg_int(a, 0, 1);
    static const char *const types[] = {"Logical shift", "Arithmetic shift", NULL};
    int arith = arg_choice(a, 1, "Logical shift", types);
    if (amt < 0 || amt > 8)
        fail("amount must be 0..8");
    for (size_t i = 0; i < in->n; i++) {
        uint8_t b = in->p[i];
        uint8_t r = (uint8_t)(b >> amt);
        if (arith && (b & 0x80))
            r |= (uint8_t)(0xFF << (8 - amt));
        buf_putc(out, r);
    }
}

static void rotate(const buf_t *in, buf_t *out, const args_t *a, int left)
{
    long long amt = arg_int(a, 0, 1);
    int carry = arg_bool(a, 1, 0);
    if (amt < 0)
        fail("amount must be >= 0");
    if (!carry) {
        int s = (int)(amt % 8);
        for (size_t i = 0; i < in->n; i++) {
            uint8_t b = in->p[i];
            buf_putc(out, left ? (uint8_t)(b << s | b >> ((8 - s) & 7)) : (uint8_t)(b >> s | b << ((8 - s) & 7)));
        }
        return;
    }
    /* rotate the whole stream as one big bit string */
    size_t nbits = in->n * 8;
    if (!nbits)
        return;
    size_t s = (size_t)amt % nbits;
    buf_reserve(out, in->n);
    memset(out->p, 0, in->n);
    out->n = in->n;
    for (size_t i = 0; i < nbits; i++) {
        size_t src = left ? (i + s) % nbits : (i + nbits - s) % nbits;
        int bit = in->p[src / 8] >> (7 - src % 8) & 1;
        if (bit)
            out->p[i / 8] |= (uint8_t)(1 << (7 - i % 8));
    }
}

static void op_rotate_left(const buf_t *in, buf_t *out, const args_t *a) { rotate(in, out, a, 1); }
static void op_rotate_right(const buf_t *in, buf_t *out, const args_t *a) { rotate(in, out, a, 0); }

static void op_swap_endianness(const buf_t *in, buf_t *out, const args_t *a)
{
    static const char *const fmts[] = {"Hex", "Raw", NULL};
    int fmt = arg_choice(a, 0, "Hex", fmts);
    long long wl = arg_int(a, 1, 4);
    int pad = arg_bool(a, 2, 1);
    if (wl < 1)
        fail("word length must be >= 1");
    buf_t data, res;
    buf_init(&data);
    buf_init(&res);
    if (fmt == 0)
        hex_decode_lenient(in->p, in->n, &data);
    else
        buf_put(&data, in->p, in->n);
    size_t w = (size_t)wl;
    for (size_t i = 0; i < data.n; i += w) {
        size_t k = data.n - i < w ? data.n - i : w;
        uint8_t *word = xcalloc(w, 1);
        memcpy(word, data.p + i, k);
        size_t len = pad ? w : k;
        for (size_t j = 0; j < len; j++)
            buf_putc(&res, word[len - 1 - j]);
        free(word);
    }
    if (fmt == 0)
        hex_encode(res.p, res.n, out, " ", 0);
    else
        buf_put(out, res.p, res.n);
    buf_free(&data);
    buf_free(&res);
}

/* ======================= ROT ciphers ======================= */
static void rot13_core(const uint8_t *in, size_t n, buf_t *out, int lower, int upper, int nums, long long amt)
{
    int a26 = (int)(((amt % 26) + 26) % 26), a10 = (int)(((amt % 10) + 10) % 10);
    for (size_t i = 0; i < n; i++) {
        uint8_t c = in[i];
        if (upper && c >= 'A' && c <= 'Z')
            c = (uint8_t)('A' + (c - 'A' + a26) % 26);
        else if (lower && c >= 'a' && c <= 'z')
            c = (uint8_t)('a' + (c - 'a' + a26) % 26);
        else if (nums && c >= '0' && c <= '9')
            c = (uint8_t)('0' + (c - '0' + a10) % 10);
        buf_putc(out, c);
    }
}

static void op_rot13(const buf_t *in, buf_t *out, const args_t *a)
{
    int lower = arg_bool(a, 0, 1), upper = arg_bool(a, 1, 1), nums = arg_bool(a, 2, 0);
    long long amt = arg_int(a, 3, 13);
    rot13_core(in->p, in->n, out, lower, upper, nums, amt);
}

static void op_caesar(const buf_t *in, buf_t *out, const args_t *a)
{
    long long amt = arg_int(a, 0, 3);
    int decrypt = arg_bool(a, 1, 0);
    rot13_core(in->p, in->n, out, 1, 1, 0, decrypt ? -amt : amt);
}

static void op_rot13_brute(const buf_t *in, buf_t *out, const args_t *a)
{
    int lower = arg_bool(a, 0, 1), upper = arg_bool(a, 1, 1), nums = arg_bool(a, 2, 0);
    long long slen = arg_int(a, 3, 100), soff = arg_int(a, 4, 0);
    int print = arg_bool(a, 5, 1);
    const char *crib = arg_str(a, 6, "");
    size_t off = soff < 0 ? 0 : (size_t)soff > in->n ? in->n : (size_t)soff;
    size_t len = slen <= 0 || (size_t)slen > in->n - off ? in->n - off : (size_t)slen;
    buf_t r;
    buf_init(&r);
    int first = 1;
    for (int amt = 1; amt < 26; amt++) {
        buf_clear(&r);
        rot13_core(in->p + off, len, &r, lower, upper, nums, amt);
        if (*crib && !strcasestr(buf_cstr(&r), crib))
            continue;
        if (!first)
            buf_putc(out, '\n');
        first = 0;
        if (print)
            buf_printf(out, "Amount = %2d: ", amt);
        buf_put(out, r.p, r.n);
    }
    buf_free(&r);
}

static void op_rot47(const buf_t *in, buf_t *out, const args_t *a)
{
    long long amt = arg_int(a, 0, 47);
    int s = (int)(((amt % 94) + 94) % 94);
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        if (c >= 33 && c <= 126)
            c = (uint8_t)(33 + (c - 33 + s) % 94);
        buf_putc(out, c);
    }
}

static void op_rot47_brute(const buf_t *in, buf_t *out, const args_t *a)
{
    long long slen = arg_int(a, 0, 100), soff = arg_int(a, 1, 0);
    int print = arg_bool(a, 2, 1);
    const char *crib = arg_str(a, 3, "");
    size_t off = soff < 0 ? 0 : (size_t)soff > in->n ? in->n : (size_t)soff;
    size_t len = slen <= 0 || (size_t)slen > in->n - off ? in->n - off : (size_t)slen;
    buf_t r;
    buf_init(&r);
    int first = 1;
    for (int amt = 1; amt < 94; amt++) {
        buf_clear(&r);
        for (size_t i = 0; i < len; i++) {
            uint8_t c = in->p[off + i];
            if (c >= 33 && c <= 126)
                c = (uint8_t)(33 + (c - 33 + amt) % 94);
            buf_putc(&r, c);
        }
        if (*crib && !strcasestr(buf_cstr(&r), crib))
            continue;
        if (!first)
            buf_putc(out, '\n');
        first = 0;
        if (print)
            buf_printf(out, "Amount = %2d: ", amt);
        buf_put(out, r.p, r.n);
    }
    buf_free(&r);
}

/* ======================= classical ciphers ======================= */
static void op_atbash(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        if (c >= 'A' && c <= 'Z')
            c = (uint8_t)('Z' - (c - 'A'));
        else if (c >= 'a' && c <= 'z')
            c = (uint8_t)('z' - (c - 'a'));
        buf_putc(out, c);
    }
}

static void vigenere(const buf_t *in, buf_t *out, const args_t *a, int dec)
{
    const char *key = arg_str(a, 0, "");
    char k[256];
    size_t kl = 0;
    for (const char *p = key; *p && kl < sizeof k; p++)
        if (isalpha((unsigned char)*p))
            k[kl++] = (char)(tolower((unsigned char)*p) - 'a');
    if (!kl)
        fail("a key (letters) is required");
    size_t ki = 0;
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        if (isalpha(c)) {
            int base = isupper(c) ? 'A' : 'a';
            int s = k[ki++ % kl];
            c = (uint8_t)(base + (c - base + (dec ? 26 - s : s)) % 26);
        }
        buf_putc(out, c);
    }
}

static void op_vigenere_encode(const buf_t *in, buf_t *out, const args_t *a) { vigenere(in, out, a, 0); }
static void op_vigenere_decode(const buf_t *in, buf_t *out, const args_t *a) { vigenere(in, out, a, 1); }

static void op_beaufort(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *key = arg_str(a, 0, "");
    char k[256];
    size_t kl = 0;
    for (const char *p = key; *p && kl < sizeof k; p++)
        if (isalpha((unsigned char)*p))
            k[kl++] = (char)(tolower((unsigned char)*p) - 'a');
    if (!kl)
        fail("a key (letters) is required");
    size_t ki = 0;
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        if (isalpha(c)) {
            int base = isupper(c) ? 'A' : 'a';
            c = (uint8_t)(base + (k[ki++ % kl] - (c - base) + 26) % 26);
        }
        buf_putc(out, c);
    }
}

static int modinv26(int a)
{
    for (int x = 1; x < 26; x++)
        if ((a * x) % 26 == 1)
            return x;
    return -1;
}

static void affine(const buf_t *in, buf_t *out, const args_t *a, int dec)
{
    long long A = arg_int(a, 0, 1), B = arg_int(a, 1, 0);
    int ai = (int)(((A % 26) + 26) % 26), bi = (int)(((B % 26) + 26) % 26);
    int inv = modinv26(ai);
    if (inv < 0)
        fail("'a' must be coprime with 26 (1,3,5,7,9,11,15,17,19,21,23,25)");
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        if (isalpha(c)) {
            int base = isupper(c) ? 'A' : 'a';
            int x = c - base;
            int y = dec ? (inv * (x - bi + 26)) % 26 : (ai * x + bi) % 26;
            c = (uint8_t)(base + y);
        }
        buf_putc(out, c);
    }
}

static void op_affine_encode(const buf_t *in, buf_t *out, const args_t *a) { affine(in, out, a, 0); }
static void op_affine_decode(const buf_t *in, buf_t *out, const args_t *a) { affine(in, out, a, 1); }

static size_t rail_of(size_t pos, size_t key)
{
    size_t cycle = 2 * (key - 1);
    size_t r = pos % cycle;
    return r < key ? r : cycle - r;
}

static void op_rail_fence_encode(const buf_t *in, buf_t *out, const args_t *a)
{
    long long key = arg_int(a, 0, 2), offset = arg_int(a, 1, 0);
    if (key < 2)
        fail("key must be at least 2");
    if (offset < 0)
        fail("offset must be >= 0");
    for (size_t r = 0; r < (size_t)key; r++)
        for (size_t i = 0; i < in->n; i++)
            if (rail_of(i + (size_t)offset, (size_t)key) == r)
                buf_putc(out, in->p[i]);
}

static void op_rail_fence_decode(const buf_t *in, buf_t *out, const args_t *a)
{
    long long key = arg_int(a, 0, 2), offset = arg_int(a, 1, 0);
    if (key < 2)
        fail("key must be at least 2");
    if (offset < 0)
        fail("offset must be >= 0");
    uint8_t *res = xmalloc(in->n ? in->n : 1);
    size_t k = 0;
    for (size_t r = 0; r < (size_t)key; r++)
        for (size_t i = 0; i < in->n; i++)
            if (rail_of(i + (size_t)offset, (size_t)key) == r)
                res[i] = in->p[k++];
    buf_put(out, res, in->n);
    free(res);
}

static void op_a1z26_encode(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *d = arg_delim(a, 0, "Space");
    int first = 1;
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        if (!isalpha(c))
            continue;
        if (!first)
            buf_puts(out, d);
        first = 0;
        buf_printf(out, "%d", tolower(c) - 'a' + 1);
    }
}

static void op_a1z26_decode(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    size_t i = 0;
    while (i < in->n) {
        while (i < in->n && !isdigit(in->p[i]))
            i++;
        if (i >= in->n)
            break;
        int v = 0;
        while (i < in->n && isdigit(in->p[i]))
            v = v * 10 + (in->p[i++] - '0');
        if (v < 1 || v > 26)
            fail("value %d is out of range 1..26", v);
        buf_putc(out, 'a' + v - 1);
    }
}

static void op_substitute(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t pa, ca;
    buf_init(&pa);
    buf_init(&ca);
    expand_alphabet(arg_str(a, 0, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"), &pa);
    expand_alphabet(arg_str(a, 1, "XYZABCDEFGHIJKLMNOPQRSTUVW"), &ca);
    int icase = arg_bool(a, 2, 0);
    if (pa.n != ca.n)
        warnmsg("substitute: alphabets differ in length (%zu vs %zu)", pa.n, ca.n);
    int map[256];
    for (int k = 0; k < 256; k++)
        map[k] = -1;
    for (size_t k = 0; k < pa.n && k < ca.n; k++) {
        map[pa.p[k]] = ca.p[k];
        if (icase && isalpha(pa.p[k])) {
            int lo = tolower(pa.p[k]), up = toupper(pa.p[k]);
            if (map[lo] < 0)
                map[lo] = tolower(ca.p[k]);
            if (map[up] < 0)
                map[up] = toupper(ca.p[k]);
        }
    }
    for (size_t i = 0; i < in->n; i++)
        buf_putc(out, map[in->p[i]] >= 0 ? map[in->p[i]] : in->p[i]);
    buf_free(&pa);
    buf_free(&ca);
}

static void op_bacon_encode(const buf_t *in, buf_t *out, const args_t *a)
{
    static const char *const alph[] = {"Standard (I=J and U=V)", "Complete", NULL};
    int complete = arg_choice(a, 0, "Standard (I=J and U=V)", alph);
    static const char *const tr[] = {"0/1", "A/B", NULL};
    int ab = arg_choice(a, 1, "A/B", tr);
    int keep = arg_bool(a, 2, 0);
    int invert = arg_bool(a, 3, 0);
    int first = 1;
    for (size_t i = 0; i < in->n; i++) {
        int c = toupper(in->p[i]);
        if (!isalpha(c)) {
            if (keep)
                buf_putc(out, c);
            continue;
        }
        int v = c - 'A';
        if (!complete) {
            if (c >= 'J')
                v--;
            if (c >= 'V')
                v--;
        }
        if (!first && !keep)
            buf_putc(out, ' ');
        first = 0;
        for (int b = 4; b >= 0; b--) {
            int bit = (v >> b & 1) ^ invert;
            buf_putc(out, ab ? (bit ? 'B' : 'A') : (bit ? '1' : '0'));
        }
    }
}

static void op_bacon_decode(const buf_t *in, buf_t *out, const args_t *a)
{
    static const char *const alph[] = {"Standard (I=J and U=V)", "Complete", NULL};
    int complete = arg_choice(a, 0, "Standard (I=J and U=V)", alph);
    int invert = arg_bool(a, 2, 0);
    int v = 0, bits = 0;
    for (size_t i = 0; i < in->n; i++) {
        int c = toupper(in->p[i]);
        int bit;
        if (c == 'A' || c == '0')
            bit = 0;
        else if (c == 'B' || c == '1')
            bit = 1;
        else
            continue;
        v = v << 1 | (bit ^ invert);
        if (++bits == 5) {
            int ch = v;
            if (!complete) {
                if (ch >= 9)
                    ch++;
                if (ch >= 21)
                    ch++;
            }
            buf_putc(out, ch < 26 ? 'A' + ch : '?');
            v = bits = 0;
        }
    }
}

const op_def ops_bitwise[] = {
    {"xor", NULL, "Bitwise", "key [scheme=Standard|Input differential|Output differential|Cascade] [null_preserving=false]",
     "XOR with a repeating key (key: text, hex:.., b64:..)", op_xor},
    {"xor_brute_force", "xor_brute", "Bitwise",
     "[key_length=1] [sample_length=100] [sample_offset=0] [scheme=Standard] [null_preserving=false] [print_key=true] [output_hex=false] [crib='']",
     "Try every 1 or 2 byte XOR key", op_xor_brute_force},
    {"add", NULL, "Bitwise", "key", "Add a repeating key to every byte (mod 256)", op_add},
    {"sub", "subtract", "Bitwise", "key", "Subtract a repeating key from every byte (mod 256)", op_sub},
    {"and", NULL, "Bitwise", "key", "AND every byte with a repeating key", op_and},
    {"or", NULL, "Bitwise", "key", "OR every byte with a repeating key", op_or},
    {"not", NULL, "Bitwise", "", "Invert every bit", op_not},
    {"bit_shift_left", "shl", "Bitwise", "[amount=1]", "Shift every byte left", op_bit_shift_left},
    {"bit_shift_right", "shr", "Bitwise", "[amount=1] [type=Logical shift|Arithmetic shift]", "Shift every byte right", op_bit_shift_right},
    {"rotate_left", "rol", "Bitwise", "[amount=1] [carry_through=false]", "Rotate bits left (per byte, or the whole stream)", op_rotate_left},
    {"rotate_right", "ror", "Bitwise", "[amount=1] [carry_through=false]", "Rotate bits right", op_rotate_right},
    {"swap_endianness", "endian", "Bitwise", "[data_format=Hex|Raw] [word_length=4] [pad_incomplete_words=true]",
     "Reverse byte order within words", op_swap_endianness},
    {"rot13", NULL, "Encryption / Encoding", "[rotate_lower=true] [rotate_upper=true] [rotate_numbers=false] [amount=13]",
     "ROT13 / Caesar shift of letters (and optionally digits)", op_rot13},
    {"caesar", "caesar_cipher", "Encryption / Encoding", "[shift=3] [decrypt=false]", "Caesar cipher", op_caesar},
    {"rot13_brute_force", "rot_brute", "Encryption / Encoding",
     "[rotate_lower=true] [rotate_upper=true] [rotate_numbers=false] [sample_length=100] [sample_offset=0] [print_amount=true] [crib='']",
     "Try every ROT amount", op_rot13_brute},
    {"rot47", NULL, "Encryption / Encoding", "[amount=47]", "ROT47 over printable ASCII", op_rot47},
    {"rot47_brute_force", NULL, "Encryption / Encoding", "[sample_length=100] [sample_offset=0] [print_amount=true] [crib='']",
     "Try every ROT47 amount", op_rot47_brute},
    {"atbash_cipher", "atbash", "Encryption / Encoding", "", "Atbash (A<->Z) substitution", op_atbash},
    {"vigenere_encode", "vigenere", "Encryption / Encoding", "key", "Vigenère cipher encode", op_vigenere_encode},
    {"vigenere_decode", NULL, "Encryption / Encoding", "key", "Vigenère cipher decode", op_vigenere_decode},
    {"beaufort_cipher", "beaufort", "Encryption / Encoding", "key", "Beaufort cipher (self-inverse)", op_beaufort},
    {"affine_cipher_encode", "affine_encode", "Encryption / Encoding", "[a=1] [b=0]", "Affine cipher encode (ax+b mod 26)", op_affine_encode},
    {"affine_cipher_decode", "affine_decode", "Encryption / Encoding", "[a=1] [b=0]", "Affine cipher decode", op_affine_decode},
    {"rail_fence_cipher_encode", "rail_fence_encode", "Encryption / Encoding", "[key=2] [offset=0]", "Rail fence cipher encode", op_rail_fence_encode},
    {"rail_fence_cipher_decode", "rail_fence_decode", "Encryption / Encoding", "[key=2] [offset=0]", "Rail fence cipher decode", op_rail_fence_decode},
    {"a1z26_cipher_encode", "a1z26_encode", "Encryption / Encoding", "[delimiter=Space]", "Letters to numbers (a=1..z=26)", op_a1z26_encode},
    {"a1z26_cipher_decode", "a1z26_decode", "Encryption / Encoding", "[delimiter=Space]", "Numbers to letters", op_a1z26_decode},
    {"substitute", "tr", "Encryption / Encoding", "[plaintext=A-Z] [ciphertext=XYZABC...] [ignore_case=false]",
     "Substitution cipher / tr(1) with alphabet ranges", op_substitute},
    {"bacon_cipher_encode", "bacon_encode", "Encryption / Encoding",
     "[alphabet=Standard (I=J and U=V)|Complete] [translation=A/B|0/1] [keep_extra=false] [invert=false]", "Bacon cipher encode", op_bacon_encode},
    {"bacon_cipher_decode", "bacon_decode", "Encryption / Encoding", "[alphabet=Standard (I=J and U=V)|Complete] [translation=A/B] [invert=false]",
     "Bacon cipher decode", op_bacon_decode},
    {NULL, NULL, NULL, NULL, NULL, NULL},
};
