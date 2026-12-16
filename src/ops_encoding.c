/* mini-cyberchef: data format / encoding operations */
#define _GNU_SOURCE
#include "mcc.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------- alphabets ---------- */
static const char *b64_preset(const char *s)
{
    static const struct {
        const char *name, *alpha;
    } p[] = {
        {"standard", "A-Za-z0-9+/="},
        {"rfc4648", "A-Za-z0-9+/="},
        {"url", "A-Za-z0-9-_"},
        {"urlsafe", "A-Za-z0-9-_"},
        {"url safe", "A-Za-z0-9-_"},
        {"base64url", "A-Za-z0-9-_"},
        {"filename", "A-Za-z0-9+\\-="},
        {"itoa64", "./0-9A-Za-z="},
        {"xml", "A-Za-z0-9_."},
        {"y64", "A-Za-z0-9._-"},
        {"z64", "0-9a-zA-Z+/="},
        {"radix-64", "0-9A-Za-z+/="},
        {"uuencoding", " -_"},
        {"xxencoding", "+\\-0-9A-Za-z"},
        {"binhex", "!-,-0-689@A-NP-VX-Z[`a-fh-mp-r"},
        {"rot13", "N-ZA-Mn-za-m0-9+/="},
        {"unix crypt", "./0-9A-Za-z"},
        {"atom128", "/128GhIoPQROSTeUbADfgHijKLM+n0pFWXY456xyzB7=39VaqrstJklmNuZvwcdEC"},
        {"megan35", "3GHIJKLMNOPQRSTUb=cdefghijklmnopWXYZ/12+406789VaqrstuvwxyzABCDEF5"},
        {"zong22", "ZKj9n+yf0wDVX1s/5YbdxSo=ILaUpPBCHg8uvNO4klm6iJGhQ7eFrWczAMEq3RTt2"},
        {"hazz15", "HNO4klm6ij9n+J2hyf0gzA8uvwDEq3X1Q7ZKeFrWcVTts/MRGYbdxSo=ILaUpPBC5"},
        {NULL, NULL},
    };
    for (int k = 0; p[k].name; k++)
        if (streq_ci(s, p[k].name))
            return p[k].alpha;
    return s;
}

static void get_alphabet(const args_t *a, int i, const char *def, buf_t *alpha)
{
    expand_alphabet(b64_preset(arg_str(a, i, def)), alpha);
}

/* ---------- arbitrary precision base conversion (most significant digit first) ----------
 * The number is kept as little-endian limbs in base T = to^k (T <= 2^32) and input digits are consumed
 * j at a time (multiplier from^j <= 2^31), so each step is one 64-bit multiply-add per limb. */
static void base_convert(const uint8_t *in, size_t n, unsigned from, unsigned to, buf_t *out)
{
    /* out receives digits in base `to`, most significant first, no leading zeros */
    uint64_t T = to;
    int k = 1;
    while (T * to <= 0xFFFFFFFFULL) {
        T *= to;
        k++;
    }
    uint64_t F = from;
    int j = 1;
    while (F * from <= 0x7FFFFFFFULL) {
        F *= from;
        j++;
    }
    size_t cap = n / (size_t)k + 2, used = 0;
    uint32_t *limb = xmalloc(cap * sizeof *limb);
    size_t i = 0;
    while (i < n && in[i] == 0)
        i++;
    while (i < n) {
        uint64_t mult = 1, v = 0;
        for (int g = 0; g < j && i < n; g++, i++) {
            v = v * from + in[i];
            mult *= from;
        }
        uint64_t carry = v;
        for (size_t q = 0; q < used; q++) {
            uint64_t x = (uint64_t)limb[q] * mult + carry;
            limb[q] = (uint32_t)(x % T);
            carry = x / T;
        }
        while (carry) {
            if (used == cap) {
                cap *= 2;
                limb = xrealloc(limb, cap * sizeof *limb);
            }
            limb[used++] = (uint32_t)(carry % T);
            carry /= T;
        }
    }
    /* emit: most significant limb without leading zeros, the rest as exactly k digits */
    uint8_t tmp[40];
    for (size_t q = used; q-- > 0;) {
        uint32_t x = limb[q];
        for (int d = k - 1; d >= 0; d--) {
            tmp[d] = (uint8_t)(x % to);
            x /= to;
        }
        int st = 0;
        if (q == used - 1)
            while (st < k - 1 && tmp[st] == 0)
                st++;
        buf_put(out, tmp + st, (size_t)(k - st));
    }
    free(limb);
}

/* ======================= Base64 ======================= */
static void op_to_base64(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t alpha;
    buf_init(&alpha);
    get_alphabet(a, 0, "A-Za-z0-9+/=", &alpha);
    if (alpha.n < 64)
        fail("alphabet must have at least 64 characters (got %zu)", alpha.n);
    b64_encode(in->p, in->n, out, (char *)alpha.p);
    buf_free(&alpha);
}

static void op_from_base64(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t alpha;
    buf_init(&alpha);
    get_alphabet(a, 0, "A-Za-z0-9+/=", &alpha);
    int remove_non = arg_bool(a, 1, 1);
    int strict = arg_bool(a, 2, 0);
    if (alpha.n < 64)
        fail("alphabet must have at least 64 characters (got %zu)", alpha.n);
    int is_std = !strcmp((char *)alpha.p,
                         "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=");
    b64_decode(in->p, in->n, out, is_std ? NULL : (char *)alpha.p, strict || !remove_non);
    buf_free(&alpha);
}

/* ======================= Base32 ======================= */
static void op_to_base32(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t al;
    buf_init(&al);
    const char *s = arg_str(a, 0, "A-Z2-7=");
    if (streq_ci(s, "hex") || streq_ci(s, "extended hex"))
        s = "0-9A-V=";
    expand_alphabet(s, &al);
    if (al.n < 32)
        fail("alphabet must have 32 characters");
    const char *A = (char *)al.p;
    int pad = al.n > 32 ? A[32] : 0;
    for (size_t i = 0; i < in->n; i += 5) {
        uint8_t blk[5] = {0};
        size_t k = in->n - i < 5 ? in->n - i : 5;
        memcpy(blk, in->p + i, k);
        uint64_t v = 0;
        for (int j = 0; j < 5; j++)
            v = (v << 8) | blk[j];
        static const int chars_for[6] = {0, 2, 4, 5, 7, 8};
        int nc = chars_for[k];
        for (int j = 0; j < 8; j++) {
            if (j < nc)
                buf_putc(out, A[(v >> (35 - 5 * j)) & 31]);
            else if (pad)
                buf_putc(out, pad);
        }
    }
    buf_free(&al);
}

static void op_from_base32(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t al;
    buf_init(&al);
    const char *s = arg_str(a, 0, "A-Z2-7=");
    if (streq_ci(s, "hex") || streq_ci(s, "extended hex"))
        s = "0-9A-V=";
    expand_alphabet(s, &al);
    int map[256];
    for (int k = 0; k < 256; k++)
        map[k] = -1;
    for (int k = 0; k < 32 && (size_t)k < al.n; k++) {
        map[al.p[k]] = k;
        if (isupper(al.p[k]))
            map[tolower(al.p[k])] = k; /* accept lowercase input */
    }
    uint64_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < in->n; i++) {
        int v = map[in->p[i]];
        if (v < 0)
            continue;
        acc = (acc << 5) | (uint64_t)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            buf_putc(out, (int)((acc >> bits) & 0xFF));
        }
    }
    buf_free(&al);
}

/* ======================= Base58 / Base62 / Base36 (big number) ======================= */
static void bigbase_encode(const buf_t *in, buf_t *out, const char *A, unsigned base, int keep_zeros)
{
    size_t z = 0;
    if (keep_zeros)
        while (z < in->n && in->p[z] == 0) {
            buf_putc(out, A[0]);
            z++;
        }
    buf_t d;
    buf_init(&d);
    base_convert(in->p + z, in->n - z, 256, base, &d);
    for (size_t k = 0; k < d.n; k++)
        buf_putc(out, A[d.p[k]]);
    buf_free(&d);
}

static void bigbase_decode(const buf_t *in, buf_t *out, const char *A, unsigned base, int remove_non,
                           int keep_zeros)
{
    int map[256];
    for (int k = 0; k < 256; k++)
        map[k] = -1;
    for (unsigned k = 0; k < base && A[k]; k++)
        map[(uint8_t)A[k]] = (int)k;
    buf_t digits;
    buf_init(&digits);
    for (size_t i = 0; i < in->n; i++) {
        int v = map[in->p[i]];
        if (v < 0) {
            if (remove_non || isspace(in->p[i]))
                continue;
            fail("character '%c' is not in the alphabet", in->p[i]);
        }
        buf_putc(&digits, v);
    }
    size_t z = 0;
    if (keep_zeros)
        while (z < digits.n && digits.p[z] == 0) {
            buf_putc(out, 0);
            z++;
        }
    base_convert(digits.p + z, digits.n - z, base, 256, out);
    buf_free(&digits);
}

#define B58_BTC "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
#define B58_XRP "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"

static const char *b58_alpha(const args_t *a)
{
    const char *s = arg_str(a, 0, B58_BTC);
    if (streq_ci(s, "bitcoin") || streq_ci(s, "btc"))
        return B58_BTC;
    if (streq_ci(s, "ripple") || streq_ci(s, "xrp"))
        return B58_XRP;
    if (strlen(s) != 58)
        fail("alphabet must be 58 characters long");
    return s;
}

static void op_to_base58(const buf_t *in, buf_t *out, const args_t *a)
{
    bigbase_encode(in, out, b58_alpha(a), 58, 1);
}

static void op_from_base58(const buf_t *in, buf_t *out, const args_t *a)
{
    bigbase_decode(in, out, b58_alpha(a), 58, arg_bool(a, 1, 1), 1);
}

static void op_to_base62(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t al;
    buf_init(&al);
    expand_alphabet(arg_str(a, 0, "0-9A-Za-z"), &al);
    if (al.n != 62)
        fail("alphabet must be 62 characters long");
    bigbase_encode(in, out, (char *)al.p, 62, 0);
    buf_free(&al);
}

static void op_from_base62(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t al;
    buf_init(&al);
    expand_alphabet(arg_str(a, 0, "0-9A-Za-z"), &al);
    if (al.n != 62)
        fail("alphabet must be 62 characters long");
    bigbase_decode(in, out, (char *)al.p, 62, 1, 0);
    buf_free(&al);
}

/* ======================= Base85 ======================= */
static const char *b85_alpha(const args_t *a, buf_t *al)
{
    const char *s = arg_str(a, 0, "!-u");
    if (streq_ci(s, "standard") || streq_ci(s, "ascii85"))
        s = "!-u";
    else if (streq_ci(s, "z85") || strstarts_ci(s, "z85 "))
        s = "0-9a-zA-Z.\\-:+=^!/*?&<>()[]{}@%$#";
    else if (strstarts_ci(s, "ipv6"))
        s = "0-9A-Za-z!#$%&()*+\\-;<=>?@^_`{|}~";
    expand_alphabet(s, al);
    if (al->n != 85)
        fail("alphabet must be 85 characters long (got %zu)", al->n);
    return (const char *)al->p;
}

static void op_to_base85(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t al;
    buf_init(&al);
    const char *A = b85_alpha(a, &al);
    int delim = arg_bool(a, 1, 0);
    int is_std = A[0] == '!' && A[84] == 'u';
    if (delim)
        buf_puts(out, "<~");
    for (size_t i = 0; i < in->n; i += 4) {
        size_t k = in->n - i < 4 ? in->n - i : 4;
        uint32_t v = 0;
        for (size_t j = 0; j < 4; j++)
            v = (v << 8) | (j < k ? in->p[i + j] : 0);
        if (v == 0 && k == 4 && is_std) {
            buf_putc(out, 'z');
            continue;
        }
        char c[5];
        for (int j = 4; j >= 0; j--) {
            c[j] = A[v % 85];
            v /= 85;
        }
        buf_put(out, c, k + 1);
    }
    if (delim)
        buf_puts(out, "~>");
    buf_free(&al);
}

static void op_from_base85(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t al;
    buf_init(&al);
    const char *A = b85_alpha(a, &al);
    int remove_non = arg_bool(a, 1, 1);
    int map[256];
    for (int k = 0; k < 256; k++)
        map[k] = -1;
    for (int k = 0; k < 85; k++)
        map[(uint8_t)A[k]] = k;
    int is_std = A[0] == '!' && A[84] == 'u';
    size_t st = 0, en = in->n;
    const uint8_t *p = in->p;
    while (st < en && isspace(p[st]))
        st++;
    while (en > st && isspace(p[en - 1]))
        en--;
    if (en - st >= 2 && p[st] == '<' && p[st + 1] == '~')
        st += 2;
    if (en - st >= 2 && p[en - 2] == '~' && p[en - 1] == '>')
        en -= 2;
    uint32_t grp[5];
    int g = 0;
    for (size_t i = st; i < en; i++) {
        if (is_std && p[i] == 'z' && g == 0) {
            buf_put(out, "\0\0\0\0", 4);
            continue;
        }
        int v = map[p[i]];
        if (v < 0) {
            if (remove_non || isspace(p[i]))
                continue;
            fail("invalid base85 character '%c'", p[i]);
        }
        grp[g++] = (uint32_t)v;
        if (g == 5) {
            uint64_t n = 0;
            for (int j = 0; j < 5; j++)
                n = n * 85 + grp[j];
            if (n > 0xFFFFFFFFu)
                fail("invalid base85 group");
            uint8_t b[4] = {(uint8_t)(n >> 24), (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n};
            buf_put(out, b, 4);
            g = 0;
        }
    }
    if (g == 1)
        fail("invalid base85 data: dangling character");
    if (g > 1) {
        int k = g;
        while (g < 5)
            grp[g++] = 84;
        uint64_t n = 0;
        for (int j = 0; j < 5; j++)
            n = n * 85 + grp[j];
        uint8_t b[4] = {(uint8_t)(n >> 24), (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n};
        buf_put(out, b, (size_t)k - 1);
    }
    buf_free(&al);
}

/* ======================= Base45 (RFC 9285) ======================= */
static const char B45[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

static void op_to_base45(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    for (size_t i = 0; i < in->n; i += 2) {
        if (i + 1 < in->n) {
            unsigned n = in->p[i] * 256u + in->p[i + 1];
            buf_putc(out, B45[n % 45]);
            buf_putc(out, B45[(n / 45) % 45]);
            buf_putc(out, B45[n / 2025]);
        } else {
            unsigned n = in->p[i];
            buf_putc(out, B45[n % 45]);
            buf_putc(out, B45[n / 45]);
        }
    }
}

static void op_from_base45(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    int d[3], g = 0;
    for (size_t i = 0; i <= in->n; i++) {
        if (i < in->n) {
            const char *q = in->p[i] ? strchr(B45, toupper(in->p[i])) : NULL;
            if (!q) {
                if (isspace(in->p[i]))
                    continue;
                fail("invalid base45 character '%c'", in->p[i]);
            }
            d[g++] = (int)(q - B45);
        }
        if (g == 3) {
            unsigned n = (unsigned)(d[0] + d[1] * 45 + d[2] * 2025);
            if (n > 0xFFFF)
                fail("invalid base45 triplet");
            buf_putc(out, (int)(n >> 8));
            buf_putc(out, (int)(n & 0xFF));
            g = 0;
        } else if (i == in->n && g == 2) {
            unsigned n = (unsigned)(d[0] + d[1] * 45);
            if (n > 0xFF)
                fail("invalid base45 trailing pair");
            buf_putc(out, (int)n);
        } else if (i == in->n && g == 1) {
            fail("invalid base45 length");
        }
    }
}

/* ======================= Hex ======================= */
static void op_to_hex(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *d = arg_delim(a, 0, "Space");
    long long per_line = arg_int(a, 1, 0);
    int upper = arg_bool(a, 2, 0);
    size_t dl = strlen(d);
    int prefix_mode = !strcmp(d, "0x") || !strcmp(d, "\\x");
    int comma_prefix = dl > 2 && (!strcmp(d + dl - 2, "0x") || !strcmp(d + dl - 2, "\\x"));
    if (per_line <= 0) {
        if (comma_prefix && in->n)
            buf_put(out, d + dl - 2, 2);
        hex_encode(in->p, in->n, out, d, upper);
        return;
    }
    for (size_t i = 0; i < in->n; i += (size_t)per_line) {
        size_t k = in->n - i < (size_t)per_line ? in->n - i : (size_t)per_line;
        if (i)
            buf_putc(out, '\n');
        if (comma_prefix && !prefix_mode)
            buf_put(out, d + dl - 2, 2);
        hex_encode(in->p + i, k, out, d, upper);
    }
}

static void op_from_hex(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    hex_decode_lenient(in->p, in->n, out);
}

static void op_to_hexdump(const buf_t *in, buf_t *out, const args_t *a)
{
    long long w = arg_int(a, 0, 16);
    int upper = arg_bool(a, 1, 0);
    int final_len = arg_bool(a, 2, 0);
    int unix_fmt = arg_bool(a, 3, 0);
    if (w <= 0 || w > 4096)
        fail("width must be between 1 and 4096");
    const char *fmt = upper ? "%02X" : "%02x";
    for (size_t i = 0; i < in->n; i += (size_t)w) {
        size_t k = in->n - i < (size_t)w ? in->n - i : (size_t)w;
        buf_printf(out, upper ? "%08zX  " : "%08zx  ", i);
        for (size_t j = 0; j < (size_t)w; j++) {
            if (j < k)
                buf_printf(out, fmt, in->p[i + j]);
            else
                buf_puts(out, "  ");
            buf_putc(out, ' ');
            if (unix_fmt && j == (size_t)w / 2 - 1)
                buf_putc(out, ' ');
        }
        buf_puts(out, unix_fmt ? " |" : " |");
        for (size_t j = 0; j < k; j++) {
            uint8_t c = in->p[i + j];
            buf_putc(out, c >= 0x20 && c < 0x7F ? c : '.');
        }
        if (!unix_fmt)
            for (size_t j = k; j < (size_t)w; j++)
                buf_putc(out, ' ');
        buf_puts(out, "|\n");
    }
    if (final_len || unix_fmt)
        buf_printf(out, upper ? "%08zX\n" : "%08zx\n", in->n);
    if (out->n && out->p[out->n - 1] == '\n' && !final_len && !unix_fmt)
        out->n--;
}

/* Parses CyberChef, `hexdump -C`, `xxd` and `od -A x -t x1` style dumps. */
static void op_from_hexdump(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    char **lines;
    size_t *lens, cnt;
    split_lines(in, "\n", &lines, &lens, &cnt);
    int repeat = 0;        /* hexdump printed '*': previous line repeats until the next offset */
    int seen_offset = 0;
    size_t prev_start = 0; /* output range of the previous data line */
    size_t prev_len = 0;
    for (size_t li = 0; li < cnt; li++) {
        char *s = lines[li];
        size_t n = lens[li];
        size_t i = 0;
        while (i < n && isspace((unsigned char)s[i]))
            i++;
        if (i < n && s[i] == '*') {
            repeat = 1;
            continue;
        }
        /* offset column */
        size_t st = i;
        while (i < n && isxdigit((unsigned char)s[i]))
            i++;
        size_t offlen = i - st;
        int colon = i < n && s[i] == ':';
        if (colon)
            i++;
        size_t k = i;
        while (k < n && isspace((unsigned char)s[k]))
            k++;
        /* an offset column has 6+ digits (hexdump, od) or ends with ':' (xxd); a line holding only an
         * offset is the total-length trailer, which only follows lines that had offsets */
        int is_off = offlen && (offlen >= 6 || colon) && offlen <= 16;
        int offset_only = is_off && k == n && seen_offset;
        if (is_off && (offset_only || (i < n && isspace((unsigned char)s[i])))) {
            seen_offset = 1;
            if (repeat && prev_len) {
                /* od prints 7-digit octal offsets; hexdump -C and xxd use 8+ hex digits */
                unsigned long long off = strtoull(s + st, NULL, offlen == 7 && !colon ? 8 : 16);
                while (out->n + prev_len <= off) {
                    buf_reserve(out, prev_len);
                    memcpy(out->p + out->n, out->p + prev_start, prev_len);
                    out->n += prev_len;
                }
            }
            repeat = 0;
            if (offset_only)
                continue; /* final line of hexdump/xxd: total length only */
        } else {
            i = st; /* no offset column; treat everything as data */
        }
        size_t line_start = out->n;
        size_t end = n;
        /* xxd (offset ends with ':') puts the ASCII column after two spaces and it may contain '|';
         * hexdump -C has a double space inside the hex, so there the '|' marks the ASCII column */
        char *bar = is_off && colon ? NULL : memchr(s + i, '|', n - i);
        if (bar) {
            end = (size_t)(bar - s);
        } else {
            /* xxd: ascii column starts after the first run of 2+ spaces following data */
            size_t j = i;
            while (j < n && isspace((unsigned char)s[j]))
                j++;
            for (; j + 1 < n; j++)
                if (s[j] == ' ' && s[j + 1] == ' ') {
                    end = j;
                    break;
                }
        }
        int hi = -1;
        size_t tokstart = i;
        for (size_t j = i; j <= end; j++) {
            int c = j < end ? (unsigned char)s[j] : ' ';
            if (isspace(c)) {
                /* validate token: hex digits only */
                int ok = j > tokstart;
                for (size_t t = tokstart; t < j; t++)
                    if (!isxdigit((unsigned char)s[t]))
                        ok = 0;
                if (ok && (j - tokstart) % 2 == 0) {
                    for (size_t t = tokstart; t < j; t++) {
                        int v = hexval(s[t]);
                        if (hi < 0) {
                            hi = v;
                        } else {
                            buf_putc(out, hi << 4 | v);
                            hi = -1;
                        }
                    }
                } else if (j > tokstart) {
                    break; /* non-hex token: stop this line */
                }
                tokstart = j + 1;
            }
        }
        if (out->n > line_start) {
            prev_start = line_start;
            prev_len = out->n - line_start;
        }
    }
    if (cnt)
        free(lines[0]);
    free(lines);
    free(lens);
}

/* ======================= Binary / Octal / Decimal ======================= */
static void op_to_binary(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *d = arg_delim(a, 0, "Space");
    long long bl = arg_int(a, 1, 8);
    if (bl < 1 || bl > 64)
        fail("byte length must be 1..64");
    for (size_t i = 0; i < in->n; i++) {
        if (i)
            buf_puts(out, d);
        for (int b = (int)bl - 1; b >= 0; b--)
            buf_putc(out, b < 8 && (in->p[i] >> b) & 1 ? '1' : '0');
    }
}

static void op_from_binary(const buf_t *in, buf_t *out, const args_t *a)
{
    long long bl = arg_int(a, 1, 8);
    if (bl < 1 || bl > 64)
        fail("byte length must be 1..64");
    uint64_t v = 0;
    int bits = 0;
    for (size_t i = 0; i < in->n; i++) {
        if (in->p[i] != '0' && in->p[i] != '1')
            continue;
        v = (v << 1) | (uint64_t)(in->p[i] - '0');
        if (++bits == bl) {
            buf_putc(out, (int)(v & 0xFF));
            v = 0;
            bits = 0;
        }
    }
}

static void op_to_octal(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *d = arg_delim(a, 0, "Space");
    for (size_t i = 0; i < in->n; i++) {
        if (i)
            buf_puts(out, d);
        buf_printf(out, "%o", in->p[i]);
    }
}

static void parse_number_tokens(const buf_t *in, buf_t *out, int base, int allow_neg)
{
    size_t i = 0;
    while (i < in->n) {
        while (i < in->n && !(isalnum(in->p[i]) || (allow_neg && in->p[i] == '-')))
            i++;
        if (i >= in->n)
            break;
        int neg = 0;
        if (in->p[i] == '-') {
            neg = 1;
            i++;
        }
        long long v = 0;
        size_t st = i;
        while (i < in->n && isalnum(in->p[i])) {
            int dv = hexval(in->p[i]);
            if (isalpha(in->p[i]))
                dv = tolower(in->p[i]) - 'a' + 10;
            if (dv < 0 || dv >= base)
                fail("'%c' is not a valid base-%d digit", in->p[i], base);
            v = v * base + dv;
            if (v > 0xFFFFFFFFLL)
                fail("number too large");
            i++;
        }
        if (i == st)
            continue;
        buf_putc(out, (int)((neg ? -v : v) & 0xFF));
    }
}

static void op_from_octal(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    parse_number_tokens(in, out, 8, 0);
}

static void op_to_decimal(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *d = arg_delim(a, 0, "Space");
    int sgn = arg_bool(a, 1, 0);
    for (size_t i = 0; i < in->n; i++) {
        if (i)
            buf_puts(out, d);
        buf_printf(out, "%d", sgn ? (int)(int8_t)in->p[i] : (int)in->p[i]);
    }
}

static void op_from_decimal(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    parse_number_tokens(in, out, 10, 1);
}

/* ======================= Charcode ======================= */
static void op_to_charcode(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *d = arg_delim(a, 0, "Space");
    long long base = arg_int(a, 1, 16);
    if (base < 2 || base > 36)
        fail("base must be 2..36");
    for (size_t i = 0; i < in->n;) {
        size_t l;
        uint32_t cp = utf8_decode(in->p + i, in->n - i, &l);
        if (i)
            buf_puts(out, d);
        char tmp[40];
        int k = 0;
        do {
            tmp[k++] = "0123456789abcdefghijklmnopqrstuvwxyz"[cp % base];
            cp /= (uint32_t)base;
        } while (cp);
        while (k)
            buf_putc(out, tmp[--k]);
        i += l;
    }
}

static void op_from_charcode(const buf_t *in, buf_t *out, const args_t *a)
{
    long long base = arg_int(a, 1, 16);
    if (base < 2 || base > 36)
        fail("base must be 2..36");
    size_t cap = 64, n = 0;
    uint32_t *cps = xmalloc(cap * sizeof *cps);
    int wide = 0;
    size_t i = 0;
    while (i < in->n) {
        while (i < in->n && !isalnum(in->p[i]))
            i++;
        if (i >= in->n)
            break;
        if (base == 16 && in->p[i] == '0' && i + 1 < in->n && (in->p[i + 1] | 32) == 'x')
            i += 2;
        uint64_t v = 0;
        while (i < in->n && isalnum(in->p[i])) {
            int dv = isdigit(in->p[i]) ? in->p[i] - '0' : tolower(in->p[i]) - 'a' + 10;
            if (dv >= base)
                fail("'%c' is not a valid base-%lld digit", in->p[i], base);
            v = v * (uint64_t)base + (uint64_t)dv;
            if (v > 0x10FFFF)
                fail("character code too large");
            i++;
        }
        if (n == cap) {
            cap *= 2;
            cps = xrealloc(cps, cap * sizeof *cps);
        }
        cps[n++] = (uint32_t)v;
        if (v > 255)
            wide = 1;
    }
    for (size_t k = 0; k < n; k++) {
        if (wide)
            buf_put_utf8(out, cps[k]);
        else
            buf_putc(out, (int)cps[k]);
    }
    free(cps);
}

/* ======================= URL ======================= */
static void op_url_encode(const buf_t *in, buf_t *out, const args_t *a)
{
    int all = arg_bool(a, 0, 0);
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        int keep = isalnum(c) || (c && strchr("-_.!~*'()", c));
        if (!all && c && strchr(";,/?:@&=+$#", c))
            keep = 1;
        if (all && !isalnum(c))
            keep = 0;
        if (keep)
            buf_putc(out, c);
        else
            buf_printf(out, "%%%02X", c);
    }
}

static void op_url_decode(const buf_t *in, buf_t *out, const args_t *a)
{
    int plus = arg_bool(a, 0, 1);
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        if (c == '%' && i + 2 < in->n + 0 && hexval(in->p[i + 1]) >= 0 && hexval(in->p[i + 2]) >= 0) {
            buf_putc(out, hexval(in->p[i + 1]) * 16 + hexval(in->p[i + 2]));
            i += 2;
        } else if (c == '+' && plus) {
            buf_putc(out, ' ');
        } else {
            buf_putc(out, c);
        }
    }
}

/* ======================= HTML entities ======================= */
static const struct {
    uint32_t cp;
    const char *name;
} html_ents[] = {
    {34, "quot"},     {38, "amp"},     {39, "apos"},    {60, "lt"},       {62, "gt"},
    {160, "nbsp"},    {161, "iexcl"},  {162, "cent"},   {163, "pound"},   {164, "curren"},
    {165, "yen"},     {166, "brvbar"}, {167, "sect"},   {168, "uml"},     {169, "copy"},
    {170, "ordf"},    {171, "laquo"},  {172, "not"},    {173, "shy"},     {174, "reg"},
    {175, "macr"},    {176, "deg"},    {177, "plusmn"}, {178, "sup2"},    {179, "sup3"},
    {180, "acute"},   {181, "micro"},  {182, "para"},   {183, "middot"},  {184, "cedil"},
    {185, "sup1"},    {186, "ordm"},   {187, "raquo"},  {188, "frac14"},  {189, "frac12"},
    {190, "frac34"},  {191, "iquest"}, {192, "Agrave"}, {193, "Aacute"},  {194, "Acirc"},
    {195, "Atilde"},  {196, "Auml"},   {197, "Aring"},  {198, "AElig"},   {199, "Ccedil"},
    {200, "Egrave"},  {201, "Eacute"}, {202, "Ecirc"},  {203, "Euml"},    {204, "Igrave"},
    {205, "Iacute"},  {206, "Icirc"},  {207, "Iuml"},   {208, "ETH"},     {209, "Ntilde"},
    {210, "Ograve"},  {211, "Oacute"}, {212, "Ocirc"},  {213, "Otilde"},  {214, "Ouml"},
    {215, "times"},   {216, "Oslash"}, {217, "Ugrave"}, {218, "Uacute"},  {219, "Ucirc"},
    {220, "Uuml"},    {221, "Yacute"}, {222, "THORN"},  {223, "szlig"},   {224, "agrave"},
    {225, "aacute"},  {226, "acirc"},  {227, "atilde"}, {228, "auml"},    {229, "aring"},
    {230, "aelig"},   {231, "ccedil"}, {232, "egrave"}, {233, "eacute"},  {234, "ecirc"},
    {235, "euml"},    {236, "igrave"}, {237, "iacute"}, {238, "icirc"},   {239, "iuml"},
    {240, "eth"},     {241, "ntilde"}, {242, "ograve"}, {243, "oacute"},  {244, "ocirc"},
    {245, "otilde"},  {246, "ouml"},   {247, "divide"}, {248, "oslash"},  {249, "ugrave"},
    {250, "uacute"},  {251, "ucirc"},  {252, "uuml"},   {253, "yacute"},  {254, "thorn"},
    {255, "yuml"},    {338, "OElig"},  {339, "oelig"},  {352, "Scaron"},  {353, "scaron"},
    {376, "Yuml"},    {402, "fnof"},   {710, "circ"},   {732, "tilde"},   {913, "Alpha"},
    {914, "Beta"},    {915, "Gamma"},  {916, "Delta"},  {937, "Omega"},   {945, "alpha"},
    {946, "beta"},    {947, "gamma"},  {948, "delta"},  {960, "pi"},      {969, "omega"},
    {8194, "ensp"},   {8195, "emsp"},  {8201, "thinsp"}, {8211, "ndash"}, {8212, "mdash"},
    {8216, "lsquo"},  {8217, "rsquo"}, {8218, "sbquo"}, {8220, "ldquo"},  {8221, "rdquo"},
    {8222, "bdquo"},  {8224, "dagger"}, {8225, "Dagger"}, {8226, "bull"}, {8230, "hellip"},
    {8240, "permil"}, {8242, "prime"}, {8249, "lsaquo"}, {8250, "rsaquo"}, {8364, "euro"},
    {8482, "trade"},  {8592, "larr"},  {8593, "uarr"},  {8594, "rarr"},   {8595, "darr"},
    {8596, "harr"},   {8704, "forall"}, {8706, "part"}, {8707, "exist"},  {8712, "isin"},
    {8721, "sum"},    {8730, "radic"}, {8734, "infin"}, {8800, "ne"},     {8804, "le"},
    {8805, "ge"},     {9824, "spades"}, {9827, "clubs"}, {9829, "hearts"}, {9830, "diams"},
    {0, NULL},
};

static void op_to_html_entity(const buf_t *in, buf_t *out, const args_t *a)
{
    int all = arg_bool(a, 0, 0);
    static const char *const fmts[] = {"Named entities", "Numeric entities", "Hex entities", NULL};
    int fmt = arg_choice(a, 1, "Named entities", fmts);
    for (size_t i = 0; i < in->n;) {
        size_t l;
        uint32_t cp = utf8_decode(in->p + i, in->n - i, &l);
        const char *name = NULL;
        for (int k = 0; html_ents[k].name; k++)
            if (html_ents[k].cp == cp) {
                name = html_ents[k].name;
                break;
            }
        if (all || name) {
            if (fmt == 0 && name)
                buf_printf(out, "&%s;", name);
            else if (fmt == 2)
                buf_printf(out, "&#x%x;", cp);
            else
                buf_printf(out, "&#%u;", cp);
        } else {
            buf_put(out, in->p + i, l);
        }
        i += l;
    }
}

static void op_from_html_entity(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    for (size_t i = 0; i < in->n; i++) {
        if (in->p[i] != '&') {
            buf_putc(out, in->p[i]);
            continue;
        }
        size_t j = i + 1;
        while (j < in->n && j - i < 12 && in->p[j] != ';' && (isalnum(in->p[j]) || in->p[j] == '#'))
            j++;
        if (j >= in->n || in->p[j] != ';') {
            buf_putc(out, '&');
            continue;
        }
        char ent[16];
        size_t el = j - i - 1;
        memcpy(ent, in->p + i + 1, el);
        ent[el] = 0;
        long cp = -1;
        if (ent[0] == '#') {
            char *e;
            if (ent[1] == 'x' || ent[1] == 'X')
                cp = strtol(ent + 2, &e, 16);
            else
                cp = strtol(ent + 1, &e, 10);
            if (*e || cp < 0 || cp > 0x10FFFF)
                cp = -1;
        } else {
            for (int k = 0; html_ents[k].name; k++)
                if (!strcmp(html_ents[k].name, ent)) {
                    cp = html_ents[k].cp;
                    break;
                }
        }
        if (cp < 0) {
            buf_putc(out, '&');
            continue;
        }
        buf_put_utf8(out, (uint32_t)cp);
        i = j;
    }
}

/* ======================= Quoted printable ======================= */
static void op_to_quoted_printable(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    size_t col = 0;
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        char tok[4];
        size_t tl;
        if (c == '\n' || (c == '\r' && i + 1 < in->n && in->p[i + 1] == '\n')) {
            if (c == '\r') {
                buf_putc(out, '\r');
                i++;
            }
            buf_putc(out, '\n');
            col = 0;
            continue;
        }
        int at_eol = i + 1 == in->n || in->p[i + 1] == '\n' || in->p[i + 1] == '\r';
        if ((c >= 33 && c <= 126 && c != '=') || ((c == ' ' || c == '\t') && !at_eol)) {
            tok[0] = (char)c;
            tl = 1;
        } else {
            snprintf(tok, sizeof tok, "=%02X", c);
            tl = 3;
        }
        if (col + tl > 75) {
            buf_puts(out, "=\r\n");
            col = 0;
        }
        buf_put(out, tok, tl);
        col += tl;
    }
}

static void op_from_quoted_printable(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        if (c != '=') {
            buf_putc(out, c);
            continue;
        }
        if (i + 2 < in->n + 0 && hexval(in->p[i + 1]) >= 0 && hexval(in->p[i + 2]) >= 0) {
            buf_putc(out, hexval(in->p[i + 1]) * 16 + hexval(in->p[i + 2]));
            i += 2;
        } else {
            size_t j = i + 1;
            while (j < in->n && (in->p[j] == ' ' || in->p[j] == '\t'))
                j++;
            if (j < in->n && in->p[j] == '\r')
                j++;
            if (j < in->n && in->p[j] == '\n') {
                i = j; /* soft line break */
            } else if (j >= in->n) {
                i = j;
            } else {
                buf_putc(out, c);
            }
        }
    }
}

/* ======================= Punycode (RFC 3492) ======================= */
enum { PC_BASE = 36, PC_TMIN = 1, PC_TMAX = 26, PC_SKEW = 38, PC_DAMP = 700, PC_IBIAS = 72, PC_INIT_N = 128 };

static uint32_t pc_adapt(uint32_t delta, uint32_t numpoints, int first)
{
    delta = first ? delta / PC_DAMP : delta / 2;
    delta += delta / numpoints;
    uint32_t k = 0;
    while (delta > ((PC_BASE - PC_TMIN) * PC_TMAX) / 2) {
        delta /= PC_BASE - PC_TMIN;
        k += PC_BASE;
    }
    return k + (PC_BASE - PC_TMIN + 1) * delta / (delta + PC_SKEW);
}

static char pc_digit(uint32_t d)
{
    return (char)(d < 26 ? 'a' + d : '0' + d - 26);
}

static void punycode_encode(const uint32_t *cp, size_t n, buf_t *out)
{
    size_t b = 0;
    for (size_t k = 0; k < n; k++)
        if (cp[k] < 0x80) {
            buf_putc(out, (int)cp[k]);
            b++;
        }
    size_t h = b;
    if (b)
        buf_putc(out, '-');
    uint32_t nn = PC_INIT_N, delta = 0, bias = PC_IBIAS;
    while (h < n) {
        uint32_t m = 0xFFFFFFFF;
        for (size_t k = 0; k < n; k++)
            if (cp[k] >= nn && cp[k] < m)
                m = cp[k];
        delta += (m - nn) * (uint32_t)(h + 1);
        nn = m;
        for (size_t k = 0; k < n; k++) {
            if (cp[k] < nn)
                delta++;
            if (cp[k] == nn) {
                uint32_t q = delta;
                for (uint32_t kk = PC_BASE;; kk += PC_BASE) {
                    uint32_t t = kk <= bias ? PC_TMIN : kk >= bias + PC_TMAX ? PC_TMAX : kk - bias;
                    if (q < t)
                        break;
                    buf_putc(out, pc_digit(t + (q - t) % (PC_BASE - t)));
                    q = (q - t) / (PC_BASE - t);
                }
                buf_putc(out, pc_digit(q));
                bias = pc_adapt(delta, (uint32_t)(h + 1), h == b);
                delta = 0;
                h++;
            }
        }
        delta++;
        nn++;
    }
}

static void punycode_decode(const uint8_t *s, size_t len, buf_t *out)
{
    size_t b = 0;
    for (size_t k = 0; k < len; k++)
        if (s[k] == '-')
            b = k;
    size_t cap = len + 1, n = 0;
    uint32_t *cp = xmalloc(cap * sizeof *cp);
    for (size_t k = 0; k < b; k++)
        cp[n++] = s[k];
    uint32_t nn = PC_INIT_N, i = 0, bias = PC_IBIAS;
    for (size_t in = b ? b + 1 : 0; in < len;) {
        uint32_t oldi = i, w = 1;
        for (uint32_t k = PC_BASE;; k += PC_BASE) {
            if (in >= len)
                fail("invalid punycode input");
            int c = s[in++];
            uint32_t digit = isdigit(c) ? (uint32_t)(c - '0' + 26) : isalpha(c) ? (uint32_t)(tolower(c) - 'a') : 99;
            if (digit >= PC_BASE)
                fail("invalid punycode digit '%c'", c);
            i += digit * w;
            uint32_t t = k <= bias ? PC_TMIN : k >= bias + PC_TMAX ? PC_TMAX : k - bias;
            if (digit < t)
                break;
            w *= PC_BASE - t;
        }
        bias = pc_adapt(i - oldi, (uint32_t)(n + 1), oldi == 0);
        nn += i / (uint32_t)(n + 1);
        i %= (uint32_t)(n + 1);
        if (n + 1 >= cap) {
            cap *= 2;
            cp = xrealloc(cp, cap * sizeof *cp);
        }
        memmove(cp + i + 1, cp + i, (n - i) * sizeof *cp);
        cp[i++] = nn;
        n++;
    }
    for (size_t k = 0; k < n; k++)
        buf_put_utf8(out, cp[k]);
    free(cp);
}

static void op_to_punycode(const buf_t *in, buf_t *out, const args_t *a)
{
    int idn = arg_bool(a, 0, 0);
    size_t st = 0;
    for (size_t i = 0; i <= in->n; i++) {
        if (i < in->n && !(idn && in->p[i] == '.'))
            continue;
        uint32_t *cp = xmalloc((i - st + 1) * sizeof *cp);
        size_t n = 0;
        int ascii = 1;
        for (size_t k = st; k < i;) {
            size_t l;
            cp[n] = utf8_decode(in->p + k, i - k, &l);
            if (cp[n] >= 0x80)
                ascii = 0;
            n++;
            k += l;
        }
        if (idn && ascii) {
            buf_put(out, in->p + st, i - st);
        } else {
            if (idn)
                buf_puts(out, "xn--");
            punycode_encode(cp, n, out);
        }
        free(cp);
        if (i < in->n)
            buf_putc(out, '.');
        st = i + 1;
    }
}

static void op_from_punycode(const buf_t *in, buf_t *out, const args_t *a)
{
    int idn = arg_bool(a, 0, 0);
    if (!idn) {
        punycode_decode(in->p, in->n, out);
        return;
    }
    size_t st = 0;
    for (size_t i = 0; i <= in->n; i++) {
        if (i < in->n && in->p[i] != '.')
            continue;
        if (i - st > 4 && strstarts_ci((const char *)in->p + st, "xn--"))
            punycode_decode(in->p + st + 4, i - st - 4, out);
        else
            buf_put(out, in->p + st, i - st);
        if (i < in->n)
            buf_putc(out, '.');
        st = i + 1;
    }
}

/* ======================= Unicode / string escapes ======================= */
static void op_escape_unicode(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *prefix = arg_str(a, 0, "\\u");
    int all = arg_bool(a, 1, 0);
    long long pad = arg_int(a, 2, 4);
    int upper = arg_bool(a, 3, 1);
    for (size_t i = 0; i < in->n;) {
        size_t l;
        uint32_t cp = utf8_decode(in->p + i, in->n - i, &l);
        if (all || cp >= 0x80) {
            buf_puts(out, prefix);
            buf_printf(out, upper ? "%0*X" : "%0*x", (int)pad, cp);
        } else {
            buf_putc(out, (int)cp);
        }
        i += l;
    }
}

static void op_unescape_unicode(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *prefix = arg_str(a, 0, "\\u");
    size_t pl = strlen(prefix);
    uint32_t pending_hi = 0;
    for (size_t i = 0; i < in->n;) {
        if (pl && i + pl < in->n && !strncasecmp((const char *)in->p + i, prefix, pl)) {
            size_t j = i + pl, maxd = (prefix[0] == 'U' || prefix[0] == 'u') && prefix[1] == '+' ? 6 : 4;
            uint32_t cp = 0;
            size_t d = 0;
            while (j < in->n && d < maxd && hexval(in->p[j]) >= 0) {
                cp = cp * 16 + (uint32_t)hexval(in->p[j]);
                j++;
                d++;
            }
            if (d >= 4) {
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    pending_hi = cp;
                } else if (cp >= 0xDC00 && cp <= 0xDFFF && pending_hi) {
                    buf_put_utf8(out, 0x10000 + ((pending_hi - 0xD800) << 10) + (cp - 0xDC00));
                    pending_hi = 0;
                } else {
                    buf_put_utf8(out, cp);
                }
                i = j;
                continue;
            }
        }
        buf_putc(out, in->p[i++]);
    }
}

static void op_escape_string(const buf_t *in, buf_t *out, const args_t *a)
{
    static const char *const levels[] = {"Special chars", "Everything", "Minimal", NULL};
    static const char *const quotes[] = {"Single", "Double", "Backtick", NULL};
    int lvl = arg_choice(a, 0, "Special chars", levels);
    int q = arg_choice(a, 1, "Single", quotes);
    int json = arg_bool(a, 2, 0);
    int es6 = arg_bool(a, 3, 0);
    int upper = arg_bool(a, 4, 0);
    char qc = q == 0 ? '\'' : q == 1 ? '"' : '`';
    const char *hx = upper ? "\\x%02X" : "\\x%02x";
    const char *ux = upper ? "\\u%04X" : "\\u%04x";
    for (size_t i = 0; i < in->n;) {
        size_t l;
        uint32_t cp = utf8_decode(in->p + i, in->n - i, &l);
        uint8_t c = in->p[i];
        if (lvl == 1) {
            if (cp >= 0x80 && l > 1) {
                if (es6 || cp > 0xFFFF)
                    buf_printf(out, upper ? "\\u{%X}" : "\\u{%x}", cp);
                else
                    buf_printf(out, ux, cp);
            } else {
                buf_printf(out, json ? ux : hx, c);
            }
            i += l;
            continue;
        }
        const char *esc = NULL;
        switch (c) {
        case '\\': esc = "\\\\"; break;
        case '\n': esc = "\\n"; break;
        case '\r': esc = "\\r"; break;
        case '\t': esc = "\\t"; break;
        case '\b': esc = "\\b"; break;
        case '\f': esc = "\\f"; break;
        case '\v': esc = json ? NULL : "\\v"; break;
        default: break;
        }
        if (c == (uint8_t)qc) {
            buf_putc(out, '\\');
            buf_putc(out, c);
        } else if (esc && lvl != 2) {
            buf_puts(out, esc);
        } else if (esc && lvl == 2 && (c == '\\' || c == '\n')) {
            buf_puts(out, esc);
        } else if (c < 0x20 || c == 0x7F) {
            buf_printf(out, json ? ux : hx, c);
        } else if (cp >= 0x80 && l > 1 && lvl == 0 && json) {
            if (cp > 0xFFFF) {
                uint32_t v = cp - 0x10000;
                buf_printf(out, ux, 0xD800 + (v >> 10));
                buf_printf(out, ux, 0xDC00 + (v & 0x3FF));
            } else {
                buf_printf(out, ux, cp);
            }
        } else {
            buf_put(out, in->p + i, l);
        }
        i += l;
    }
}

static void op_unescape_string(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    const uint8_t *s = in->p;
    size_t n = in->n;
    uint32_t pending_hi = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] != '\\' || i + 1 >= n) {
            buf_putc(out, s[i]);
            continue;
        }
        uint8_t c = s[++i];
        switch (c) {
        case 'n': buf_putc(out, '\n'); break;
        case 'r': buf_putc(out, '\r'); break;
        case 't': buf_putc(out, '\t'); break;
        case 'b': buf_putc(out, '\b'); break;
        case 'f': buf_putc(out, '\f'); break;
        case 'v': buf_putc(out, '\v'); break;
        case 'a': buf_putc(out, '\a'); break;
        case 'e': buf_putc(out, 0x1b); break;
        case 'x':
            if (i + 2 < n + 0 && hexval(s[i + 1]) >= 0 && hexval(s[i + 2]) >= 0) {
                buf_putc(out, hexval(s[i + 1]) * 16 + hexval(s[i + 2]));
                i += 2;
            } else {
                buf_putc(out, 'x');
            }
            break;
        case 'u': {
            uint32_t cp = 0;
            size_t j = i + 1;
            if (j < n && s[j] == '{') {
                j++;
                while (j < n && hexval(s[j]) >= 0)
                    cp = cp * 16 + (uint32_t)hexval(s[j++]);
                if (j < n && s[j] == '}') {
                    buf_put_utf8(out, cp);
                    i = j;
                    break;
                }
                buf_putc(out, 'u');
                break;
            }
            int d = 0;
            while (d < 4 && j < n && hexval(s[j]) >= 0) {
                cp = cp * 16 + (uint32_t)hexval(s[j++]);
                d++;
            }
            if (d != 4) {
                buf_putc(out, 'u');
                break;
            }
            i = j - 1;
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                pending_hi = cp;
            } else if (cp >= 0xDC00 && cp <= 0xDFFF && pending_hi) {
                buf_put_utf8(out, 0x10000 + ((pending_hi - 0xD800) << 10) + (cp - 0xDC00));
                pending_hi = 0;
            } else {
                buf_put_utf8(out, cp);
            }
            break;
        }
        default:
            if (c >= '0' && c <= '7') {
                unsigned v = 0;
                int d = 0;
                while (d < 3 && i < n && s[i] >= '0' && s[i] <= '7' && v * 8 + (unsigned)(s[i] - '0') <= 255) {
                    v = v * 8 + (unsigned)(s[i] - '0');
                    i++;
                    d++;
                }
                i--;
                buf_putc(out, (int)v);
            } else {
                buf_putc(out, c); /* \\ \' \" \` and unknown escapes */
            }
        }
    }
}

/* ======================= Morse code ======================= */
static const char *const morse_tab[][2] = {
    {"A", ".-"},     {"B", "-..."},   {"C", "-.-."},   {"D", "-.."},    {"E", "."},
    {"F", "..-."},   {"G", "--."},    {"H", "...."},   {"I", ".."},     {"J", ".---"},
    {"K", "-.-"},    {"L", ".-.."},   {"M", "--"},     {"N", "-."},     {"O", "---"},
    {"P", ".--."},   {"Q", "--.-"},   {"R", ".-."},    {"S", "..."},    {"T", "-"},
    {"U", "..-"},    {"V", "...-"},   {"W", ".--"},    {"X", "-..-"},   {"Y", "-.--"},
    {"Z", "--.."},   {"0", "-----"},  {"1", ".----"},  {"2", "..---"},  {"3", "...--"},
    {"4", "....-"},  {"5", "....."},  {"6", "-...."},  {"7", "--..."},  {"8", "---.."},
    {"9", "----."},  {".", ".-.-.-"}, {",", "--..--"}, {":", "---..."}, {";", "-.-.-."},
    {"!", "-.-.--"}, {"?", "..--.."}, {"'", ".----."}, {"\"", ".-..-."}, {"/", "-..-."},
    {"-", "-....-"}, {"+", ".-.-."},  {"(", "-.--."},  {")", "-.--.-"}, {"@", ".--.-."},
    {"=", "-...-"},  {"&", ".-..."},  {"_", "..--.-"}, {"$", "...-..-"}, {NULL, NULL},
};

static void op_to_morse(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *fmt = arg_str(a, 0, "-/.");
    const char *ld = arg_delim(a, 1, "Space");
    const char *wd = arg_delim(a, 2, "Line feed");
    const char *dash = "-", *dot = ".";
    if (!strcmp(fmt, "_/.")) {
        dash = "_";
    } else if (!strcmp(fmt, "Dash/Dot")) {
        dash = "Dash";
        dot = "Dot";
    } else if (!strcmp(fmt, "DASH/DOT")) {
        dash = "DASH";
        dot = "DOT";
    } else if (!strcmp(fmt, "dash/dot")) {
        dash = "dash";
        dot = "dot";
    }
    int need_ld = 0, need_wd = 0;
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = (uint8_t)toupper(in->p[i]);
        if (isspace(c)) {
            if (need_ld || need_wd)
                need_wd = 1;
            need_ld = 0;
            continue;
        }
        const char *code = NULL;
        for (int k = 0; morse_tab[k][0]; k++)
            if (morse_tab[k][0][0] == c) {
                code = morse_tab[k][1];
                break;
            }
        if (!code)
            continue;
        if (need_wd)
            buf_puts(out, wd);
        else if (need_ld)
            buf_puts(out, ld);
        need_wd = 0;
        for (const char *q = code; *q; q++) {
            buf_puts(out, *q == '-' ? dash : dot);
            if (q[1] && strlen(dash) > 1)
                buf_putc(out, '-');
        }
        need_ld = 1;
    }
}

static void op_from_morse(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *ld = arg_delim(a, 0, "Space");
    const char *wd = arg_delim(a, 1, "Line feed");
    /* normalise: dashes/dots words, '_' -> '-' */
    buf_t s;
    buf_init(&s);
    for (size_t i = 0; i < in->n; i++) {
        if (in->n - i >= 4 && !strncasecmp((const char *)in->p + i, "dash", 4)) {
            buf_putc(&s, '-');
            i += 3;
            if (i + 1 < in->n && in->p[i + 1] == '-')
                i++;
        } else if (in->n - i >= 3 && !strncasecmp((const char *)in->p + i, "dot", 3)) {
            buf_putc(&s, '.');
            i += 2;
            if (i + 1 < in->n && in->p[i + 1] == '-')
                i++;
        } else if (in->p[i] == '_') {
            buf_putc(&s, '-');
        } else {
            buf_putc(&s, in->p[i]);
        }
    }
    size_t ldl = strlen(ld), wdl = strlen(wd);
    char code[16];
    size_t cl = 0;
    for (size_t i = 0; i <= s.n; i++) {
        int is_word = i < s.n && ((wdl && i + wdl <= s.n && !memcmp(s.p + i, wd, wdl)) || s.p[i] == '/' ||
                                  s.p[i] == '\n');
        int is_letter = i == s.n || is_word || (ldl && i + ldl <= s.n && !memcmp(s.p + i, ld, ldl)) ||
                        isspace(s.p[i]);
        if (is_letter) {
            if (cl) {
                code[cl] = 0;
                int found = 0;
                for (int k = 0; morse_tab[k][0]; k++)
                    if (!strcmp(morse_tab[k][1], code)) {
                        buf_puts(out, morse_tab[k][0]);
                        found = 1;
                        break;
                    }
                if (!found)
                    buf_putc(out, '?');
                cl = 0;
            }
            if (is_word && out->n && out->p[out->n - 1] != ' ')
                buf_putc(out, ' ');
            if (is_word && wdl > 1 && s.p[i] != '/')
                i += wdl - 1;
            else if (!is_word && i < s.n && ldl > 1)
                i += ldl - 1;
        } else if (s.p[i] == '.' || s.p[i] == '-') {
            if (cl < sizeof code - 1)
                code[cl++] = (char)s.p[i];
        }
    }
    while (out->n && out->p[out->n - 1] == ' ')
        out->n--;
    buf_free(&s);
}

/* ======================= Text encodings ======================= */
static const uint16_t cp1252_hi[32] = {
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
    0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
    0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
};

static const char *const text_encs[] = {"UTF-8",   "UTF-16LE",   "UTF-16BE", "UTF-32LE",     "UTF-32BE",
                                        "Latin1",  "ISO-8859-1", "ASCII",    "Windows-1252", "CP1252",
                                        "UTF-16",  "UTF-32",     NULL};

static int enc_index(const args_t *a, int i)
{
    const char *s = arg_str(a, i, "UTF-16LE");
    /* accept CyberChef labels such as "UTF-16LE (1200)" */
    char tmp[32];
    size_t k = 0;
    while (s[k] && s[k] != ' ' && s[k] != '(' && k < sizeof tmp - 1) {
        tmp[k] = s[k];
        k++;
    }
    tmp[k] = 0;
    for (int e = 0; text_encs[e]; e++)
        if (streq_ci(tmp, text_encs[e]))
            return e;
    if (streq_ci(tmp, "utf8"))
        return 0;
    if (streq_ci(tmp, "utf16le") || streq_ci(tmp, "ucs2"))
        return 1;
    if (streq_ci(tmp, "utf16be"))
        return 2;
    fail("unknown encoding '%s' (UTF-8, UTF-16LE/BE, UTF-32LE/BE, Latin1, ASCII, Windows-1252)", s);
}

static void put_cp_enc(buf_t *out, uint32_t cp, int enc)
{
    switch (enc) {
    case 0: buf_put_utf8(out, cp); break;
    case 1:
    case 2:
    case 10: {
        uint16_t u[2];
        int n = 1;
        if (cp > 0xFFFF) {
            cp -= 0x10000;
            u[0] = (uint16_t)(0xD800 + (cp >> 10));
            u[1] = (uint16_t)(0xDC00 + (cp & 0x3FF));
            n = 2;
        } else {
            u[0] = (uint16_t)cp;
        }
        for (int k = 0; k < n; k++) {
            if (enc == 1) {
                buf_putc(out, u[k] & 0xFF);
                buf_putc(out, u[k] >> 8);
            } else {
                buf_putc(out, u[k] >> 8);
                buf_putc(out, u[k] & 0xFF);
            }
        }
        break;
    }
    case 3:
        for (int k = 0; k < 4; k++)
            buf_putc(out, (int)((cp >> (8 * k)) & 0xFF));
        break;
    case 4:
    case 11:
        for (int k = 3; k >= 0; k--)
            buf_putc(out, (int)((cp >> (8 * k)) & 0xFF));
        break;
    case 5:
    case 6: buf_putc(out, cp < 256 ? (int)cp : '?'); break;
    case 7: buf_putc(out, cp < 128 ? (int)cp : '?'); break;
    default: { /* cp1252 */
        if (cp < 0x80 || (cp >= 0xA0 && cp < 0x100)) {
            buf_putc(out, (int)cp);
            break;
        }
        int found = 0;
        for (int k = 0; k < 32; k++)
            if (cp1252_hi[k] == cp && cp != 0xFFFD) {
                buf_putc(out, 0x80 + k);
                found = 1;
                break;
            }
        if (!found)
            buf_putc(out, '?');
    }
    }
}

static void op_encode_text(const buf_t *in, buf_t *out, const args_t *a)
{
    int enc = enc_index(a, 0);
    if (enc == 10) { /* UTF-16 with BOM (big endian, like iconv) */
        buf_put(out, "\xfe\xff", 2);
    } else if (enc == 11) {
        buf_put(out, "\x00\x00\xfe\xff", 4);
    }
    for (size_t i = 0; i < in->n;) {
        size_t l;
        uint32_t cp = utf8_decode(in->p + i, in->n - i, &l);
        put_cp_enc(out, cp, enc);
        i += l;
    }
}

static void op_decode_text(const buf_t *in, buf_t *out, const args_t *a)
{
    int enc = enc_index(a, 0);
    const uint8_t *p = in->p;
    size_t n = in->n, i = 0;
    if (enc == 10) { /* detect BOM */
        enc = 2;
        if (n >= 2 && p[0] == 0xFF && p[1] == 0xFE) {
            enc = 1;
            i = 2;
        } else if (n >= 2 && p[0] == 0xFE && p[1] == 0xFF) {
            i = 2;
        }
    } else if (enc == 11) {
        enc = 4;
        if (n >= 4 && !memcmp(p, "\xff\xfe\x00\x00", 4)) {
            enc = 3;
            i = 4;
        } else if (n >= 4 && !memcmp(p, "\x00\x00\xfe\xff", 4)) {
            i = 4;
        }
    }
    switch (enc) {
    case 0: buf_put(out, p, n); return;
    case 1:
    case 2: {
        uint32_t hi = 0;
        for (; i + 1 < n; i += 2) {
            uint32_t u = enc == 1 ? (uint32_t)(p[i] | p[i + 1] << 8) : (uint32_t)(p[i] << 8 | p[i + 1]);
            if (u >= 0xD800 && u <= 0xDBFF) {
                hi = u;
                continue;
            }
            if (u >= 0xDC00 && u <= 0xDFFF && hi) {
                buf_put_utf8(out, 0x10000 + ((hi - 0xD800) << 10) + (u - 0xDC00));
                hi = 0;
                continue;
            }
            buf_put_utf8(out, u);
        }
        return;
    }
    case 3:
    case 4:
        for (; i + 3 < n; i += 4) {
            uint32_t u = enc == 3 ? (uint32_t)p[i] | (uint32_t)p[i + 1] << 8 | (uint32_t)p[i + 2] << 16 | (uint32_t)p[i + 3] << 24
                                  : (uint32_t)p[i] << 24 | (uint32_t)p[i + 1] << 16 | (uint32_t)p[i + 2] << 8 | p[i + 3];
            buf_put_utf8(out, u > 0x10FFFF ? 0xFFFD : u);
        }
        return;
    case 5:
    case 6:
    case 7:
        for (; i < n; i++)
            buf_put_utf8(out, enc == 7 && p[i] > 127 ? 0xFFFD : p[i]);
        return;
    default:
        for (; i < n; i++)
            buf_put_utf8(out, p[i] >= 0x80 && p[i] < 0xA0 ? cp1252_hi[p[i] - 0x80] : p[i]);
        return;
    }
}

/* ======================= Radix conversion of numbers ======================= */
static void op_to_base(const buf_t *in, buf_t *out, const args_t *a)
{
    long long radix = arg_int(a, 0, 36);
    if (radix < 2 || radix > 36)
        fail("radix must be 2..36");
    buf_t digits, res;
    buf_init(&digits);
    buf_init(&res);
    int neg = 0;
    for (size_t i = 0; i < in->n; i++) {
        if (in->p[i] == '-' && !digits.n)
            neg = 1;
        else if (isdigit(in->p[i]))
            buf_putc(&digits, in->p[i] - '0');
        else if (!isspace(in->p[i]) && in->p[i] != ',' && in->p[i] != '_')
            fail("input must be a decimal integer");
    }
    base_convert(digits.p, digits.n, 10, (unsigned)radix, &res);
    if (neg && res.n)
        buf_putc(out, '-');
    if (!res.n)
        buf_putc(out, '0');
    for (size_t k = 0; k < res.n; k++)
        buf_putc(out, "0123456789abcdefghijklmnopqrstuvwxyz"[res.p[k]]);
    buf_free(&digits);
    buf_free(&res);
}

static void op_from_base(const buf_t *in, buf_t *out, const args_t *a)
{
    long long radix = arg_int(a, 0, 36);
    if (radix < 2 || radix > 36)
        fail("radix must be 2..36");
    buf_t digits, res;
    buf_init(&digits);
    buf_init(&res);
    int neg = 0;
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        if (c == '-' && !digits.n) {
            neg = 1;
            continue;
        }
        if (isspace(c) || c == '_')
            continue;
        int v = isdigit(c) ? c - '0' : isalpha(c) ? tolower(c) - 'a' + 10 : 99;
        if (v >= radix)
            fail("'%c' is not a valid base-%lld digit", c, radix);
        buf_putc(&digits, v);
    }
    base_convert(digits.p, digits.n, (unsigned)radix, 10, &res);
    if (neg && res.n)
        buf_putc(out, '-');
    if (!res.n)
        buf_putc(out, '0');
    for (size_t k = 0; k < res.n; k++)
        buf_putc(out, '0' + res.p[k]);
    buf_free(&digits);
    buf_free(&res);
}

/* ======================= uuencode ======================= */
static void op_to_uuencode(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *name = arg_str(a, 0, "data.bin");
    buf_printf(out, "begin 644 %s\n", name);
    for (size_t i = 0; i < in->n; i += 45) {
        size_t k = in->n - i < 45 ? in->n - i : 45;
        buf_putc(out, (int)(32 + k));
        for (size_t j = 0; j < k; j += 3) {
            uint8_t b[3] = {0, 0, 0};
            for (size_t t = 0; t < 3 && j + t < k; t++)
                b[t] = in->p[i + j + t];
            int c[4] = {b[0] >> 2, ((b[0] & 3) << 4) | (b[1] >> 4), ((b[1] & 15) << 2) | (b[2] >> 6), b[2] & 63};
            for (int t = 0; t < 4; t++)
                buf_putc(out, c[t] ? 32 + c[t] : '`');
        }
        buf_putc(out, '\n');
    }
    buf_puts(out, "`\nend\n");
}

static void op_from_uuencode(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    char **lines;
    size_t *lens, cnt;
    split_lines(in, "\n", &lines, &lens, &cnt);
    int started = 0;
    for (size_t li = 0; li < cnt; li++) {
        const char *s = lines[li];
        size_t n = lens[li];
        if (n && s[n - 1] == '\r')
            n--;
        if (!started) {
            if (!strncmp(s, "begin ", 6))
                started = 1;
            continue;
        }
        if (!strncmp(s, "end", 3) && n == 3)
            break;
        if (!n)
            continue;
        size_t len = (size_t)((s[0] - 32) & 63);
        size_t got = 0;
        for (size_t j = 1; j + 3 < n + 1 && got < len; j += 4) {
            int c[4];
            for (int t = 0; t < 4; t++)
                c[t] = j + (size_t)t < n ? (s[j + t] - 32) & 63 : 0;
            uint8_t b[3] = {(uint8_t)(c[0] << 2 | c[1] >> 4), (uint8_t)(c[1] << 4 | c[2] >> 2), (uint8_t)(c[2] << 6 | c[3])};
            for (int t = 0; t < 3 && got < len; t++, got++)
                buf_putc(out, b[t]);
        }
    }
    if (cnt)
        free(lines[0]);
    free(lines);
    free(lens);
    if (!started)
        fail("no 'begin' line found");
}

const op_def ops_encoding[] = {
    {"to_base64", "b64e base64 b64", "Data format", "[alphabet=A-Za-z0-9+/= | standard|url|itoa64|xml|z64|...]",
     "Encode data as Base64", op_to_base64},
    {"from_base64", "b64d unbase64", "Data format", "[alphabet=A-Za-z0-9+/=] [remove_non_alphabet=true] [strict=false]",
     "Decode Base64 (standard decoding also accepts URL-safe characters)", op_from_base64},
    {"to_base32", "b32e base32", "Data format", "[alphabet=A-Z2-7= | hex]", "Encode data as Base32 (RFC 4648)", op_to_base32},
    {"from_base32", "b32d", "Data format", "[alphabet=A-Z2-7= | hex]", "Decode Base32", op_from_base32},
    {"to_base58", "b58e base58", "Data format", "[alphabet=bitcoin|ripple|<58 chars>]", "Encode data as Base58", op_to_base58},
    {"from_base58", "b58d", "Data format", "[alphabet=bitcoin|ripple] [remove_non_alphabet=true]", "Decode Base58", op_from_base58},
    {"to_base62", "b62e base62", "Data format", "[alphabet=0-9A-Za-z]", "Encode data as Base62", op_to_base62},
    {"from_base62", "b62d", "Data format", "[alphabet=0-9A-Za-z]", "Decode Base62", op_from_base62},
    {"to_base85", "b85e base85 ascii85", "Data format", "[alphabet=!-u | z85 | ipv6] [include_delimiter=false]",
     "Encode data as Base85 (Ascii85/Z85)", op_to_base85},
    {"from_base85", "b85d", "Data format", "[alphabet=!-u | z85 | ipv6] [remove_non_alphabet=true]", "Decode Base85", op_from_base85},
    {"to_base45", "b45e base45", "Data format", "", "Encode data as Base45 (RFC 9285)", op_to_base45},
    {"from_base45", "b45d", "Data format", "", "Decode Base45", op_from_base45},
    {"to_hex", "hex hexe", "Data format", "[delimiter=Space | None|Comma|Colon|CRLF|0x|\\x|...] [bytes_per_line=0] [uppercase=false]",
     "Convert bytes to hexadecimal", op_to_hex},
    {"from_hex", "unhex hexd", "Data format", "[delimiter=Auto]", "Convert hexadecimal to bytes (any delimiter, 0x/\\x prefixes)", op_from_hex},
    {"to_hexdump", "hexdump xxd", "Data format", "[width=16] [uppercase=false] [include_final_length=false] [unix_format=false]",
     "Create a hexdump (unix_format = hexdump -C layout)", op_to_hexdump},
    {"from_hexdump", "unhexdump", "Data format", "", "Parse a hexdump (CyberChef, hexdump -C, xxd, od) back to bytes", op_from_hexdump},
    {"to_binary", "bin", "Data format", "[delimiter=Space] [byte_length=8]", "Convert bytes to binary digits", op_to_binary},
    {"from_binary", "unbin", "Data format", "[delimiter=Space] [byte_length=8]", "Convert binary digits to bytes", op_from_binary},
    {"to_octal", "oct", "Data format", "[delimiter=Space]", "Convert bytes to octal", op_to_octal},
    {"from_octal", "unoct", "Data format", "[delimiter=Space]", "Convert octal numbers to bytes", op_from_octal},
    {"to_decimal", "dec", "Data format", "[delimiter=Space] [signed=false]", "Convert bytes to decimal numbers", op_to_decimal},
    {"from_decimal", "undec", "Data format", "[delimiter=Space] [signed=false]", "Convert decimal numbers to bytes", op_from_decimal},
    {"to_charcode", "charcode", "Data format", "[delimiter=Space] [base=16]", "Convert characters (Unicode code points) to numbers", op_to_charcode},
    {"from_charcode", NULL, "Data format", "[delimiter=Space] [base=16]", "Convert numbers to characters", op_from_charcode},
    {"to_base", "radix", "Data format", "[radix=36]", "Convert a decimal integer (any size) to another radix", op_to_base},
    {"from_base", NULL, "Data format", "[radix=36]", "Convert an integer in the given radix to decimal", op_from_base},
    {"url_encode", "urlencode urle", "Data format", "[encode_all_special_chars=false]", "Percent-encode data", op_url_encode},
    {"url_decode", "urldecode urld", "Data format", "[plus_as_space=true]", "Decode percent-encoded data", op_url_decode},
    {"to_html_entity", "html_encode", "Data format", "[convert_all=false] [format=Named entities|Numeric entities|Hex entities]",
     "Convert characters to HTML entities", op_to_html_entity},
    {"from_html_entity", "html_decode", "Data format", "", "Decode HTML entities (named, &#NN; and &#xHH;)", op_from_html_entity},
    {"to_quoted_printable", "qp_encode", "Data format", "", "Encode as Quoted-Printable (RFC 2045)", op_to_quoted_printable},
    {"from_quoted_printable", "qp_decode", "Data format", "", "Decode Quoted-Printable", op_from_quoted_printable},
    {"to_punycode", "punycode", "Data format", "[internationalised_domain=false]", "Encode Unicode as Punycode", op_to_punycode},
    {"from_punycode", NULL, "Data format", "[internationalised_domain=false]", "Decode Punycode", op_from_punycode},
    {"escape_unicode_characters", "escape_unicode", "Data format", "[prefix=\\u] [encode_all=false] [padding=4] [uppercase=true]",
     "Escape non-ASCII characters as \\uXXXX, %uXXXX or U+XXXX", op_escape_unicode},
    {"unescape_unicode_characters", "unescape_unicode", "Data format", "[prefix=\\u]", "Unescape \\uXXXX style sequences", op_unescape_unicode},
    {"escape_string", NULL, "Data format",
     "[level=Special chars|Everything|Minimal] [quotes=Single|Double|Backtick] [json_compatible=false] [es6=false] [uppercase=false]",
     "Escape special characters like a JS/C string literal", op_escape_string},
    {"unescape_string", "unescape", "Data format", "", "Unescape \\n \\t \\xHH \\uXXXX \\u{...} \\NNN escapes", op_unescape_string},
    {"to_morse_code", "morse", "Data format", "[format=-/.|_/.|Dash/Dot] [letter_delim=Space] [word_delim=Line feed]",
     "Translate text to Morse code", op_to_morse},
    {"from_morse_code", "unmorse", "Data format", "[letter_delim=Space] [word_delim=Line feed]", "Translate Morse code to text ('/' also separates words)", op_from_morse},
    {"encode_text", NULL, "Data format", "[encoding=UTF-16LE|UTF-16BE|UTF-16|UTF-32LE|UTF-32BE|Latin1|ASCII|Windows-1252]",
     "Encode UTF-8 text into another character encoding", op_encode_text},
    {"decode_text", NULL, "Data format", "[encoding=UTF-16LE|...]", "Decode text in another character encoding to UTF-8", op_decode_text},
    {"to_uuencode", "uuencode", "Data format", "[filename=data.bin]", "uuencode data", op_to_uuencode},
    {"from_uuencode", "uudecode", "Data format", "", "Decode uuencoded data", op_from_uuencode},
    {NULL, NULL, NULL, NULL, NULL, NULL},
};
