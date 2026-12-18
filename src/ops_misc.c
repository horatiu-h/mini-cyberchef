/* mini-cyberchef: date/time, random, analysis, structured data (JSON/XML/CSV), networking,
 * OTP, arithmetic, ASN.1, file type detection and "magic" auto-decoding. */
#define _GNU_SOURCE
#include "mcc.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ======================= flow control (handled by the executor) ======================= */
static void op_noop(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    buf_put(out, in->p, in->n);
}

/* ======================= date / time ======================= */
static const char *const WDAY[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
static const char *const MONTH[] = {"January", "February", "March",     "April",   "May",      "June",
                                    "July",    "August",   "September", "October", "November", "December"};

static const char *const UNITS[] = {"Seconds (s)", "Milliseconds (ms)", "Microseconds (μs)", "Nanoseconds (ns)", NULL};

static int unit_index(const args_t *a, int i)
{
    const char *s = arg_str(a, i, "Seconds (s)");
    if (streq_ci(s, "s") || strstarts_ci(s, "sec"))
        return 0;
    if (streq_ci(s, "ms") || strstarts_ci(s, "milli"))
        return 1;
    if (streq_ci(s, "us") || strstarts_ci(s, "micro"))
        return 2;
    if (streq_ci(s, "ns") || strstarts_ci(s, "nano"))
        return 3;
    return arg_choice(a, i, NULL, UNITS);
}

static void fmt_time(buf_t *out, long long sec, long long frac_ns, int show_frac)
{
    time_t t = (time_t)sec;
    struct tm tm;
    if (!gmtime_r(&t, &tm))
        fail("timestamp out of range");
    buf_printf(out, "%s %d %s %d %02d:%02d:%02d", WDAY[tm.tm_wday], tm.tm_mday, MONTH[tm.tm_mon], tm.tm_year + 1900,
               tm.tm_hour, tm.tm_min, tm.tm_sec);
    if (show_frac)
        buf_printf(out, ".%03lld", frac_ns / 1000000);
    buf_puts(out, " UTC");
}

static void op_from_unix_timestamp(const buf_t *in, buf_t *out, const args_t *a)
{
    int u = unit_index(a, 0);
    buf_t s;
    buf_init(&s);
    buf_put(&s, in->p, in->n);
    char *str = buf_cstr(&s), *end;
    double v = strtod(str, &end);
    while (isspace((unsigned char)*end))
        end++;
    if (end == str || *end)
        fail("input must be a number");
    static const double div[] = {1, 1e3, 1e6, 1e9};
    static const long long idiv[] = {1, 1000, 1000000, 1000000000};
    long long sec, frac;
    char *ie;
    long long iv = strtoll(str, &ie, 10);
    while (isspace((unsigned char)*ie))
        ie++;
    if (!*ie) { /* integer input: exact arithmetic (floats turn .123 into .122) */
        sec = iv / idiv[u];
        long long r = iv % idiv[u];
        if (r < 0) {
            r += idiv[u];
            sec--;
        }
        frac = r * (1000000000 / idiv[u]);
    } else {
        double secs = v / div[u];
        sec = (long long)floor(secs);
        frac = (long long)llround((secs - (double)sec) * 1e9);
        if (frac >= 1000000000) {
            sec++;
            frac -= 1000000000;
        }
    }
    fmt_time(out, sec, frac, u > 0);
    buf_free(&s);
}

static int parse_datetime(const char *s, long long *sec_out, long long *ns_out, int utc)
{
    static const char *const fmts[] = {
        "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M", "%a %d %B %Y %H:%M:%S",
        "%a, %d %b %Y %H:%M:%S", "%d %B %Y %H:%M:%S", "%d %b %Y %H:%M:%S", "%a %b %d %H:%M:%S %Y",
        "%b %d %H:%M:%S %Y", "%b %d %Y %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y%m%dT%H%M%S",
        "%d-%b-%Y %H:%M:%S", "%Y-%m-%d", "%d/%m/%Y", "%Y/%m/%d", "%d %B %Y", "%d %b %Y", "%B %d %Y", NULL};
    while (isspace((unsigned char)*s))
        s++;
    for (int k = 0; fmts[k]; k++) {
        struct tm tm;
        memset(&tm, 0, sizeof tm);
        tm.tm_mday = 1;
        const char *rest = strptime(s, fmts[k], &tm);
        if (!rest)
            continue;
        long long ns = 0;
        if (*rest == '.' || *rest == ',') {
            rest++;
            long long scale = 100000000;
            while (isdigit((unsigned char)*rest)) {
                ns += (*rest - '0') * scale;
                scale /= 10;
                rest++;
            }
        }
        while (*rest == ' ')
            rest++;
        long offset = 0;
        int have_tz = 0;
        if (*rest == 'Z' || !strncmp(rest, "UTC", 3) || !strncmp(rest, "GMT", 3)) {
            rest += *rest == 'Z' ? 1 : 3;
            have_tz = 1;
        }
        if ((*rest == '+' || *rest == '-') && isdigit((unsigned char)rest[1])) {
            int sign = *rest == '-' ? -1 : 1;
            int hh = 0, mm = 0;
            rest++;
            hh = (rest[0] - '0') * 10 + (rest[1] - '0');
            rest += 2;
            if (*rest == ':')
                rest++;
            if (isdigit((unsigned char)rest[0]) && isdigit((unsigned char)rest[1])) {
                mm = (rest[0] - '0') * 10 + (rest[1] - '0');
                rest += 2;
            }
            offset = sign * (hh * 3600L + mm * 60L);
            have_tz = 1;
        }
        while (isspace((unsigned char)*rest))
            rest++;
        if (*rest)
            continue;
        time_t t;
        if (utc || have_tz) {
            t = timegm(&tm);
        } else {
            tm.tm_isdst = -1;
            t = mktime(&tm);
        }
        *sec_out = (long long)t - offset;
        *ns_out = ns;
        return 1;
    }
    return 0;
}

static void op_to_unix_timestamp(const buf_t *in, buf_t *out, const args_t *a)
{
    int u = unit_index(a, 0);
    int utc = arg_bool(a, 1, 1);
    int show = arg_bool(a, 2, 0);
    buf_t s;
    buf_init(&s);
    buf_put(&s, in->p, in->n);
    long long sec, ns;
    if (!parse_datetime(buf_cstr(&s), &sec, &ns, utc))
        fail("could not parse the date/time (try ISO 8601: 2024-01-31T12:00:00Z)");
    switch (u) {
    case 0: buf_printf(out, "%lld", sec); break;
    case 1: buf_printf(out, "%lld", sec * 1000 + ns / 1000000); break;
    case 2: buf_printf(out, "%lld", sec * 1000000 + ns / 1000); break;
    default: buf_printf(out, "%lld", sec * 1000000000 + ns); break;
    }
    if (show) {
        buf_puts(out, " (");
        fmt_time(out, sec, ns, u > 0);
        buf_putc(out, ')');
    }
    buf_free(&s);
}

static void op_get_time(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)in;
    int u = unit_index(a, 0);
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    switch (u) {
    case 0: buf_printf(out, "%lld", (long long)ts.tv_sec); break;
    case 1: buf_printf(out, "%lld", (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000); break;
    case 2: buf_printf(out, "%lld", (long long)ts.tv_sec * 1000000 + ts.tv_nsec / 1000); break;
    default: buf_printf(out, "%lld", (long long)ts.tv_sec * 1000000000 + ts.tv_nsec); break;
    }
}

static void op_translate_datetime(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *ifmt = arg_str(a, 0, "");
    const char *ofmt = arg_str(a, 1, "%Y-%m-%dT%H:%M:%SZ");
    buf_t s;
    buf_init(&s);
    buf_put(&s, in->p, in->n);
    char *str = buf_cstr(&s);
    while (s.n && isspace(s.p[s.n - 1]))
        s.p[--s.n] = 0;
    long long sec, ns;
    if (*ifmt) {
        struct tm tm;
        memset(&tm, 0, sizeof tm);
        tm.tm_mday = 1;
        const char *r = strptime(str, ifmt, &tm);
        if (!r || *r)
            fail("input does not match format '%s'", ifmt);
        sec = (long long)timegm(&tm);
    } else if (!parse_datetime(str, &sec, &ns, 1)) {
        char *e;
        double v = strtod(str, &e);
        if (e == str || *e)
            fail("could not parse the date/time; give an input format (strptime syntax)");
        sec = (long long)v;
    }
    time_t t = (time_t)sec;
    struct tm tm;
    gmtime_r(&t, &tm);
    char res[256];
    size_t n = strftime(res, sizeof res, ofmt, &tm);
    buf_put(out, res, n);
    buf_free(&s);
}

/* ======================= random ======================= */
static void op_uuid(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)in;
    static const char *const vers[] = {"v4", "v7", "v1", "nil", NULL};
    int v = arg_choice(a, 0, "v4", vers);
    long long count = arg_int(a, 1, 1);
    for (long long c = 0; c < count; c++) {
        uint8_t u[16];
        rand_bytes(u, 16);
        if (v == 3) {
            memset(u, 0, 16);
        } else if (v == 1 || v == 2) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            if (v == 1) {
                uint64_t ms = (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
                for (int i = 0; i < 6; i++)
                    u[i] = (uint8_t)(ms >> (40 - 8 * i));
                u[6] = (uint8_t)(0x70 | (u[6] & 0x0F));
            } else {
                uint64_t t100 = ((uint64_t)ts.tv_sec * 10000000 + (uint64_t)ts.tv_nsec / 100) + 0x01B21DD213814000ULL;
                uint32_t tl = (uint32_t)t100;
                uint16_t tm = (uint16_t)(t100 >> 32), th = (uint16_t)((t100 >> 48) & 0x0FFF);
                u[0] = (uint8_t)(tl >> 24), u[1] = (uint8_t)(tl >> 16), u[2] = (uint8_t)(tl >> 8), u[3] = (uint8_t)tl;
                u[4] = (uint8_t)(tm >> 8), u[5] = (uint8_t)tm;
                u[6] = (uint8_t)(0x10 | (th >> 8)), u[7] = (uint8_t)th;
                u[10] |= 0x01; /* multicast bit: random node id */
            }
        } else {
            u[6] = (uint8_t)(0x40 | (u[6] & 0x0F));
        }
        if (v != 3)
            u[8] = (uint8_t)(0x80 | (u[8] & 0x3F));
        if (c)
            buf_putc(out, '\n');
        for (int i = 0; i < 16; i++) {
            if (i == 4 || i == 6 || i == 8 || i == 10)
                buf_putc(out, '-');
            buf_printf(out, "%02x", u[i]);
        }
    }
}

static void op_prng(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)in;
    long long n = arg_int(a, 0, 32);
    const char *fmt = arg_str(a, 1, "Hex");
    if (n < 1 || n > 100000000)
        fail("number of bytes must be 1..100000000");
    uint8_t *b = xmalloc((size_t)n);
    rand_bytes(b, (size_t)n);
    if (streq_ci(fmt, "hex"))
        hex_encode(b, (size_t)n, out, "", 0);
    else if (streq_ci(fmt, "raw"))
        buf_put(out, b, (size_t)n);
    else if (streq_ci(fmt, "base64"))
        b64_encode(b, (size_t)n, out, NULL);
    else if (streq_ci(fmt, "integer")) {
        if (n > 8)
            fail("Integer output needs at most 8 bytes");
        uint64_t v = 0;
        for (long long i = 0; i < n; i++)
            v = (v << 8) | b[i];
        buf_printf(out, "%llu", (unsigned long long)v);
    } else if (streq_ci(fmt, "byte array")) {
        buf_putc(out, '[');
        for (long long i = 0; i < n; i++)
            buf_printf(out, i ? ",%u" : "%u", b[i]);
        buf_putc(out, ']');
    } else if (streq_ci(fmt, "binary")) {
        for (long long i = 0; i < n; i++)
            for (int k = 7; k >= 0; k--)
                buf_putc(out, '0' + (b[i] >> k & 1));
    } else {
        fail("output must be Hex, Raw, Base64, Integer, Byte array or Binary");
    }
    free(b);
}

static void op_random_password(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)in;
    long long len = arg_int(a, 0, 20);
    buf_t al;
    buf_init(&al);
    expand_alphabet(arg_str(a, 1, "A-Za-z0-9!#$%&*+\\-=?@^_"), &al);
    if (len < 1 || len > 100000 || !al.n)
        fail("invalid length or alphabet");
    for (long long i = 0; i < len; i++) {
        uint64_t lim = UINT64_MAX - UINT64_MAX % al.n, r;
        do
            r = rand_u64();
        while (r >= lim);
        buf_putc(out, al.p[r % al.n]);
    }
    buf_free(&al);
}

/* ======================= analysis ======================= */
static void op_entropy(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    double e = shannon_entropy(in->p, in->n);
    buf_printf(out, "Shannon entropy: %.16g\n", e);
    const char *verdict = e < 3.5 ? "plain text / low entropy" : e < 5.0 ? "text or structured data" : e < 7.2 ? "binary / encoded data" : "compressed or encrypted data";
    buf_printf(out, "(0 = uniform, 8 = random). Assessment: %s", verdict);
}

static void op_freq(const buf_t *in, buf_t *out, const args_t *a)
{
    int zeros = arg_bool(a, 0, 0);
    size_t f[256] = {0}, distinct = 0, maxf = 0;
    for (size_t i = 0; i < in->n; i++)
        f[in->p[i]]++;
    for (int k = 0; k < 256; k++) {
        if (f[k])
            distinct++;
        if (f[k] > maxf)
            maxf = f[k];
    }
    buf_printf(out, "Total data length: %zu\nNumber of bytes represented: %zu\nNumber of bytes not represented: %zu\n\n",
               in->n, distinct, 256 - distinct);
    buf_puts(out, "Byte    Char  Count       Percentage\n");
    for (int k = 0; k < 256; k++) {
        if (!f[k] && !zeros)
            continue;
        double pct = in->n ? 100.0 * (double)f[k] / (double)in->n : 0;
        buf_printf(out, "0x%02x    %c     %-10zu  %6.2f%%  ", k, k >= 0x20 && k < 0x7F ? k : '.', f[k], pct);
        int bars = maxf ? (int)(40.0 * (double)f[k] / (double)maxf + 0.5) : 0;
        for (int b = 0; b < bars; b++)
            buf_putc(out, '|');
        buf_putc(out, '\n');
    }
    if (out->n && out->p[out->n - 1] == '\n')
        out->n--;
}

static void op_ioc(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    size_t f[26] = {0}, n = 0;
    for (size_t i = 0; i < in->n; i++)
        if (isalpha(in->p[i])) {
            f[toupper(in->p[i]) - 'A']++;
            n++;
        }
    double ic = 0;
    if (n > 1) {
        for (int k = 0; k < 26; k++)
            ic += (double)f[k] * (double)(f[k] - (f[k] ? 1 : 0));
        ic /= (double)n * (double)(n - 1);
    }
    buf_printf(out, "Index of Coincidence: %.10g\nNormalized: %.10g\n\nEnglish text is ~0.0667 (normalized ~1.73); random text ~0.0385 (normalized 1.0).", ic, ic * 26);
}

static void op_chi_square(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    size_t f[256] = {0};
    for (size_t i = 0; i < in->n; i++)
        f[in->p[i]]++;
    double exp = (double)in->n / 256.0, chi = 0;
    if (in->n)
        for (int k = 0; k < 256; k++)
            chi += ((double)f[k] - exp) * ((double)f[k] - exp) / exp;
    buf_printf(out, "%.10g", chi);
}

static void op_detect_file_type(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    const char *ext;
    const char *desc = detect_file_type(in->p, in->n, &ext);
    buf_printf(out, "File type:   %s\nExtension:   %s\nSize:        %zu bytes\nEntropy:     %.4f", desc, ext, in->n,
               shannon_entropy(in->p, in->n));
}

/* ======================= JSON ======================= */
typedef enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } jtype;
typedef struct jnode {
    jtype t;
    const uint8_t *raw; /* literal source text (strings include their quotes) */
    size_t rawlen;
    size_t n;
    struct jnode **kids; /* objects: kids[2i] = key (J_STR), kids[2i+1] = value */
} jnode;

typedef struct {
    const uint8_t *s;
    size_t n, i;
} jparser;

NORETURN static void jerr(jparser *p, const char *msg)
{
    size_t line = 1, col = 1;
    for (size_t k = 0; k < p->i && k < p->n; k++) {
        if (p->s[k] == '\n') {
            line++;
            col = 1;
        } else {
            col++;
        }
    }
    fail("invalid JSON at line %zu column %zu: %s", line, col, msg);
}

static void jws(jparser *p)
{
    while (p->i < p->n && (p->s[p->i] == ' ' || p->s[p->i] == '\t' || p->s[p->i] == '\n' || p->s[p->i] == '\r'))
        p->i++;
}

static jnode *jnew(jtype t, jparser *p, size_t start)
{
    jnode *j = xcalloc(1, sizeof *j);
    j->t = t;
    j->raw = p->s + start;
    j->rawlen = p->i - start;
    return j;
}

static void jadd(jnode *j, jnode *k, size_t *cap)
{
    if (j->n == *cap) {
        *cap = *cap ? *cap * 2 : 8;
        j->kids = xrealloc(j->kids, *cap * sizeof *j->kids);
    }
    j->kids[j->n++] = k;
}

static jnode *jparse(jparser *p, int depth)
{
    if (depth > 512)
        jerr(p, "nesting too deep");
    jws(p);
    if (p->i >= p->n)
        jerr(p, "unexpected end of input");
    size_t st = p->i;
    uint8_t c = p->s[p->i];
    if (c == '{' || c == '[') {
        int obj = c == '{';
        jnode *j = xcalloc(1, sizeof *j);
        j->t = obj ? J_OBJ : J_ARR;
        size_t cap = 0;
        p->i++;
        jws(p);
        if (p->i < p->n && p->s[p->i] == (obj ? '}' : ']')) {
            p->i++;
            return j;
        }
        for (;;) {
            if (obj) {
                jws(p);
                if (p->i >= p->n || p->s[p->i] != '"')
                    jerr(p, "expected a string key");
                jadd(j, jparse(p, depth + 1), &cap);
                jws(p);
                if (p->i >= p->n || p->s[p->i] != ':')
                    jerr(p, "expected ':'");
                p->i++;
            }
            jadd(j, jparse(p, depth + 1), &cap);
            jws(p);
            if (p->i < p->n && p->s[p->i] == ',') {
                p->i++;
                continue;
            }
            if (p->i < p->n && p->s[p->i] == (obj ? '}' : ']')) {
                p->i++;
                return j;
            }
            jerr(p, obj ? "expected ',' or '}'" : "expected ',' or ']'");
        }
    }
    if (c == '"') {
        p->i++;
        while (p->i < p->n && p->s[p->i] != '"') {
            if (p->s[p->i] == '\\')
                p->i++;
            else if (p->s[p->i] < 0x20)
                jerr(p, "control character in string");
            p->i++;
        }
        if (p->i >= p->n)
            jerr(p, "unterminated string");
        p->i++;
        return jnew(J_STR, p, st);
    }
    if (c == '-' || isdigit(c)) {
        p->i++;
        while (p->i < p->n && (isdigit(p->s[p->i]) || strchr(".eE+-", p->s[p->i])))
            p->i++;
        return jnew(J_NUM, p, st);
    }
    static const struct {
        const char *w;
        jtype t;
    } lits[] = {{"true", J_BOOL}, {"false", J_BOOL}, {"null", J_NULL}};
    for (int k = 0; k < 3; k++) {
        size_t l = strlen(lits[k].w);
        if (p->i + l <= p->n && !memcmp(p->s + p->i, lits[k].w, l)) {
            p->i += l;
            return jnew(lits[k].t, p, st);
        }
    }
    jerr(p, "unexpected character");
}

static jnode *json_parse_buf(const uint8_t *s, size_t n)
{
    jparser p = {s, n, 0};
    if (n >= 3 && !memcmp(s, "\xef\xbb\xbf", 3))
        p.i = 3;
    jnode *j = jparse(&p, 0);
    jws(&p);
    if (p.i != p.n)
        jerr(&p, "trailing characters after the JSON value");
    return j;
}

static void jfree(jnode *j)
{
    for (size_t k = 0; k < j->n; k++)
        jfree(j->kids[k]);
    free(j->kids);
    free(j);
}

static int jkeycmp(const void *a, const void *b)
{
    const jnode *const *x = a, *const *y = b;
    size_t m = (*x)->rawlen < (*y)->rawlen ? (*x)->rawlen : (*y)->rawlen;
    int r = memcmp((*x)->raw, (*y)->raw, m);
    return r ? r : ((*x)->rawlen > (*y)->rawlen) - ((*x)->rawlen < (*y)->rawlen);
}

static void jsort(jnode *j)
{
    if (j->t == J_OBJ && j->n > 2) {
        /* sort pairs by key */
        size_t np = j->n / 2;
        jnode **pairs = xmalloc(np * 2 * sizeof *pairs);
        jnode **keys = xmalloc(np * sizeof *keys);
        for (size_t k = 0; k < np; k++)
            keys[k] = j->kids[2 * k];
        qsort(keys, np, sizeof *keys, jkeycmp);
        for (size_t k = 0; k < np; k++) {
            for (size_t q = 0; q < np; q++)
                if (j->kids[2 * q] == keys[k]) {
                    pairs[2 * k] = j->kids[2 * q];
                    pairs[2 * k + 1] = j->kids[2 * q + 1];
                    break;
                }
        }
        memcpy(j->kids, pairs, np * 2 * sizeof *pairs);
        free(pairs);
        free(keys);
    }
    for (size_t k = 0; k < j->n; k++)
        jsort(j->kids[k]);
}

static void jprint(const jnode *j, buf_t *out, const char *indent, int level)
{
    int pretty = indent != NULL;
    if (j->t == J_OBJ || j->t == J_ARR) {
        int obj = j->t == J_OBJ;
        buf_putc(out, obj ? '{' : '[');
        if (!j->n) {
            buf_putc(out, obj ? '}' : ']');
            return;
        }
        size_t step = obj ? 2 : 1;
        for (size_t k = 0; k < j->n; k += step) {
            if (k)
                buf_putc(out, ',');
            if (pretty) {
                buf_putc(out, '\n');
                for (int l = 0; l <= level; l++)
                    buf_puts(out, indent);
            }
            if (obj) {
                buf_put(out, j->kids[k]->raw, j->kids[k]->rawlen);
                buf_puts(out, pretty ? ": " : ":");
                jprint(j->kids[k + 1], out, indent, level + 1);
            } else {
                jprint(j->kids[k], out, indent, level + 1);
            }
        }
        if (pretty) {
            buf_putc(out, '\n');
            for (int l = 0; l < level; l++)
                buf_puts(out, indent);
        }
        buf_putc(out, obj ? '}' : ']');
        return;
    }
    buf_put(out, j->raw, j->rawlen);
}

static void op_json_beautify(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *ind = arg_str(a, 0, "    ");
    buf_t indent;
    buf_init(&indent);
    if (streq_ci(ind, "tab") || !strcmp(ind, "\\t"))
        buf_putc(&indent, '\t');
    else if (isdigit((unsigned char)ind[0]) && !ind[1])
        for (int k = 0; k < ind[0] - '0'; k++)
            buf_putc(&indent, ' ');
    else
        buf_puts(&indent, ind);
    int sort = arg_bool(a, 1, 0);
    jnode *j = json_parse_buf(in->p, in->n);
    if (sort)
        jsort(j);
    jprint(j, out, buf_cstr(&indent), 0);
    jfree(j);
    buf_free(&indent);
}

static void op_json_minify(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    jnode *j = json_parse_buf(in->p, in->n);
    jprint(j, out, NULL, 0);
    jfree(j);
}

/* JSON string literal -> raw UTF-8 */
static void junescape(const uint8_t *raw, size_t n, buf_t *out)
{
    buf_t tmp;
    buf_init(&tmp);
    if (n >= 2 && raw[0] == '"') {
        raw++;
        n -= 2;
    }
    for (size_t i = 0; i < n; i++) {
        if (raw[i] != '\\' || i + 1 >= n) {
            buf_putc(out, raw[i]);
            continue;
        }
        uint8_t c = raw[++i];
        switch (c) {
        case 'n': buf_putc(out, '\n'); break;
        case 't': buf_putc(out, '\t'); break;
        case 'r': buf_putc(out, '\r'); break;
        case 'b': buf_putc(out, '\b'); break;
        case 'f': buf_putc(out, '\f'); break;
        case 'u':
            if (i + 4 < n) {
                uint32_t cp = 0;
                for (int k = 1; k <= 4; k++)
                    cp = cp * 16 + (uint32_t)(hexval(raw[i + (size_t)k]) & 15);
                i += 4;
                if (cp >= 0xD800 && cp <= 0xDBFF && i + 6 < n && raw[i + 1] == '\\' && raw[i + 2] == 'u') {
                    uint32_t lo = 0;
                    for (int k = 3; k <= 6; k++)
                        lo = lo * 16 + (uint32_t)(hexval(raw[i + (size_t)k]) & 15);
                    if (lo >= 0xDC00 && lo <= 0xDFFF) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                        i += 6;
                    }
                }
                buf_put_utf8(out, cp);
            }
            break;
        default: buf_putc(out, c); break;
        }
    }
    buf_free(&tmp);
}

static void csv_cell(buf_t *out, const uint8_t *s, size_t n, const char *cd)
{
    int quote = 0;
    for (size_t i = 0; i < n; i++)
        if (s[i] == '"' || s[i] == '\n' || s[i] == '\r' || (strlen(cd) && memchr(cd, s[i], strlen(cd))))
            quote = 1;
    if (!quote) {
        buf_put(out, s, n);
        return;
    }
    buf_putc(out, '"');
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '"')
            buf_putc(out, '"');
        buf_putc(out, s[i]);
    }
    buf_putc(out, '"');
}

static void jvalue_text(const jnode *v, buf_t *out)
{
    if (v->t == J_STR)
        junescape(v->raw, v->rawlen, out);
    else if (v->t == J_OBJ || v->t == J_ARR)
        jprint(v, out, NULL, 0);
    else if (v->t != J_NULL)
        buf_put(out, v->raw, v->rawlen);
}

static void op_json_to_csv(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *cd = arg_delim(a, 0, ",");
    const char *rd = arg_str(a, 1, "\\r\\n");
    const char *rdv = !strcmp(rd, "\\r\\n") ? "\r\n" : !strcmp(rd, "\\n") ? "\n" : delim_from_name(rd);
    jnode *j = json_parse_buf(in->p, in->n);
    if (j->t != J_ARR)
        fail("input must be a JSON array (of objects or arrays)");
    /* header: union of keys in first-seen order */
    size_t nk = 0, capk = 16;
    jnode **keys = xmalloc(capk * sizeof *keys);
    int objects = 0;
    for (size_t r = 0; r < j->n; r++) {
        jnode *row = j->kids[r];
        if (row->t != J_OBJ)
            continue;
        objects = 1;
        for (size_t k = 0; k < row->n; k += 2) {
            size_t q;
            for (q = 0; q < nk; q++)
                if (!jkeycmp(&keys[q], &row->kids[k]))
                    break;
            if (q == nk) {
                if (nk == capk) {
                    capk *= 2;
                    keys = xrealloc(keys, capk * sizeof *keys);
                }
                keys[nk++] = row->kids[k];
            }
        }
    }
    buf_t cell;
    buf_init(&cell);
    if (objects) {
        for (size_t q = 0; q < nk; q++) {
            if (q)
                buf_puts(out, cd);
            buf_clear(&cell);
            junescape(keys[q]->raw, keys[q]->rawlen, &cell);
            csv_cell(out, cell.p, cell.n, cd);
        }
        buf_puts(out, rdv);
    }
    for (size_t r = 0; r < j->n; r++) {
        jnode *row = j->kids[r];
        if (objects) {
            for (size_t q = 0; q < nk; q++) {
                if (q)
                    buf_puts(out, cd);
                buf_clear(&cell);
                for (size_t k = 0; row->t == J_OBJ && k < row->n; k += 2)
                    if (!jkeycmp(&keys[q], &row->kids[k])) {
                        jvalue_text(row->kids[k + 1], &cell);
                        break;
                    }
                csv_cell(out, cell.p, cell.n, cd);
            }
        } else {
            for (size_t k = 0; k < (row->t == J_ARR ? row->n : 1); k++) {
                if (k)
                    buf_puts(out, cd);
                buf_clear(&cell);
                jvalue_text(row->t == J_ARR ? row->kids[k] : row, &cell);
                csv_cell(out, cell.p, cell.n, cd);
            }
        }
        buf_puts(out, rdv);
    }
    buf_free(&cell);
    free(keys);
    jfree(j);
}

static void json_str(buf_t *out, const uint8_t *s, size_t n)
{
    buf_putc(out, '"');
    for (size_t i = 0; i < n; i++) {
        uint8_t c = s[i];
        if (c == '"' || c == '\\') {
            buf_putc(out, '\\');
            buf_putc(out, c);
        } else if (c == '\n') {
            buf_puts(out, "\\n");
        } else if (c == '\r') {
            buf_puts(out, "\\r");
        } else if (c == '\t') {
            buf_puts(out, "\\t");
        } else if (c < 0x20) {
            buf_printf(out, "\\u%04x", c);
        } else {
            buf_putc(out, c);
        }
    }
    buf_putc(out, '"');
}

static void op_csv_to_json(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *cd = arg_delim(a, 0, ",");
    static const char *const fmts[] = {"Array of dictionaries", "Array of arrays", NULL};
    int fmt = arg_choice(a, 1, "Array of dictionaries", fmts);
    char cdel = *cd ? *cd : ',';
    /* parse into rows of cells */
    size_t nrows = 0, caprows = 16;
    buf_t **rows = xmalloc(caprows * sizeof *rows);
    size_t *ncells = xmalloc(caprows * sizeof *ncells);
    size_t i = 0;
    while (i < in->n) {
        size_t cap = 8, nc = 0;
        buf_t *cells = xmalloc(cap * sizeof *cells);
        for (;;) {
            if (nc == cap) {
                cap *= 2;
                cells = xrealloc(cells, cap * sizeof *cells);
            }
            buf_init(&cells[nc]);
            if (i < in->n && in->p[i] == '"') {
                i++;
                while (i < in->n) {
                    if (in->p[i] == '"') {
                        if (i + 1 < in->n && in->p[i + 1] == '"') {
                            buf_putc(&cells[nc], '"');
                            i += 2;
                            continue;
                        }
                        i++;
                        break;
                    }
                    buf_putc(&cells[nc], in->p[i++]);
                }
            }
            while (i < in->n && in->p[i] != (uint8_t)cdel && in->p[i] != '\n' && in->p[i] != '\r')
                buf_putc(&cells[nc], in->p[i++]);
            nc++;
            if (i < in->n && in->p[i] == (uint8_t)cdel) {
                i++;
                continue;
            }
            if (i < in->n && in->p[i] == '\r')
                i++;
            if (i < in->n && in->p[i] == '\n')
                i++;
            break;
        }
        if (nrows == caprows) {
            caprows *= 2;
            rows = xrealloc(rows, caprows * sizeof *rows);
            ncells = xrealloc(ncells, caprows * sizeof *ncells);
        }
        rows[nrows] = cells;
        ncells[nrows++] = nc;
    }
    buf_putc(out, '[');
    size_t start = fmt == 0 ? 1 : 0;
    for (size_t r = start; r < nrows; r++) {
        if (r > start)
            buf_putc(out, ',');
        if (fmt == 0) {
            buf_putc(out, '{');
            for (size_t c = 0; c < ncells[r] && c < ncells[0]; c++) {
                if (c)
                    buf_putc(out, ',');
                json_str(out, rows[0][c].p, rows[0][c].n);
                buf_putc(out, ':');
                json_str(out, rows[r][c].p, rows[r][c].n);
            }
            buf_putc(out, '}');
        } else {
            buf_putc(out, '[');
            for (size_t c = 0; c < ncells[r]; c++) {
                if (c)
                    buf_putc(out, ',');
                json_str(out, rows[r][c].p, rows[r][c].n);
            }
            buf_putc(out, ']');
        }
    }
    buf_putc(out, ']');
    for (size_t r = 0; r < nrows; r++) {
        for (size_t c = 0; c < ncells[r]; c++)
            buf_free(&rows[r][c]);
        free(rows[r]);
    }
    free(rows);
    free(ncells);
}

/* ======================= XML ======================= */
static void op_xml_beautify(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *indent = arg_str(a, 0, "\\t");
    if (!strcmp(indent, "\\t"))
        indent = "\t";
    int level = 0;
    size_t i = 0;
    int first = 1;
    while (i < in->n) {
        while (i < in->n && isspace(in->p[i]))
            i++;
        if (i >= in->n)
            break;
        size_t st = i;
        if (in->p[i] == '<') {
            /* find end of tag, honouring quotes, comments and CDATA */
            if (i + 4 <= in->n && !memcmp(in->p + i, "<!--", 4)) {
                const uint8_t *e = memmem(in->p + i, in->n - i, "-->", 3);
                i = e ? (size_t)(e - in->p) + 3 : in->n;
            } else if (i + 9 <= in->n && !memcmp(in->p + i, "<![CDATA[", 9)) {
                const uint8_t *e = memmem(in->p + i, in->n - i, "]]>", 3);
                i = e ? (size_t)(e - in->p) + 3 : in->n;
            } else {
                uint8_t q = 0;
                while (i < in->n) {
                    uint8_t c = in->p[i++];
                    if (q) {
                        if (c == q)
                            q = 0;
                    } else if (c == '"' || c == '\'') {
                        q = c;
                    } else if (c == '>') {
                        break;
                    }
                }
            }
            int closing = in->p[st + 1] == '/';
            int selfclose = in->p[i - 2] == '/' || in->p[st + 1] == '?' || in->p[st + 1] == '!';
            if (closing && level > 0)
                level--;
            if (!first)
                buf_putc(out, '\n');
            first = 0;
            for (int l = 0; l < level; l++)
                buf_puts(out, indent);
            buf_put(out, in->p + st, i - st);
            if (!closing && !selfclose) {
                /* keep short text content on the same line: <a>text</a> */
                size_t j = i;
                while (j < in->n && in->p[j] != '<')
                    j++;
                if (j + 1 < in->n && in->p[j + 1] == '/') {
                    size_t ts = i, te = j;
                    while (ts < te && isspace(in->p[ts]))
                        ts++;
                    while (te > ts && isspace(in->p[te - 1]))
                        te--;
                    if (te > ts || j == i) {
                        buf_put(out, in->p + ts, te - ts);
                        size_t k = j;
                        while (k < in->n && in->p[k] != '>')
                            k++;
                        buf_put(out, in->p + j, k + 1 - j);
                        i = k + 1;
                        continue;
                    }
                }
                level++;
            }
        } else {
            while (i < in->n && in->p[i] != '<')
                i++;
            size_t e = i;
            while (e > st && isspace(in->p[e - 1]))
                e--;
            if (!first)
                buf_putc(out, '\n');
            first = 0;
            for (int l = 0; l < level; l++)
                buf_puts(out, indent);
            buf_put(out, in->p + st, e - st);
        }
    }
}

static void op_xml_minify(const buf_t *in, buf_t *out, const args_t *a)
{
    int keep_comments = !arg_bool(a, 0, 0);
    for (size_t i = 0; i < in->n;) {
        if (!keep_comments && i + 4 <= in->n && !memcmp(in->p + i, "<!--", 4)) {
            const uint8_t *e = memmem(in->p + i, in->n - i, "-->", 3);
            i = e ? (size_t)(e - in->p) + 3 : in->n;
            continue;
        }
        if (in->p[i] == '>') {
            buf_putc(out, '>');
            i++;
            size_t j = i;
            while (j < in->n && isspace(in->p[j]))
                j++;
            if (j < in->n && in->p[j] == '<')
                i = j;
            continue;
        }
        buf_putc(out, in->p[i++]);
    }
    /* strip leading whitespace */
    size_t k = 0;
    while (k < out->n && isspace(out->p[k]))
        k++;
    if (k) {
        memmove(out->p, out->p + k, out->n - k);
        out->n -= k;
    }
}

/* ======================= JWT decode ======================= */
static void op_jwt_decode(const buf_t *in, buf_t *out, const args_t *a)
{
    int with_header = arg_bool(a, 0, 0);
    size_t n = in->n;
    while (n && isspace(in->p[n - 1]))
        n--;
    size_t st = 0;
    while (st < n && isspace(in->p[st]))
        st++;
    const uint8_t *d1 = memchr(in->p + st, '.', n - st);
    if (!d1)
        fail("input is not a JWT (expected header.payload.signature)");
    const uint8_t *d2 = memchr(d1 + 1, '.', n - (size_t)(d1 + 1 - in->p));
    size_t plen = d2 ? (size_t)(d2 - d1 - 1) : n - (size_t)(d1 + 1 - in->p);
    buf_t h, p;
    buf_init(&h);
    buf_init(&p);
    b64_decode(in->p + st, (size_t)(d1 - in->p) - st, &h, NULL, 0);
    b64_decode(d1 + 1, plen, &p, NULL, 0);
    args_t pretty = {0, NULL};
    if (with_header) {
        buf_puts(out, "Header:\n");
        op_json_beautify(&h, out, &pretty);
        buf_puts(out, "\n\nPayload:\n");
    }
    op_json_beautify(&p, out, &pretty);
    buf_free(&h);
    buf_free(&p);
}

/* ======================= URL / IP ======================= */
static void url_decode_into(const uint8_t *s, size_t n, buf_t *out)
{
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '%' && i + 2 < n + 0 && hexval(s[i + 1]) >= 0 && hexval(s[i + 2]) >= 0) {
            buf_putc(out, hexval(s[i + 1]) * 16 + hexval(s[i + 2]));
            i += 2;
        } else {
            buf_putc(out, s[i] == '+' ? ' ' : s[i]);
        }
    }
}

static void op_parse_uri(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    buf_t s;
    buf_init(&s);
    size_t st = 0, en = in->n;
    while (st < en && isspace(in->p[st]))
        st++;
    while (en > st && isspace(in->p[en - 1]))
        en--;
    buf_put(&s, in->p + st, en - st);
    char *u = buf_cstr(&s);
    char *rest = u;
    char *scheme = NULL;
    char *colon = strstr(u, "://");
    if (colon) {
        *colon = 0;
        scheme = u;
        rest = colon + 3;
    }
    char *frag = strchr(rest, '#');
    if (frag)
        *frag++ = 0;
    char *query = strchr(rest, '?');
    if (query)
        *query++ = 0;
    char *path = strchr(rest, '/');
    char *authority = rest;
    if (path) {
        size_t al = (size_t)(path - rest);
        authority = strndup(rest, al);
    } else {
        authority = xstrdup(rest);
        path = "";
    }
    char *userinfo = NULL, *host = authority, *port = NULL;
    char *at = strrchr(authority, '@');
    if (at) {
        *at = 0;
        userinfo = authority;
        host = at + 1;
    }
    if (host[0] == '[') {
        char *e = strchr(host, ']');
        if (e && e[1] == ':') {
            e[1] = 0;
            port = e + 2;
        }
    } else {
        char *pc = strrchr(host, ':');
        if (pc) {
            *pc = 0;
            port = pc + 1;
        }
    }
    if (scheme)
        buf_printf(out, "Protocol:\t%s\n", scheme);
    if (userinfo)
        buf_printf(out, "Auth:\t\t%s\n", userinfo);
    buf_printf(out, "Hostname:\t%s\n", host);
    if (port)
        buf_printf(out, "Port:\t\t%s\n", port);
    buf_printf(out, "Path name:\t%s\n", *path ? path : "/");
    if (query && *query) {
        buf_puts(out, "Arguments:\n");
        char *save = NULL;
        for (char *kv = strtok_r(query, "&;", &save); kv; kv = strtok_r(NULL, "&;", &save)) {
            char *eq = strchr(kv, '=');
            buf_puts(out, "\t");
            url_decode_into((uint8_t *)kv, eq ? (size_t)(eq - kv) : strlen(kv), out);
            buf_puts(out, " = ");
            if (eq)
                url_decode_into((uint8_t *)eq + 1, strlen(eq + 1), out);
            buf_putc(out, '\n');
        }
    }
    if (frag)
        buf_printf(out, "Fragment:\t%s\n", frag);
    if (out->n && out->p[out->n - 1] == '\n')
        out->n--;
    free(authority);
    buf_free(&s);
}

static int parse_ipv4(const char *s, uint32_t *ip, const char **end)
{
    uint32_t v = 0;
    for (int k = 0; k < 4; k++) {
        if (!isdigit((unsigned char)*s))
            return 0;
        unsigned o = 0;
        int d = 0;
        while (isdigit((unsigned char)*s) && d < 4) {
            o = o * 10 + (unsigned)(*s++ - '0');
            d++;
        }
        if (o > 255)
            return 0;
        v = v << 8 | o;
        if (k < 3) {
            if (*s != '.')
                return 0;
            s++;
        }
    }
    *ip = v;
    if (end)
        *end = s;
    return 1;
}

static void put_ip(buf_t *out, uint32_t ip)
{
    buf_printf(out, "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
}

static void op_parse_ip_range(const buf_t *in, buf_t *out, const args_t *a)
{
    int info = arg_bool(a, 0, 1);
    int enumerate = arg_bool(a, 1, 0);
    int large = arg_bool(a, 2, 0);
    char **lines;
    size_t *lens, cnt;
    split_lines(in, "\n", &lines, &lens, &cnt);
    for (size_t li = 0; li < cnt; li++) {
        char *s = lines[li];
        while (*s == ' ')
            s++;
        if (!*s)
            continue;
        uint32_t lo, hi, ip;
        const char *e;
        if (!parse_ipv4(s, &ip, &e))
            fail("could not parse '%s' (expected a.b.c.d/nn or a.b.c.d - e.f.g.h)", s);
        while (*e == ' ')
            e++;
        int cidr = -1;
        if (*e == '/') {
            cidr = atoi(e + 1);
            if (cidr < 0 || cidr > 32)
                fail("invalid CIDR prefix");
            uint32_t mask = cidr ? 0xFFFFFFFFu << (32 - cidr) : 0;
            lo = ip & mask;
            hi = lo | ~mask;
            if (info) {
                buf_puts(out, "Network: ");
                put_ip(out, lo);
                buf_printf(out, "\nCIDR: %d\nMask: ", cidr);
                put_ip(out, mask);
                buf_puts(out, "\nRange: ");
                put_ip(out, lo);
                buf_puts(out, " - ");
                put_ip(out, hi);
                buf_printf(out, "\nTotal addresses in range: %llu\n", (unsigned long long)hi - lo + 1);
            }
        } else if (*e == '-') {
            e++;
            while (*e == ' ')
                e++;
            lo = ip;
            if (!parse_ipv4(e, &hi, NULL))
                fail("could not parse the end of the range");
            if (hi < lo)
                fail("range end is before its start");
            if (info) {
                buf_puts(out, "Range: ");
                put_ip(out, lo);
                buf_puts(out, " - ");
                put_ip(out, hi);
                buf_printf(out, "\nTotal addresses in range: %llu\n", (unsigned long long)hi - lo + 1);
                /* smallest covering CIDR */
                int pre = 32;
                while (pre > 0 && ((lo >> (32 - pre)) != (hi >> (32 - pre))))
                    pre--;
                buf_printf(out, "Smallest covering network: ");
                put_ip(out, pre ? lo & (0xFFFFFFFFu << (32 - pre)) : 0);
                buf_printf(out, "/%d\n", pre);
            }
        } else {
            lo = hi = ip;
            if (info) {
                put_ip(out, ip);
                buf_printf(out, " = %u (decimal), 0x%08x (hex)\n", ip, ip);
            }
        }
        if (enumerate) {
            if ((uint64_t)hi - lo + 1 > 65536 && !large)
                fail("range has %llu addresses; pass allow_large_ranges=true to list them",
                     (unsigned long long)hi - lo + 1);
            if (info)
                buf_putc(out, '\n');
            for (uint64_t x = lo; x <= hi; x++) {
                put_ip(out, (uint32_t)x);
                buf_putc(out, '\n');
            }
        }
        if (li + 1 < cnt)
            buf_putc(out, '\n');
    }
    while (out->n && out->p[out->n - 1] == '\n')
        out->n--;
    if (cnt)
        free(lines[0]);
    free(lines);
    free(lens);
}

static void op_change_ip_format(const buf_t *in, buf_t *out, const args_t *a)
{
    static const char *const fmts[] = {"Dotted Decimal", "Decimal", "Octal", "Hex", NULL};
    int fi = arg_choice(a, 0, "Dotted Decimal", fmts);
    int fo = arg_choice(a, 1, "Decimal", fmts);
    char **lines;
    size_t *lens, cnt;
    split_lines(in, "\n", &lines, &lens, &cnt);
    for (size_t li = 0; li < cnt; li++) {
        char *s = lines[li];
        while (isspace((unsigned char)*s))
            s++;
        size_t l = strlen(s);
        while (l && isspace((unsigned char)s[l - 1]))
            s[--l] = 0;
        if (!*s)
            continue;
        uint32_t ip = 0;
        if (fi == 0) {
            if (!parse_ipv4(s, &ip, NULL))
                fail("invalid dotted decimal address '%s'", s);
        } else {
            char *e;
            unsigned long long v = strtoull(s, &e, fi == 1 ? 10 : fi == 2 ? 8 : 16);
            if (*e || v > 0xFFFFFFFFULL)
                fail("invalid address '%s'", s);
            ip = (uint32_t)v;
        }
        if (li)
            buf_putc(out, '\n');
        switch (fo) {
        case 0: put_ip(out, ip); break;
        case 1: buf_printf(out, "%u", ip); break;
        case 2: buf_printf(out, "0%o", ip); break;
        default: buf_printf(out, "%x", ip); break;
        }
    }
    if (cnt)
        free(lines[0]);
    free(lines);
    free(lens);
}

/* ======================= OTP ======================= */
static uint32_t hotp(const uint8_t *key, size_t klen, uint64_t counter, int digits, const char *alg)
{
    const hash_alg *h = hash_find(alg);
    if (!h)
        fail("unknown hash '%s'", alg);
    uint8_t msg[8], mac[64];
    for (int i = 7; i >= 0; i--) {
        msg[i] = (uint8_t)counter;
        counter >>= 8;
    }
    hmac_compute(h, key, klen, msg, 8, mac);
    int off = mac[h->digest_len - 1] & 15;
    uint32_t bin = (uint32_t)(mac[off] & 0x7F) << 24 | (uint32_t)mac[off + 1] << 16 | (uint32_t)mac[off + 2] << 8 | mac[off + 3];
    uint32_t mod = 1;
    for (int i = 0; i < digits; i++)
        mod *= 10;
    return bin % mod;
}

static void otp_secret(const buf_t *in, const args_t *a, int i, buf_t *key)
{
    const char *s = arg_str(a, i, "");
    const uint8_t *src = *s ? (const uint8_t *)s : in->p;
    size_t n = *s ? strlen(s) : in->n;
    uint64_t acc = 0;
    int bits = 0;
    for (size_t k = 0; k < n; k++) {
        int c = toupper(src[k]), v;
        if (c >= 'A' && c <= 'Z')
            v = c - 'A';
        else if (c >= '2' && c <= '7')
            v = c - '2' + 26;
        else
            continue;
        acc = acc << 5 | (uint64_t)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            buf_putc(key, (int)((acc >> bits) & 0xFF));
        }
    }
    if (!key->n)
        fail("a base32 secret is required (argument or input)");
}

static void op_totp(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t key;
    buf_init(&key);
    otp_secret(in, a, 0, &key);
    long long digits = arg_int(a, 1, 6), period = arg_int(a, 2, 30);
    const char *alg = arg_str(a, 3, "SHA1");
    long long at = arg_int(a, 4, -1);
    if (digits < 1 || digits > 9 || period < 1)
        fail("invalid digits or period");
    uint64_t t = at >= 0 ? (uint64_t)at : (uint64_t)time(NULL);
    buf_printf(out, "%0*u", (int)digits, hotp(key.p, key.n, t / (uint64_t)period, (int)digits, alg));
    buf_free(&key);
}

static void op_hotp(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t key;
    buf_init(&key);
    otp_secret(in, a, 0, &key);
    long long digits = arg_int(a, 1, 6), counter = arg_int(a, 2, 0);
    const char *alg = arg_str(a, 3, "SHA1");
    if (digits < 1 || digits > 9 || counter < 0)
        fail("invalid digits or counter");
    buf_printf(out, "%0*u", (int)digits, hotp(key.p, key.n, (uint64_t)counter, (int)digits, alg));
    buf_free(&key);
}

/* ======================= arithmetic ======================= */
static int cmp_double(const void *x, const void *y)
{
    double a = *(const double *)x, b = *(const double *)y;
    return (a > b) - (a < b);
}

static void op_arith(const buf_t *in, buf_t *out, const args_t *a, int op)
{
    (void)a;
    size_t cap = 64, n = 0;
    double *v = xmalloc(cap * sizeof *v);
    buf_t s;
    buf_init(&s);
    buf_put(&s, in->p, in->n);
    char *p = buf_cstr(&s);
    while (*p) {
        if (isdigit((unsigned char)*p) || ((*p == '-' || *p == '+' || *p == '.') && (isdigit((unsigned char)p[1]) || p[1] == '.'))) {
            char *e;
            double d = strtod(p, &e);
            if (e == p) {
                p++;
                continue;
            }
            if (n == cap) {
                cap *= 2;
                v = xrealloc(v, cap * sizeof *v);
            }
            v[n++] = d;
            p = e;
        } else {
            p++;
        }
    }
    if (!n)
        fail("no numbers found in the input");
    double r = v[0];
    switch (op) {
    case 0: for (size_t i = 1; i < n; i++) r += v[i]; break;
    case 1: for (size_t i = 1; i < n; i++) r -= v[i]; break;
    case 2: for (size_t i = 1; i < n; i++) r *= v[i]; break;
    case 3: for (size_t i = 1; i < n; i++) r /= v[i]; break;
    case 4: r = 0; for (size_t i = 0; i < n; i++) r += v[i]; r /= (double)n; break;
    case 5:
        qsort(v, n, sizeof *v, cmp_double);
        r = n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;
        break;
    default: {
        double m = 0;
        for (size_t i = 0; i < n; i++)
            m += v[i];
        m /= (double)n;
        double var = 0;
        for (size_t i = 0; i < n; i++)
            var += (v[i] - m) * (v[i] - m);
        r = sqrt(var / (double)n);
    }
    }
    buf_printf(out, "%.15g", r);
    free(v);
    buf_free(&s);
}

static void op_sum(const buf_t *in, buf_t *out, const args_t *a) { op_arith(in, out, a, 0); }
static void op_subtract(const buf_t *in, buf_t *out, const args_t *a) { op_arith(in, out, a, 1); }
static void op_multiply(const buf_t *in, buf_t *out, const args_t *a) { op_arith(in, out, a, 2); }
static void op_divide(const buf_t *in, buf_t *out, const args_t *a) { op_arith(in, out, a, 3); }
static void op_mean(const buf_t *in, buf_t *out, const args_t *a) { op_arith(in, out, a, 4); }
static void op_median(const buf_t *in, buf_t *out, const args_t *a) { op_arith(in, out, a, 5); }
static void op_stddev(const buf_t *in, buf_t *out, const args_t *a) { op_arith(in, out, a, 6); }

/* ======================= ASN.1 / DER ======================= */
static const struct {
    const char *oid, *name;
} OIDS[] = {
    {"1.2.840.113549.1.1.1", "rsaEncryption"},
    {"1.2.840.113549.1.1.5", "sha1WithRSAEncryption"},
    {"1.2.840.113549.1.1.11", "sha256WithRSAEncryption"},
    {"1.2.840.113549.1.1.12", "sha384WithRSAEncryption"},
    {"1.2.840.113549.1.1.13", "sha512WithRSAEncryption"},
    {"1.2.840.113549.1.1.10", "rsassaPss"},
    {"1.2.840.10045.2.1", "ecPublicKey"},
    {"1.2.840.10045.3.1.7", "prime256v1"},
    {"1.3.132.0.34", "secp384r1"},
    {"1.3.132.0.35", "secp521r1"},
    {"1.2.840.10045.4.3.2", "ecdsa-with-SHA256"},
    {"1.2.840.10045.4.3.3", "ecdsa-with-SHA384"},
    {"1.3.101.112", "Ed25519"},
    {"1.3.101.110", "X25519"},
    {"2.5.4.3", "commonName"},
    {"2.5.4.6", "countryName"},
    {"2.5.4.7", "localityName"},
    {"2.5.4.8", "stateOrProvinceName"},
    {"2.5.4.10", "organizationName"},
    {"2.5.4.11", "organizationalUnitName"},
    {"2.5.4.5", "serialNumber"},
    {"1.2.840.113549.1.9.1", "emailAddress"},
    {"2.5.29.14", "subjectKeyIdentifier"},
    {"2.5.29.15", "keyUsage"},
    {"2.5.29.17", "subjectAltName"},
    {"2.5.29.19", "basicConstraints"},
    {"2.5.29.31", "cRLDistributionPoints"},
    {"2.5.29.32", "certificatePolicies"},
    {"2.5.29.35", "authorityKeyIdentifier"},
    {"2.5.29.37", "extKeyUsage"},
    {"1.3.6.1.5.5.7.1.1", "authorityInfoAccess"},
    {"1.3.6.1.5.5.7.3.1", "serverAuth"},
    {"1.3.6.1.5.5.7.3.2", "clientAuth"},
    {"1.3.6.1.5.5.7.48.1", "OCSP"},
    {"1.3.6.1.5.5.7.48.2", "caIssuers"},
    {"1.3.6.1.4.1.11129.2.4.2", "CT Precertificate SCTs"},
    {"2.16.840.1.101.3.4.2.1", "sha256"},
    {"2.16.840.1.101.3.4.2.2", "sha384"},
    {"2.16.840.1.101.3.4.2.3", "sha512"},
    {"1.3.14.3.2.26", "sha1"},
    {"1.2.840.113549.1.7.1", "pkcs7-data"},
    {"1.2.840.113549.1.7.2", "pkcs7-signedData"},
    {"1.2.840.113549.1.5.13", "PBES2"},
    {"1.2.840.113549.1.5.12", "PBKDF2"},
    {"2.16.840.1.101.3.4.1.42", "aes256-CBC"},
    {NULL, NULL},
};

static const char *asn1_tag_name(int tag)
{
    static const char *const names[] = {"EOC", "BOOLEAN", "INTEGER", "BIT STRING", "OCTET STRING", "NULL", "OBJECT",
                                        "OBJECT DESCRIPTOR", "EXTERNAL", "REAL", "ENUMERATED", "EMBEDDED PDV",
                                        "UTF8STRING", "RELATIVE-OID", "TIME", "RESERVED", "SEQUENCE", "SET",
                                        "NUMERICSTRING", "PRINTABLESTRING", "T61STRING", "VIDEOTEXSTRING", "IA5STRING",
                                        "UTCTIME", "GENERALIZEDTIME", "GRAPHICSTRING", "VISIBLESTRING", "GENERALSTRING",
                                        "UNIVERSALSTRING", "CHARACTER STRING", "BMPSTRING"};
    return tag >= 0 && tag < 31 ? names[tag] : "UNKNOWN";
}

static void asn1_dump(const uint8_t *p, size_t n, size_t base, int depth, buf_t *out)
{
    size_t i = 0;
    while (i < n) {
        size_t off = i;
        if (i + 2 > n) {
            buf_printf(out, "%5zu: error: truncated header\n", base + off);
            return;
        }
        uint8_t id = p[i++];
        int cls = id >> 6, cons = (id >> 5) & 1;
        unsigned tag = id & 31;
        if (tag == 31) {
            tag = 0;
            while (i < n && (p[i] & 0x80))
                tag = (tag << 7) | (p[i++] & 0x7F);
            if (i < n)
                tag = (tag << 7) | p[i++];
        }
        if (i >= n) {
            buf_printf(out, "%5zu: error: truncated length\n", base + off);
            return;
        }
        size_t len = p[i++];
        int indefinite = 0;
        if (len & 0x80) {
            int k = (int)(len & 0x7F);
            if (k == 0) {
                indefinite = 1;
                len = n - i;
            } else {
                if (k > 8 || i + (size_t)k > n) {
                    buf_printf(out, "%5zu: error: bad length\n", base + off);
                    return;
                }
                len = 0;
                while (k--)
                    len = (len << 8) | p[i++];
            }
        }
        size_t hl = i - off;
        if (len > n - i) {
            buf_printf(out, "%5zu: error: length %zu exceeds the data\n", base + off, len);
            return;
        }
        buf_printf(out, "%5zu:d=%-2d hl=%zu l=%5zu %s: ", base + off, depth, hl, len, cons ? "cons" : "prim");
        if (cls == 0) {
            buf_puts(out, asn1_tag_name((int)tag));
        } else {
            static const char *const cn[] = {"univ", "appl", "cont", "priv"};
            buf_printf(out, "[%s %u]", cn[cls], tag);
        }
        const uint8_t *v = p + i;
        if (!cons && cls == 0) {
            buf_puts(out, "  ");
            switch (tag) {
            case 1: buf_puts(out, len && v[0] ? "TRUE" : "FALSE"); break;
            case 2:
            case 10:
                if (len <= 8) {
                    long long x = len && (v[0] & 0x80) ? -1 : 0;
                    for (size_t k = 0; k < len; k++)
                        x = (long long)((unsigned long long)x << 8) | v[k];
                    buf_printf(out, "%lld", x);
                } else {
                    hex_encode(v, len, out, "", 1);
                }
                break;
            case 6: {
                buf_t oid;
                buf_init(&oid);
                uint64_t val = 0;
                int first = 1;
                for (size_t k = 0; k < len; k++) {
                    val = (val << 7) | (v[k] & 0x7F);
                    if (!(v[k] & 0x80)) {
                        if (first) {
                            unsigned x = val < 80 ? (unsigned)(val / 40) : 2;
                            buf_printf(&oid, "%u.%llu", x, (unsigned long long)(val - x * 40));
                            first = 0;
                        } else {
                            buf_printf(&oid, ".%llu", (unsigned long long)val);
                        }
                        val = 0;
                    }
                }
                buf_cstr(&oid);
                const char *nm = NULL;
                for (int k = 0; OIDS[k].oid; k++)
                    if (!strcmp(OIDS[k].oid, (char *)oid.p))
                        nm = OIDS[k].name;
                buf_printf(out, "%s%s%s%s", (char *)oid.p, nm ? " (" : "", nm ? nm : "", nm ? ")" : "");
                buf_free(&oid);
                break;
            }
            case 12: case 18: case 19: case 20: case 22: case 23: case 24: case 26: case 27:
                buf_put(out, v, len);
                break;
            case 3:
                if (len)
                    buf_printf(out, "(%u unused bits) ", v[0]);
                hex_encode(v + (len ? 1 : 0), len > 33 ? 32 : (len ? len - 1 : 0), out, "", 1);
                if (len > 33)
                    buf_puts(out, "...");
                break;
            case 5: break;
            default:
                hex_encode(v, len > 32 ? 32 : len, out, "", 1);
                if (len > 32)
                    buf_puts(out, "...");
            }
        }
        buf_putc(out, '\n');
        if (cons)
            asn1_dump(v, len, base + i, depth + 1, out);
        else if (cls == 0 && tag == 4 && len >= 2 && (v[0] == 0x30 || v[0] == 0x31)) {
            /* OCTET STRING that encapsulates DER (common in certificate extensions) */
            size_t l2 = v[1] & 0x80 ? 0 : v[1];
            if (l2 + 2 == len)
                asn1_dump(v, len, base + i, depth + 1, out);
        }
        i += len;
        if (indefinite)
            break;
    }
}

static void op_parse_asn1(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    buf_t der;
    buf_init(&der);
    const uint8_t *b = memmem(in->p, in->n, "-----BEGIN", 10);
    if (b) {
        const uint8_t *s = memchr(b, '\n', in->n - (size_t)(b - in->p));
        const uint8_t *e = s ? memmem(s, in->n - (size_t)(s - in->p), "-----END", 8) : NULL;
        if (!s || !e)
            fail("malformed PEM block");
        b64_decode(s, (size_t)(e - s), &der, NULL, 0);
    } else {
        int hex = 1;
        for (size_t i = 0; i < in->n && hex; i++)
            if (!isxdigit(in->p[i]) && !isspace(in->p[i]) && in->p[i] != ':')
                hex = 0;
        if (hex && in->n)
            hex_decode_lenient(in->p, in->n, &der);
        else
            buf_put(&der, in->p, in->n);
    }
    asn1_dump(der.p, der.n, 0, 0, out);
    if (out->n && out->p[out->n - 1] == '\n')
        out->n--;
    buf_free(&der);
}

/* ======================= magic (automatic decoding) ======================= */
typedef struct {
    const char *name;
    int (*applies)(const buf_t *);
} magic_cand;

static int all_in(const buf_t *b, const char *set, size_t minlen)
{
    size_t k = 0;
    for (size_t i = 0; i < b->n; i++) {
        if (isspace(b->p[i]))
            continue;
        if (!b->p[i] || !strchr(set, b->p[i]))
            return 0;
        k++;
    }
    return k >= minlen;
}

static int m_b64(const buf_t *b) { return all_in(b, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_", 8); }
static int m_hex(const buf_t *b)
{
    size_t d = 0;
    for (size_t i = 0; i < b->n; i++) {
        if (isxdigit(b->p[i]))
            d++;
        else if (!isspace(b->p[i]) && !strchr(":,-x\\", b->p[i]))
            return 0;
    }
    return d >= 4;
}
static int m_b32(const buf_t *b) { return all_in(b, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=", 8); }
static int m_bin(const buf_t *b) { return all_in(b, "01", 8); }
static int m_dec(const buf_t *b) { return all_in(b, "0123456789 ,", 4) && memchr(b->p, ' ', b->n); }
static int m_url(const buf_t *b)
{
    for (size_t i = 0; i + 2 < b->n; i++)
        if (b->p[i] == '%' && isxdigit(b->p[i + 1]) && isxdigit(b->p[i + 2]))
            return 1;
    return 0;
}
static int m_comp(const buf_t *b)
{
    const uint8_t *p = b->p;
    size_t n = b->n;
    return (n >= 2 && p[0] == 0x1f && p[1] == 0x8b) || (n >= 3 && !memcmp(p, "BZh", 3)) ||
           (n >= 6 && !memcmp(p, "\xfd" "7zXZ", 5)) || (n >= 4 && !memcmp(p, "\x04\x22\x4d\x18", 4)) ||
           (n >= 2 && (p[0] & 0x0F) == 8 && ((p[0] << 8) | p[1]) % 31 == 0);
}
static int m_b85(const buf_t *b) { return b->n >= 4 && b->p[0] == '<' && b->p[1] == '~'; }
static int m_charcode(const buf_t *b) { (void)b; return 0; }
static int m_html(const buf_t *b) { return memmem(b->p, b->n, "&#", 2) || memmem(b->p, b->n, "&amp;", 5) || memmem(b->p, b->n, "&lt;", 4); }
static int m_uesc(const buf_t *b) { return memmem(b->p, b->n, "\\u", 2) || memmem(b->p, b->n, "\\x", 2); }
static int m_b58(const buf_t *b) { return all_in(b, "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", 12) && !m_hex(b) && !m_b32(b); }
static int m_morse(const buf_t *b) { return all_in(b, ".-/ _", 4); }
static int m_qp(const buf_t *b)
{
    int k = 0;
    for (size_t i = 0; i + 2 < b->n; i++)
        if (b->p[i] == '=' && isxdigit(b->p[i + 1]) && isxdigit(b->p[i + 2]) && isupper(b->p[i + 1]) | isdigit(b->p[i + 1]))
            k++;
    return k >= 2;
}

static const magic_cand CANDS[] = {
    {"from_base64", m_b64}, {"from_hex", m_hex}, {"from_base32", m_b32}, {"from_binary", m_bin},
    {"from_decimal", m_dec}, {"url_decode", m_url}, {"decompress", m_comp}, {"from_base85", m_b85},
    {"from_base58", m_b58}, {"from_html_entity", m_html}, {"unescape_string", m_uesc},
    {"from_morse_code", m_morse}, {"from_quoted_printable", m_qp}, {"from_charcode", m_charcode}, {NULL, NULL},
};

static double text_score(const buf_t *b)
{
    if (!b->n)
        return 0;
    size_t good = 0;
    for (size_t i = 0; i < b->n; i++) {
        uint8_t c = b->p[i];
        if ((c >= 0x20 && c < 0x7F) || c == '\n' || c == '\r' || c == '\t')
            good++;
    }
    return (double)good / (double)b->n;
}

typedef struct {
    char recipe[256];
    buf_t data;
    double score;
    int depth;
} magic_res;

static int magic_try(const char *opname, const buf_t *in, buf_t *out);

static void magic_search(const buf_t *in, const char *recipe, int depth, int maxdepth, magic_res **res, size_t *nres,
                         size_t *cap)
{
    if (depth >= maxdepth)
        return;
    for (int k = 0; CANDS[k].name; k++) {
        if (!CANDS[k].applies(in))
            continue;
        buf_t out;
        buf_init(&out);
        if (!magic_try(CANDS[k].name, in, &out) || !out.n || (out.n == in->n && !memcmp(out.p, in->p, in->n))) {
            buf_free(&out);
            continue;
        }
        char rec[256];
        snprintf(rec, sizeof rec, "%s%s%s", recipe, *recipe ? " | " : "", CANDS[k].name);
        double sc = text_score(&out);
        /* decoded output should be at least somewhat plausible */
        if (sc > 0.6 || m_comp(&out) || depth + 1 < maxdepth) {
            if (*nres == *cap) {
                *cap = *cap ? *cap * 2 : 16;
                *res = xrealloc(*res, *cap * sizeof **res);
            }
            magic_res *r = &(*res)[(*nres)++];
            snprintf(r->recipe, sizeof r->recipe, "%s", rec);
            buf_init(&r->data);
            buf_put(&r->data, out.p, out.n);
            r->score = sc;
            r->depth = depth + 1;
            if (*nres < 400)
                magic_search(&out, rec, depth + 1, maxdepth, res, nres, cap);
        }
        buf_free(&out);
    }
}

#ifdef _WIN32
/* no fork() on Windows: die()/fail() longjmp back here while g_die_jmp is set (memory an aborted
 * operation allocated is leaked, which is bounded by the magic search) */
static int magic_try(const char *opname, const buf_t *in, buf_t *out)
{
    const op_def *op = op_find(opname);
    if (!op)
        return 0;
    jmp_buf jb;
    buf_t o;
    buf_init(&o);
    const char *volatile saved_op = g_current_op;
    if (setjmp(jb)) {
        g_die_jmp = NULL;
        g_current_op = saved_op;
        return 0;
    }
    g_die_jmp = &jb;
    args_t none = {0, NULL};
    g_current_op = op->name;
    op->fn(in, &o, &none);
    g_die_jmp = NULL;
    g_current_op = saved_op;
    buf_put(out, o.p, o.n);
    buf_free(&o);
    return 1;
}
#else
/* run an operation in a child process so that a failure (exit) does not abort the search */
#include <sys/wait.h>
#include <unistd.h>
static int magic_try(const char *opname, const buf_t *in, buf_t *out)
{
    const op_def *op = op_find(opname);
    if (!op)
        return 0;
    int pfd[2];
    if (pipe(pfd))
        return 0;
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return 0;
    }
    if (pid == 0) {
        close(pfd[0]);
        if (!freopen("/dev/null", "w", stderr)) { /* silence errors from failed attempts */
        }
        buf_t o;
        buf_init(&o);
        args_t none = {0, NULL};
        g_current_op = op->name;
        op->fn(in, &o, &none);
        size_t off = 0;
        while (off < o.n) {
            ssize_t w = write(pfd[1], o.p + off, o.n - off);
            if (w <= 0)
                _exit(1);
            off += (size_t)w;
        }
        _exit(0);
    }
    close(pfd[1]);
    uint8_t tmp[65536];
    for (;;) {
        ssize_t r = read(pfd[0], tmp, sizeof tmp);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        buf_put(out, tmp, (size_t)r);
    }
    close(pfd[0]);
    int st;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
    }
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}
#endif

static int cmp_magic(const void *x, const void *y)
{
    const magic_res *a = x, *b = y;
    /* prefer plausible text, then deeper (more fully decoded), then shorter recipes */
    int ta = a->score > 0.9, tb = b->score > 0.9;
    if (ta != tb)
        return tb - ta;
    if (a->depth != b->depth)
        return b->depth - a->depth;
    return (a->score < b->score) - (a->score > b->score);
}

static void op_magic(const buf_t *in, buf_t *out, const args_t *a)
{
    long long depth = arg_int(a, 0, 3);
    int apply = arg_bool(a, 1, 0);
    if (depth < 1 || depth > 6)
        fail("depth must be 1..6");
    magic_res *res = NULL;
    size_t nres = 0, cap = 0;
    magic_search(in, "", 0, (int)depth, &res, &nres, &cap);
    const char *ext;
    const char *ft = detect_file_type(in->p, in->n, &ext);
    if (!nres) {
        if (apply) {
            buf_put(out, in->p, in->n);
            return;
        }
        buf_printf(out, "No decoding found. Input looks like: %s (entropy %.3f)", ft, shannon_entropy(in->p, in->n));
        return;
    }
    qsort(res, nres, sizeof *res, cmp_magic);
    if (apply) {
        buf_put(out, res[0].data.p, res[0].data.n);
    } else {
        buf_printf(out, "Input: %s, %zu bytes, entropy %.3f\n\n", ft, in->n, shannon_entropy(in->p, in->n));
        size_t shown = 0;
        for (size_t k = 0; k < nres && shown < 10; k++) {
            if (res[k].score < 0.6 && !m_comp(&res[k].data))
                continue;
            const char *e2;
            const char *t2 = detect_file_type(res[k].data.p, res[k].data.n, &e2);
            buf_printf(out, "Recipe: %s\n  Result (%s, %zu bytes): ", res[k].recipe, t2, res[k].data.n);
            size_t show = res[k].data.n > 70 ? 70 : res[k].data.n;
            for (size_t i = 0; i < show; i++) {
                uint8_t c = res[k].data.p[i];
                buf_putc(out, c >= 0x20 && c < 0x7F ? c : '.');
            }
            if (res[k].data.n > 70)
                buf_puts(out, "...");
            buf_puts(out, "\n\n");
            shown++;
        }
        if (!shown)
            buf_printf(out, "No plausible decoding found.");
        while (out->n && out->p[out->n - 1] == '\n')
            out->n--;
    }
    for (size_t k = 0; k < nres; k++)
        buf_free(&res[k].data);
    free(res);
}

const op_def ops_misc[] = {
    {"fork", NULL, "Flow control", "[split_delimiter=\\n] [merge_delimiter=\\n]",
     "Run the following operations on each piece of the input separately (until 'merge')", op_noop},
    {"merge", NULL, "Flow control", "", "End a fork section and join the pieces", op_noop},
    {"comment", "nop identity", "Flow control", "[text]", "Does nothing (use for notes in recipe files)", op_noop},
    {"magic", "auto", "Flow control", "[depth=3] [apply_best=false]",
     "Try decoders recursively and list recipes that produce readable output", op_magic},
    {"from_unix_timestamp", "from_epoch", "Date / Time", "[units=Seconds (s)|Milliseconds (ms)|Microseconds|Nanoseconds]",
     "Unix timestamp to a UTC date", op_from_unix_timestamp},
    {"to_unix_timestamp", "to_epoch", "Date / Time", "[units=Seconds (s)] [treat_as_utc=true] [show_datetime=false]",
     "Parse a date (ISO 8601, RFC 2822, ctime, ...) to a Unix timestamp", op_to_unix_timestamp},
    {"get_time", "now", "Date / Time", "[units=Seconds (s)]", "Current Unix time", op_get_time},
    {"translate_datetime_format", "strftime", "Date / Time", "[input_format(strptime)=auto] [output_format=%Y-%m-%dT%H:%M:%SZ]",
     "Re-format a date/time (UTC)", op_translate_datetime},
    {"generate_uuid", "uuid", "Other", "[version=v4|v7|v1|nil] [count=1]", "Generate UUIDs", op_uuid},
    {"pseudo_random_number_generator", "prng random_bytes", "Other", "[bytes=32] [output=Hex|Raw|Base64|Integer|Byte array|Binary]",
     "Cryptographically secure random bytes (getrandom)", op_prng},
    {"generate_password", "password", "Other", "[length=20] [alphabet=A-Za-z0-9!#$%&*+\\-=?@^_]", "Random password", op_random_password},
    {"entropy", NULL, "Analysis", "", "Shannon entropy of the data", op_entropy},
    {"frequency_distribution", "freq", "Analysis", "[show_zeros=false]", "Byte frequency table", op_freq},
    {"index_of_coincidence", "ioc", "Analysis", "", "Index of coincidence of the letters", op_ioc},
    {"chi_square", NULL, "Analysis", "", "Chi-squared statistic of the byte distribution", op_chi_square},
    {"detect_file_type", "file", "Analysis", "", "Identify the data by its magic bytes", op_detect_file_type},
    {"json_beautify", "json_pretty", "Data format", "[indent='    '|tab|2] [sort_keys=false]", "Pretty-print JSON (validates it)", op_json_beautify},
    {"json_minify", NULL, "Data format", "", "Compact JSON", op_json_minify},
    {"json_to_csv", NULL, "Data format", "[cell_delimiter=,] [row_delimiter=\\r\\n]", "Array of objects/arrays to CSV", op_json_to_csv},
    {"csv_to_json", NULL, "Data format", "[cell_delimiter=,] [format=Array of dictionaries|Array of arrays]", "CSV to JSON", op_csv_to_json},
    {"xml_beautify", "xml_pretty", "Data format", "[indent=\\t]", "Indent XML", op_xml_beautify},
    {"xml_minify", NULL, "Data format", "[remove_comments=false]", "Remove whitespace between XML tags", op_xml_minify},
    {"jwt_decode", "jwt", "Data format", "[include_header=false]", "Decode a JWT's payload (no signature check)", op_jwt_decode},
    {"parse_uri", "parse_url", "Networking", "", "Split a URL into its parts and decode the query", op_parse_uri},
    {"parse_ip_range", "cidr", "Networking", "[include_network_info=true] [enumerate=false] [allow_large_ranges=false]",
     "Describe/enumerate IPv4 CIDR blocks or ranges", op_parse_ip_range},
    {"change_ip_format", NULL, "Networking", "[input=Dotted Decimal|Decimal|Octal|Hex] [output=Decimal|...]",
     "Convert IPv4 addresses between notations", op_change_ip_format},
    {"generate_totp", "totp", "Other", "[secret(base32)=input] [digits=6] [period=30] [hash=SHA1] [time=now]",
     "Time-based one-time password (RFC 6238)", op_totp},
    {"generate_hotp", "hotp", "Other", "[secret(base32)=input] [digits=6] [counter=0] [hash=SHA1]",
     "HMAC-based one-time password (RFC 4226)", op_hotp},
    {"sum", NULL, "Arithmetic", "", "Sum of all numbers in the input", op_sum},
    {"subtract", NULL, "Arithmetic", "", "First number minus the rest", op_subtract},
    {"multiply", NULL, "Arithmetic", "", "Product of the numbers", op_multiply},
    {"divide", NULL, "Arithmetic", "", "First number divided by the rest", op_divide},
    {"mean", "average", "Arithmetic", "", "Arithmetic mean", op_mean},
    {"median", NULL, "Arithmetic", "", "Median", op_median},
    {"standard_deviation", "stddev", "Arithmetic", "", "Population standard deviation", op_stddev},
    {"parse_asn1_hex_string", "asn1 parse_asn1 der", "Data format", "",
     "Dump DER/PEM/hex ASN.1 (certificates, keys) like openssl asn1parse", op_parse_asn1},
    {NULL, NULL, NULL, NULL, NULL, NULL},
};
