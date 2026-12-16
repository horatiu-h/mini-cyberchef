/* mini-cyberchef: text manipulation, regular expressions and extraction */
#define _GNU_SOURCE
#include "mcc.h"
#include "regex.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------- search spec helpers ---------- */
typedef enum { SM_REGEX, SM_STRING, SM_EXTENDED } search_mode;

/* "regex:..", "str:..", "ext:.." (or CyberChef {'option':'Regex',...}) */
static const char *parse_search(const char *s, search_mode def, search_mode *mode)
{
    *mode = def;
    if (strstarts_ci(s, "regex:")) {
        *mode = SM_REGEX;
        return s + 6;
    }
    if (strstarts_ci(s, "str:")) {
        *mode = SM_STRING;
        return s + 4;
    }
    if (strstarts_ci(s, "utf8:")) {
        *mode = SM_STRING;
        return s + 5;
    }
    if (strstarts_ci(s, "ext:")) {
        *mode = SM_EXTENDED;
        return s + 4;
    }
    return s;
}

/* process \n \t \r \\ \xHH \0 escapes */
static void unescape_basic(const char *s, buf_t *out)
{
    buf_clear(out);
    for (; *s; s++) {
        if (*s != '\\' || !s[1]) {
            buf_putc(out, *s);
            continue;
        }
        s++;
        switch (*s) {
        case 'n': buf_putc(out, '\n'); break;
        case 't': buf_putc(out, '\t'); break;
        case 'r': buf_putc(out, '\r'); break;
        case '0': buf_putc(out, 0); break;
        case 'x':
            if (hexval((unsigned char)s[1]) >= 0 && hexval((unsigned char)s[2]) >= 0) {
                buf_putc(out, hexval((unsigned char)s[1]) * 16 + hexval((unsigned char)s[2]));
                s += 2;
                break;
            }
            buf_putc(out, 'x');
            break;
        default: buf_putc(out, *s); break;
        }
    }
}

/* Build an escaped regex for a literal byte string */
static void regex_quote(const uint8_t *s, size_t n, buf_t *out)
{
    buf_clear(out);
    for (size_t i = 0; i < n; i++) {
        if (s[i] && strchr("\\^$.|?*+()[]{}/", s[i]))
            buf_putc(out, '\\');
        if (s[i] == 0)
            buf_puts(out, "\\x00");
        else if (s[i] == '\n')
            buf_puts(out, "\\n");
        else
            buf_putc(out, s[i]);
    }
    buf_cstr(out);
}

static rx_t *compile_or_fail(const char *pat, int flags)
{
    char err[128];
    rx_t *rx = rx_compile(pat, flags, err, sizeof err);
    if (!rx)
        fail("invalid regex '%s': %s", pat, err);
    return rx;
}

static rx_t *compile_search(const char *spec, search_mode def, int flags)
{
    search_mode mode;
    const char *s = parse_search(spec, def, &mode);
    if (mode == SM_REGEX)
        return compile_or_fail(s, flags);
    buf_t lit, q;
    buf_init(&lit);
    buf_init(&q);
    if (mode == SM_EXTENDED)
        unescape_basic(s, &lit);
    else
        buf_puts(&lit, s);
    regex_quote(lit.p, lit.n, &q);
    rx_t *rx = compile_or_fail((char *)q.p, flags);
    buf_free(&lit);
    buf_free(&q);
    return rx;
}

static void free_parts(char **parts, size_t *lens, size_t cnt)
{
    if (cnt)
        free(parts[0]);
    free(parts);
    free(lens);
}

/* ======================= case ======================= */
static void op_to_upper(const buf_t *in, buf_t *out, const args_t *a)
{
    static const char *const scopes[] = {"All", "Word", "Sentence", "Paragraph", NULL};
    int scope = arg_choice(a, 0, "All", scopes);
    buf_put(out, in->p, in->n);
    int start = 1;
    for (size_t i = 0; i < out->n; i++) {
        uint8_t c = out->p[i];
        if (scope == 0) {
            out->p[i] = (uint8_t)toupper(c);
            continue;
        }
        if (start && isalpha(c)) {
            out->p[i] = (uint8_t)toupper(c);
            start = 0;
        }
        if (scope == 1 && isspace(c))
            start = 1;
        else if (scope == 2 && (c == '.' || c == '!' || c == '?'))
            start = 1;
        else if (scope == 3 && c == '\n')
            start = 1;
    }
}

static void op_to_lower(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    buf_put(out, in->p, in->n);
    for (size_t i = 0; i < out->n; i++)
        out->p[i] = (uint8_t)tolower(out->p[i]);
}

static void op_swap_case(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    buf_put(out, in->p, in->n);
    for (size_t i = 0; i < out->n; i++) {
        uint8_t c = out->p[i];
        out->p[i] = (uint8_t)(isupper(c) ? tolower(c) : islower(c) ? toupper(c) : c);
    }
}

static void op_title_case(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    buf_put(out, in->p, in->n);
    int start = 1;
    for (size_t i = 0; i < out->n; i++) {
        uint8_t c = out->p[i];
        if (isalpha(c)) {
            out->p[i] = (uint8_t)(start ? toupper(c) : tolower(c));
            start = 0;
        } else if (c != '\'') {
            start = 1;
        }
    }
}

/* ======================= line based ======================= */
static void op_reverse(const buf_t *in, buf_t *out, const args_t *a)
{
    static const char *const by[] = {"Character", "Byte", "Line", NULL};
    int mode = arg_choice(a, 0, "Character", by);
    if (mode == 1) {
        for (size_t i = in->n; i > 0; i--)
            buf_putc(out, in->p[i - 1]);
    } else if (mode == 2) {
        char **parts;
        size_t *lens, cnt;
        split_lines(in, "\n", &parts, &lens, &cnt);
        for (size_t k = cnt; k > 0; k--) {
            buf_put(out, parts[k - 1], lens[k - 1]);
            if (k > 1)
                buf_putc(out, '\n');
        }
        free_parts(parts, lens, cnt);
    } else {
        /* UTF-8 aware */
        size_t i = in->n;
        while (i > 0) {
            size_t st = i - 1;
            while (st > 0 && (in->p[st] & 0xC0) == 0x80 && i - st < 4)
                st--;
            size_t l;
            utf8_decode(in->p + st, i - st, &l);
            if (l != i - st)
                st = i - 1; /* invalid sequence: reverse bytewise */
            buf_put(out, in->p + st, i - st);
            i = st;
        }
    }
}

typedef struct {
    const char *s;
    size_t n;
    size_t idx;
} item_t;

static int g_sort_order;

static int ip_key(const char *s, size_t n, uint32_t *v)
{
    unsigned a[4];
    int k = 0;
    char tmp[32];
    if (n >= sizeof tmp)
        return 0;
    memcpy(tmp, s, n);
    tmp[n] = 0;
    if (sscanf(tmp, "%u.%u.%u.%u%n", &a[0], &a[1], &a[2], &a[3], &k) != 4)
        return 0;
    *v = a[0] << 24 | a[1] << 16 | a[2] << 8 | a[3];
    return 1;
}

static int cmp_items(const void *pa, const void *pb)
{
    const item_t *x = pa, *y = pb;
    int r = 0;
    switch (g_sort_order) {
    case 1: { /* case insensitive */
        size_t m = x->n < y->n ? x->n : y->n;
        r = strncasecmp(x->s, y->s, m);
        if (!r)
            r = (x->n > y->n) - (x->n < y->n);
        break;
    }
    case 2: { /* IP */
        uint32_t u = 0, v = 0;
        int ou = ip_key(x->s, x->n, &u), ov = ip_key(y->s, y->n, &v);
        r = ou && ov ? (u > v) - (u < v) : ou - ov;
        break;
    }
    case 3:
    case 4: { /* numeric / hex */
        char *e;
        double u = g_sort_order == 3 ? strtod(x->s, &e) : (double)strtoull(x->s, &e, 16);
        double v = g_sort_order == 3 ? strtod(y->s, &e) : (double)strtoull(y->s, &e, 16);
        r = (u > v) - (u < v);
        break;
    }
    case 5: r = (x->n > y->n) - (x->n < y->n); break;
    default: {
        size_t m = x->n < y->n ? x->n : y->n;
        r = memcmp(x->s, y->s, m);
        if (!r)
            r = (x->n > y->n) - (x->n < y->n);
    }
    }
    if (!r) /* stable */
        r = (x->idx > y->idx) - (x->idx < y->idx);
    return r;
}

static void op_sort(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *d = arg_delim(a, 0, "Line feed");
    int rev = arg_bool(a, 1, 0);
    static const char *const orders[] = {"Alphabetical (case sensitive)", "Alphabetical (case insensitive)",
                                         "IP address", "Numeric", "Numeric (hexadecimal)", "Length", NULL};
    const char *o = arg_str(a, 2, "Alphabetical (case sensitive)");
    if (streq_ci(o, "alpha") || streq_ci(o, "alphabetical"))
        g_sort_order = 0;
    else if (streq_ci(o, "nocase") || streq_ci(o, "case insensitive"))
        g_sort_order = 1;
    else if (streq_ci(o, "ip"))
        g_sort_order = 2;
    else if (streq_ci(o, "numeric") || streq_ci(o, "num"))
        g_sort_order = 3;
    else if (streq_ci(o, "hex"))
        g_sort_order = 4;
    else if (streq_ci(o, "length") || streq_ci(o, "len"))
        g_sort_order = 5;
    else
        g_sort_order = arg_choice(a, 2, orders[0], orders);
    char **parts;
    size_t *lens, cnt;
    split_lines(in, *d ? d : "\n", &parts, &lens, &cnt);
    item_t *it = xmalloc((cnt ? cnt : 1) * sizeof *it);
    for (size_t k = 0; k < cnt; k++)
        it[k] = (item_t){parts[k], lens[k], k};
    qsort(it, cnt, sizeof *it, cmp_items);
    for (size_t k = 0; k < cnt; k++) {
        size_t j = rev ? cnt - 1 - k : k;
        if (k)
            buf_puts(out, d);
        buf_put(out, it[j].s, it[j].n);
    }
    free(it);
    free_parts(parts, lens, cnt);
}

static void op_unique(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *d = arg_delim(a, 0, "Line feed");
    int show = arg_bool(a, 1, 0);
    char **parts;
    size_t *lens, cnt;
    split_lines(in, *d ? d : "\n", &parts, &lens, &cnt);
    size_t *counts = xcalloc(cnt ? cnt : 1, sizeof *counts);
    size_t *first = xmalloc((cnt ? cnt : 1) * sizeof *first);
    size_t nu = 0;
    /* O(n log n) via sorting indices */
    item_t *it = xmalloc((cnt ? cnt : 1) * sizeof *it);
    for (size_t k = 0; k < cnt; k++)
        it[k] = (item_t){parts[k], lens[k], k};
    g_sort_order = 0;
    qsort(it, cnt, sizeof *it, cmp_items);
    int *keep = xcalloc(cnt ? cnt : 1, sizeof *keep);
    for (size_t k = 0; k < cnt;) {
        size_t j = k;
        while (j < cnt && it[j].n == it[k].n && !memcmp(it[j].s, it[k].s, it[k].n))
            j++;
        keep[it[k].idx] = 1;
        counts[it[k].idx] = j - k;
        k = j;
    }
    for (size_t k = 0; k < cnt; k++) {
        if (!keep[k])
            continue;
        if (nu++)
            buf_puts(out, d);
        if (show)
            buf_printf(out, "%zu ", counts[k]);
        buf_put(out, parts[k], lens[k]);
    }
    free(keep);
    free(it);
    free(first);
    free(counts);
    free_parts(parts, lens, cnt);
}

static void op_head_tail(const buf_t *in, buf_t *out, const args_t *a, int tail)
{
    const char *d;
    long long num;
    const char *a0 = arg_str(a, 0, "");
    char *e;
    long long v = strtoll(a0, &e, 10);
    if (a->argc == 1 && *a0 && !*e) { /* head(3): a lone number is the count */
        d = "\n";
        num = v;
    } else {
        d = arg_delim(a, 0, "Line feed");
        num = arg_int(a, 1, 10);
    }
    char **parts;
    size_t *lens, cnt;
    split_lines(in, *d ? d : "\n", &parts, &lens, &cnt);
    size_t from = 0, to = cnt;
    if (!tail) {
        to = num >= 0 ? ((size_t)num < cnt ? (size_t)num : cnt) : ((size_t)-num < cnt ? cnt - (size_t)-num : 0);
    } else {
        from = num >= 0 ? ((size_t)num < cnt ? cnt - (size_t)num : 0) : ((size_t)-num < cnt ? (size_t)-num : cnt);
    }
    for (size_t k = from; k < to; k++) {
        if (k > from)
            buf_puts(out, d);
        buf_put(out, parts[k], lens[k]);
    }
    free_parts(parts, lens, cnt);
}

static void op_head(const buf_t *in, buf_t *out, const args_t *a)
{
    op_head_tail(in, out, a, 0);
}

static void op_tail(const buf_t *in, buf_t *out, const args_t *a)
{
    op_head_tail(in, out, a, 1);
}

static void op_filter(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *d = arg_delim(a, 0, "Line feed");
    const char *re = arg_str(a, 1, "");
    int invert = arg_bool(a, 2, 0);
    rx_t *rx = compile_search(re, SM_REGEX, 0);
    long caps[2 * 100];
    if (rx_ngroups(rx) >= 99)
        fail("too many groups");
    char **parts;
    size_t *lens, cnt;
    split_lines(in, *d ? d : "\n", &parts, &lens, &cnt);
    size_t nout = 0;
    for (size_t k = 0; k < cnt; k++) {
        int m = rx_search(rx, (uint8_t *)parts[k], lens[k], 0, caps);
        if (m != invert) {
            if (nout++)
                buf_puts(out, d);
            buf_put(out, parts[k], lens[k]);
        }
    }
    free_parts(parts, lens, cnt);
    rx_free(rx);
}

static void op_split(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *sd = arg_delim(a, 0, "Comma");
    const char *jd = arg_delim(a, 1, "Line feed");
    buf_t s, j;
    buf_init(&s);
    buf_init(&j);
    unescape_basic(sd, &s);
    unescape_basic(jd, &j);
    if (!s.n) {
        buf_put(out, in->p, in->n);
        return;
    }
    for (size_t i = 0; i < in->n; i++) {
        if (i + s.n <= in->n && !memcmp(in->p + i, s.p, s.n)) {
            buf_put(out, j.p, j.n);
            i += s.n - 1;
        } else {
            buf_putc(out, in->p[i]);
        }
    }
    buf_free(&s);
    buf_free(&j);
}

static void op_remove_whitespace(const buf_t *in, buf_t *out, const args_t *a)
{
    int sp = arg_bool(a, 0, 1), cr = arg_bool(a, 1, 1), lf = arg_bool(a, 2, 1), tab = arg_bool(a, 3, 1),
        ff = arg_bool(a, 4, 1), dots = arg_bool(a, 5, 0);
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        if ((sp && c == ' ') || (cr && c == '\r') || (lf && c == '\n') || (tab && c == '\t') ||
            (ff && (c == '\f' || c == '\v')) || (dots && c == '.'))
            continue;
        buf_putc(out, c);
    }
}

static void op_remove_null_bytes(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    for (size_t i = 0; i < in->n; i++)
        if (in->p[i])
            buf_putc(out, in->p[i]);
}

static void op_trim(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    size_t st = 0, en = in->n;
    while (st < en && isspace(in->p[st]))
        st++;
    while (en > st && isspace(in->p[en - 1]))
        en--;
    buf_put(out, in->p + st, en - st);
}

static void take_drop(const buf_t *in, buf_t *out, const args_t *a, int take)
{
    long long start = arg_int(a, 0, 0);
    long long len = arg_int(a, 1, take ? 5 : 5);
    int each = arg_bool(a, 2, 0);
    char **parts = NULL;
    size_t *lens = NULL, cnt = 1;
    const uint8_t *single = in->p;
    if (each)
        split_lines(in, "\n", &parts, &lens, &cnt);
    for (size_t k = 0; k < cnt; k++) {
        const uint8_t *p = each ? (uint8_t *)parts[k] : single;
        size_t n = each ? lens[k] : in->n;
        size_t s = start < 0 ? 0 : (size_t)start;
        if (s > n)
            s = n;
        size_t l = len < 0 ? n - s : (size_t)len;
        if (l > n - s)
            l = n - s;
        if (k)
            buf_putc(out, '\n');
        if (take) {
            buf_put(out, p + s, l);
        } else {
            buf_put(out, p, s);
            buf_put(out, p + s + l, n - s - l);
        }
    }
    if (each)
        free_parts(parts, lens, cnt);
}

static void op_take_bytes(const buf_t *in, buf_t *out, const args_t *a)
{
    take_drop(in, out, a, 1);
}

static void op_drop_bytes(const buf_t *in, buf_t *out, const args_t *a)
{
    take_drop(in, out, a, 0);
}

static void op_pad_lines(const buf_t *in, buf_t *out, const args_t *a)
{
    static const char *const pos[] = {"Start", "End", NULL};
    int p = arg_choice(a, 0, "Start", pos);
    long long len = arg_int(a, 1, 5);
    const char *ch = arg_str(a, 2, " ");
    char **parts;
    size_t *lens, cnt;
    split_lines(in, "\n", &parts, &lens, &cnt);
    for (size_t k = 0; k < cnt; k++) {
        if (k)
            buf_putc(out, '\n');
        if (p == 1)
            buf_put(out, parts[k], lens[k]);
        for (long long j = 0; j < len; j++)
            buf_puts(out, ch);
        if (p == 0)
            buf_put(out, parts[k], lens[k]);
    }
    free_parts(parts, lens, cnt);
}

static void op_add_line_numbers(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    char **parts;
    size_t *lens, cnt;
    split_lines(in, "\n", &parts, &lens, &cnt);
    int w = 1;
    for (size_t c = cnt; c >= 10; c /= 10)
        w++;
    for (size_t k = 0; k < cnt; k++) {
        if (k)
            buf_putc(out, '\n');
        buf_printf(out, "%*zu ", w, k + 1);
        buf_put(out, parts[k], lens[k]);
    }
    free_parts(parts, lens, cnt);
}

static void op_remove_line_numbers(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    int bol = 1;
    for (size_t i = 0; i < in->n; i++) {
        if (bol) {
            size_t j = i;
            while (j < in->n && (in->p[j] == ' ' || in->p[j] == '\t'))
                j++;
            size_t d = j;
            while (j < in->n && isdigit(in->p[j]))
                j++;
            if (j > d) {
                if (j < in->n && (in->p[j] == ' ' || in->p[j] == '\t' || in->p[j] == ':' || in->p[j] == '.'))
                    j++;
                i = j;
                if (i >= in->n)
                    break;
            }
            bol = 0;
        }
        buf_putc(out, in->p[i]);
        if (in->p[i] == '\n')
            bol = 1;
    }
}

/* ======================= regex based ======================= */
static void op_count_occurrences(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *spec = arg_str(a, 0, "");
    if (!*spec)
        fail("a search string is required");
    rx_t *rx = compile_search(spec, SM_STRING, 0);
    long *caps = xmalloc(sizeof(long) * 2 * (size_t)(rx_ngroups(rx) + 1));
    size_t pos = 0, count = 0;
    while (pos <= in->n && rx_search(rx, in->p, in->n, pos, caps)) {
        count++;
        pos = caps[1] > caps[0] ? (size_t)caps[1] : (size_t)caps[0] + 1;
    }
    buf_printf(out, "%zu", count);
    free(caps);
    rx_free(rx);
}

static void append_replacement(buf_t *out, const char *rep, const uint8_t *s, const long *caps, int ng, int is_regex)
{
    for (const char *r = rep; *r; r++) {
        if (is_regex && *r == '$' && r[1]) {
            if (r[1] == '$') {
                buf_putc(out, '$');
                r++;
                continue;
            }
            if (r[1] == '&') {
                buf_put(out, s + caps[0], (size_t)(caps[1] - caps[0]));
                r++;
                continue;
            }
            if (isdigit((unsigned char)r[1])) {
                int g = r[1] - '0';
                int adv = 1;
                if (isdigit((unsigned char)r[2]) && g * 10 + (r[2] - '0') <= ng) {
                    g = g * 10 + (r[2] - '0');
                    adv = 2;
                }
                if (g >= 1 && g <= ng) {
                    if (caps[2 * g] >= 0)
                        buf_put(out, s + caps[2 * g], (size_t)(caps[2 * g + 1] - caps[2 * g]));
                    r += adv;
                    continue;
                }
            }
        }
        buf_putc(out, *r);
    }
}

static void op_find_replace(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *find = arg_str(a, 0, "");
    const char *rep_in = arg_str(a, 1, "");
    int global = arg_bool(a, 2, 1);
    int icase = arg_bool(a, 3, 0);
    int multi = arg_bool(a, 4, 1);
    int dotall = arg_bool(a, 5, 0);
    if (!*find) {
        buf_put(out, in->p, in->n);
        return;
    }
    search_mode mode;
    parse_search(find, SM_REGEX, &mode);
    buf_t rep;
    buf_init(&rep);
    if (mode == SM_EXTENDED)
        unescape_basic(rep_in, &rep);
    else
        buf_puts(&rep, rep_in);
    buf_cstr(&rep);
    int flags = (icase ? RX_ICASE : 0) | (multi ? RX_MULTILINE : 0) | (dotall ? RX_DOTALL : 0);
    rx_t *rx = compile_search(find, SM_REGEX, flags);
    int ng = rx_ngroups(rx);
    long *caps = xmalloc(sizeof(long) * 2 * (size_t)(ng + 1));
    size_t pos = 0, last = 0;
    while (pos <= in->n && rx_search(rx, in->p, in->n, pos, caps)) {
        buf_put(out, in->p + last, (size_t)caps[0] - last);
        append_replacement(out, (char *)rep.p, in->p, caps, ng, mode == SM_REGEX);
        last = (size_t)caps[1];
        if (caps[1] == caps[0]) {
            if ((size_t)caps[1] < in->n)
                buf_putc(out, in->p[caps[1]]);
            last = (size_t)caps[1] + 1;
            pos = last;
        } else {
            pos = (size_t)caps[1];
        }
        if (!global)
            break;
    }
    if (last < in->n)
        buf_put(out, in->p + last, in->n - last);
    free(caps);
    rx_free(rx);
    buf_free(&rep);
}

static const struct {
    const char *name, *re;
} builtin_regex[] = {
    {"IPv4 address", "(?:(?:\\d|[01]?\\d\\d|2[0-4]\\d|25[0-5])\\.){3}(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d|\\d)(?:\\/\\d{1,2})?"},
    {"IPv6 address", "((?=.*::)(?!.*::.+::)(::)?([\\dA-Fa-f]{1,4}:(:|\\b)|){5}|([\\dA-Fa-f]{1,4}:){6})((([\\dA-Fa-f]{1,4}((?!\\3)::|:\\b|(?![\\dA-Fa-f])))|(?!\\2\\3)){2}|(((2[0-4]|1\\d|[1-9])?\\d|25[0-5])\\.?\\b){4})"},
    {"Email address", "(?:[\\w!#$%&'*+\\/=?^`{|}~-]+(?:\\.[\\w!#$%&'*+\\/=?^`{|}~-]+)*|\"(?:[\\x01-\\x08\\x0b\\x0c\\x0e-\\x1f\\x21\\x23-\\x5b\\x5d-\\x7f]|\\\\[\\x01-\\x09\\x0b\\x0c\\x0e-\\x7f])*\")@(?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?|\\[(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?|[a-z0-9-]*[a-z0-9]:(?:[\\x01-\\x08\\x0b\\x0c\\x0e-\\x1f\\x21-\\x5a\\x53-\\x7f]|\\\\[\\x01-\\x09\\x0b\\x0c\\x0e-\\x7f])+)\\])"},
    {"URL", "([A-Za-z]+:\\/\\/)([-\\w]+(?:\\.\\w[-\\w]*)+)(:\\d+)?(\\/[^.!,?\"<>\\[\\]{}\\s\\x7F-\\xFF]*(?:[.!,?]+[^.!,?\"<>\\[\\]{}\\s\\x7F-\\xFF]+)*)?"},
    {"Domain", "\\b((?=[a-z0-9-]{1,63}\\.)(xn--)?[a-z0-9]+(-[a-z0-9]+)*\\.)+[a-z]{2,63}\\b"},
    {"MAC address", "[A-Fa-f\\d]{2}(?:[:-][A-Fa-f\\d]{2}){5}"},
    {"Date (yyyy-mm-dd)", "((?:19|20)\\d\\d)[- /.](0[1-9]|1[012])[- /.](0[1-9]|[12][0-9]|3[01])"},
    {"Date (dd/mm/yyyy)", "(0[1-9]|[12][0-9]|3[01])[- /.](0[1-9]|1[012])[- /.]((?:19|20)\\d\\d)"},
    {"Date (mm/dd/yyyy)", "(0[1-9]|1[012])[- /.](0[1-9]|[12][0-9]|3[01])[- /.]((?:19|20)\\d\\d)"},
    {"Strings", "[A-Za-z\\d/\\-:.,_$%\\x27\"()<>= !\\[\\]{}@]{4,}"},
    {"UUID", "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"},
    {"Hash (MD5/SHA1/SHA256/SHA512)", "\\b(?:[a-fA-F0-9]{128}|[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\\b"},
    {"Base64", "(?:[A-Za-z0-9+/]{4})+(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?"},
    {"Windows file path", "([A-Za-z]):\\\\((?:[A-Za-z\\d][A-Za-z\\d\\- \\x27_\\(\\)~]{0,61}\\\\?)*[A-Za-z\\d][A-Za-z\\d\\- \\x27_\\(\\)]{0,61})(\\.[A-Za-z\\d]{1,6})?"},
    {"UNIX file path", "(?:\\/[A-Za-z\\d.][A-Za-z\\d\\-.]{0,61})+"},
    {NULL, NULL},
};

static const char *builtin_lookup(const char *s)
{
    for (int k = 0; builtin_regex[k].name; k++)
        if (streq_ci(s, builtin_regex[k].name))
            return builtin_regex[k].re;
    return NULL;
}

typedef struct {
    int sort, unique, total;
} list_opts;

static void emit_list(buf_t *items, size_t n, buf_t *out, list_opts o)
{
    item_t *it = xmalloc((n ? n : 1) * sizeof *it);
    for (size_t k = 0; k < n; k++)
        it[k] = (item_t){(char *)items[k].p, items[k].n, k};
    if (o.sort || o.unique) {
        g_sort_order = 0;
        qsort(it, n, sizeof *it, cmp_items);
    }
    size_t m = 0;
    for (size_t k = 0; k < n; k++) {
        if (o.unique && m && it[m - 1].n == it[k].n && !memcmp(it[m - 1].s, it[k].s, it[k].n))
            continue;
        it[m++] = it[k];
    }
    if (o.unique && !o.sort) { /* restore first-seen order */
        for (size_t i = 1; i < m; i++) {
            item_t t = it[i];
            size_t j = i;
            while (j > 0 && it[j - 1].idx > t.idx) {
                it[j] = it[j - 1];
                j--;
            }
            it[j] = t;
        }
    }
    if (o.total)
        buf_printf(out, "Total found: %zu\n\n", m);
    for (size_t k = 0; k < m; k++) {
        if (k)
            buf_putc(out, '\n');
        buf_put(out, it[k].s, it[k].n);
    }
    free(it);
}

static void extract_regex(const buf_t *in, buf_t *out, const char *re, int flags, list_opts o,
                          int (*accept)(const uint8_t *, size_t))
{
    rx_t *rx = compile_or_fail(re, flags);
    long *caps = xmalloc(sizeof(long) * 2 * (size_t)(rx_ngroups(rx) + 1));
    size_t cap = 16, n = 0;
    buf_t *items = xmalloc(cap * sizeof *items);
    size_t pos = 0;
    while (pos <= in->n && rx_search(rx, in->p, in->n, pos, caps)) {
        size_t s = (size_t)caps[0], e = (size_t)caps[1];
        pos = e > s ? e : s + 1;
        if (e == s || (accept && !accept(in->p + s, e - s)))
            continue;
        if (n == cap) {
            cap *= 2;
            items = xrealloc(items, cap * sizeof *items);
        }
        buf_init(&items[n]);
        buf_put(&items[n], in->p + s, e - s);
        n++;
    }
    emit_list(items, n, out, o);
    for (size_t k = 0; k < n; k++)
        buf_free(&items[k]);
    free(items);
    free(caps);
    rx_free(rx);
}

static void op_regex(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *pat = arg_str(a, 0, "");
    static const char *const fmts[] = {"List matches", "List capture groups", "List matches with capture groups",
                                       "Highlight matches", "Count", NULL};
    int fmt = arg_choice(a, 1, "List matches", fmts);
    int icase = arg_bool(a, 2, 0);
    int multi = arg_bool(a, 3, 1);
    int dotall = arg_bool(a, 4, 0);
    int total = arg_bool(a, 5, 0);
    if (strstarts_ci(pat, "regex:"))
        pat += 6;
    const char *bi = builtin_lookup(pat);
    if (bi)
        pat = bi;
    if (!*pat)
        fail("a regex is required");
    rx_t *rx = compile_or_fail(pat, (icase ? RX_ICASE : 0) | (multi ? RX_MULTILINE : 0) | (dotall ? RX_DOTALL : 0));
    int ng = rx_ngroups(rx);
    long *caps = xmalloc(sizeof(long) * 2 * (size_t)(ng + 1));
    size_t pos = 0, last = 0, count = 0;
    buf_t body;
    buf_init(&body);
    while (pos <= in->n && rx_search(rx, in->p, in->n, pos, caps)) {
        size_t s = (size_t)caps[0], e = (size_t)caps[1];
        pos = e > s ? e : s + 1;
        if (e == s && fmt != 3)
            continue;
        count++;
        switch (fmt) {
        case 0:
            buf_put(&body, in->p + s, e - s);
            buf_putc(&body, '\n');
            break;
        case 1:
        case 2:
            if (fmt == 2) {
                buf_put(&body, in->p + s, e - s);
                buf_putc(&body, '\n');
            }
            for (int g = 1; g <= ng; g++) {
                if (fmt == 2)
                    buf_puts(&body, "  ");
                if (caps[2 * g] >= 0)
                    buf_put(&body, in->p + caps[2 * g], (size_t)(caps[2 * g + 1] - caps[2 * g]));
                buf_putc(&body, '\n');
            }
            if (fmt == 1 && ng > 1)
                buf_putc(&body, '\n');
            break;
        case 3:
            buf_put(&body, in->p + last, s - last);
            buf_puts(&body, "\x1b[7m");
            buf_put(&body, in->p + s, e - s);
            buf_puts(&body, "\x1b[0m");
            last = e;
            break;
        default: break;
        }
    }
    if (fmt == 3 && last < in->n)
        buf_put(&body, in->p + last, in->n - last);
    if (total && fmt != 4)
        buf_printf(out, "Total found: %zu\n\n", count);
    if (fmt == 4) {
        buf_printf(out, "%zu", count);
    } else {
        if (fmt != 3)
            while (body.n && body.p[body.n - 1] == '\n')
                body.n--;
        buf_put(out, body.p, body.n);
    }
    buf_free(&body);
    free(caps);
    rx_free(rx);
}

static list_opts get_list_opts(const args_t *a, int i)
{
    list_opts o = {arg_bool(a, i + 1, 0), arg_bool(a, i + 2, 0), arg_bool(a, i, 0)};
    return o;
}

static void op_extract_urls(const buf_t *in, buf_t *out, const args_t *a)
{
    extract_regex(in, out, builtin_lookup("URL"), RX_ICASE, get_list_opts(a, 0), NULL);
}

static void op_extract_emails(const buf_t *in, buf_t *out, const args_t *a)
{
    extract_regex(in, out, builtin_lookup("Email address"), RX_ICASE, get_list_opts(a, 0), NULL);
}

static void op_extract_domains(const buf_t *in, buf_t *out, const args_t *a)
{
    extract_regex(in, out, builtin_lookup("Domain"), RX_ICASE, get_list_opts(a, 0), NULL);
}

static void op_extract_mac(const buf_t *in, buf_t *out, const args_t *a)
{
    extract_regex(in, out, builtin_lookup("MAC address"), 0, get_list_opts(a, 0), NULL);
}

static int g_remove_local;

static int accept_ip(const uint8_t *p, size_t n)
{
    if (!g_remove_local)
        return 1;
    uint32_t v;
    if (!ip_key((const char *)p, n, &v))
        return 1;
    uint8_t a = (uint8_t)(v >> 24), b = (uint8_t)(v >> 16);
    if (a == 10 || a == 127 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 169 && b == 254) ||
        a == 0)
        return 0;
    return 1;
}

static void op_extract_ips(const buf_t *in, buf_t *out, const args_t *a)
{
    int v4 = arg_bool(a, 0, 1), v6 = arg_bool(a, 1, 0);
    g_remove_local = arg_bool(a, 2, 0);
    list_opts o = get_list_opts(a, 3);
    buf_t re;
    buf_init(&re);
    if (v4 && v6)
        buf_printf(&re, "(?:%s)|(?:%s)", builtin_lookup("IPv4 address"), builtin_lookup("IPv6 address"));
    else if (v6)
        buf_puts(&re, builtin_lookup("IPv6 address"));
    else
        buf_puts(&re, builtin_lookup("IPv4 address"));
    extract_regex(in, out, buf_cstr(&re), 0, o, accept_ip);
    buf_free(&re);
}

static void op_extract_file_paths(const buf_t *in, buf_t *out, const args_t *a)
{
    int win = arg_bool(a, 0, 1), nix = arg_bool(a, 1, 1);
    list_opts o = get_list_opts(a, 2);
    buf_t re;
    buf_init(&re);
    if (win && nix)
        buf_printf(&re, "(?:%s)|(?:%s)", builtin_lookup("Windows file path"), builtin_lookup("UNIX file path"));
    else if (win)
        buf_puts(&re, builtin_lookup("Windows file path"));
    else
        buf_puts(&re, builtin_lookup("UNIX file path"));
    extract_regex(in, out, buf_cstr(&re), 0, o, NULL);
    buf_free(&re);
}

static void op_extract_dates(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t re;
    buf_init(&re);
    buf_printf(&re, "(?:%s)|(?:%s)|(?:%s)", builtin_lookup("Date (yyyy-mm-dd)"), builtin_lookup("Date (dd/mm/yyyy)"),
               builtin_lookup("Date (mm/dd/yyyy)"));
    extract_regex(in, out, buf_cstr(&re), 0, get_list_opts(a, 0), NULL);
    buf_free(&re);
}

static void op_extract_hashes(const buf_t *in, buf_t *out, const args_t *a)
{
    extract_regex(in, out, builtin_lookup("Hash (MD5/SHA1/SHA256/SHA512)"), 0, get_list_opts(a, 0), NULL);
}

/* ======================= defang ======================= */
static void op_defang_url(const buf_t *in, buf_t *out, const args_t *a)
{
    int dots = arg_bool(a, 0, 1), http = arg_bool(a, 1, 1), slashes = arg_bool(a, 2, 1);
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        if (http && i + 4 <= in->n && !strncasecmp((char *)in->p + i, "http", 4) &&
            (i + 4 < in->n && (in->p[i + 4] == ':' || ((in->p[i + 4] | 32) == 's' && i + 5 < in->n && in->p[i + 5] == ':')))) {
            buf_putc(out, in->p[i] == 'h' ? 'h' : 'H');
            buf_puts(out, in->p[i + 1] == 't' ? "xx" : "XX");
            buf_putc(out, in->p[i + 3]);
            i += 3;
            continue;
        }
        if (slashes && c == ':' && i + 2 < in->n && in->p[i + 1] == '/' && in->p[i + 2] == '/') {
            buf_puts(out, "[://]");
            i += 2;
            continue;
        }
        if (dots && c == '.' && i > 0 && i + 1 < in->n && isalnum(in->p[i - 1]) && isalnum(in->p[i + 1])) {
            buf_puts(out, "[.]");
            continue;
        }
        buf_putc(out, c);
    }
}

static void op_fang_url(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    static const char *const from[] = {"[.]", "(.)", "{.}", "[dot]", "(dot)", "[://]", "[:]", "hxxps", "hxxp",
                                       "HXXPS", "HXXP", "[@]", "[at]", NULL};
    static const char *const to[] = {".", ".", ".", ".", ".", "://", ":", "https", "http", "HTTPS", "HTTP", "@", "@", NULL};
    for (size_t i = 0; i < in->n; i++) {
        int done = 0;
        for (int k = 0; from[k]; k++) {
            size_t l = strlen(from[k]);
            if (i + l <= in->n && !memcmp(in->p + i, from[k], l)) {
                buf_puts(out, to[k]);
                i += l - 1;
                done = 1;
                break;
            }
        }
        if (!done)
            buf_putc(out, in->p[i]);
    }
}

static void op_defang_ip(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    rx_t *rx = compile_or_fail(builtin_lookup("IPv4 address"), 0);
    long caps[2];
    size_t pos = 0, last = 0;
    while (pos <= in->n && rx_search(rx, in->p, in->n, pos, caps)) {
        buf_put(out, in->p + last, (size_t)caps[0] - last);
        for (long k = caps[0]; k < caps[1]; k++) {
            if (in->p[k] == '.')
                buf_puts(out, "[.]");
            else
                buf_putc(out, in->p[k]);
        }
        last = (size_t)caps[1];
        pos = caps[1] > caps[0] ? (size_t)caps[1] : (size_t)caps[0] + 1;
    }
    buf_put(out, in->p + last, in->n - last);
    rx_free(rx);
}

/* ======================= strings ======================= */
static void op_strings(const buf_t *in, buf_t *out, const args_t *a)
{
    static const char *const encs[] = {"Single byte", "16-bit littleendian", "16-bit bigendian", "All", NULL};
    int enc = arg_choice(a, 0, "Single byte", encs);
    long long minlen = arg_int(a, 1, 4);
    static const char *const matches[] = {"All printable chars (A)", "Alphanumeric + punctuation (A)", NULL};
    const char *ms = arg_str(a, 2, "All printable chars (A)");
    int alnum_only = strstarts_ci(ms, "alpha");
    (void)matches;
    int total = arg_bool(a, 3, 0);
    list_opts o = {arg_bool(a, 4, 0), arg_bool(a, 5, 0), total};
    size_t cap = 64, n = 0;
    buf_t *items = xmalloc(cap * sizeof *items);
    for (int pass = 0; pass < 3; pass++) {
        if (enc != 3 && pass != enc)
            continue;
        size_t step = pass == 0 ? 1 : 2;
        buf_t cur;
        buf_init(&cur);
        for (size_t i = 0; i + step <= in->n + 0 || cur.n; i += step) {
            int c = -1;
            if (i + step <= in->n) {
                if (pass == 0)
                    c = in->p[i];
                else if (pass == 1)
                    c = in->p[i + 1] == 0 ? in->p[i] : -1;
                else
                    c = in->p[i] == 0 ? in->p[i + 1] : -1;
            }
            int ok = c >= 0 && ((c >= 0x20 && c < 0x7F) || c == '\t');
            if (ok && alnum_only && !(isalnum(c) || ispunct(c) || c == ' '))
                ok = 0;
            if (ok) {
                buf_putc(&cur, c);
            } else {
                if ((long long)cur.n >= minlen) {
                    if (n == cap) {
                        cap *= 2;
                        items = xrealloc(items, cap * sizeof *items);
                    }
                    items[n++] = cur;
                    buf_init(&cur);
                } else {
                    buf_clear(&cur);
                }
                if (i + step > in->n)
                    break;
            }
        }
        buf_free(&cur);
    }
    emit_list(items, n, out, o);
    for (size_t k = 0; k < n; k++)
        buf_free(&items[k]);
    free(items);
}

/* ======================= misc text ======================= */
static void op_nato(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    static const char *const nato[] = {"Alfa", "Bravo", "Charlie", "Delta", "Echo", "Foxtrot", "Golf", "Hotel",
                                       "India", "Juliett", "Kilo", "Lima", "Mike", "November", "Oscar", "Papa",
                                       "Quebec", "Romeo", "Sierra", "Tango", "Uniform", "Victor", "Whiskey",
                                       "Xray", "Yankee", "Zulu"};
    static const char *const digits[] = {"Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"};
    for (size_t i = 0; i < in->n; i++) {
        uint8_t c = in->p[i];
        if (isalpha(c))
            buf_puts(out, nato[toupper(c) - 'A']);
        else if (isdigit(c))
            buf_puts(out, digits[c - '0']);
        else
            buf_putc(out, c);
        if (isalnum(c) && i + 1 < in->n && !isspace(in->p[i + 1]))
            buf_putc(out, ' ');
    }
}

static void op_remove_diacritics(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    /* U+00C0..U+017F base letters */
    static const char lat1[] = "AAAAAAACEEEEIIIIDNOOOOO*OUUUUYTsaaaaaaaceeeeiiiidnooooo/ouuuuyty";
    static const char extA[] = "AaAaAaCcCcCcCcDdDdEeEeEeEeEeGgGgGgGgHhHhIiIiIiIiIiJjJjKkkLlLlLlLlLlNnNnNnnNnOoOoOoOoRrRrRrSsSsSsSsTtTtTtUuUuUuUuUuUuWwYyYZzZzZzs";
    for (size_t i = 0; i < in->n;) {
        size_t l;
        uint32_t cp = utf8_decode(in->p + i, in->n - i, &l);
        if (cp >= 0xC0 && cp <= 0xFF && lat1[cp - 0xC0] != '*' && lat1[cp - 0xC0] != '/') {
            if (cp == 0xDF)
                buf_puts(out, "ss");
            else if (cp == 0xC6)
                buf_puts(out, "AE");
            else if (cp == 0xE6)
                buf_puts(out, "ae");
            else
                buf_putc(out, lat1[cp - 0xC0]);
        } else if (cp >= 0x100 && cp <= 0x17F && cp - 0x100 < sizeof extA - 1) {
            buf_putc(out, extA[cp - 0x100]);
        } else if (cp >= 0x300 && cp <= 0x36F && l > 1) {
            /* combining mark: drop */
        } else {
            buf_put(out, in->p + i, l);
        }
        i += l;
    }
}

static void op_expand_alphabet_range(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *d = arg_delim(a, 0, "");
    buf_t tmp, r;
    buf_init(&tmp);
    buf_init(&r);
    buf_put(&tmp, in->p, in->n);
    expand_alphabet(buf_cstr(&tmp), &r);
    for (size_t k = 0; k < r.n; k++) {
        if (k)
            buf_puts(out, d);
        buf_putc(out, r.p[k]);
    }
    buf_free(&tmp);
    buf_free(&r);
}

static void op_levenshtein(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *d = arg_delim(a, 0, "Line feed");
    char **parts;
    size_t *lens, cnt;
    split_lines(in, *d ? d : "\n", &parts, &lens, &cnt);
    if (cnt != 2)
        fail("input must contain exactly two samples separated by the delimiter (got %zu)", cnt);
    size_t n = lens[0], m = lens[1];
    size_t *prev = xmalloc((m + 1) * sizeof *prev), *cur = xmalloc((m + 1) * sizeof *cur);
    for (size_t j = 0; j <= m; j++)
        prev[j] = j;
    for (size_t i = 1; i <= n; i++) {
        cur[0] = i;
        for (size_t j = 1; j <= m; j++) {
            size_t sub = prev[j - 1] + (parts[0][i - 1] != parts[1][j - 1]);
            size_t del = prev[j] + 1, ins = cur[j - 1] + 1;
            cur[j] = sub < del ? (sub < ins ? sub : ins) : (del < ins ? del : ins);
        }
        size_t *t = prev;
        prev = cur;
        cur = t;
    }
    buf_printf(out, "%zu", prev[m]);
    free(prev);
    free(cur);
    free_parts(parts, lens, cnt);
}

static void op_hamming(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *d = arg_str(a, 0, "\\n\\n");
    static const char *const units[] = {"Byte", "Bit", NULL};
    int unit = arg_choice(a, 1, "Byte", units);
    buf_t dl;
    buf_init(&dl);
    unescape_basic(d, &dl);
    char **parts;
    size_t *lens, cnt;
    split_lines(in, buf_cstr(&dl), &parts, &lens, &cnt);
    if (cnt != 2)
        fail("input must contain exactly two samples separated by '%s' (got %zu)", d, cnt);
    if (lens[0] != lens[1])
        fail("samples must be the same length (%zu vs %zu)", lens[0], lens[1]);
    size_t dist = 0;
    for (size_t k = 0; k < lens[0]; k++) {
        uint8_t x = (uint8_t)(parts[0][k] ^ parts[1][k]);
        if (unit == 0)
            dist += x != 0;
        else
            dist += (size_t)__builtin_popcount(x);
    }
    buf_printf(out, "%zu", dist);
    free_parts(parts, lens, cnt);
    buf_free(&dl);
}

static void op_get_all_casings(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    size_t nalpha = 0;
    for (size_t i = 0; i < in->n; i++)
        nalpha += isalpha(in->p[i]) != 0;
    if (nalpha > 16)
        fail("input has %zu letters; at most 16 are allowed (2^16 lines)", nalpha);
    for (uint32_t mask = 0; mask < (1u << nalpha); mask++) {
        if (mask)
            buf_putc(out, '\n');
        size_t bit = 0;
        for (size_t i = 0; i < in->n; i++) {
            uint8_t c = in->p[i];
            if (isalpha(c)) {
                c = (uint8_t)(mask >> bit & 1 ? toupper(c) : tolower(c));
                bit++;
            }
            buf_putc(out, c);
        }
    }
}

static void op_length(const buf_t *in, buf_t *out, const args_t *a)
{
    static const char *const units[] = {"Bytes", "Characters", "Lines", "Words", NULL};
    int u = arg_choice(a, 0, "Bytes", units);
    size_t n = 0;
    if (u == 0) {
        n = in->n;
    } else if (u == 1) {
        for (size_t i = 0; i < in->n;) {
            size_t l;
            utf8_decode(in->p + i, in->n - i, &l);
            i += l;
            n++;
        }
    } else if (u == 2) {
        for (size_t i = 0; i < in->n; i++)
            n += in->p[i] == '\n';
        if (in->n && in->p[in->n - 1] != '\n')
            n++;
    } else {
        int inword = 0;
        for (size_t i = 0; i < in->n; i++) {
            int sp = isspace(in->p[i]);
            if (!sp && !inword)
                n++;
            inword = !sp;
        }
    }
    buf_printf(out, "%zu", n);
}

const op_def ops_text[] = {
    {"to_upper_case", "to_upper upper uppercase", "Text", "[scope=All|Word|Sentence|Paragraph]", "Convert to upper case", op_to_upper},
    {"to_lower_case", "to_lower lower lowercase", "Text", "", "Convert to lower case", op_to_lower},
    {"swap_case", NULL, "Text", "", "Swap upper and lower case", op_swap_case},
    {"title_case", "capitalize", "Text", "", "Capitalise the first letter of every word", op_title_case},
    {"reverse", "rev", "Text", "[by=Character|Byte|Line]", "Reverse the input", op_reverse},
    {"sort", NULL, "Text",
     "[delimiter=Line feed] [reverse=false] [order=Alphabetical (case sensitive)|Alphabetical (case insensitive)|IP address|Numeric|Numeric (hexadecimal)|Length]",
     "Sort items split by a delimiter", op_sort},
    {"unique", "uniq", "Text", "[delimiter=Line feed] [display_count=false]", "Remove duplicate items (keeps first occurrence order)", op_unique},
    {"head", NULL, "Text", "[delimiter=Line feed] [number=10]  (or just: head(N))", "First N items (negative: all but the last N)", op_head},
    {"tail", NULL, "Text", "[delimiter=Line feed] [number=10]  (or just: tail(N))", "Last N items (negative: all but the first N)", op_tail},
    {"filter", "grep", "Text", "[delimiter=Line feed] regex [invert=false]", "Keep only items matching a regex", op_filter},
    {"split", NULL, "Text", "[split_delimiter=,] [join_delimiter=\\n]", "Replace one delimiter with another", op_split},
    {"remove_whitespace", "strip_whitespace", "Text", "[spaces=true] [cr=true] [lf=true] [tabs=true] [ff=true] [full_stops=false]",
     "Remove whitespace characters", op_remove_whitespace},
    {"remove_null_bytes", NULL, "Text", "", "Remove all 0x00 bytes", op_remove_null_bytes},
    {"trim", "strip", "Text", "", "Remove leading and trailing whitespace", op_trim},
    {"take_bytes", "take", "Text", "[start=0] [length=5] [apply_to_each_line=false]", "Keep a slice of bytes (length -1 = to end)", op_take_bytes},
    {"drop_bytes", "drop", "Text", "[start=0] [length=5] [apply_to_each_line=false]", "Remove a slice of bytes (length -1 = to end)", op_drop_bytes},
    {"pad_lines", NULL, "Text", "[position=Start|End] [length=5] [character=' ']", "Add padding to every line", op_pad_lines},
    {"add_line_numbers", "nl", "Text", "", "Prefix each line with its number", op_add_line_numbers},
    {"remove_line_numbers", NULL, "Text", "", "Remove leading line numbers", op_remove_line_numbers},
    {"count_occurrences", "count", "Text", "search (str:/regex:/ext: prefix; default simple string)", "Count occurrences of a string or regex", op_count_occurrences},
    {"find_replace", "replace sub sed", "Text",
     "find (regex by default; str:/ext: prefixes) replace [global=true] [case_insensitive=false] [multiline=true] [dot_all=false]",
     "Find and replace ($1..$99 and $& in regex mode)", op_find_replace},
    {"regular_expression", "regex re match", "Text",
     "regex|builtin-name [output=List matches|List capture groups|List matches with capture groups|Highlight matches|Count] [case_insensitive=false] [multiline=true] [dot_all=false] [display_total=false]",
     "Run a regex (JS-like syntax). Built-in names: IPv4 address, Email address, URL, Domain, MAC address, UUID, Hash, Base64, ...",
     op_regex},
    {"extract_urls", NULL, "Extractors", "[display_total=false] [sort=false] [unique=false]", "Extract URLs", op_extract_urls},
    {"extract_email_addresses", "extract_emails", "Extractors", "[display_total=false] [sort=false] [unique=false]", "Extract email addresses", op_extract_emails},
    {"extract_domains", NULL, "Extractors", "[display_total=false] [sort=false] [unique=false]", "Extract domain names", op_extract_domains},
    {"extract_ip_addresses", "extract_ips", "Extractors", "[ipv4=true] [ipv6=false] [remove_local=false] [display_total=false] [sort=false] [unique=false]",
     "Extract IP addresses", op_extract_ips},
    {"extract_mac_addresses", "extract_macs", "Extractors", "[display_total=false] [sort=false] [unique=false]", "Extract MAC addresses", op_extract_mac},
    {"extract_file_paths", NULL, "Extractors", "[windows=true] [unix=true] [display_total=false] [sort=false] [unique=false]", "Extract file paths", op_extract_file_paths},
    {"extract_dates", NULL, "Extractors", "[display_total=false] [sort=false] [unique=false]", "Extract dates (yyyy-mm-dd, dd/mm/yyyy, mm/dd/yyyy)", op_extract_dates},
    {"extract_hashes", NULL, "Extractors", "[display_total=false] [sort=false] [unique=false]", "Extract MD5/SHA1/SHA256/SHA512-looking hex strings", op_extract_hashes},
    {"strings", NULL, "Extractors",
     "[encoding=Single byte|16-bit littleendian|16-bit bigendian|All] [min_length=4] [match=All printable chars|Alphanumeric + punctuation] [display_total=false] [sort=false] [unique=false]",
     "Extract printable strings (like strings(1))", op_strings},
    {"defang_url", "defang", "Networking", "[escape_dots=true] [escape_http=true] [escape_://=true]", "Make URLs non-clickable (hxxp, [.])", op_defang_url},
    {"fang_url", "refang", "Networking", "", "Undo URL defanging", op_fang_url},
    {"defang_ip_addresses", "defang_ip", "Networking", "", "Replace dots in IPv4 addresses with [.]", op_defang_ip},
    {"convert_to_nato_alphabet", "nato", "Text", "", "Spell letters/digits with the NATO alphabet", op_nato},
    {"remove_diacritics", NULL, "Text", "", "Strip accents from Latin letters", op_remove_diacritics},
    {"expand_alphabet_range", NULL, "Text", "[delimiter='']", "Expand ranges like a-z0-9", op_expand_alphabet_range},
    {"levenshtein_distance", "levenshtein", "Text", "[delimiter=Line feed]", "Edit distance between two lines", op_levenshtein},
    {"hamming_distance", "hamming", "Text", "[delimiter=\\n\\n] [unit=Byte|Bit]", "Hamming distance between two equal-length samples", op_hamming},
    {"get_all_casings", NULL, "Text", "", "Every upper/lower case permutation", op_get_all_casings},
    {"length", "len wc", "Text", "[unit=Bytes|Characters|Lines|Words]", "Count bytes, characters, lines or words", op_length},
    {NULL, NULL, NULL, NULL, NULL, NULL},
};
