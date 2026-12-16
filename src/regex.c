/* mini-cyberchef: small backtracking regex engine with JavaScript-like syntax.
 *
 * Supported: literals, ., [classes] incl. ranges, negation, \d\w\s\D\W\S and [:posix:] inside,
 * anchors ^ $ \b \B, groups ( ) (?: ) (?<name> ), alternation |, quantifiers * + ? {n} {n,} {n,m}
 * with lazy variants, backreferences \1..\99, lookahead (?= ) (?! ), escapes \n\r\t\f\v\0\xHH\uHHHH\cX.
 * Flags: RX_ICASE, RX_MULTILINE (^ $ match at line breaks), RX_DOTALL (. matches \n).
 * Matching is byte oriented and uses an explicit backtracking stack (no recursion on input length).
 */
#define _GNU_SOURCE
#include "regex.h"
#include "mcc.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { N_CHAR, N_ANY, N_CLASS, N_BOL, N_EOL, N_WORDB, N_NWORDB, N_GROUP, N_ALT, N_SEQ, N_REP, N_BACKREF, N_LOOK };

typedef struct node {
    int type;
    int c;            /* N_CHAR char, N_GROUP capture index (-1 = none), N_BACKREF index, N_LOOK negated */
    int cls;          /* N_CLASS index */
    int min, max;     /* N_REP; max -1 = infinity */
    int greedy;
    struct node **kids;
    int nkids;
} node;

enum { I_CHAR, I_ANY, I_ANYNL, I_CLASS, I_SPLIT, I_JMP, I_SAVE, I_MATCH, I_BOL, I_EOL, I_WORDB, I_NWORDB,
       I_BACKREF, I_PMARK, I_PCHECK, I_LOOK };

typedef struct {
    int op;
    int x, y;
} instr;

struct rx {
    instr *code;
    int ncode, capcode;
    uint8_t (*classes)[32];
    int nclasses;
    int ngroups;   /* capture groups, not counting group 0 */
    int nregs;     /* progress registers */
    int flags;
    int first_char; /* literal first byte for fast scanning, or -1 */
};

typedef struct {
    const char *p;
    int flags;
    rx_t *rx;
    char *err;
    size_t errlen;
    int failed;
} pstate;

static void perror_rx(pstate *ps, const char *msg)
{
    if (!ps->failed)
        snprintf(ps->err, ps->errlen, "%s", msg);
    ps->failed = 1;
}

static node *mk(int type)
{
    node *n = xcalloc(1, sizeof *n);
    n->type = type;
    n->c = -1;
    return n;
}

static void add_kid(node *n, node *k)
{
    n->kids = xrealloc(n->kids, (size_t)(n->nkids + 1) * sizeof *n->kids);
    n->kids[n->nkids++] = k;
}

static int new_class(rx_t *rx)
{
    rx->classes = xrealloc(rx->classes, (size_t)(rx->nclasses + 1) * sizeof *rx->classes);
    memset(rx->classes[rx->nclasses], 0, 32);
    return rx->nclasses++;
}

static void cls_set(uint8_t *bm, int c)
{
    bm[c >> 3] |= (uint8_t)(1 << (c & 7));
}

static int cls_has(const uint8_t *bm, int c)
{
    return bm[c >> 3] >> (c & 7) & 1;
}

static void cls_add_shorthand(uint8_t *bm, int esc)
{
    for (int c = 0; c < 256; c++) {
        int in;
        switch (tolower(esc)) {
        case 'd': in = c >= '0' && c <= '9'; break;
        case 'w': in = isalnum(c) && c < 128 ? 1 : c == '_'; break;
        default: in = c == ' ' || (c >= 9 && c <= 13) || c == 0xA0; break; /* s */
        }
        if (isupper(esc))
            in = !in;
        if (in)
            cls_set(bm, c);
    }
}

static int parse_hex(const char **pp, int digits)
{
    int v = 0;
    for (int k = 0; k < digits; k++) {
        int h = hexval((unsigned char)(*pp)[k]);
        if (h < 0)
            return -1;
        v = v * 16 + h;
    }
    *pp += digits;
    return v;
}

/* Parse a single-character escape (after '\'); returns char value or -1 if not a char escape. */
static int char_escape(pstate *ps, int e)
{
    switch (e) {
    case 'n': return '\n';
    case 'r': return '\r';
    case 't': return '\t';
    case 'f': return '\f';
    case 'v': return '\v';
    case '0': return 0;
    case 'x': {
        int v = parse_hex(&ps->p, 2);
        if (v < 0) {
            perror_rx(ps, "bad \\x escape");
            return 0;
        }
        return v;
    }
    case 'u': {
        int v = parse_hex(&ps->p, 4);
        if (v < 0) {
            perror_rx(ps, "bad \\u escape");
            return 0;
        }
        return v > 255 ? '?' : v; /* byte engine: only Latin-1 code points */
    }
    case 'c':
        if (isalpha((unsigned char)*ps->p))
            return *ps->p++ & 31;
        return 'c';
    default: return e;
    }
}

static node *parse_alt(pstate *ps);

static node *parse_class(pstate *ps)
{
    node *n = mk(N_CLASS);
    n->cls = new_class(ps->rx);
    uint8_t bm[32] = {0};
    int neg = 0;
    if (*ps->p == '^') {
        neg = 1;
        ps->p++;
    }
    int first = 1;
    while (*ps->p && (*ps->p != ']' || first)) {
        first = 0;
        int lo;
        if (*ps->p == '[' && ps->p[1] == ':') {
            static const char *const names[] = {"alpha", "digit", "alnum", "space", "upper", "lower",
                                                "punct", "xdigit", "print", "graph", "cntrl", "blank", NULL};
            const char *e = strstr(ps->p + 2, ":]");
            if (e) {
                size_t l = (size_t)(e - ps->p - 2);
                int k;
                for (k = 0; names[k]; k++)
                    if (strlen(names[k]) == l && !strncmp(ps->p + 2, names[k], l))
                        break;
                if (names[k]) {
                    for (int c = 0; c < 128; c++) {
                        int in = 0;
                        switch (k) {
                        case 0: in = isalpha(c); break;
                        case 1: in = isdigit(c); break;
                        case 2: in = isalnum(c); break;
                        case 3: in = isspace(c); break;
                        case 4: in = isupper(c); break;
                        case 5: in = islower(c); break;
                        case 6: in = ispunct(c); break;
                        case 7: in = isxdigit(c); break;
                        case 8: in = isprint(c); break;
                        case 9: in = isgraph(c); break;
                        case 10: in = iscntrl(c); break;
                        default: in = c == ' ' || c == '\t'; break;
                        }
                        if (in)
                            cls_set(bm, c);
                    }
                    ps->p = e + 2;
                    continue;
                }
            }
        }
        if (*ps->p == '\\') {
            ps->p++;
            int e = (unsigned char)*ps->p++;
            if (!e) {
                perror_rx(ps, "trailing backslash in class");
                break;
            }
            if (strchr("dDwWsS", e)) {
                cls_add_shorthand(bm, e);
                continue;
            }
            lo = e == 'b' ? '\b' : char_escape(ps, e);
        } else {
            lo = (unsigned char)*ps->p++;
        }
        int hi = lo;
        if (*ps->p == '-' && ps->p[1] && ps->p[1] != ']') {
            ps->p++;
            if (*ps->p == '\\') {
                ps->p++;
                int e = (unsigned char)*ps->p++;
                hi = char_escape(ps, e);
            } else {
                hi = (unsigned char)*ps->p++;
            }
            if (hi < lo) {
                perror_rx(ps, "invalid range in character class");
                break;
            }
        }
        for (int c = lo; c <= hi; c++) {
            cls_set(bm, c);
            if (ps->flags & RX_ICASE) {
                cls_set(bm, tolower(c));
                cls_set(bm, toupper(c));
            }
        }
    }
    if (*ps->p != ']')
        perror_rx(ps, "missing ']'");
    else
        ps->p++;
    uint8_t *dst = ps->rx->classes[n->cls];
    for (int k = 0; k < 32; k++)
        dst[k] = neg ? (uint8_t)~bm[k] : bm[k];
    return n;
}

static node *parse_atom(pstate *ps)
{
    char c = *ps->p;
    if (c == '(') {
        ps->p++;
        node *g = mk(N_GROUP);
        if (*ps->p == '?') {
            ps->p++;
            if (*ps->p == ':') {
                ps->p++;
            } else if (*ps->p == '=' || *ps->p == '!') {
                g->type = N_LOOK;
                g->c = *ps->p == '!';
                ps->p++;
            } else if (*ps->p == '<' && ps->p[1] != '=' && ps->p[1] != '!') {
                const char *e = strchr(ps->p, '>');
                if (!e) {
                    perror_rx(ps, "bad named group");
                    return g;
                }
                ps->p = e + 1;
                g->c = ++ps->rx->ngroups;
            } else {
                perror_rx(ps, "unsupported group type (lookbehind is not supported)");
                return g;
            }
        } else {
            g->c = ++ps->rx->ngroups;
        }
        add_kid(g, parse_alt(ps));
        if (*ps->p != ')')
            perror_rx(ps, "missing ')'");
        else
            ps->p++;
        return g;
    }
    if (c == '[') {
        ps->p++;
        return parse_class(ps);
    }
    ps->p++;
    if (c == '.')
        return mk(N_ANY);
    if (c == '^')
        return mk(N_BOL);
    if (c == '$')
        return mk(N_EOL);
    if (c == '\\') {
        int e = (unsigned char)*ps->p++;
        if (!e) {
            perror_rx(ps, "trailing backslash");
            return mk(N_SEQ);
        }
        if (strchr("dDwWsS", e)) {
            node *n = mk(N_CLASS);
            n->cls = new_class(ps->rx);
            cls_add_shorthand(ps->rx->classes[n->cls], e);
            return n;
        }
        if (e == 'b')
            return mk(N_WORDB);
        if (e == 'B')
            return mk(N_NWORDB);
        if (e >= '1' && e <= '9') {
            int v = e - '0';
            if (isdigit((unsigned char)*ps->p) && v * 10 + (*ps->p - '0') <= 99)
                v = v * 10 + (*ps->p++ - '0');
            node *n = mk(N_BACKREF);
            n->c = v;
            return n;
        }
        node *n = mk(N_CHAR);
        n->c = char_escape(ps, e);
        return n;
    }
    node *n = mk(N_CHAR);
    n->c = (unsigned char)c;
    return n;
}

static int parse_quant(pstate *ps, int *mn, int *mx)
{
    char c = *ps->p;
    if (c == '*') {
        *mn = 0, *mx = -1;
        ps->p++;
        return 1;
    }
    if (c == '+') {
        *mn = 1, *mx = -1;
        ps->p++;
        return 1;
    }
    if (c == '?') {
        *mn = 0, *mx = 1;
        ps->p++;
        return 1;
    }
    if (c == '{' && isdigit((unsigned char)ps->p[1])) {
        const char *q = ps->p + 1;
        long a = strtol(q, (char **)&q, 10), b = a;
        if (*q == ',') {
            q++;
            if (*q == '}')
                b = -1;
            else if (isdigit((unsigned char)*q))
                b = strtol(q, (char **)&q, 10);
            else
                return 0;
        }
        if (*q != '}')
            return 0;
        if (a > 1000 || b > 1000 || (b >= 0 && b < a)) {
            perror_rx(ps, "bad or too large {n,m} quantifier (max 1000)");
            return 0;
        }
        *mn = (int)a, *mx = (int)b;
        ps->p = q + 1;
        return 1;
    }
    return 0;
}

static node *parse_seq(pstate *ps)
{
    node *seq = mk(N_SEQ);
    while (*ps->p && *ps->p != '|' && *ps->p != ')' && !ps->failed) {
        node *a = parse_atom(ps);
        int mn, mx;
        while (parse_quant(ps, &mn, &mx)) {
            node *r = mk(N_REP);
            r->min = mn;
            r->max = mx;
            r->greedy = 1;
            if (*ps->p == '?') {
                r->greedy = 0;
                ps->p++;
            }
            add_kid(r, a);
            a = r;
        }
        add_kid(seq, a);
    }
    return seq;
}

static node *parse_alt(pstate *ps)
{
    node *alt = mk(N_ALT);
    add_kid(alt, parse_seq(ps));
    while (*ps->p == '|' && !ps->failed) {
        ps->p++;
        add_kid(alt, parse_seq(ps));
    }
    return alt;
}

static void free_node(node *n)
{
    for (int k = 0; k < n->nkids; k++)
        free_node(n->kids[k]);
    free(n->kids);
    free(n);
}

/* ---------- code generation ---------- */
static int emit(rx_t *rx, int op, int x, int y)
{
    if (rx->ncode == rx->capcode) {
        rx->capcode = rx->capcode ? rx->capcode * 2 : 64;
        rx->code = xrealloc(rx->code, (size_t)rx->capcode * sizeof *rx->code);
    }
    if (rx->ncode > 2000000)
        die("regex too large");
    rx->code[rx->ncode] = (instr){op, x, y};
    return rx->ncode++;
}

static void gen(rx_t *rx, const node *n)
{
    switch (n->type) {
    case N_CHAR:
        if ((rx->flags & RX_ICASE) && isalpha(n->c)) {
            int ci = new_class(rx);
            cls_set(rx->classes[ci], tolower(n->c));
            cls_set(rx->classes[ci], toupper(n->c));
            emit(rx, I_CLASS, ci, 0);
        } else {
            emit(rx, I_CHAR, n->c, 0);
        }
        break;
    case N_ANY: emit(rx, rx->flags & RX_DOTALL ? I_ANY : I_ANYNL, 0, 0); break;
    case N_CLASS: emit(rx, I_CLASS, n->cls, 0); break;
    case N_BOL: emit(rx, I_BOL, 0, 0); break;
    case N_EOL: emit(rx, I_EOL, 0, 0); break;
    case N_WORDB: emit(rx, I_WORDB, 0, 0); break;
    case N_NWORDB: emit(rx, I_NWORDB, 0, 0); break;
    case N_BACKREF: emit(rx, I_BACKREF, n->c, 0); break;
    case N_SEQ:
        for (int k = 0; k < n->nkids; k++)
            gen(rx, n->kids[k]);
        break;
    case N_ALT: {
        if (n->nkids == 1) {
            gen(rx, n->kids[0]);
            break;
        }
        int *jumps = xmalloc((size_t)n->nkids * sizeof *jumps);
        for (int k = 0; k < n->nkids; k++) {
            if (k < n->nkids - 1) {
                int sp = emit(rx, I_SPLIT, 0, 0);
                rx->code[sp].x = rx->ncode;
                gen(rx, n->kids[k]);
                jumps[k] = emit(rx, I_JMP, 0, 0);
                rx->code[sp].y = rx->ncode;
            } else {
                gen(rx, n->kids[k]);
            }
        }
        for (int k = 0; k < n->nkids - 1; k++)
            rx->code[jumps[k]].x = rx->ncode;
        free(jumps);
        break;
    }
    case N_GROUP:
        if (n->c >= 0)
            emit(rx, I_SAVE, 2 * n->c, 0);
        gen(rx, n->kids[0]);
        if (n->c >= 0)
            emit(rx, I_SAVE, 2 * n->c + 1, 0);
        break;
    case N_LOOK: {
        int l = emit(rx, I_LOOK, n->c, 0);
        gen(rx, n->kids[0]);
        emit(rx, I_MATCH, 0, 0);
        rx->code[l].y = rx->ncode;
        break;
    }
    case N_REP: {
        const node *e = n->kids[0];
        for (int k = 0; k < n->min; k++)
            gen(rx, e);
        if (n->max < 0) {
            int reg = rx->nregs++;
            int l1 = emit(rx, I_SPLIT, 0, 0);
            int body = rx->ncode;
            emit(rx, I_PMARK, reg, 0);
            gen(rx, e);
            emit(rx, I_PCHECK, reg, 0);
            emit(rx, I_JMP, l1, 0);
            int out = rx->ncode;
            rx->code[l1].x = n->greedy ? body : out;
            rx->code[l1].y = n->greedy ? out : body;
        } else {
            int cnt = n->max - n->min;
            int *splits = xmalloc((size_t)(cnt ? cnt : 1) * sizeof *splits);
            for (int k = 0; k < cnt; k++) {
                splits[k] = emit(rx, I_SPLIT, 0, 0);
                rx->code[splits[k]].x = rx->ncode; /* temporarily: body */
                gen(rx, e);
            }
            for (int k = 0; k < cnt; k++) {
                int body = splits[k] + 1;
                rx->code[splits[k]].x = n->greedy ? body : rx->ncode;
                rx->code[splits[k]].y = n->greedy ? rx->ncode : body;
            }
            free(splits);
        }
        break;
    }
    default: break;
    }
}

rx_t *rx_compile(const char *pattern, int flags, char *err, size_t errlen)
{
    rx_t *rx = xcalloc(1, sizeof *rx);
    rx->flags = flags;
    pstate ps = {pattern, flags, rx, err, errlen, 0};
    node *root = parse_alt(&ps);
    if (!ps.failed && *ps.p)
        perror_rx(&ps, *ps.p == ')' ? "unmatched ')'" : "unexpected character");
    if (ps.failed) {
        free_node(root);
        rx_free(rx);
        return NULL;
    }
    emit(rx, I_SAVE, 0, 0);
    gen(rx, root);
    emit(rx, I_SAVE, 1, 0);
    emit(rx, I_MATCH, 0, 0);
    /* literal first char optimisation */
    rx->first_char = -1;
    if (rx->ncode > 1 && rx->code[1].op == I_CHAR)
        rx->first_char = rx->code[1].x;
    free_node(root);
    return rx;
}

void rx_free(rx_t *rx)
{
    if (!rx)
        return;
    free(rx->code);
    free(rx->classes);
    free(rx);
}

int rx_ngroups(const rx_t *rx)
{
    return rx->ngroups;
}

/* ---------- matching ---------- */
typedef struct {
    int kind; /* 0 = branch, 1 = restore capture slot, 2 = restore progress register */
    int pc;
    long a, b;
} bt;

typedef struct {
    const rx_t *rx;
    const uint8_t *s;
    size_t n;
    long *caps;
    long *regs;
    bt *stack;
    size_t sp, cap;
} vm;

static void push(vm *m, int kind, int pc, long a, long b)
{
    if (m->sp == m->cap) {
        m->cap = m->cap ? m->cap * 2 : 256;
        if (m->cap > ((size_t)1 << 28))
            die("regex backtracking limit exceeded");
        m->stack = xrealloc(m->stack, m->cap * sizeof *m->stack);
    }
    m->stack[m->sp++] = (bt){kind, pc, a, b};
}

static int is_word(const vm *m, long i)
{
    if (i < 0 || (size_t)i >= m->n)
        return 0;
    int c = m->s[i];
    return isalnum(c) || c == '_';
}

/* Runs from pc at position pos; returns end position or -1. Stack entries above `base` belong to us. */
static long run(vm *m, int pc, long pos)
{
    const instr *code = m->rx->code;
    size_t base = m->sp;
    int multi = m->rx->flags & RX_MULTILINE;
    for (;;) {
        const instr *in = &code[pc];
        int ok = 1;
        switch (in->op) {
        case I_CHAR:
            if ((size_t)pos < m->n && m->s[pos] == in->x) {
                pos++;
                pc++;
            } else {
                ok = 0;
            }
            break;
        case I_ANY:
            if ((size_t)pos < m->n) {
                pos++;
                pc++;
            } else {
                ok = 0;
            }
            break;
        case I_ANYNL:
            if ((size_t)pos < m->n && m->s[pos] != '\n' && m->s[pos] != '\r') {
                pos++;
                pc++;
            } else {
                ok = 0;
            }
            break;
        case I_CLASS:
            if ((size_t)pos < m->n && cls_has(m->rx->classes[in->x], m->s[pos])) {
                pos++;
                pc++;
            } else {
                ok = 0;
            }
            break;
        case I_SPLIT:
            push(m, 0, in->y, pos, 0);
            pc = in->x;
            break;
        case I_JMP: pc = in->x; break;
        case I_SAVE:
            push(m, 1, 0, in->x, m->caps[in->x]);
            m->caps[in->x] = pos;
            pc++;
            break;
        case I_PMARK:
            push(m, 2, 0, in->x, m->regs[in->x]);
            m->regs[in->x] = pos;
            pc++;
            break;
        case I_PCHECK:
            if (m->regs[in->x] == pos)
                ok = 0; /* empty iteration: stop looping */
            else
                pc++;
            break;
        case I_BOL:
            if (pos == 0 || (multi && (m->s[pos - 1] == '\n' || m->s[pos - 1] == '\r')))
                pc++;
            else
                ok = 0;
            break;
        case I_EOL:
            if ((size_t)pos == m->n || (multi && (m->s[pos] == '\n' || m->s[pos] == '\r')))
                pc++;
            else
                ok = 0;
            break;
        case I_WORDB:
        case I_NWORDB: {
            int b = is_word(m, pos - 1) != is_word(m, pos);
            if (b == (in->op == I_WORDB))
                pc++;
            else
                ok = 0;
            break;
        }
        case I_BACKREF: {
            int g = in->x;
            if (g > m->rx->ngroups) {
                ok = 0;
                break;
            }
            long st = m->caps[2 * g], en = m->caps[2 * g + 1];
            if (st < 0 || en < st) {
                pc++; /* unset group matches empty (JS semantics) */
                break;
            }
            long len = en - st;
            if ((size_t)(pos + len) > m->n) {
                ok = 0;
                break;
            }
            for (long k = 0; k < len && ok; k++) {
                int a = m->s[st + k], b = m->s[pos + k];
                if (m->rx->flags & RX_ICASE ? tolower(a) != tolower(b) : a != b)
                    ok = 0;
            }
            if (ok) {
                pos += len;
                pc++;
            }
            break;
        }
        case I_LOOK: {
            size_t save_sp = m->sp;
            long r = run(m, pc + 1, pos);
            int matched = r >= 0;
            if (in->x) { /* negative: undo any captures made inside */
                while (m->sp > save_sp) {
                    bt *t = &m->stack[--m->sp];
                    if (t->kind == 1)
                        m->caps[t->a] = t->b;
                    else if (t->kind == 2)
                        m->regs[t->a] = t->b;
                }
                matched = !matched;
            } else {
                /* drop branch points from the lookahead but keep capture undo records */
                size_t w = save_sp;
                for (size_t k = save_sp; k < m->sp; k++)
                    if (m->stack[k].kind != 0)
                        m->stack[w++] = m->stack[k];
                m->sp = w;
            }
            if (matched)
                pc = in->y;
            else
                ok = 0;
            break;
        }
        case I_MATCH: return pos;
        default: ok = 0; break;
        }
        if (ok)
            continue;
        /* backtrack */
        for (;;) {
            if (m->sp == base)
                return -1;
            bt *t = &m->stack[--m->sp];
            if (t->kind == 1) {
                m->caps[t->a] = t->b;
            } else if (t->kind == 2) {
                m->regs[t->a] = t->b;
            } else {
                pc = t->pc;
                pos = t->a;
                break;
            }
        }
    }
}

int rx_search(const rx_t *rx, const uint8_t *s, size_t n, size_t start, long *caps)
{
    vm m = {rx, s, n, caps, NULL, NULL, 0, 0};
    int nslots = 2 * (rx->ngroups + 1);
    m.regs = xcalloc((size_t)rx->nregs + 1, sizeof *m.regs);
    for (size_t st = start; st <= n; st++) {
        if (rx->first_char >= 0) {
            const uint8_t *q = st < n ? memchr(s + st, rx->first_char, n - st) : NULL;
            if (!q)
                break;
            st = (size_t)(q - s);
        }
        for (int k = 0; k < nslots; k++)
            caps[k] = -1;
        for (int k = 0; k < rx->nregs; k++)
            m.regs[k] = -1;
        m.sp = 0;
        long r = run(&m, 0, (long)st);
        if (r >= 0) {
            free(m.stack);
            free(m.regs);
            return 1;
        }
    }
    free(m.stack);
    free(m.regs);
    return 0;
}
