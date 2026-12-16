/* mini-cyberchef: DEFLATE (RFC 1951) compressor and decompressor */
#define _GNU_SOURCE
#include "mcc.h"

#include <stdlib.h>
#include <string.h>

/* ======================= shared tables ======================= */
static const uint16_t LEN_BASE[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                      31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const uint8_t LEN_EXTRA[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static const uint16_t DIST_BASE[30] = {1,   2,   3,   4,   5,   7,    9,    13,   17,   25,   33,   49,   65,    97,    129,
                                       193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
static const uint8_t DIST_EXTRA[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
static const uint8_t CL_ORDER[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};

/* ======================= inflate ======================= */
typedef struct {
    const uint8_t *in;
    size_t inlen, pos;
    uint32_t bitbuf;
    int bitcnt;
    buf_t *out;
    size_t out_start;
    int err;
} inf_state;

typedef struct {
    short count[16];
    short symbol[288];
} huff;

static int getbits(inf_state *s, int need)
{
    uint32_t val = s->bitbuf;
    while (s->bitcnt < need) {
        if (s->pos >= s->inlen) {
            s->err = 1;
            return 0;
        }
        val |= (uint32_t)s->in[s->pos++] << s->bitcnt;
        s->bitcnt += 8;
    }
    s->bitbuf = val >> need;
    s->bitcnt -= need;
    return (int)(val & ((1u << need) - 1));
}

static int decode_sym(inf_state *s, const huff *h)
{
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= 15; len++) {
        code |= getbits(s, 1);
        if (s->err)
            return -1;
        int count = h->count[len];
        if (code - count < first)
            return h->symbol[index + (code - first)];
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

static int construct(huff *h, const short *length, int n)
{
    short offs[16];
    for (int len = 0; len <= 15; len++)
        h->count[len] = 0;
    for (int sym = 0; sym < n; sym++)
        h->count[length[sym]]++;
    if (h->count[0] == n)
        return 0;
    int left = 1;
    for (int len = 1; len <= 15; len++) {
        left <<= 1;
        left -= h->count[len];
        if (left < 0)
            return left;
    }
    offs[1] = 0;
    for (int len = 1; len < 15; len++)
        offs[len + 1] = (short)(offs[len] + h->count[len]);
    for (int sym = 0; sym < n; sym++)
        if (length[sym])
            h->symbol[offs[length[sym]]++] = (short)sym;
    return left;
}

static int inflate_codes(inf_state *s, const huff *lencode, const huff *distcode)
{
    for (;;) {
        int sym = decode_sym(s, lencode);
        if (sym < 0)
            return -10;
        if (sym < 256) {
            buf_putc(s->out, sym);
        } else if (sym == 256) {
            return 0;
        } else {
            sym -= 257;
            if (sym >= 29)
                return -10;
            int len = LEN_BASE[sym] + getbits(s, LEN_EXTRA[sym]);
            int dsym = decode_sym(s, distcode);
            if (dsym < 0 || dsym >= 30)
                return -11;
            size_t dist = DIST_BASE[dsym] + (size_t)getbits(s, DIST_EXTRA[dsym]);
            if (s->err)
                return -2;
            if (dist > s->out->n - s->out_start)
                return -11;
            buf_reserve(s->out, (size_t)len);
            uint8_t *o = s->out->p;
            size_t from = s->out->n - dist;
            for (int k = 0; k < len; k++)
                o[s->out->n++] = o[from + (size_t)k];
        }
        if (s->err)
            return -2;
    }
}

static int inflate_stored(inf_state *s)
{
    s->bitbuf = 0;
    s->bitcnt = 0;
    if (s->pos + 4 > s->inlen)
        return -2;
    unsigned len = s->in[s->pos] | s->in[s->pos + 1] << 8;
    unsigned nlen = s->in[s->pos + 2] | s->in[s->pos + 3] << 8;
    s->pos += 4;
    if (len != (~nlen & 0xffff))
        return -2;
    if (s->pos + len > s->inlen)
        return -2;
    buf_put(s->out, s->in + s->pos, len);
    s->pos += len;
    return 0;
}

static int inflate_fixed(inf_state *s)
{
    static huff lencode, distcode;
    static int built;
    if (!built) {
        short lengths[288];
        int sym = 0;
        for (; sym < 144; sym++)
            lengths[sym] = 8;
        for (; sym < 256; sym++)
            lengths[sym] = 9;
        for (; sym < 280; sym++)
            lengths[sym] = 7;
        for (; sym < 288; sym++)
            lengths[sym] = 8;
        construct(&lencode, lengths, 288);
        for (sym = 0; sym < 30; sym++)
            lengths[sym] = 5;
        construct(&distcode, lengths, 30);
        built = 1;
    }
    return inflate_codes(s, &lencode, &distcode);
}

static int inflate_dynamic(inf_state *s)
{
    short lengths[320];
    huff lencode, distcode;
    int nlen = getbits(s, 5) + 257, ndist = getbits(s, 5) + 1, ncode = getbits(s, 4) + 4;
    if (s->err)
        return -2;
    if (nlen > 286 || ndist > 30)
        return -3;
    int idx;
    for (idx = 0; idx < ncode; idx++)
        lengths[CL_ORDER[idx]] = (short)getbits(s, 3);
    for (; idx < 19; idx++)
        lengths[CL_ORDER[idx]] = 0;
    if (s->err)
        return -2;
    if (construct(&lencode, lengths, 19) != 0)
        return -4;
    idx = 0;
    while (idx < nlen + ndist) {
        int sym = decode_sym(s, &lencode);
        if (sym < 0)
            return -5;
        if (sym < 16) {
            lengths[idx++] = (short)sym;
        } else {
            int len = 0, rep;
            if (sym == 16) {
                if (idx == 0)
                    return -5;
                len = lengths[idx - 1];
                rep = 3 + getbits(s, 2);
            } else if (sym == 17) {
                rep = 3 + getbits(s, 3);
            } else {
                rep = 11 + getbits(s, 7);
            }
            if (idx + rep > nlen + ndist)
                return -6;
            while (rep--)
                lengths[idx++] = (short)len;
        }
    }
    if (lengths[256] == 0)
        return -9;
    int err = construct(&lencode, lengths, nlen);
    if (err < 0 || (err > 0 && nlen - lencode.count[0] != 1))
        return -7;
    err = construct(&distcode, lengths + nlen, ndist);
    if (err < 0 || (err > 0 && ndist - distcode.count[0] != 1))
        return -8;
    return inflate_codes(s, &lencode, &distcode);
}

/* Returns 0 on success; *consumed = input bytes used (rounded up to a whole byte). */
int inflate_raw(const uint8_t *in, size_t n, buf_t *out, size_t *consumed)
{
    inf_state s = {in, n, 0, 0, 0, out, out->n, 0};
    int last, err;
    do {
        last = getbits(&s, 1);
        int type = getbits(&s, 2);
        if (s.err)
            return -2;
        if (type == 0)
            err = inflate_stored(&s);
        else if (type == 1)
            err = inflate_fixed(&s);
        else if (type == 2)
            err = inflate_dynamic(&s);
        else
            err = -1;
        if (err)
            return err;
    } while (!last);
    if (consumed)
        *consumed = s.pos;
    return 0;
}

/* ======================= deflate ======================= */
typedef struct {
    buf_t *out;
    uint64_t bitbuf;
    int bitcnt;
} bitw;

static void putbits(bitw *w, uint32_t v, int n)
{
    w->bitbuf |= (uint64_t)v << w->bitcnt;
    w->bitcnt += n;
    while (w->bitcnt >= 8) {
        buf_putc(w->out, (int)(w->bitbuf & 0xFF));
        w->bitbuf >>= 8;
        w->bitcnt -= 8;
    }
}

static void flush_bits(bitw *w)
{
    if (w->bitcnt > 0)
        buf_putc(w->out, (int)(w->bitbuf & 0xFF));
    w->bitbuf = 0;
    w->bitcnt = 0;
}

static uint32_t revbits(uint32_t v, int n)
{
    uint32_t r = 0;
    for (int i = 0; i < n; i++) {
        r = (r << 1) | (v & 1);
        v >>= 1;
    }
    return r;
}

/* Build Huffman code lengths (max `limit` bits) for n symbols with the given frequencies. */
void huff_build_lengths(const uint32_t *freq0, int n, int limit, uint8_t *len)
{
    uint32_t *freq = xmalloc((size_t)n * sizeof *freq);
    memcpy(freq, freq0, (size_t)n * sizeof *freq);
    int *nodes_l = xmalloc(2 * (size_t)n * sizeof(int)), *nodes_r = xmalloc(2 * (size_t)n * sizeof(int));
    uint64_t *w = xmalloc(2 * (size_t)n * sizeof(uint64_t));
    int *parent = xmalloc(2 * (size_t)n * sizeof(int));
    int *heap = xmalloc(2 * (size_t)n * sizeof(int));
    for (;;) {
        memset(len, 0, (size_t)n);
        int used = 0, only = -1;
        for (int i = 0; i < n; i++)
            if (freq[i]) {
                used++;
                only = i;
            }
        if (used == 0)
            break;
        if (used == 1) {
            len[only] = 1;
            break;
        }
        /* simple O(n^2)-free heap of node indices ordered by weight */
        int hn = 0, nn = n;
        for (int i = 0; i < n; i++) {
            w[i] = freq[i];
            parent[i] = -1;
        }
#define HLESS(a, b) (w[a] < w[b] || (w[a] == w[b] && (a) < (b)))
        for (int i = 0; i < n; i++) {
            if (!freq[i])
                continue;
            int k = hn++;
            heap[k] = i;
            while (k && HLESS(heap[k], heap[(k - 1) / 2])) {
                int t = heap[k];
                heap[k] = heap[(k - 1) / 2];
                heap[(k - 1) / 2] = t;
                k = (k - 1) / 2;
            }
        }
        while (hn > 1) {
            int pick[2];
            for (int q = 0; q < 2; q++) {
                pick[q] = heap[0];
                heap[0] = heap[--hn];
                int k = 0;
                for (;;) {
                    int l = 2 * k + 1, r = l + 1, m = k;
                    if (l < hn && HLESS(heap[l], heap[m]))
                        m = l;
                    if (r < hn && HLESS(heap[r], heap[m]))
                        m = r;
                    if (m == k)
                        break;
                    int t = heap[k];
                    heap[k] = heap[m];
                    heap[m] = t;
                    k = m;
                }
            }
            int node = nn++;
            w[node] = w[pick[0]] + w[pick[1]];
            nodes_l[node] = pick[0];
            nodes_r[node] = pick[1];
            parent[node] = -1;
            parent[pick[0]] = node;
            parent[pick[1]] = node;
            int k = hn++;
            heap[k] = node;
            while (k && HLESS(heap[k], heap[(k - 1) / 2])) {
                int t = heap[k];
                heap[k] = heap[(k - 1) / 2];
                heap[(k - 1) / 2] = t;
                k = (k - 1) / 2;
            }
        }
#undef HLESS
        int maxlen = 0;
        for (int i = 0; i < n; i++) {
            if (!freq[i])
                continue;
            int d = 0;
            for (int p = parent[i]; p >= 0; p = parent[p])
                d++;
            len[i] = (uint8_t)(d > 255 ? 255 : d);
            if (d > maxlen)
                maxlen = d;
        }
        if (maxlen <= limit)
            break;
        for (int i = 0; i < n; i++)
            if (freq[i])
                freq[i] = (freq[i] >> 1) | 1;
    }
    (void)nodes_l;
    (void)nodes_r;
    free(freq);
    free(nodes_l);
    free(nodes_r);
    free(w);
    free(parent);
    free(heap);
}

static void lengths_to_codes(const uint8_t *len, int n, uint32_t *codes)
{
    int count[16] = {0};
    uint32_t next[16];
    for (int i = 0; i < n; i++)
        count[len[i]]++;
    count[0] = 0;
    uint32_t code = 0;
    for (int b = 1; b < 16; b++) {
        code = (code + (uint32_t)count[b - 1]) << 1;
        next[b] = code;
    }
    for (int i = 0; i < n; i++)
        if (len[i])
            codes[i] = revbits(next[len[i]]++, len[i]);
}

typedef struct {
    uint16_t litlen; /* 0..285 */
    uint16_t dist;   /* 0 for literal */
    uint16_t len;
} sym_t;

static int len_code(int len)
{
    int c = 0;
    while (c < 28 && LEN_BASE[c + 1] <= len)
        c++;
    return c;
}

static int dist_code(int d)
{
    int c = 0;
    while (c < 29 && DIST_BASE[c + 1] <= d)
        c++;
    return c;
}

static void emit_block(bitw *w, const sym_t *syms, size_t ns, const uint8_t *raw, size_t rawlen, int final,
                       int force_stored)
{
    uint32_t lf[286] = {0}, df[30] = {0};
    for (size_t i = 0; i < ns; i++) {
        lf[syms[i].litlen]++;
        if (syms[i].dist)
            df[dist_code(syms[i].dist)]++;
    }
    lf[256]++;
    uint8_t ll[286], dl[30];
    huff_build_lengths(lf, 286, 15, ll);
    huff_build_lengths(df, 30, 15, dl);
    int ndl = 0;
    for (int i = 0; i < 30; i++)
        if (dl[i])
            ndl++;
    if (ndl == 0)
        dl[0] = 1;
    int hlit = 286;
    while (hlit > 257 && !ll[hlit - 1])
        hlit--;
    int hdist = 30;
    while (hdist > 1 && !dl[hdist - 1])
        hdist--;
    /* run-length encode the combined code lengths */
    uint8_t all[316];
    memcpy(all, ll, (size_t)hlit);
    memcpy(all + hlit, dl, (size_t)hdist);
    int total = hlit + hdist;
    uint8_t rle_sym[316], rle_extra[316];
    int nr = 0;
    for (int i = 0; i < total;) {
        int v = all[i], run = 1;
        while (i + run < total && all[i + run] == v)
            run++;
        if (v == 0 && run >= 3) {
            int r = run > 138 ? 138 : run;
            if (r >= 11) {
                rle_sym[nr] = 18;
                rle_extra[nr++] = (uint8_t)(r - 11);
            } else {
                rle_sym[nr] = 17;
                rle_extra[nr++] = (uint8_t)(r - 3);
            }
            i += r;
        } else if (v != 0 && run >= 4) {
            rle_sym[nr] = (uint8_t)v;
            rle_extra[nr++] = 0;
            int r = run - 1 > 6 ? 6 : run - 1;
            rle_sym[nr] = 16;
            rle_extra[nr++] = (uint8_t)(r - 3);
            i += 1 + r;
        } else {
            rle_sym[nr] = (uint8_t)v;
            rle_extra[nr++] = 0;
            i++;
        }
    }
    uint32_t cf[19] = {0};
    for (int i = 0; i < nr; i++)
        cf[rle_sym[i]]++;
    uint8_t cl[19];
    huff_build_lengths(cf, 19, 7, cl);
    int hclen = 19;
    while (hclen > 4 && !cl[CL_ORDER[hclen - 1]])
        hclen--;
    /* cost estimates in bits */
    uint64_t dyn = 3 + 5 + 5 + 4 + 3 * (uint64_t)hclen;
    for (int i = 0; i < nr; i++)
        dyn += cl[rle_sym[i]] + (rle_sym[i] == 16 ? 2 : rle_sym[i] == 17 ? 3 : rle_sym[i] == 18 ? 7 : 0);
    uint64_t fix = 3;
    for (size_t i = 0; i < ns; i++) {
        int s = syms[i].litlen;
        fix += s < 144 ? 8 : s < 256 ? 9 : s < 280 ? 7 : 8;
        dyn += ll[s];
        if (syms[i].dist) {
            int lc = s - 257;
            int dc = dist_code(syms[i].dist);
            fix += LEN_EXTRA[lc] + 5 + DIST_EXTRA[dc];
            dyn += LEN_EXTRA[lc] + dl[dc] + DIST_EXTRA[dc];
        }
    }
    dyn += ll[256];
    fix += 7;
    uint64_t stored = 0;
    {
        size_t blocks = rawlen ? (rawlen + 65534) / 65535 : 1;
        stored = (uint64_t)rawlen * 8 + blocks * 40 + 8;
    }
    if (force_stored || (stored <= dyn && stored <= fix)) {
        size_t off = 0;
        do {
            size_t k = rawlen - off > 65535 ? 65535 : rawlen - off;
            int last = final && off + k == rawlen;
            putbits(w, (uint32_t)last, 1);
            putbits(w, 0, 2);
            flush_bits(w);
            buf_putc(w->out, (int)(k & 0xFF));
            buf_putc(w->out, (int)(k >> 8));
            buf_putc(w->out, (int)(~k & 0xFF));
            buf_putc(w->out, (int)((~k >> 8) & 0xFF));
            buf_put(w->out, raw + off, k);
            off += k;
        } while (off < rawlen);
        return;
    }
    uint32_t lc[286], dc[30];
    if (fix < dyn) {
        uint8_t fl[288], fd[30];
        for (int i = 0; i < 288; i++)
            fl[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
        for (int i = 0; i < 30; i++)
            fd[i] = 5;
        uint32_t flc[288];
        lengths_to_codes(fl, 288, flc);
        lengths_to_codes(fd, 30, dc);
        memcpy(ll, fl, 286);
        memcpy(lc, flc, sizeof lc);
        memcpy(dl, fd, 30);
        putbits(w, (uint32_t)final, 1);
        putbits(w, 1, 2);
    } else {
        lengths_to_codes(ll, 286, lc);
        lengths_to_codes(dl, 30, dc);
        uint32_t cc[19];
        lengths_to_codes(cl, 19, cc);
        putbits(w, (uint32_t)final, 1);
        putbits(w, 2, 2);
        putbits(w, (uint32_t)(hlit - 257), 5);
        putbits(w, (uint32_t)(hdist - 1), 5);
        putbits(w, (uint32_t)(hclen - 4), 4);
        for (int i = 0; i < hclen; i++)
            putbits(w, cl[CL_ORDER[i]], 3);
        for (int i = 0; i < nr; i++) {
            putbits(w, cc[rle_sym[i]], cl[rle_sym[i]]);
            if (rle_sym[i] == 16)
                putbits(w, rle_extra[i], 2);
            else if (rle_sym[i] == 17)
                putbits(w, rle_extra[i], 3);
            else if (rle_sym[i] == 18)
                putbits(w, rle_extra[i], 7);
        }
    }
    for (size_t i = 0; i < ns; i++) {
        int s = syms[i].litlen;
        putbits(w, lc[s], ll[s]);
        if (syms[i].dist) {
            int lcode = s - 257;
            putbits(w, (uint32_t)(syms[i].len - LEN_BASE[lcode]), LEN_EXTRA[lcode]);
            int d = dist_code(syms[i].dist);
            putbits(w, dc[d], dl[d]);
            putbits(w, (uint32_t)(syms[i].dist - DIST_BASE[d]), DIST_EXTRA[d]);
        }
    }
    putbits(w, lc[256], ll[256]);
}

#define WSIZE 32768
#define HBITS 15
#define HSIZE (1 << HBITS)

static uint32_t hash3(const uint8_t *p)
{
    return ((uint32_t)p[0] << 10 ^ (uint32_t)p[1] << 5 ^ p[2]) & (HSIZE - 1);
}

void deflate_raw(const uint8_t *in, size_t n, buf_t *out, int level)
{
    bitw w = {out, 0, 0};
    if (level <= 0) {
        emit_block(&w, NULL, 0, in, n, 1, 1);
        flush_bits(&w);
        return;
    }
    if (level > 9)
        level = 9;
    static const int chains[10] = {0, 4, 8, 16, 32, 64, 128, 256, 1024, 4096};
    static const int nices[10] = {0, 8, 16, 32, 64, 128, 128, 258, 258, 258};
    int max_chain = chains[level], nice = nices[level], lazy = level >= 4;
    int64_t *head = xmalloc(HSIZE * sizeof *head);
    int64_t *prev = xmalloc(WSIZE * sizeof *prev);
    for (int i = 0; i < HSIZE; i++)
        head[i] = -1;
    size_t cap = 65536;
    sym_t *syms = xmalloc(cap * sizeof *syms);
    size_t ns = 0, block_start = 0;
    size_t i = 0;
#define INSERT(pos)                                                                                                    \
    do {                                                                                                           \
        if ((pos) + 2 < n) {                                                                                       \
            uint32_t h_ = hash3(in + (pos));                                                                       \
            prev[(pos) & (WSIZE - 1)] = head[h_];                                                                  \
            head[h_] = (int64_t)(pos);                                                                             \
        }                                                                                                          \
    } while (0)
    while (i < n) {
        int best_len = 0;
        size_t best_dist = 0;
        if (i + 2 < n) {
            int64_t cand = head[hash3(in + i)];
            int chain = max_chain;
            size_t maxlen = n - i < 258 ? n - i : 258;
            while (cand >= 0 && i - (size_t)cand <= WSIZE - 1 && chain--) {
                const uint8_t *a = in + cand, *b = in + i;
                if (a[best_len] == b[best_len] && a[0] == b[0]) {
                    size_t l = 0;
                    while (l < maxlen && a[l] == b[l])
                        l++;
                    if ((int)l > best_len) {
                        best_len = (int)l;
                        best_dist = i - (size_t)cand;
                        if ((int)l >= nice)
                            break;
                    }
                }
                int64_t nx = prev[cand & (WSIZE - 1)];
                if (nx >= cand)
                    break;
                cand = nx;
            }
        }
        if (best_len >= 3 && lazy && i + 3 < n && best_len < nice) {
            /* one step lazy evaluation: is a longer match available at i+1? */
            INSERT(i);
            int64_t cand = head[hash3(in + i + 1)];
            int chain = max_chain / 2 + 1, nl = 0;
            size_t maxlen = n - i - 1 < 258 ? n - i - 1 : 258;
            while (cand >= 0 && i + 1 - (size_t)cand <= WSIZE - 1 && chain--) {
                const uint8_t *a = in + cand, *b = in + i + 1;
                size_t l = 0;
                while (l < maxlen && a[l] == b[l])
                    l++;
                if ((int)l > nl)
                    nl = (int)l;
                int64_t nx = prev[cand & (WSIZE - 1)];
                if (nx >= cand)
                    break;
                cand = nx;
            }
            if (nl > best_len) {
                syms[ns++] = (sym_t){in[i], 0, 0};
                i++;
                goto check_block;
            }
            /* emit match at i (position i already inserted) */
            syms[ns++] = (sym_t){(uint16_t)(257 + len_code(best_len)), (uint16_t)best_dist, (uint16_t)best_len};
            for (int k = 1; k < best_len; k++)
                INSERT(i + (size_t)k);
            i += (size_t)best_len;
            goto check_block;
        }
        if (best_len >= 3) {
            syms[ns++] = (sym_t){(uint16_t)(257 + len_code(best_len)), (uint16_t)best_dist, (uint16_t)best_len};
            for (int k = 0; k < best_len; k++)
                INSERT(i + (size_t)k);
            i += (size_t)best_len;
        } else {
            INSERT(i);
            syms[ns++] = (sym_t){in[i], 0, 0};
            i++;
        }
    check_block:
        if (ns >= cap - 2) {
            emit_block(&w, syms, ns, in + block_start, i - block_start, 0, 0);
            ns = 0;
            block_start = i;
        }
    }
#undef INSERT
    emit_block(&w, syms, ns, in + block_start, n - block_start, 1, 0);
    flush_bits(&w);
    free(head);
    free(prev);
    free(syms);
}
