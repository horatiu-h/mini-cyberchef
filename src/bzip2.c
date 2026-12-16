/* mini-cyberchef: bzip2 compressor and decompressor */
#define _GNU_SOURCE
#include "mcc.h"

#include <stdlib.h>
#include <string.h>

/* bzip2 uses the non-reflected CRC-32 (poly 0x04C11DB7) */
static uint32_t BZ_CRC[256];
static void bz_crc_init(void)
{
    static int done;
    if (done)
        return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i << 24;
        for (int k = 0; k < 8; k++)
            c = c & 0x80000000u ? (c << 1) ^ 0x04C11DB7u : c << 1;
        BZ_CRC[i] = c;
    }
    done = 1;
}
#define BZ_UPDATE_CRC(crc, b) ((crc) = ((crc) << 8) ^ BZ_CRC[((crc) >> 24) ^ (uint8_t)(b)])

/* ======================= decompression ======================= */
typedef struct {
    const uint8_t *p;
    size_t n, pos;
    uint64_t bb;
    int bc;
    int eof;
} bitr;

static uint32_t rbits(bitr *r, int k)
{
    while (r->bc < k) {
        if (r->pos >= r->n) {
            r->eof = 1;
            r->bb <<= 8;
        } else {
            r->bb = (r->bb << 8) | r->p[r->pos++];
        }
        r->bc += 8;
    }
    r->bc -= k;
    return (uint32_t)(r->bb >> r->bc) & ((1u << k) - 1);
}

typedef struct {
    int count[21];
    int symbol[258];
    int minlen, maxlen;
} bz_huff;

static int bz_build(bz_huff *h, const uint8_t *len, int n)
{
    memset(h->count, 0, sizeof h->count);
    for (int i = 0; i < n; i++) {
        if (len[i] < 1 || len[i] > 20)
            return -1;
        h->count[len[i]]++;
    }
    int offs[22];
    offs[1] = 0;
    for (int l = 1; l <= 20; l++)
        offs[l + 1] = offs[l] + h->count[l];
    for (int i = 0; i < n; i++)
        h->symbol[offs[len[i]]++] = i;
    return 0;
}

static int bz_decode(bitr *r, const bz_huff *h)
{
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= 20; len++) {
        code |= (int)rbits(r, 1);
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

int bzip2_decompress(const uint8_t *in, size_t n, buf_t *out)
{
    bz_crc_init();
    bitr r = {in, n, 0, 0, 0, 0};
    uint32_t *tt = NULL;
    int ret = -1;
    int streams = 0;
    for (;;) {
        /* stream header */
        if (r.pos >= n && r.bc < 8)
            break;
        if (streams && r.n - r.pos < 4)
            break;
        uint32_t b = rbits(&r, 8), z = rbits(&r, 8), h = rbits(&r, 8), lvl = rbits(&r, 8);
        if (r.eof || b != 'B' || z != 'Z' || h != 'h' || lvl < '1' || lvl > '9') {
            if (streams)
                break; /* trailing garbage after a complete stream */
            goto done;
        }
        streams++;
        size_t maxblock = (lvl - '0') * 100000;
        free(tt);
        tt = xmalloc(maxblock * sizeof *tt);
        uint32_t combined = 0;
        for (;;) {
            uint64_t magic = (uint64_t)rbits(&r, 24) << 24 | rbits(&r, 24);
            uint32_t crc_stored = rbits(&r, 16) << 16;
            crc_stored |= rbits(&r, 16);
            if (magic == 0x177245385090ULL) {
                if (crc_stored != combined)
                    goto done;
                r.bc -= r.bc % 8; /* align to byte */
                break;
            }
            if (magic != 0x314159265359ULL || r.eof)
                goto done;
            if (rbits(&r, 1))
                goto done; /* randomised blocks are not supported */
            uint32_t orig = rbits(&r, 24);
            /* symbol map */
            uint32_t used16 = rbits(&r, 16);
            uint8_t seq2unseq[256];
            int ninuse = 0;
            for (int i = 0; i < 16; i++)
                if (used16 & (0x8000u >> i)) {
                    uint32_t bits = rbits(&r, 16);
                    for (int j = 0; j < 16; j++)
                        if (bits & (0x8000u >> j))
                            seq2unseq[ninuse++] = (uint8_t)(i * 16 + j);
                }
            if (!ninuse)
                goto done;
            int alpha = ninuse + 2;
            int ngroups = (int)rbits(&r, 3);
            int nsel = (int)rbits(&r, 15);
            if (ngroups < 2 || ngroups > 6 || nsel < 1)
                goto done;
            uint8_t *sel = xmalloc((size_t)nsel);
            uint8_t mtfg[6] = {0, 1, 2, 3, 4, 5};
            for (int i = 0; i < nsel; i++) {
                int j = 0;
                while (rbits(&r, 1)) {
                    if (++j >= ngroups) {
                        free(sel);
                        goto done;
                    }
                }
                uint8_t v = mtfg[j];
                for (; j > 0; j--)
                    mtfg[j] = mtfg[j - 1];
                mtfg[0] = v;
                sel[i] = v;
            }
            bz_huff tables[6];
            for (int t = 0; t < ngroups; t++) {
                uint8_t len[258];
                int cur = (int)rbits(&r, 5);
                for (int s = 0; s < alpha; s++) {
                    for (;;) {
                        if (cur < 1 || cur > 20) {
                            free(sel);
                            goto done;
                        }
                        if (!rbits(&r, 1))
                            break;
                        cur += rbits(&r, 1) ? -1 : 1;
                    }
                    len[s] = (uint8_t)cur;
                }
                if (bz_build(&tables[t], len, alpha)) {
                    free(sel);
                    goto done;
                }
            }
            /* MTF / RLE2 decode */
            uint8_t mtf[256];
            for (int i = 0; i < 256; i++)
                mtf[i] = (uint8_t)i;
            uint32_t counts[256] = {0};
            size_t nblock = 0;
            int group = 0, gleft = 0;
            uint32_t run = 0, runw = 1;
            int bad = 0;
            for (;;) {
                if (gleft == 0) {
                    if (group >= nsel) {
                        bad = 1;
                        break;
                    }
                    gleft = 50;
                    group++;
                }
                gleft--;
                int sym = bz_decode(&r, &tables[sel[group - 1]]);
                if (sym < 0 || r.eof) {
                    bad = 1;
                    break;
                }
                if (sym <= 1) {
                    run += runw << sym;
                    runw <<= 1;
                    if (run > maxblock) {
                        bad = 1;
                        break;
                    }
                    continue;
                }
                if (run) {
                    uint8_t ch = seq2unseq[mtf[0]];
                    if (nblock + run > maxblock) {
                        bad = 1;
                        break;
                    }
                    counts[ch] += run;
                    while (run--)
                        tt[nblock++] = ch;
                    run = 0;
                    runw = 1;
                }
                if (sym == alpha - 1)
                    break;
                int pos = sym - 1;
                uint8_t v = mtf[pos];
                memmove(mtf + 1, mtf, (size_t)pos);
                mtf[0] = v;
                uint8_t ch = seq2unseq[v];
                if (nblock >= maxblock) {
                    bad = 1;
                    break;
                }
                counts[ch]++;
                tt[nblock++] = ch;
            }
            free(sel);
            if (bad || orig >= nblock)
                goto done;
            /* inverse BWT */
            uint32_t cf[256], sum = 0;
            for (int i = 0; i < 256; i++) {
                cf[i] = sum;
                sum += counts[i];
            }
            for (size_t i = 0; i < nblock; i++) {
                uint8_t ch = (uint8_t)(tt[i] & 0xFF);
                tt[cf[ch]++] |= (uint32_t)i << 8;
            }
            uint32_t tpos = tt[orig] >> 8;
            uint32_t crc = 0xFFFFFFFFu;
            int last = -1, rl = 0;
            for (size_t i = 0; i < nblock; i++) {
                tpos = tt[tpos];
                uint8_t ch = (uint8_t)(tpos & 0xFF);
                tpos >>= 8;
                if (rl == 4) { /* run length byte */
                    for (int k = 0; k < ch; k++) {
                        buf_putc(out, last);
                        BZ_UPDATE_CRC(crc, last);
                    }
                    rl = 0;
                    last = -1;
                    continue;
                }
                if (ch == last) {
                    rl++;
                } else {
                    rl = 1;
                    last = ch;
                }
                buf_putc(out, ch);
                BZ_UPDATE_CRC(crc, ch);
            }
            crc = ~crc;
            if (crc != crc_stored)
                goto done;
            combined = ((combined << 1) | (combined >> 31)) ^ crc;
        }
    }
    ret = streams ? 0 : -1;
done:
    free(tt);
    return ret;
}

/* ======================= compression ======================= */
typedef struct {
    buf_t *out;
    uint64_t bb;
    int bc;
} bitwr;

static void wbits(bitwr *w, uint32_t v, int k)
{
    w->bb = (w->bb << k) | (v & ((1ULL << k) - 1));
    w->bc += k;
    while (w->bc >= 8) {
        w->bc -= 8;
        buf_putc(w->out, (int)((w->bb >> w->bc) & 0xFF));
    }
}

/* cyclic suffix sort by prefix doubling with counting sort: O(n log n), robust for repetitive data */
static void bwt_sort_doubling(const uint8_t *s, int n, int *p)
{
    int *c = xmalloc((size_t)n * sizeof(int)), *pn = xmalloc((size_t)n * sizeof(int)),
        *cn = xmalloc((size_t)n * sizeof(int));
    int cnt_size = n > 65536 ? n : 65536;
    int *cnt = xcalloc((size_t)cnt_size, sizeof(int));
    /* initial ranks from the first two bytes of each rotation (skips one doubling round) */
#define K2(i) ((int)s[i] << 8 | s[(i) + 1 < n ? (i) + 1 : 0])
    for (int i = 0; i < n; i++)
        cnt[K2(i)]++;
    for (int i = 1; i < 65536; i++)
        cnt[i] += cnt[i - 1];
    for (int i = n - 1; i >= 0; i--)
        p[--cnt[K2(i)]] = i;
    c[p[0]] = 0;
    int classes = 1;
    for (int i = 1; i < n; i++) {
        if (K2(p[i]) != K2(p[i - 1]))
            classes++;
        c[p[i]] = classes - 1;
    }
#undef K2
    for (int h = 1; (1 << h) < n && classes < n; h++) {
        int sh = 1 << h;
        for (int i = 0; i < n; i++) {
            pn[i] = p[i] - sh;
            if (pn[i] < 0)
                pn[i] += n;
        }
        memset(cnt, 0, (size_t)classes * sizeof(int));
        for (int i = 0; i < n; i++)
            cnt[c[pn[i]]]++;
        for (int i = 1; i < classes; i++)
            cnt[i] += cnt[i - 1];
        for (int i = n - 1; i >= 0; i--)
            p[--cnt[c[pn[i]]]] = pn[i];
        cn[p[0]] = 0;
        classes = 1;
        for (int i = 1; i < n; i++) {
            int q1 = p[i] + sh, q0 = p[i - 1] + sh;
            if (q1 >= n)
                q1 -= n;
            if (q0 >= n)
                q0 -= n;
            int a1 = c[p[i]], b1 = c[q1];
            int a0 = c[p[i - 1]], b0 = c[q0];
            if (a1 != a0 || b1 != b0)
                classes++;
            cn[p[i]] = classes - 1;
        }
        int *t = c;
        c = cn;
        cn = t;
    }
    free(c);
    free(pn);
    free(cn);
    free(cnt);
}

/* Fast path: radix sort on the first two bytes, then a multikey (ternary) quicksort of each bucket
 * comparing rotation bytes directly (a doubled copy of the block avoids wrap-around). Cache friendly and
 * fast on typical data. Gives up (returns 0) as soon as rotations share a prefix longer than BWT_DEPTH,
 * i.e. on highly repetitive input, where the doubling sort is used instead. */
#define BWT_DEPTH 2048
typedef struct {
    int lo, hi, d;
} bwt_frame;

static int bwt_sort_fast(const uint8_t *s, int n, int *p)
{
    uint8_t *s2 = xmalloc((size_t)n * 2 + 1);
    memcpy(s2, s, (size_t)n);
    memcpy(s2 + n, s, (size_t)n);
    int *cnt = xcalloc(65537, sizeof(int));
    for (int i = 0; i < n; i++)
        cnt[(s2[i] << 8 | s2[i + 1]) + 1]++;
    for (int i = 1; i <= 65536; i++)
        cnt[i] += cnt[i - 1];
    int *pos = xmalloc(65536 * sizeof(int));
    memcpy(pos, cnt, 65536 * sizeof(int));
    for (int i = 0; i < n; i++)
        p[pos[s2[i] << 8 | s2[i + 1]]++] = i;
    free(pos);
    int lim = n < BWT_DEPTH ? n : BWT_DEPTH; /* compare at most lim bytes of a rotation */
    int ok = 1;
    /* work budget (bytes examined), like bzip2's work factor: periodic data bails out early */
    long long budget = (long long)n * 40 + 100000;
    size_t cap = 256, sp = 0;
    bwt_frame *st = xmalloc(cap * sizeof *st);
    for (int b = 0; b < 65536 && ok; b++) {
        if (cnt[b + 1] - cnt[b] < 2)
            continue;
        st[sp++] = (bwt_frame){cnt[b], cnt[b + 1], 2};
        while (sp && ok) {
            bwt_frame f = st[--sp];
            int lo = f.lo, hi = f.hi, d = f.d; /* sort p[lo..hi), all equal in their first d bytes */
            if (d >= lim) {
                if (lim < n) {
                    ok = 0; /* too deep: repetitive data */
                    break;
                }
                /* identical rotations of a periodic block: any order is valid */
                continue;
            }
            budget -= hi - lo;
            if (budget < 0) {
                ok = 0;
                break;
            }
            if (hi - lo < 12) {
                for (int i = lo + 1; i < hi; i++) {
                    int v = p[i], j = i;
                    while (j > lo) {
                        const uint8_t *u = s2 + p[j - 1] + d, *w2 = s2 + v + d;
                        int k = 0, kl = lim - d;
                        while (k < kl && u[k] == w2[k])
                            k++;
                        budget -= k;
                        int r = k == kl ? 0 : (int)u[k] - (int)w2[k];
                        if (!r && lim < n) {
                            ok = 0;
                            break;
                        }
                        if (r <= 0)
                            break;
                        p[j] = p[j - 1];
                        j--;
                    }
                    p[j] = v;
                    if (!ok)
                        break;
                }
                continue;
            }
            /* median-of-three pivot on byte d */
            uint8_t x = s2[p[lo] + d], y = s2[p[(lo + hi) / 2] + d], z = s2[p[hi - 1] + d];
            uint8_t pv = x < y ? (y < z ? y : (x < z ? z : x)) : (x < z ? x : (y < z ? z : y));
            /* 3-way partition: [lo,lt) < pv, [lt,gt) == pv, [gt,hi) > pv */
            int lt = lo, i = lo, gt = hi;
            while (i < gt) {
                uint8_t c = s2[p[i] + d];
                if (c < pv) {
                    int t = p[lt];
                    p[lt++] = p[i];
                    p[i++] = t;
                } else if (c > pv) {
                    int t = p[--gt];
                    p[gt] = p[i];
                    p[i] = t;
                } else {
                    i++;
                }
            }
            if (sp + 3 > cap) {
                cap *= 2;
                st = xrealloc(st, cap * sizeof *st);
            }
            if (lt - lo > 1)
                st[sp++] = (bwt_frame){lo, lt, d};
            if (hi - gt > 1)
                st[sp++] = (bwt_frame){gt, hi, d};
            if (gt - lt > 1)
                st[sp++] = (bwt_frame){lt, gt, d + 1};
        }
    }
    free(st);
    free(cnt);
    free(s2);
    return ok;
}

static void bwt_sort(const uint8_t *s, int n, int *p)
{
    if (n < 4 || !bwt_sort_fast(s, n, p))
        bwt_sort_doubling(s, n, p);
}

static void bz_write_block(bitwr *w, const uint8_t *blk, int n, uint32_t crc)
{
    int *p = xmalloc((size_t)n * sizeof(int));
    bwt_sort(blk, n, p);
    uint8_t *L = xmalloc((size_t)n);
    int orig = 0;
    for (int i = 0; i < n; i++) {
        if (p[i] == 0)
            orig = i;
        L[i] = blk[(p[i] + n - 1) % n];
    }
    free(p);
    /* symbol map */
    int inuse[256] = {0}, unseq2seq[256], ninuse = 0;
    for (int i = 0; i < n; i++)
        inuse[L[i]] = 1;
    for (int i = 0; i < 256; i++)
        if (inuse[i])
            unseq2seq[i] = ninuse++;
    int alpha = ninuse + 2, eob = ninuse + 1;
    /* MTF + RLE2 */
    uint16_t *mtfv = xmalloc(((size_t)n + 2) * 2 * sizeof(uint16_t));
    size_t nm = 0;
    uint8_t mtf[256];
    for (int i = 0; i < ninuse; i++)
        mtf[i] = (uint8_t)i;
    uint32_t zrun = 0;
    uint32_t freq[258] = {0};
#define FLUSH_ZRUN()                                                                                                   \
    do {                                                                                                           \
        while (zrun > 0) {                                                                                         \
            zrun--;                                                                                                \
            uint16_t s_ = (uint16_t)(zrun & 1);                                                                    \
            mtfv[nm++] = s_;                                                                                       \
            freq[s_]++;                                                                                            \
            zrun >>= 1;                                                                                            \
        }                                                                                                          \
    } while (0)
    for (int i = 0; i < n; i++) {
        uint8_t v = (uint8_t)unseq2seq[L[i]];
        if (mtf[0] == v) {
            zrun++;
            continue;
        }
        /* search and shift in one pass */
        uint8_t prev = mtf[0], cur;
        int j = 1;
        while ((cur = mtf[j]) != v) {
            mtf[j] = prev;
            prev = cur;
            j++;
        }
        mtf[j] = prev;
        FLUSH_ZRUN();
        mtf[0] = v;
        mtfv[nm++] = (uint16_t)(j + 1);
        freq[j + 1]++;
    }
    FLUSH_ZRUN();
#undef FLUSH_ZRUN
    mtfv[nm++] = (uint16_t)eob;
    freq[eob]++;
    free(L);
    /* choose tables */
    int ngroups = nm < 200 ? 2 : nm < 600 ? 3 : nm < 1200 ? 4 : nm < 2400 ? 5 : 6;
    size_t nsel = (nm + 49) / 50;
    uint8_t len[6][258];
    /* initial partition of the alphabet by cumulative frequency */
    {
        int gs = 0;
        uint32_t remaining = (uint32_t)nm;
        for (int t = 0; t < ngroups; t++) {
            uint32_t target = remaining / (uint32_t)(ngroups - t), acc = 0;
            int ge = gs - 1;
            while (acc < target && ge < alpha - 1)
                acc += freq[++ge];
            if (t == ngroups - 1)
                ge = alpha - 1;
            for (int s = 0; s < alpha; s++)
                len[t][s] = (uint8_t)(s >= gs && s <= ge ? 0 : 15);
            gs = ge + 1;
            remaining -= acc;
        }
    }
    uint8_t *sel = xmalloc(nsel);
    for (int iter = 0; iter < 4; iter++) {
        uint32_t gfreq[6][258];
        memset(gfreq, 0, sizeof gfreq);
        for (size_t g = 0; g < nsel; g++) {
            size_t st = g * 50, en = st + 50 < nm ? st + 50 : nm;
            int best = 0;
            uint32_t bestc = UINT32_MAX;
            for (int t = 0; t < ngroups; t++) {
                uint32_t cost = 0;
                for (size_t k = st; k < en; k++)
                    cost += len[t][mtfv[k]];
                if (cost < bestc) {
                    bestc = cost;
                    best = t;
                }
            }
            sel[g] = (uint8_t)best;
            for (size_t k = st; k < en; k++)
                gfreq[best][mtfv[k]]++;
        }
        for (int t = 0; t < ngroups; t++) {
            uint32_t f[258];
            for (int s = 0; s < alpha; s++)
                f[s] = gfreq[t][s] ? gfreq[t][s] : 1;
            huff_build_lengths(f, alpha, 17, len[t]);
        }
    }
    /* canonical codes */
    uint32_t code[6][258];
    for (int t = 0; t < ngroups; t++) {
        int minl = 32, maxl = 0;
        for (int s = 0; s < alpha; s++) {
            if (len[t][s] < minl)
                minl = len[t][s];
            if (len[t][s] > maxl)
                maxl = len[t][s];
        }
        uint32_t c = 0;
        for (int l = minl; l <= maxl; l++) {
            for (int s = 0; s < alpha; s++)
                if (len[t][s] == l)
                    code[t][s] = c++;
            c <<= 1;
        }
    }
    /* write block */
    wbits(w, 0x314159, 24);
    wbits(w, 0x265359, 24);
    wbits(w, crc >> 16, 16);
    wbits(w, crc & 0xFFFF, 16);
    wbits(w, 0, 1);
    wbits(w, (uint32_t)orig, 24);
    uint32_t used16 = 0;
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            if (inuse[i * 16 + j])
                used16 |= 0x8000u >> i;
    wbits(w, used16, 16);
    for (int i = 0; i < 16; i++)
        if (used16 & (0x8000u >> i)) {
            uint32_t bits = 0;
            for (int j = 0; j < 16; j++)
                if (inuse[i * 16 + j])
                    bits |= 0x8000u >> j;
            wbits(w, bits, 16);
        }
    wbits(w, (uint32_t)ngroups, 3);
    wbits(w, (uint32_t)nsel, 15);
    uint8_t mtfg[6] = {0, 1, 2, 3, 4, 5};
    for (size_t i = 0; i < nsel; i++) {
        int j = 0;
        while (mtfg[j] != sel[i])
            j++;
        for (int k = 0; k < j; k++)
            wbits(w, 1, 1);
        wbits(w, 0, 1);
        uint8_t v = mtfg[j];
        memmove(mtfg + 1, mtfg, (size_t)j);
        mtfg[0] = v;
    }
    for (int t = 0; t < ngroups; t++) {
        int cur = len[t][0];
        wbits(w, (uint32_t)cur, 5);
        for (int s = 0; s < alpha; s++) {
            while (cur < len[t][s]) {
                wbits(w, 2, 2);
                cur++;
            }
            while (cur > len[t][s]) {
                wbits(w, 3, 2);
                cur--;
            }
            wbits(w, 0, 1);
        }
    }
    for (size_t k = 0; k < nm; k++) {
        int t = sel[k / 50];
        wbits(w, code[t][mtfv[k]], len[t][mtfv[k]]);
    }
    free(sel);
    free(mtfv);
}

void bzip2_compress(const uint8_t *in, size_t n, buf_t *out, int level)
{
    bz_crc_init();
    if (level < 1 || level > 9)
        level = 9;
    int maxblk = level * 100000 - 19;
    bitwr w = {out, 0, 0};
    wbits(&w, 'B', 8);
    wbits(&w, 'Z', 8);
    wbits(&w, 'h', 8);
    wbits(&w, (uint32_t)('0' + level), 8);
    uint8_t *blk = xmalloc((size_t)maxblk + 8);
    uint32_t combined = 0;
    size_t i = 0;
    while (i < n) {
        int bn = 0;
        uint32_t crc = 0xFFFFFFFFu;
        while (i < n && bn < maxblk - 5) {
            uint8_t c = in[i];
            size_t run = 1;
            while (i + run < n && in[i + run] == c && run < 255)
                run++;
            if (run >= 4) {
                for (int k = 0; k < 4; k++)
                    blk[bn++] = c;
                blk[bn++] = (uint8_t)(run - 4);
            } else {
                for (size_t k = 0; k < run; k++)
                    blk[bn++] = c;
            }
            for (size_t k = 0; k < run; k++)
                BZ_UPDATE_CRC(crc, c);
            i += run;
        }
        crc = ~crc;
        bz_write_block(&w, blk, bn, crc);
        combined = ((combined << 1) | (combined >> 31)) ^ crc;
    }
    free(blk);
    wbits(&w, 0x177245, 24);
    wbits(&w, 0x385090, 24);
    wbits(&w, combined >> 16, 16);
    wbits(&w, combined & 0xFFFF, 16);
    if (w.bc)
        wbits(&w, 0, 8 - w.bc);
}
