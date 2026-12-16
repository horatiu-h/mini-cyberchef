/* mini-cyberchef: LZMA, LZMA2 and XZ decompression (follows the structure of the LZMA SDK's LzmaSpec) */
#define _GNU_SOURCE
#include "mcc.h"

#include <stdlib.h>
#include <string.h>

typedef uint16_t prob_t;
#define PROB_INIT 1024

typedef struct {
    const uint8_t *in;
    size_t n, pos;
    uint32_t range, code;
    int corrupted;
} rc_t;

static uint8_t rc_byte(rc_t *rc)
{
    if (rc->pos >= rc->n) {
        rc->corrupted = 1;
        return 0;
    }
    return rc->in[rc->pos++];
}

static int rc_init(rc_t *rc)
{
    rc->code = 0;
    rc->range = 0xFFFFFFFFu;
    uint8_t b = rc_byte(rc);
    for (int i = 0; i < 4; i++)
        rc->code = (rc->code << 8) | rc_byte(rc);
    if (b != 0 || rc->code == rc->range)
        rc->corrupted = 1;
    return !rc->corrupted;
}

static void rc_norm(rc_t *rc)
{
    if (rc->range < (1u << 24)) {
        rc->range <<= 8;
        rc->code = (rc->code << 8) | rc_byte(rc);
    }
}

static int rc_bit(rc_t *rc, prob_t *p)
{
    uint32_t bound = (rc->range >> 11) * *p;
    int sym;
    if (rc->code < bound) {
        *p = (prob_t)(*p + ((2048 - *p) >> 5));
        rc->range = bound;
        sym = 0;
    } else {
        *p = (prob_t)(*p - (*p >> 5));
        rc->code -= bound;
        rc->range -= bound;
        sym = 1;
    }
    rc_norm(rc);
    return sym;
}

static uint32_t rc_direct(rc_t *rc, int nbits)
{
    uint32_t res = 0;
    do {
        rc->range >>= 1;
        rc->code -= rc->range;
        uint32_t t = 0u - (rc->code >> 31);
        rc->code += rc->range & t;
        if (rc->code == rc->range)
            rc->corrupted = 1;
        rc_norm(rc);
        res = (res << 1) + (t + 1);
    } while (--nbits);
    return res;
}

static uint32_t bittree(rc_t *rc, prob_t *probs, int nbits)
{
    uint32_t m = 1;
    for (int i = 0; i < nbits; i++)
        m = (m << 1) + (uint32_t)rc_bit(rc, &probs[m]);
    return m - (1u << nbits);
}

static uint32_t bittree_rev(rc_t *rc, prob_t *probs, int nbits)
{
    uint32_t m = 1, sym = 0;
    for (int i = 0; i < nbits; i++) {
        int bit = rc_bit(rc, &probs[m]);
        m = (m << 1) + (uint32_t)bit;
        sym |= (uint32_t)bit << i;
    }
    return sym;
}

typedef struct {
    prob_t choice, choice2;
    prob_t low[16][8], mid[16][8], high[256];
} lenc_t;

static void len_init(lenc_t *l)
{
    l->choice = l->choice2 = PROB_INIT;
    for (int i = 0; i < 16; i++)
        for (int k = 0; k < 8; k++)
            l->low[i][k] = l->mid[i][k] = PROB_INIT;
    for (int k = 0; k < 256; k++)
        l->high[k] = PROB_INIT;
}

static uint32_t len_decode(rc_t *rc, lenc_t *l, unsigned ps)
{
    if (!rc_bit(rc, &l->choice))
        return bittree(rc, l->low[ps], 3);
    if (!rc_bit(rc, &l->choice2))
        return 8 + bittree(rc, l->mid[ps], 3);
    return 16 + bittree(rc, l->high, 8);
}

typedef struct {
    unsigned lc, lp, pb;
    prob_t *lit;
    prob_t pos_slot[4][64];
    prob_t pos_dec[115];
    prob_t align[16];
    prob_t is_match[192], is_rep[12], is_rep_g0[12], is_rep_g1[12], is_rep_g2[12], is_rep0_long[192];
    lenc_t len, rep_len;
    unsigned state;
    uint32_t rep0, rep1, rep2, rep3;
    size_t dict_start; /* output offset where the current dictionary begins */
    uint32_t dict_size;
} lzma_dec;

static void lzma_set_props(lzma_dec *d, unsigned lc, unsigned lp, unsigned pb)
{
    d->lc = lc;
    d->lp = lp;
    d->pb = pb;
    free(d->lit);
    d->lit = xmalloc(sizeof(prob_t) * (0x300u << (lc + lp)));
}

static void lzma_reset_state(lzma_dec *d)
{
    size_t nlit = 0x300u << (d->lc + d->lp);
    for (size_t i = 0; i < nlit; i++)
        d->lit[i] = PROB_INIT;
    for (int i = 0; i < 4; i++)
        for (int k = 0; k < 64; k++)
            d->pos_slot[i][k] = PROB_INIT;
    for (int i = 0; i < 115; i++)
        d->pos_dec[i] = PROB_INIT;
    for (int i = 0; i < 16; i++)
        d->align[i] = PROB_INIT;
    for (int i = 0; i < 192; i++)
        d->is_match[i] = d->is_rep0_long[i] = PROB_INIT;
    for (int i = 0; i < 12; i++)
        d->is_rep[i] = d->is_rep_g0[i] = d->is_rep_g1[i] = d->is_rep_g2[i] = PROB_INIT;
    len_init(&d->len);
    len_init(&d->rep_len);
    d->state = 0;
    d->rep0 = d->rep1 = d->rep2 = d->rep3 = 0;
}

/* Decode until `limit` more bytes were produced (limit_known) or the end marker.
 * Returns 0 ok, 1 end marker seen, -1 error. */
static int lzma_run(lzma_dec *d, rc_t *rc, buf_t *out, uint64_t limit, int limit_known, int allow_marker)
{
    uint64_t remaining = limit;
    for (;;) {
        if (limit_known && remaining == 0 && !allow_marker)
            return 0;
        size_t total = out->n;
        size_t dict_len = total - d->dict_start;
        unsigned ps = (unsigned)total & ((1u << d->pb) - 1);
        unsigned st = d->state;
        if (!rc_bit(rc, &d->is_match[(st << 4) + ps])) {
            if (limit_known && remaining == 0)
                return -1;
            uint8_t prev = dict_len ? out->p[total - 1] : 0;
            unsigned lit_state = (((unsigned)total & ((1u << d->lp) - 1)) << d->lc) + (prev >> (8 - d->lc));
            prob_t *probs = &d->lit[0x300u * lit_state];
            unsigned sym = 1;
            if (st >= 7) {
                if (d->rep0 >= dict_len)
                    return -1;
                unsigned mb = out->p[total - d->rep0 - 1];
                do {
                    unsigned mbit = (mb >> 7) & 1;
                    mb <<= 1;
                    unsigned bit = (unsigned)rc_bit(rc, &probs[((1 + mbit) << 8) + sym]);
                    sym = (sym << 1) | bit;
                    if (mbit != bit)
                        break;
                } while (sym < 0x100);
            }
            while (sym < 0x100)
                sym = (sym << 1) | (unsigned)rc_bit(rc, &probs[sym]);
            buf_putc(out, (int)(sym - 0x100));
            d->state = st < 4 ? 0 : st < 10 ? st - 3 : st - 6;
            remaining--;
            if (rc->corrupted)
                return -1;
            continue;
        }
        uint32_t len;
        if (rc_bit(rc, &d->is_rep[st])) {
            if (limit_known && remaining == 0)
                return -1;
            if (dict_len == 0)
                return -1;
            if (!rc_bit(rc, &d->is_rep_g0[st])) {
                if (!rc_bit(rc, &d->is_rep0_long[(st << 4) + ps])) {
                    d->state = st < 7 ? 9 : 11;
                    if (d->rep0 >= dict_len)
                        return -1;
                    buf_putc(out, out->p[total - d->rep0 - 1]);
                    remaining--;
                    continue;
                }
            } else {
                uint32_t dist;
                if (!rc_bit(rc, &d->is_rep_g1[st])) {
                    dist = d->rep1;
                } else {
                    if (!rc_bit(rc, &d->is_rep_g2[st])) {
                        dist = d->rep2;
                    } else {
                        dist = d->rep3;
                        d->rep3 = d->rep2;
                    }
                    d->rep2 = d->rep1;
                }
                d->rep1 = d->rep0;
                d->rep0 = dist;
            }
            len = len_decode(rc, &d->rep_len, ps);
            d->state = st < 7 ? 8 : 11;
        } else {
            d->rep3 = d->rep2;
            d->rep2 = d->rep1;
            d->rep1 = d->rep0;
            len = len_decode(rc, &d->len, ps);
            d->state = st < 7 ? 7 : 10;
            /* distance */
            unsigned lstate = len < 3 ? len : 3;
            uint32_t slot = bittree(rc, d->pos_slot[lstate], 6);
            uint32_t dist;
            if (slot < 4) {
                dist = slot;
            } else {
                int ndirect = (int)(slot >> 1) - 1;
                dist = (2 | (slot & 1)) << ndirect;
                if (slot < 14) {
                    dist += bittree_rev(rc, d->pos_dec + dist - slot, ndirect);
                } else {
                    dist += rc_direct(rc, ndirect - 4) << 4;
                    dist += bittree_rev(rc, d->align, 4);
                }
            }
            d->rep0 = dist;
            if (d->rep0 == 0xFFFFFFFFu)
                return rc->code == 0 ? 1 : -1;
            if (limit_known && remaining == 0)
                return -1;
            if (d->rep0 >= dict_len)
                return -1;
        }
        len += 2;
        int err = 0;
        if (limit_known && remaining < len) {
            len = (uint32_t)remaining;
            err = 1;
        }
        buf_reserve(out, len);
        size_t from = out->n - d->rep0 - 1;
        for (uint32_t k = 0; k < len; k++)
            out->p[out->n++] = out->p[from + k];
        remaining -= len;
        if (err || rc->corrupted)
            return -1;
    }
}

/* .lzma "alone" format: props(1) dict(4) size(8) data */
int lzma_alone_decompress(const uint8_t *in, size_t n, buf_t *out)
{
    if (n < 13)
        return -1;
    unsigned d = in[0];
    if (d >= 9 * 5 * 5)
        return -1;
    lzma_dec dec;
    memset(&dec, 0, sizeof dec);
    lzma_set_props(&dec, d % 9, (d / 9) % 5, d / 45);
    lzma_reset_state(&dec);
    uint64_t size = 0;
    for (int i = 0; i < 8; i++)
        size |= (uint64_t)in[5 + i] << (8 * i);
    int known = size != UINT64_MAX;
    rc_t rc = {in, n, 13, 0, 0, 0};
    dec.dict_start = out->n;
    int r = -1;
    if (rc_init(&rc))
        r = lzma_run(&dec, &rc, out, size, known, !known);
    free(dec.lit);
    return r < 0 ? -1 : 0;
}

/* LZMA2 chunk stream; *consumed receives the number of input bytes used */
static int lzma2_decode(const uint8_t *in, size_t n, buf_t *out, size_t *consumed)
{
    lzma_dec dec;
    memset(&dec, 0, sizeof dec);
    size_t pos = 0;
    int need_dict_reset = 1, need_props = 1;
    dec.dict_start = out->n;
    for (;;) {
        if (pos >= n)
            goto fail;
        uint8_t ctl = in[pos++];
        if (ctl == 0x00)
            break;
        if (ctl == 0x01 || ctl == 0x02) { /* uncompressed chunk */
            if (pos + 2 > n)
                goto fail;
            size_t usize = ((size_t)in[pos] << 8 | in[pos + 1]) + 1;
            pos += 2;
            if (ctl == 0x01) {
                dec.dict_start = out->n;
                need_dict_reset = 0;
            } else if (need_dict_reset) {
                goto fail;
            }
            if (pos + usize > n)
                goto fail;
            buf_put(out, in + pos, usize);
            pos += usize;
            continue;
        }
        if (ctl < 0x80)
            goto fail;
        if (pos + 4 > n)
            goto fail;
        uint64_t usize = ((uint64_t)(ctl & 0x1F) << 16) + ((uint64_t)in[pos] << 8) + in[pos + 1] + 1;
        size_t psize = ((size_t)in[pos + 2] << 8 | in[pos + 3]) + 1;
        pos += 4;
        int reset = (ctl >> 5) & 3;
        if (reset == 3) {
            dec.dict_start = out->n;
            need_dict_reset = 0;
        } else if (need_dict_reset) {
            goto fail;
        }
        if (reset >= 2) {
            if (pos >= n)
                goto fail;
            unsigned pr = in[pos++];
            if (pr >= 9 * 5 * 5)
                goto fail;
            unsigned lc = pr % 9, lp = (pr / 9) % 5, pb = pr / 45;
            if (lc + lp > 4)
                goto fail;
            lzma_set_props(&dec, lc, lp, pb);
            need_props = 0;
        } else if (need_props) {
            goto fail;
        }
        if (reset >= 1)
            lzma_reset_state(&dec);
        if (pos + psize > n)
            goto fail;
        rc_t rc = {in + pos, psize, 0, 0, 0, 0};
        if (!rc_init(&rc))
            goto fail;
        if (lzma_run(&dec, &rc, out, usize, 1, 0) != 0)
            goto fail;
        pos += psize;
    }
    free(dec.lit);
    *consumed = pos;
    return 0;
fail:
    free(dec.lit);
    return -1;
}

static int read_vli(const uint8_t *in, size_t n, size_t *pos, uint64_t *v)
{
    *v = 0;
    for (int i = 0; i < 9; i++) {
        if (*pos >= n)
            return -1;
        uint8_t b = in[(*pos)++];
        *v |= (uint64_t)(b & 0x7F) << (7 * i);
        if (!(b & 0x80))
            return 0;
    }
    return -1;
}

int xz_decompress(const uint8_t *in, size_t n, buf_t *out)
{
    size_t pos = 0;
    int streams = 0;
    while (pos < n) {
        /* skip stream padding */
        while (pos + 4 <= n && !memcmp(in + pos, "\0\0\0\0", 4))
            pos += 4;
        if (pos >= n)
            break;
        if (n - pos < 24 || memcmp(in + pos, "\xfd" "7zXZ\0", 6))
            return streams ? 0 : -1;
        int check = in[pos + 7] & 0x0F;
        if (crc32_update(0, in + pos + 6, 2) !=
            ((uint32_t)in[pos + 8] | (uint32_t)in[pos + 9] << 8 | (uint32_t)in[pos + 10] << 16 | (uint32_t)in[pos + 11] << 24))
            return -1;
        size_t check_size = check == 0 ? 0 : check == 1 ? 4 : check == 4 ? 8 : check == 10 ? 32 : (size_t)4 << ((check - 1) / 3);
        pos += 12;
        for (;;) {
            if (pos >= n)
                return -1;
            if (in[pos] == 0x00)
                break; /* index */
            size_t hsize = ((size_t)in[pos] + 1) * 4;
            if (pos + hsize > n)
                return -1;
            size_t hp = pos + 1;
            uint8_t flags = in[hp++];
            int nfilters = (flags & 3) + 1;
            uint64_t v;
            if (flags & 0x40 && read_vli(in, pos + hsize, &hp, &v))
                return -1;
            if (flags & 0x80 && read_vli(in, pos + hsize, &hp, &v))
                return -1;
            int ok_filter = 0;
            for (int f = 0; f < nfilters; f++) {
                uint64_t id, psz;
                if (read_vli(in, pos + hsize, &hp, &id) || read_vli(in, pos + hsize, &hp, &psz))
                    return -1;
                if (id == 0x21 && f == nfilters - 1)
                    ok_filter = 1;
                else
                    fail("xz: unsupported filter 0x%llx (only LZMA2 without BCJ/delta filters is supported)",
                         (unsigned long long)id);
                hp += psz;
            }
            if (!ok_filter)
                return -1;
            pos += hsize;
            size_t start_out = out->n, used;
            if (lzma2_decode(in + pos, n - pos, out, &used))
                return -1;
            size_t unpadded = used;
            pos += used;
            while (unpadded % 4) {
                pos++;
                unpadded++;
            }
            if (pos + check_size > n)
                return -1;
            if (check == 1) {
                uint32_t c = crc32_update(0, out->p + start_out, out->n - start_out);
                uint32_t s = (uint32_t)in[pos] | (uint32_t)in[pos + 1] << 8 | (uint32_t)in[pos + 2] << 16 | (uint32_t)in[pos + 3] << 24;
                if (c != s)
                    fail("xz: CRC32 check failed");
            } else if (check == 4) {
                uint64_t c = crc64_xz(0, out->p + start_out, out->n - start_out), s = 0;
                for (int i = 0; i < 8; i++)
                    s |= (uint64_t)in[pos + i] << (8 * i);
                if (c != s)
                    fail("xz: CRC64 check failed");
            }
            pos += check_size;
        }
        /* index */
        pos++;
        uint64_t nrec, v;
        if (read_vli(in, n, &pos, &nrec))
            return -1;
        for (uint64_t r = 0; r < nrec * 2; r++)
            if (read_vli(in, n, &pos, &v))
                return -1;
        while (pos % 4)
            pos++;
        pos += 4;  /* index CRC32 */
        pos += 12; /* stream footer */
        if (pos > n)
            return -1;
        streams++;
    }
    return streams ? 0 : -1;
}
