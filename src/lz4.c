/* mini-cyberchef: LZ4 block and frame format (compression and decompression) */
#define _GNU_SOURCE
#include "mcc.h"

#include <stdlib.h>
#include <string.h>

#define P1 2654435761u
#define P2 2246822519u
#define P3 3266489917u
#define P4 668265263u
#define P5 374761393u

static uint32_t rotl(uint32_t x, int r) { return (x << r) | (x >> (32 - r)); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wr32(buf_t *b, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        buf_putc(b, (int)((v >> (8 * i)) & 0xFF));
}

uint32_t xxh32(const uint8_t *p, size_t n, uint32_t seed);
uint32_t xxh32(const uint8_t *p, size_t n, uint32_t seed)
{
    const uint8_t *end = p + n;
    uint32_t h;
    if (n >= 16) {
        uint32_t v1 = seed + P1 + P2, v2 = seed + P2, v3 = seed, v4 = seed - P1;
        const uint8_t *lim = end - 16;
        do {
            v1 = rotl(v1 + rd32(p) * P2, 13) * P1;
            v2 = rotl(v2 + rd32(p + 4) * P2, 13) * P1;
            v3 = rotl(v3 + rd32(p + 8) * P2, 13) * P1;
            v4 = rotl(v4 + rd32(p + 12) * P2, 13) * P1;
            p += 16;
        } while (p <= lim);
        h = rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18);
    } else {
        h = seed + P5;
    }
    h += (uint32_t)n;
    while (p + 4 <= end) {
        h += rd32(p) * P3;
        h = rotl(h, 17) * P4;
        p += 4;
    }
    while (p < end) {
        h += (*p++) * P5;
        h = rotl(h, 11) * P1;
    }
    h ^= h >> 15;
    h *= P2;
    h ^= h >> 13;
    h *= P3;
    h ^= h >> 16;
    return h;
}

/* Decompress one block, appending to out; earlier output may be referenced (linked blocks). */
static int block_decompress(const uint8_t *in, size_t n, buf_t *out, size_t window_start)
{
    size_t ip = 0;
    while (ip < n) {
        uint8_t token = in[ip++];
        size_t lit = token >> 4;
        if (lit == 15) {
            uint8_t b;
            do {
                if (ip >= n)
                    return -1;
                b = in[ip++];
                lit += b;
            } while (b == 255);
        }
        if (ip + lit > n)
            return -1;
        buf_put(out, in + ip, lit);
        ip += lit;
        if (ip >= n)
            break;
        if (ip + 2 > n)
            return -1;
        size_t off = in[ip] | (size_t)in[ip + 1] << 8;
        ip += 2;
        if (off == 0 || off > out->n - window_start)
            return -1;
        size_t ml = token & 15;
        if (ml == 15) {
            uint8_t b;
            do {
                if (ip >= n)
                    return -1;
                b = in[ip++];
                ml += b;
            } while (b == 255);
        }
        ml += 4;
        buf_reserve(out, ml);
        size_t from = out->n - off;
        for (size_t k = 0; k < ml; k++)
            out->p[out->n++] = out->p[from + k];
    }
    return 0;
}

int lz4_block_decompress(const uint8_t *in, size_t n, buf_t *out)
{
    return block_decompress(in, n, out, out->n);
}

static void put_len(buf_t *out, size_t v)
{
    while (v >= 255) {
        buf_putc(out, 255);
        v -= 255;
    }
    buf_putc(out, (int)v);
}

void lz4_block_compress(const uint8_t *in, size_t n, buf_t *out)
{
    enum { HBITS = 16, MINMATCH = 4, LASTLIT = 5, MFLIMIT = 12 };
    int64_t *table = xmalloc(sizeof(int64_t) << HBITS);
    for (size_t i = 0; i < (1u << HBITS); i++)
        table[i] = -1;
    size_t anchor = 0, i = 0;
    if (n >= MFLIMIT + 1) {
        size_t limit = n - MFLIMIT;
        while (i < limit) {
            uint32_t seq = rd32(in + i);
            uint32_t h = (seq * P1) >> (32 - HBITS);
            int64_t cand = table[h];
            table[h] = (int64_t)i;
            if (cand < 0 || i - (size_t)cand > 65535 || rd32(in + cand) != seq) {
                i++;
                continue;
            }
            size_t mstart = i, ref = (size_t)cand;
            /* extend backwards */
            while (mstart > anchor && ref > 0 && in[mstart - 1] == in[ref - 1]) {
                mstart--;
                ref--;
            }
            size_t ml = MINMATCH;
            size_t maxml = n - LASTLIT - mstart;
            while (ml < maxml && in[mstart + ml] == in[ref + ml])
                ml++;
            size_t lit = mstart - anchor;
            size_t mcode = ml - MINMATCH;
            uint8_t token = (uint8_t)((lit >= 15 ? 15 : lit) << 4 | (mcode >= 15 ? 15 : mcode));
            buf_putc(out, token);
            if (lit >= 15)
                put_len(out, lit - 15);
            buf_put(out, in + anchor, lit);
            size_t off = mstart - ref;
            buf_putc(out, (int)(off & 0xFF));
            buf_putc(out, (int)(off >> 8));
            if (mcode >= 15)
                put_len(out, mcode - 15);
            i = mstart + ml;
            anchor = i;
            if (i >= 2 && i - 2 < limit) {
                uint32_t s2 = rd32(in + i - 2);
                table[(s2 * P1) >> (32 - HBITS)] = (int64_t)(i - 2);
            }
        }
    }
    size_t lit = n - anchor;
    buf_putc(out, (int)((lit >= 15 ? 15 : lit) << 4));
    if (lit >= 15)
        put_len(out, lit - 15);
    buf_put(out, in + anchor, lit);
    free(table);
}

void lz4_frame_compress(const uint8_t *in, size_t n, buf_t *out)
{
    const size_t BLOCK = 4 << 20;
    wr32(out, 0x184D2204);
    uint8_t desc[2] = {0x64, 0x70}; /* v01, independent blocks, content checksum; 4 MiB blocks */
    buf_put(out, desc, 2);
    buf_putc(out, (int)((xxh32(desc, 2, 0) >> 8) & 0xFF));
    buf_t blk;
    buf_init(&blk);
    for (size_t i = 0; i < n; i += BLOCK) {
        size_t k = n - i < BLOCK ? n - i : BLOCK;
        buf_clear(&blk);
        lz4_block_compress(in + i, k, &blk);
        if (blk.n >= k) {
            wr32(out, (uint32_t)k | 0x80000000u);
            buf_put(out, in + i, k);
        } else {
            wr32(out, (uint32_t)blk.n);
            buf_put(out, blk.p, blk.n);
        }
    }
    wr32(out, 0);
    wr32(out, xxh32(in, n, 0));
    buf_free(&blk);
}

int lz4_frame_decompress(const uint8_t *in, size_t n, buf_t *out)
{
    size_t pos = 0;
    int frames = 0;
    while (pos + 4 <= n) {
        uint32_t magic = rd32(in + pos);
        if ((magic & 0xFFFFFFF0u) == 0x184D2A50u) { /* skippable frame */
            if (pos + 8 > n)
                return -1;
            pos += 8 + rd32(in + pos + 4);
            continue;
        }
        if (magic == 0x184C2102u) { /* legacy frame: 8 MiB blocks */
            pos += 4;
            while (pos + 4 <= n) {
                uint32_t bs = rd32(in + pos);
                if (bs == 0x184D2204u || bs == 0x184C2102u || pos + 4 + bs > n)
                    break;
                pos += 4;
                if (lz4_block_decompress(in + pos, bs, out))
                    return -1;
                pos += bs;
            }
            frames++;
            continue;
        }
        if (magic != 0x184D2204u)
            return frames ? 0 : -1;
        pos += 4;
        if (pos + 3 > n)
            return -1;
        uint8_t flg = in[pos];
        size_t dstart = pos;
        if ((flg >> 6) != 1)
            return -1;
        int indep = flg >> 5 & 1, bchk = flg >> 4 & 1, csize = flg >> 3 & 1, cchk = flg >> 2 & 1, dictid = flg & 1;
        pos += 2;
        if (csize)
            pos += 8;
        if (dictid)
            pos += 4;
        if (pos >= n)
            return -1;
        if (((xxh32(in + dstart, pos - dstart, 0) >> 8) & 0xFF) != in[pos])
            return -1;
        pos++;
        size_t fstart = out->n;
        for (;;) {
            if (pos + 4 > n)
                return -1;
            uint32_t bs = rd32(in + pos);
            pos += 4;
            if (bs == 0)
                break;
            int raw = bs >> 31;
            bs &= 0x7FFFFFFF;
            if (pos + bs > n)
                return -1;
            if (raw)
                buf_put(out, in + pos, bs);
            else if (block_decompress(in + pos, bs, out, indep ? out->n : fstart))
                return -1;
            pos += bs + (bchk ? 4 : 0);
        }
        if (cchk) {
            if (pos + 4 > n)
                return -1;
            if (xxh32(out->p + fstart, out->n - fstart, 0) != rd32(in + pos))
                fail("lz4: content checksum mismatch");
            pos += 4;
        }
        frames++;
    }
    return frames ? 0 : -1;
}
