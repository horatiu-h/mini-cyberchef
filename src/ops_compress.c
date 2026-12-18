/* mini-cyberchef: compression and archive operations */
#define _GNU_SOURCE
#include "mcc.h"

#include <errno.h>
#include <fcntl.h>
#ifndef _WIN32
#include <fnmatch.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static uint32_t rd16le(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t rd32le(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void put16le(buf_t *b, uint32_t v) { buf_putc(b, (int)(v & 0xFF)); buf_putc(b, (int)((v >> 8) & 0xFF)); }
static void put32le(buf_t *b, uint32_t v) { put16le(b, v & 0xFFFF); put16le(b, v >> 16); }

static int comp_level(const args_t *a, int i)
{
    const char *s = arg_str(a, i, "Dynamic Huffman Coding");
    if (strstarts_ci(s, "dynamic") || strstarts_ci(s, "fixed"))
        return 6; /* the encoder picks fixed/dynamic/stored per block */
    if (streq_ci(s, "none") || strstarts_ci(s, "store"))
        return 0;
    if (streq_ci(s, "fast"))
        return 1;
    if (streq_ci(s, "best"))
        return 9;
    char *e;
    long v = strtol(s, &e, 10);
    if (*e || v < 0 || v > 9)
        fail("compression must be 0-9, None, Fast, Best or Dynamic Huffman Coding");
    return (int)v;
}

/* ======================= raw deflate / zlib / gzip ======================= */
static const char *inflate_err(int r)
{
    switch (r) {
    case -2: return "input ended unexpectedly (truncated data?)";
    case -1: return "invalid block type";
    case -11: return "distance too far back";
    default: return "invalid deflate data";
    }
}

static void op_raw_deflate(const buf_t *in, buf_t *out, const args_t *a)
{
    deflate_raw(in->p, in->n, out, comp_level(a, 0));
}

static void op_raw_inflate(const buf_t *in, buf_t *out, const args_t *a)
{
    long long start = arg_int(a, 0, 0);
    if (start < 0 || (size_t)start > in->n)
        fail("start index out of range");
    int r = inflate_raw(in->p + start, in->n - (size_t)start, out, NULL);
    if (r)
        fail("%s", inflate_err(r));
}

static uint32_t adler32(const uint8_t *p, size_t n)
{
    uint32_t s1 = 1, s2 = 0;
    while (n) {
        size_t k = n < 5552 ? n : 5552;
        n -= k;
        while (k--) {
            s1 += *p++;
            s2 += s1;
        }
        s1 %= 65521;
        s2 %= 65521;
    }
    return s2 << 16 | s1;
}

static void op_zlib_deflate(const buf_t *in, buf_t *out, const args_t *a)
{
    int level = comp_level(a, 0);
    int flevel = level == 0 || level == 1 ? 0 : level < 6 ? 1 : level == 6 ? 2 : 3;
    uint32_t cmf = 0x78, flg = (uint32_t)flevel << 6;
    flg += 31 - ((cmf * 256 + flg) % 31);
    buf_putc(out, (int)cmf);
    buf_putc(out, (int)flg);
    deflate_raw(in->p, in->n, out, level);
    uint32_t ad = adler32(in->p, in->n);
    for (int i = 3; i >= 0; i--)
        buf_putc(out, (int)((ad >> (8 * i)) & 0xFF));
}

static void op_zlib_inflate(const buf_t *in, buf_t *out, const args_t *a)
{
    long long start = arg_int(a, 0, 0);
    if (start < 0 || (size_t)start + 2 > in->n)
        fail("input too short for zlib data");
    const uint8_t *p = in->p + start;
    size_t n = in->n - (size_t)start;
    if ((p[0] & 0x0F) != 8 || ((p[0] << 8) | p[1]) % 31)
        fail("not zlib data (bad header); try raw_inflate or gunzip");
    if (p[1] & 0x20)
        fail("zlib preset dictionaries are not supported");
    size_t used = 0, before = out->n;
    int r = inflate_raw(p + 2, n - 2, out, &used);
    if (r)
        fail("%s", inflate_err(r));
    if (2 + used + 4 <= n) {
        uint32_t want = (uint32_t)p[2 + used] << 24 | (uint32_t)p[3 + used] << 16 | (uint32_t)p[4 + used] << 8 | p[5 + used];
        if (want != adler32(out->p + before, out->n - before))
            warnmsg("zlib_inflate: Adler-32 checksum mismatch");
    }
}

static void op_gzip(const buf_t *in, buf_t *out, const args_t *a)
{
    int level = comp_level(a, 0);
    const char *fname = arg_str(a, 1, "");
    const char *comment = arg_str(a, 2, "");
    int hcrc = arg_bool(a, 3, 0);
    size_t start = out->n;
    uint8_t flags = (uint8_t)((*fname ? 0x08 : 0) | (*comment ? 0x10 : 0) | (hcrc ? 0x02 : 0));
    uint8_t hdr[10] = {0x1f, 0x8b, 8, flags, 0, 0, 0, 0, (uint8_t)(level >= 9 ? 2 : level <= 1 ? 4 : 0), 3};
    uint32_t mt = (uint32_t)time(NULL);
    for (int i = 0; i < 4; i++)
        hdr[4 + i] = (uint8_t)(mt >> (8 * i));
    buf_put(out, hdr, 10);
    if (*fname) {
        buf_puts(out, fname);
        buf_putc(out, 0);
    }
    if (*comment) {
        buf_puts(out, comment);
        buf_putc(out, 0);
    }
    if (hcrc)
        put16le(out, crc32_update(0, out->p + start, out->n - start) & 0xFFFF);
    deflate_raw(in->p, in->n, out, level);
    put32le(out, crc32_update(0, in->p, in->n));
    put32le(out, (uint32_t)in->n);
}

static int gunzip_member(const uint8_t *p, size_t n, buf_t *out, size_t *used)
{
    if (n < 18 || p[0] != 0x1f || p[1] != 0x8b)
        fail("not gzip data (bad magic)");
    if (p[2] != 8)
        fail("unsupported gzip compression method %d", p[2]);
    uint8_t flags = p[3];
    size_t pos = 10;
    if (flags & 4) {
        if (pos + 2 > n)
            fail("truncated gzip header");
        pos += 2 + rd16le(p + pos);
    }
    if (flags & 8) {
        while (pos < n && p[pos])
            pos++;
        pos++;
    }
    if (flags & 16) {
        while (pos < n && p[pos])
            pos++;
        pos++;
    }
    if (flags & 2)
        pos += 2;
    if (pos >= n)
        fail("truncated gzip header");
    size_t before = out->n, consumed = 0;
    int r = inflate_raw(p + pos, n - pos, out, &consumed);
    if (r)
        fail("%s", inflate_err(r));
    pos += consumed;
    if (pos + 8 > n) {
        warnmsg("gunzip: missing gzip trailer (truncated file?)");
        *used = n;
        return 0;
    }
    uint32_t crc = rd32le(p + pos), isize = rd32le(p + pos + 4);
    if (crc != crc32_update(0, out->p + before, out->n - before))
        fail("gzip CRC-32 mismatch (corrupted data)");
    if (isize != (uint32_t)(out->n - before))
        fail("gzip length mismatch (corrupted data)");
    *used = pos + 8;
    return 0;
}

static void op_gunzip(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    size_t pos = 0;
    do {
        size_t used;
        gunzip_member(in->p + pos, in->n - pos, out, &used);
        pos += used;
        while (pos < in->n && in->p[pos] == 0) /* zero padding between members */
            pos++;
    } while (pos + 18 <= in->n && in->p[pos] == 0x1f && in->p[pos + 1] == 0x8b);
}

/* ======================= bzip2 / lzma / xz / lz4 ======================= */
static void op_bzip2_compress(const buf_t *in, buf_t *out, const args_t *a)
{
    long long bs = arg_int(a, 0, 9);
    if (bs < 1 || bs > 9)
        fail("block size must be 1..9");
    bzip2_compress(in->p, in->n, out, (int)bs);
}

static void op_bzip2_decompress(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    if (bzip2_decompress(in->p, in->n, out))
        fail("invalid or corrupted bzip2 data");
}

static void op_lzma_decompress(const buf_t *in, buf_t *out, const args_t *a)
{
    (void)a;
    if (in->n >= 6 && !memcmp(in->p, "\xfd" "7zXZ\0", 6)) {
        if (xz_decompress(in->p, in->n, out))
            fail("invalid or corrupted xz data");
        return;
    }
    if (lzma_alone_decompress(in->p, in->n, out))
        fail("invalid or corrupted LZMA data");
}

static void op_lz4_compress(const buf_t *in, buf_t *out, const args_t *a)
{
    static const char *const fmts[] = {"Frame", "Block", NULL};
    if (arg_choice(a, 0, "Frame", fmts) == 0)
        lz4_frame_compress(in->p, in->n, out);
    else
        lz4_block_compress(in->p, in->n, out);
}

static void op_lz4_decompress(const buf_t *in, buf_t *out, const args_t *a)
{
    static const char *const fmts[] = {"Frame", "Block", NULL};
    int f = arg_choice(a, 0, "Frame", fmts);
    if (f == 0 && in->n >= 4 && rd32le(in->p) != 0x184D2204 && (rd32le(in->p) & 0xFFFFFFF0) != 0x184D2A50 &&
        rd32le(in->p) != 0x184C2102)
        f = 1; /* no frame magic: treat as a raw block */
    if (f == 0 ? lz4_frame_decompress(in->p, in->n, out) : lz4_block_decompress(in->p, in->n, out))
        fail("invalid or corrupted LZ4 data");
}

static void op_decompress(const buf_t *in, buf_t *out, const args_t *a)
{
    args_t none = {0, NULL};
    (void)a;
    const uint8_t *p = in->p;
    size_t n = in->n;
    if (n >= 2 && p[0] == 0x1f && p[1] == 0x8b)
        op_gunzip(in, out, &none);
    else if (n >= 3 && !memcmp(p, "BZh", 3))
        op_bzip2_decompress(in, out, &none);
    else if (n >= 6 && !memcmp(p, "\xfd" "7zXZ\0", 6))
        op_lzma_decompress(in, out, &none);
    else if (n >= 4 && (rd32le(p) == 0x184D2204 || rd32le(p) == 0x184C2102))
        op_lz4_decompress(in, out, &none);
    else if (n >= 2 && (p[0] & 0x0F) == 8 && ((p[0] << 8) | p[1]) % 31 == 0)
        op_zlib_inflate(in, out, &none);
    else if (n >= 13 && p[0] == 0x5d && p[1] == 0)
        op_lzma_decompress(in, out, &none);
    else if (n >= 4 && !memcmp(p, "\x28\xb5\x2f\xfd", 4))
        fail("Zstandard is not supported");
    else
        fail("unrecognised compression format (gzip, zlib, bzip2, xz, lzma and lz4 are detected)");
}

/* ======================= archive helpers ======================= */
static int safe_path(const char *name)
{
    if (!*name || name[0] == '/')
        return 0;
#ifdef _WIN32
    /* "..\\x", "C:x" and "x:stream" escape the target directory (or write alternate data streams) on Windows */
    if (strchr(name, '\\') || strchr(name, ':'))
        return 0;
#endif
    const char *p = name;
    while (*p) {
        const char *e = strchr(p, '/');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        if (l == 2 && !strncmp(p, "..", 2))
            return 0;
        if (!e)
            break;
        p = e + 1;
    }
    return 1;
}

static void mkdirs(const char *path)
{
    char *tmp = xstrdup(path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            if (mkdir(tmp, 0755) && errno != EEXIST)
                fail("mkdir %s: %s", tmp, strerror(errno));
            *p = '/';
        }
    }
    free(tmp);
}

/* returns 1 if a regular file was written */
static int extract_file(const char *dir, const char *name, const uint8_t *data, size_t n, int is_dir)
{
    if (!safe_path(name)) {
        warnmsg("skipping unsafe path '%s'", name);
        return 0;
    }
    size_t len = strlen(dir) + strlen(name) + 2;
    char *path = xmalloc(len);
    snprintf(path, len, "%s/%s", dir, name);
    if (is_dir) {
        mkdirs(path);
        if (mkdir(path, 0755) && errno != EEXIST)
            fail("mkdir %s: %s", path, strerror(errno));
        free(path);
        return 0;
    }
    mkdirs(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW | O_BINARY, 0644);
    if (fd < 0)
        fail("cannot create %s: %s", path, strerror(errno));
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, data + off, n - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            fail("write %s: %s", path, strerror(errno));
        }
        off += (size_t)w;
    }
    if (close(fd))
        fail("close %s: %s", path, strerror(errno));
    free(path);
    return 1;
}

typedef struct {
    int action; /* 0 list, 1 cat, 2 extract */
    const char *target;
    size_t count;
} arch_opts;

static const char *const ACTIONS[] = {"List", "Cat", "Extract", NULL};

static arch_opts get_arch_opts(const args_t *a, int i)
{
    arch_opts o;
    o.action = arg_choice(a, i, "List", ACTIONS);
    o.target = arg_str(a, i + 1, o.action == 2 ? "." : "");
    o.count = 0;
    if (o.action == 2) {
        struct stat st;
        if (stat(o.target, &st) && mkdir(o.target, 0755))
            fail("cannot create directory '%s': %s", o.target, strerror(errno));
    }
    return o;
}

static int cat_match(const arch_opts *o, const char *name)
{
    return !*o->target || !fnmatch(o->target, name, 0) || !strcmp(o->target, name);
}

static void dos_time_str(uint32_t dtime, uint32_t ddate, char *s, size_t n)
{
    snprintf(s, n, "%04u-%02u-%02u %02u:%02u", 1980 + (ddate >> 9), (ddate >> 5) & 15, ddate & 31, dtime >> 11,
             (dtime >> 5) & 63);
}

/* ======================= zip ======================= */
static uint32_t zc_step(uint32_t k, uint8_t c)
{
    return ~crc32_update(~k, &c, 1);
}

typedef struct {
    uint32_t k0, k1, k2;
} zcrypt;

static void zc_update(zcrypt *z, uint8_t c)
{
    z->k0 = zc_step(z->k0, c);
    z->k1 = (z->k1 + (z->k0 & 0xFF)) * 134775813u + 1;
    z->k2 = zc_step(z->k2, (uint8_t)(z->k1 >> 24));
}

static uint8_t zc_byte(const zcrypt *z)
{
    uint32_t t = (z->k2 | 2) & 0xFFFF;
    return (uint8_t)((t * (t ^ 1)) >> 8);
}

static void op_unzip(const buf_t *in, buf_t *out, const args_t *a)
{
    buf_t pw;
    buf_init(&pw);
    arg_bytes(a, 0, "", &pw);
    arch_opts o = get_arch_opts(a, 1);
    const uint8_t *p = in->p;
    size_t n = in->n;
    /* find end of central directory */
    if (n < 22)
        fail("not a zip archive (too short)");
    size_t eocd = 0;
    int found = 0;
    size_t lim = n > 65557 ? n - 65557 : 0;
    for (size_t i = n - 22 + 1; i-- > lim;) {
        if (rd32le(p + i) == 0x06054b50) {
            eocd = i;
            found = 1;
            break;
        }
    }
    if (!found)
        fail("not a zip archive (no end of central directory record)");
    uint32_t entries = rd16le(p + eocd + 10), cd_off = rd32le(p + eocd + 16);
    if (cd_off == 0xFFFFFFFFu || entries == 0xFFFF)
        fail("ZIP64 archives are not supported");
    size_t pos = cd_off;
    if (o.action == 0)
        buf_printf(out, "%10s  %10s  %-16s  %-8s  %s\n", "Size", "Packed", "Modified", "CRC-32", "Name");
    buf_t data;
    buf_init(&data);
    for (uint32_t e = 0; e < entries; e++) {
        if (pos + 46 > n || rd32le(p + pos) != 0x02014b50)
            fail("corrupted central directory");
        uint32_t flags = rd16le(p + pos + 8), method = rd16le(p + pos + 10);
        uint32_t dtime = rd16le(p + pos + 12), ddate = rd16le(p + pos + 14);
        uint32_t crc = rd32le(p + pos + 16), csize = rd32le(p + pos + 20), usize = rd32le(p + pos + 24);
        uint32_t nlen = rd16le(p + pos + 28), xlen = rd16le(p + pos + 30), clen = rd16le(p + pos + 32);
        uint32_t loff = rd32le(p + pos + 42);
        if (pos + 46 + nlen > n)
            fail("corrupted central directory");
        char *name = strndup((const char *)p + pos + 46, nlen);
        pos += 46 + nlen + xlen + clen;
        int is_dir = nlen && name[nlen - 1] == '/';
        if (o.action == 0) {
            char ts[32];
            dos_time_str(dtime, ddate, ts, sizeof ts);
            buf_printf(out, "%10u  %10u  %-16s  %08x  %s%s\n", usize, csize, ts, crc, name, flags & 1 ? " (encrypted)" : "");
            o.count++;
            free(name);
            continue;
        }
        if (is_dir) {
            if (o.action == 2)
                extract_file(o.target, name, NULL, 0, 1);
            free(name);
            continue;
        }
        if (o.action == 1 && !cat_match(&o, name)) {
            free(name);
            continue;
        }
        if (loff + 30 > n || rd32le(p + loff) != 0x04034b50)
            fail("corrupted local header for '%s'", name);
        size_t dpos = loff + 30 + rd16le(p + loff + 26) + rd16le(p + loff + 28);
        if (dpos + csize > n)
            fail("truncated data for '%s'", name);
        const uint8_t *cdata = p + dpos;
        size_t clen2 = csize;
        uint8_t *dec = NULL;
        if (flags & 1) {
            if (method == 99)
                fail("'%s' uses WinZip AES encryption, which is not supported", name);
            if (!pw.n)
                fail("'%s' is encrypted: give the password as the first argument", name);
            zcrypt z = {0x12345678u, 0x23456789u, 0x34567890u};
            for (size_t k = 0; k < pw.n; k++)
                zc_update(&z, pw.p[k]);
            if (csize < 12)
                fail("corrupted encrypted entry '%s'", name);
            dec = xmalloc(csize);
            for (size_t k = 0; k < csize; k++) {
                uint8_t c = cdata[k] ^ zc_byte(&z);
                zc_update(&z, c);
                dec[k] = c;
            }
            uint8_t check = flags & 8 ? (uint8_t)(dtime >> 8) : (uint8_t)(crc >> 24);
            if (dec[11] != check)
                fail("wrong password for '%s'", name);
            cdata = dec + 12;
            clen2 = csize - 12;
        }
        buf_clear(&data);
        if (method == 0) {
            buf_put(&data, cdata, clen2);
        } else if (method == 8) {
            int r = inflate_raw(cdata, clen2, &data, NULL);
            if (r)
                fail("'%s': %s", name, inflate_err(r));
        } else if (method == 12) {
            if (bzip2_decompress(cdata, clen2, &data))
                fail("'%s': bad bzip2 data", name);
        } else {
            fail("'%s' uses unsupported compression method %u", name, method);
        }
        if (crc32_update(0, data.p, data.n) != crc)
            fail("CRC-32 mismatch for '%s'", name);
        if (o.action == 1) {
            buf_put(out, data.p, data.n);
            o.count++;
        } else {
            o.count += (size_t)extract_file(o.target, name, data.p, data.n, 0);
        }
        free(dec);
        free(name);
    }
    if (o.action == 0)
        buf_printf(out, "%u entries", entries);
    else if (o.action == 2)
        buf_printf(out, "Extracted %zu file(s) to %s\n", o.count, o.target);
    else if (o.count == 0)
        fail("no file in the archive matches '%s'", o.target);
    buf_free(&data);
    buf_free(&pw);
}

static void dos_now(uint32_t *dtime, uint32_t *ddate)
{
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    *dtime = (uint32_t)(tm.tm_hour << 11 | tm.tm_min << 5 | tm.tm_sec / 2);
    *ddate = (uint32_t)((tm.tm_year - 80) << 9 | (tm.tm_mon + 1) << 5 | tm.tm_mday);
}

static void op_zip(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *name = arg_str(a, 0, "file.txt");
    static const char *const methods[] = {"Deflate", "Store", NULL};
    int store = arg_choice(a, 1, "Deflate", methods);
    if (in->n > 0xFFFFFFF0u)
        fail("input too large for a non-ZIP64 archive");
    buf_t comp;
    buf_init(&comp);
    if (!store)
        deflate_raw(in->p, in->n, &comp, 6);
    if (!store && comp.n >= in->n)
        store = 1;
    const uint8_t *d = store ? in->p : comp.p;
    size_t dn = store ? in->n : comp.n;
    uint32_t crc = crc32_update(0, in->p, in->n), dtime, ddate;
    dos_now(&dtime, &ddate);
    size_t nlen = strlen(name);
    size_t lho = out->n;
    put32le(out, 0x04034b50);
    put16le(out, 20);
    put16le(out, 0x0800); /* UTF-8 names */
    put16le(out, store ? 0 : 8);
    put16le(out, dtime);
    put16le(out, ddate);
    put32le(out, crc);
    put32le(out, (uint32_t)dn);
    put32le(out, (uint32_t)in->n);
    put16le(out, (uint32_t)nlen);
    put16le(out, 0);
    buf_puts(out, name);
    buf_put(out, d, dn);
    size_t cdo = out->n;
    put32le(out, 0x02014b50);
    put16le(out, 0x031E); /* made by Unix, 3.0 */
    put16le(out, 20);
    put16le(out, 0x0800);
    put16le(out, store ? 0 : 8);
    put16le(out, dtime);
    put16le(out, ddate);
    put32le(out, crc);
    put32le(out, (uint32_t)dn);
    put32le(out, (uint32_t)in->n);
    put16le(out, (uint32_t)nlen);
    put16le(out, 0);
    put16le(out, 0);
    put16le(out, 0);
    put16le(out, 0);
    put32le(out, 0100644u << 16);
    put32le(out, (uint32_t)(lho));
    buf_puts(out, name);
    size_t cds = out->n - cdo;
    put32le(out, 0x06054b50);
    put16le(out, 0);
    put16le(out, 0);
    put16le(out, 1);
    put16le(out, 1);
    put32le(out, (uint32_t)cds);
    put32le(out, (uint32_t)cdo);
    put16le(out, 0);
    buf_free(&comp);
}

/* ======================= tar ======================= */
static uint64_t tar_num(const uint8_t *f, size_t n)
{
    if (f[0] & 0x80) { /* base-256 */
        uint64_t v = f[0] & 0x7F;
        for (size_t i = 1; i < n; i++)
            v = (v << 8) | f[i];
        return v;
    }
    uint64_t v = 0;
    size_t i = 0;
    while (i < n && (f[i] == ' ' || f[i] == 0))
        i++;
    for (; i < n && f[i] >= '0' && f[i] <= '7'; i++)
        v = v * 8 + (uint64_t)(f[i] - '0');
    return v;
}

static void op_untar(const buf_t *in, buf_t *out, const args_t *a)
{
    arch_opts o = get_arch_opts(a, 0);
    const uint8_t *p = in->p;
    size_t n = in->n, pos = 0;
    char *longname = NULL;
    if (o.action == 0)
        buf_printf(out, "%-10s  %12s  %-16s  %s\n", "Mode", "Size", "Modified", "Name");
    while (pos + 512 <= n) {
        const uint8_t *h = p + pos;
        int zero = 1;
        for (int i = 0; i < 512; i++)
            if (h[i]) {
                zero = 0;
                break;
            }
        if (zero)
            break;
        uint64_t chk = tar_num(h + 148, 8), sum = 0;
        for (int i = 0; i < 512; i++)
            sum += (i >= 148 && i < 156) ? ' ' : h[i];
        if (chk != sum)
            fail("bad tar header checksum at offset %zu (not a tar archive?)", pos);
        uint64_t size = tar_num(h + 124, 12);
        char type = (char)h[156];
        pos += 512;
        if (pos + size > n)
            fail("truncated tar archive");
        const uint8_t *data = p + pos;
        pos += (size + 511) / 512 * 512;
        if (type == 'L') { /* GNU long name */
            free(longname);
            longname = strndup((const char *)data, size);
            continue;
        }
        if (type == 'x' || type == 'g') { /* pax header: look for path= */
            const char *s = (const char *)data;
            size_t off = 0;
            while (off < size) {
                long reclen = strtol(s + off, NULL, 10);
                if (reclen <= 0 || off + (size_t)reclen > size)
                    break;
                const char *kv = memchr(s + off, ' ', (size_t)reclen);
                if (kv && type == 'x' && !strncmp(kv + 1, "path=", 5)) {
                    free(longname);
                    longname = strndup(kv + 6, (size_t)(s + off + reclen - 1 - (kv + 6)));
                }
                off += (size_t)reclen;
            }
            continue;
        }
        char name[260];
        if (longname) {
            snprintf(name, sizeof name, "%s", longname);
            free(longname);
            longname = NULL;
        } else if (!memcmp(h + 257, "ustar", 5) && h[345]) {
            snprintf(name, sizeof name, "%.155s/%.100s", (const char *)h + 345, (const char *)h);
        } else {
            snprintf(name, sizeof name, "%.100s", (const char *)h);
        }
        int is_dir = type == '5';
        if (o.action == 0) {
            time_t mt = (time_t)tar_num(h + 136, 12);
            struct tm tm;
            localtime_r(&mt, &tm);
            char ts[32];
            strftime(ts, sizeof ts, "%Y-%m-%d %H:%M", &tm);
            char mode[11] = "----------";
            uint64_t m = tar_num(h + 100, 8);
            mode[0] = is_dir ? 'd' : type == '2' ? 'l' : '-';
            for (int i = 0; i < 9; i++)
                if (m & (1u << (8 - i)))
                    mode[1 + i] = "rwxrwxrwx"[i];
            buf_printf(out, "%-10s  %12llu  %-16s  %s", mode, (unsigned long long)size, ts, name);
            if (type == '2')
                buf_printf(out, " -> %.100s", (const char *)h + 157);
            buf_putc(out, '\n');
            o.count++;
            continue;
        }
        if (type != '0' && type != 0 && type != '7' && !is_dir) {
            if (o.action == 2)
                warnmsg("untar: skipping special entry '%s' (type %c)", name, type);
            continue;
        }
        if (o.action == 1) {
            if (!is_dir && cat_match(&o, name)) {
                buf_put(out, data, size);
                o.count++;
            }
        } else {
            o.count += (size_t)extract_file(o.target, name, data, size, is_dir);
        }
    }
    free(longname);
    if (o.action == 0)
        buf_printf(out, "%zu entries", o.count);
    else if (o.action == 2)
        buf_printf(out, "Extracted %zu file(s) to %s\n", o.count, o.target);
    else if (o.count == 0)
        fail("no file in the archive matches '%s'", o.target);
}

static void op_tar(const buf_t *in, buf_t *out, const args_t *a)
{
    const char *name = arg_str(a, 0, "file.txt");
    if (strlen(name) > 99)
        fail("file name too long for a tar header (max 99 characters)");
    uint8_t h[512];
    memset(h, 0, sizeof h);
    memcpy(h, name, strlen(name));
    snprintf((char *)h + 100, 8, "%07o", 0644);
    snprintf((char *)h + 108, 8, "%07o", 0);
    snprintf((char *)h + 116, 8, "%07o", 0);
    snprintf((char *)h + 124, 12, "%011llo", (unsigned long long)in->n);
    snprintf((char *)h + 136, 12, "%011llo", (unsigned long long)time(NULL));
    h[156] = '0';
    memcpy(h + 257, "ustar", 6);
    memcpy(h + 263, "00", 2);
    memset(h + 148, ' ', 8);
    unsigned sum = 0;
    for (int i = 0; i < 512; i++)
        sum += h[i];
    snprintf((char *)h + 148, 8, "%06o", sum);
    h[155] = ' ';
    buf_put(out, h, 512);
    buf_put(out, in->p, in->n);
    size_t pad = (512 - in->n % 512) % 512;
    for (size_t i = 0; i < pad + 1024; i++)
        buf_putc(out, 0);
}

const op_def ops_compress[] = {
    {"gzip", "gz", "Compression", "[compression=Dynamic Huffman Coding|None|0-9] [filename=''] [comment=''] [header_crc=false]",
     "Gzip compress", op_gzip},
    {"gunzip", "ungzip gzip_decompress", "Compression", "", "Gzip decompress (multi-member, verifies CRC)", op_gunzip},
    {"zlib_deflate", "zlib_compress", "Compression", "[compression=Dynamic Huffman Coding|None|0-9]", "Zlib (RFC 1950) compress", op_zlib_deflate},
    {"zlib_inflate", "zlib_decompress", "Compression", "[start_index=0]", "Zlib decompress", op_zlib_inflate},
    {"raw_deflate", "deflate", "Compression", "[compression=Dynamic Huffman Coding|None|0-9]", "Raw DEFLATE (RFC 1951) compress", op_raw_deflate},
    {"raw_inflate", "inflate", "Compression", "[start_index=0]", "Raw DEFLATE decompress", op_raw_inflate},
    {"bzip2_compress", "bzip2", "Compression", "[block_size=9]", "Bzip2 compress", op_bzip2_compress},
    {"bzip2_decompress", "bunzip2", "Compression", "", "Bzip2 decompress (verifies CRCs)", op_bzip2_decompress},
    {"lzma_decompress", "xz_decompress unxz unlzma", "Compression", "", "Decompress .xz (LZMA2) or .lzma data", op_lzma_decompress},
    {"lz4_compress", "lz4", "Compression", "[format=Frame|Block]", "LZ4 compress", op_lz4_compress},
    {"lz4_decompress", "unlz4", "Compression", "[format=Frame|Block]", "LZ4 decompress", op_lz4_decompress},
    {"decompress", "auto_decompress", "Compression", "", "Detect gzip/zlib/bzip2/xz/lzma/lz4 and decompress", op_decompress},
    {"unzip", NULL, "Compression", "[password=''] [action=List|Cat|Extract] [pattern_or_directory]",
     "List a zip archive, print matching files (Cat) or extract them to a directory", op_unzip},
    {"zip", NULL, "Compression", "[filename=file.txt] [method=Deflate|Store]", "Create a zip archive containing the input", op_zip},
    {"untar", NULL, "Compression", "[action=List|Cat|Extract] [pattern_or_directory]", "List, print or extract a tar archive", op_untar},
    {"tar", NULL, "Compression", "[filename=file.txt]", "Create a tar archive containing the input", op_tar},
    {NULL, NULL, NULL, NULL, NULL, NULL},
};
