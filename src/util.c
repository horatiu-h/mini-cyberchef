/* mini-cyberchef: buffers, errors, argument parsing and shared helpers */
#define _GNU_SOURCE
#include "mcc.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#endif

const char *g_current_op = NULL;

/* ---------- memory ---------- */
void *xmalloc(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (!p)
        die("out of memory");
    return p;
}

void *xcalloc(size_t n, size_t sz)
{
    void *p = calloc(n ? n : 1, sz ? sz : 1);
    if (!p)
        die("out of memory");
    return p;
}

void *xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n ? n : 1);
    if (!q)
        die("out of memory");
    return q;
}

char *xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *d = xmalloc(n);
    memcpy(d, s, n);
    return d;
}

/* ---------- buffers ---------- */
void buf_init(buf_t *b)
{
    b->p = NULL;
    b->n = 0;
    b->cap = 0;
}

void buf_free(buf_t *b)
{
    free(b->p);
    buf_init(b);
}

void buf_reserve(buf_t *b, size_t extra)
{
    if (extra > SIZE_MAX - b->n - 1)
        die("buffer too large");
    size_t need = b->n + extra + 1; /* +1 keeps room for a NUL terminator */
    if (need <= b->cap)
        return;
    size_t cap = b->cap ? b->cap : 64;
    while (cap < need) {
        if (cap > SIZE_MAX / 2)
            die("buffer too large");
        cap *= 2;
    }
    b->p = xrealloc(b->p, cap);
    b->cap = cap;
}

void buf_put(buf_t *b, const void *data, size_t n)
{
    if (!n)
        return;
    buf_reserve(b, n);
    memmove(b->p + b->n, data, n);
    b->n += n;
}

void buf_putc(buf_t *b, int c)
{
    buf_reserve(b, 1);
    b->p[b->n++] = (uint8_t)c;
}

void buf_puts(buf_t *b, const char *s)
{
    buf_put(b, s, strlen(s));
}

void buf_printf(buf_t *b, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    char tmp[256];
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return;
    }
    if ((size_t)n < sizeof tmp) {
        buf_put(b, tmp, (size_t)n);
    } else {
        buf_reserve(b, (size_t)n + 1);
        vsnprintf((char *)b->p + b->n, (size_t)n + 1, fmt, ap2);
        b->n += (size_t)n;
    }
    va_end(ap2);
}

void buf_clear(buf_t *b)
{
    b->n = 0;
}

void buf_swap(buf_t *a, buf_t *b)
{
    buf_t t = *a;
    *a = *b;
    *b = t;
}

void buf_set(buf_t *b, const void *data, size_t n)
{
    b->n = 0;
    buf_put(b, data, n);
}

char *buf_cstr(buf_t *b)
{
    buf_reserve(b, 0);
    b->p[b->n] = 0;
    return (char *)b->p;
}

/* ---------- errors ---------- */
void die(const char *fmt, ...)
{
    va_list ap;
#ifdef _WIN32
    if (g_die_jmp) /* magic is trying an operation: report failure to it silently */
        longjmp(*g_die_jmp, 1);
#endif
    fflush(stdout);
    fputs("mcc: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

void fail(const char *fmt, ...)
{
    va_list ap;
#ifdef _WIN32
    if (g_die_jmp)
        longjmp(*g_die_jmp, 1);
#endif
    fflush(stdout);
    if (g_current_op)
        fprintf(stderr, "mcc: %s: ", g_current_op);
    else
        fputs("mcc: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

void warnmsg(const char *fmt, ...)
{
    va_list ap;
#ifdef _WIN32
    if (g_die_jmp) /* silent while magic tries operations, like the POSIX child with stderr on /dev/null */
        return;
#endif
    fputs("mcc: warning: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

/* ---------- strings ---------- */
int streq_ci(const char *a, const char *b)
{
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
            return 0;
        a++;
        b++;
    }
    return *a == *b;
}

int strstarts_ci(const char *s, const char *prefix)
{
    while (*prefix) {
        if (tolower((unsigned char)*s) != tolower((unsigned char)*prefix))
            return 0;
        s++;
        prefix++;
    }
    return 1;
}

/* ---------- arguments ---------- */
const char *arg_str(const args_t *a, int i, const char *def)
{
    if (i < a->argc && a->argv[i])
        return a->argv[i];
    return def;
}

long long arg_int(const args_t *a, int i, long long def)
{
    const char *s = arg_str(a, i, NULL);
    if (!s || !*s)
        return def;
    errno = 0;
    char *end;
    long long v = strtoll(s, &end, 0);
    if (errno || end == s) {
        fail("argument %d: '%s' is not an integer", i + 1, s);
    }
    while (isspace((unsigned char)*end))
        end++;
    if (*end)
        fail("argument %d: '%s' is not an integer", i + 1, s);
    return v;
}

int arg_bool(const args_t *a, int i, int def)
{
    const char *s = arg_str(a, i, NULL);
    if (!s || !*s)
        return def;
    if (streq_ci(s, "true") || streq_ci(s, "yes") || streq_ci(s, "on") || !strcmp(s, "1") ||
        streq_ci(s, "y"))
        return 1;
    if (streq_ci(s, "false") || streq_ci(s, "no") || streq_ci(s, "off") || !strcmp(s, "0") ||
        streq_ci(s, "n"))
        return 0;
    fail("argument %d: '%s' is not a boolean (true/false)", i + 1, s);
}

int arg_choice(const args_t *a, int i, const char *def, const char *const *choices)
{
    const char *s = arg_str(a, i, def ? def : choices[0]);
    if (!s)
        s = "";
    for (int k = 0; choices[k]; k++)
        if (streq_ci(s, choices[k]))
            return k;
    char list[512] = "";
    for (int k = 0; choices[k]; k++) {
        if (k)
            strncat(list, ", ", sizeof list - strlen(list) - 1);
        strncat(list, choices[k], sizeof list - strlen(list) - 1);
    }
    fail("argument %d: '%s' is not one of: %s", i + 1, s, list);
}

void parse_bytes_spec(const char *s, buf_t *out)
{
    buf_clear(out);
    if (strstarts_ci(s, "hex:")) {
        hex_decode_lenient((const uint8_t *)s + 4, strlen(s + 4), out);
    } else if (strstarts_ci(s, "b64:") || strstarts_ci(s, "base64:")) {
        const char *p = strchr(s, ':') + 1;
        b64_decode((const uint8_t *)p, strlen(p), out, NULL, 0);
    } else if (strstarts_ci(s, "utf8:") || strstarts_ci(s, "latin1:") || strstarts_ci(s, "str:") ||
               strstarts_ci(s, "text:")) {
        const char *p = strchr(s, ':') + 1;
        if (strstarts_ci(s, "latin1:")) {
            /* code points U+0000..U+00FF given as UTF-8 become single bytes */
            const uint8_t *q = (const uint8_t *)p;
            while (*q) {
                if (q[0] >= 0xC2 && q[0] <= 0xC3 && (q[1] & 0xC0) == 0x80) {
                    buf_putc(out, ((q[0] & 0x1F) << 6) | (q[1] & 0x3F));
                    q += 2;
                } else {
                    buf_putc(out, *q++);
                }
            }
        } else {
            buf_puts(out, p);
        }
    } else if (strstarts_ci(s, "dec:")) {
        const char *p = s + 4;
        while (*p) {
            while (*p && !isdigit((unsigned char)*p))
                p++;
            if (!*p)
                break;
            long v = strtol(p, (char **)&p, 10);
            if (v < 0 || v > 255)
                fail("decimal byte out of range: %ld", v);
            buf_putc(out, (int)v);
        }
    } else if (strstarts_ci(s, "bin:")) {
        int bits = 0, v = 0;
        for (const char *p = s + 4; *p; p++) {
            if (*p != '0' && *p != '1')
                continue;
            v = (v << 1) | (*p - '0');
            if (++bits == 8) {
                buf_putc(out, v);
                bits = v = 0;
            }
        }
    } else {
        buf_puts(out, s);
    }
}

void arg_bytes(const args_t *a, int i, const char *def, buf_t *out)
{
    const char *s = arg_str(a, i, def);
    parse_bytes_spec(s ? s : "", out);
}

const char *delim_from_name(const char *s)
{
    static const struct {
        const char *name, *val;
    } names[] = {
        {"space", " "},       {"comma", ","},         {"semi-colon", ";"}, {"semicolon", ";"},
        {"colon", ":"},       {"line feed", "\n"},    {"linefeed", "\n"},  {"lf", "\n"},
        {"newline", "\n"},    {"nl", "\n"},           {"crlf", "\r\n"},    {"cr", "\r"},
        {"tab", "\t"},        {"none", ""},           {"nothing", ""},     {"0x", "0x"},
        {"\\x", "\\x"},       {"0x with comma", ",0x"}, {"pipe", "|"},     {"dash", "-"},
        {"underscore", "_"},  {"period", "."},        {"dot", "."},        {"slash", "/"},
        {"backslash", "\\"},  {"null", ""},          {NULL, NULL},
    };
    for (int k = 0; names[k].name; k++)
        if (streq_ci(s, names[k].name))
            return names[k].val;
    return s;
}

const char *arg_delim(const args_t *a, int i, const char *def)
{
    const char *s = arg_str(a, i, def);
    return delim_from_name(s ? s : "");
}

/* ---------- hex / base64 ---------- */
int hexval(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Accepts any delimiter, "0x"/"\x"/"%" prefixes; an odd trailing nibble is treated as low nibble */
void hex_decode_lenient(const uint8_t *s, size_t n, buf_t *out)
{
    int hi = -1;
    for (size_t i = 0; i < n; i++) {
        int c = s[i];
        if (c == '0' && i + 1 < n && (s[i + 1] == 'x' || s[i + 1] == 'X') && hi < 0) {
            i++;
            continue;
        }
        int v = hexval(c);
        if (v < 0) {
            if (hi >= 0) { /* single nibble followed by delimiter, e.g. "a b c" */
                buf_putc(out, hi);
                hi = -1;
            }
            continue;
        }
        if (hi < 0) {
            hi = v;
        } else {
            buf_putc(out, (hi << 4) | v);
            hi = -1;
        }
    }
    if (hi >= 0)
        buf_putc(out, hi);
}

void hex_encode(const uint8_t *s, size_t n, buf_t *out, const char *sep, int upper)
{
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    size_t sl = sep ? strlen(sep) : 0;
    buf_reserve(out, n * (2 + sl));
    int prefix = sep && (!strcmp(sep, "0x") || !strcmp(sep, "\\x"));
    for (size_t i = 0; i < n; i++) {
        if (prefix) {
            buf_puts(out, sep);
        } else if (i && sl) {
            buf_put(out, sep, sl);
        }
        buf_putc(out, digits[s[i] >> 4]);
        buf_putc(out, digits[s[i] & 15]);
    }
}

static const char B64STD[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";

void b64_encode(const uint8_t *s, size_t n, buf_t *out, const char *alphabet)
{
    const char *A = alphabet && *alphabet ? alphabet : B64STD;
    int pad = strlen(A) > 64 ? A[64] : 0;
    buf_reserve(out, (n + 2) / 3 * 4);
    size_t i = 0;
    for (; i + 2 < n; i += 3) {
        uint32_t v = (uint32_t)s[i] << 16 | (uint32_t)s[i + 1] << 8 | s[i + 2];
        buf_putc(out, A[v >> 18]);
        buf_putc(out, A[(v >> 12) & 63]);
        buf_putc(out, A[(v >> 6) & 63]);
        buf_putc(out, A[v & 63]);
    }
    if (n - i == 1) {
        uint32_t v = (uint32_t)s[i] << 16;
        buf_putc(out, A[v >> 18]);
        buf_putc(out, A[(v >> 12) & 63]);
        if (pad) {
            buf_putc(out, pad);
            buf_putc(out, pad);
        }
    } else if (n - i == 2) {
        uint32_t v = (uint32_t)s[i] << 16 | (uint32_t)s[i + 1] << 8;
        buf_putc(out, A[v >> 18]);
        buf_putc(out, A[(v >> 12) & 63]);
        buf_putc(out, A[(v >> 6) & 63]);
        if (pad)
            buf_putc(out, pad);
    }
}

void b64_decode(const uint8_t *s, size_t n, buf_t *out, const char *alphabet, int strict)
{
    const char *A = alphabet && *alphabet ? alphabet : B64STD;
    int map[256];
    for (int k = 0; k < 256; k++)
        map[k] = -1;
    for (int k = 0; k < 64 && A[k]; k++)
        map[(uint8_t)A[k]] = k;
    int pad = strlen(A) > 64 ? (uint8_t)A[64] : '=';
    if (!alphabet || !*alphabet) { /* standard decoding also accepts URL-safe chars */
        if (map['-'] < 0)
            map['-'] = 62;
        if (map['_'] < 0)
            map['_'] = 63;
    }
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < n; i++) {
        int c = s[i];
        if (c == pad)
            continue;
        int v = map[c];
        if (v < 0) {
            if (strict && !isspace(c))
                fail("invalid base64 character '%c' at offset %zu", isprint(c) ? c : '?', i);
            continue;
        }
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            buf_putc(out, (acc >> bits) & 0xFF);
        }
    }
}

/* ---------- CRC32 (IEEE, reflected) ---------- */
uint32_t crc32_update(uint32_t crc, const uint8_t *p, size_t n)
{
    static uint32_t table[256];
    static int init;
    if (!init) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++)
                c = c & 1 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            table[i] = c;
        }
        init = 1;
    }
    crc = ~crc;
    for (size_t i = 0; i < n; i++)
        crc = table[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
    return ~crc;
}

/* ---------- analysis helpers ---------- */
int is_printable_text(const uint8_t *p, size_t n)
{
    if (!n)
        return 1;
    size_t bad = 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = p[i];
        if (c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7F) || c >= 0x80)
            continue;
        bad++;
    }
    return bad * 100 / n < 2;
}

double shannon_entropy(const uint8_t *p, size_t n)
{
    if (!n)
        return 0;
    size_t f[256] = {0};
    for (size_t i = 0; i < n; i++)
        f[p[i]]++;
    double e = 0;
    for (int k = 0; k < 256; k++) {
        if (!f[k])
            continue;
        double q = (double)f[k] / (double)n;
        e -= q * log2(q);
    }
    return e;
}

/* ---------- randomness ---------- */
void rand_bytes(uint8_t *p, size_t n)
{
#ifdef __APPLE__
    /* macOS/BSD: kernel CSPRNG, cannot fail; syscall() is deprecated there */
    arc4random_buf(p, n);
#elif defined(_WIN32)
    while (n) {
        ULONG chunk = n > 0x40000000 ? 0x40000000 : (ULONG)n;
        if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, p, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
            die("BCryptGenRandom failed");
        p += chunk;
        n -= chunk;
    }
#else
    size_t got = 0;
#if defined(__linux__) && defined(SYS_getrandom)
    while (got < n) {
        long r = syscall(SYS_getrandom, p + got, n - got, 0);
        if (r <= 0) {
            if (r < 0 && errno == EINTR)
                continue;
            break;
        }
        got += (size_t)r;
    }
#endif
    if (got < n) {
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            die("no randomness source available");
        while (got < n) {
            ssize_t r = read(fd, p + got, n - got);
            if (r <= 0) {
                if (r < 0 && errno == EINTR)
                    continue;
                die("reading /dev/urandom failed");
            }
            got += (size_t)r;
        }
        close(fd);
    }
#endif
}

uint64_t rand_u64(void)
{
    uint64_t v;
    rand_bytes((uint8_t *)&v, sizeof v);
    return v;
}

/* Split a buffer by a delimiter; parts point into a private copy (NUL-terminated). */
void split_lines(const buf_t *in, const char *delim, char ***parts, size_t **lens, size_t *count)
{
    size_t dl = strlen(delim);
    char *copy = xmalloc(in->n + 1);
    memcpy(copy, in->p, in->n);
    copy[in->n] = 0;
    size_t cap = 16, cnt = 0;
    char **P = xmalloc(cap * sizeof *P);
    size_t *L = xmalloc(cap * sizeof *L);
    size_t start = 0;
    for (size_t i = 0;; i++) {
        int at_end = i >= in->n;
        int match = !at_end && dl && i + dl <= in->n && !memcmp(copy + i, delim, dl);
        if (at_end || match) {
            if (cnt == cap) {
                cap *= 2;
                P = xrealloc(P, cap * sizeof *P);
                L = xrealloc(L, cap * sizeof *L);
            }
            P[cnt] = copy + start;
            L[cnt] = i - start;
            cnt++;
            if (at_end)
                break;
            for (size_t k = 0; k < dl; k++)
                copy[i + k] = 0;
            i += dl - 1;
            start = i + 1;
        }
    }
    /* a trailing delimiter does not produce an empty final element */
    if (cnt > 1 && L[cnt - 1] == 0 && in->n >= dl && dl)
        cnt--;
    if (in->n == 0)
        cnt = 0;
    *parts = P;
    *lens = L;
    *count = cnt;
}

/* ---------- file type detection by magic bytes ---------- */
const char *detect_file_type(const uint8_t *p, size_t n, const char **ext)
{
    static const struct {
        size_t off;
        const char *magic;
        size_t len;
        const char *ext, *desc;
    } sigs[] = {
        {0, "\x1f\x8b", 2, "gz", "Gzip compressed data"},
        {0, "BZh", 3, "bz2", "Bzip2 compressed data"},
        {0, "\xfd" "7zXZ\x00", 6, "xz", "XZ compressed data"},
        {0, "\x28\xb5\x2f\xfd", 4, "zst", "Zstandard compressed data"},
        {0, "\x04\x22\x4d\x18", 4, "lz4", "LZ4 frame compressed data"},
        {0, "\x5d\x00\x00", 3, "lzma", "LZMA (alone) compressed data"},
        {0, "PK\x03\x04", 4, "zip", "Zip archive (or docx/xlsx/jar/apk)"},
        {0, "PK\x05\x06", 4, "zip", "Zip archive (empty)"},
        {257, "ustar", 5, "tar", "POSIX tar archive"},
        {0, "7z\xbc\xaf\x27\x1c", 6, "7z", "7-Zip archive"},
        {0, "Rar!\x1a\x07", 6, "rar", "RAR archive"},
        {0, "MSCF", 4, "cab", "Microsoft Cabinet archive"},
        {0, "!<arch>\n", 8, "a", "ar archive / Debian package"},
        {0, "\xed\xab\xee\xdb", 4, "rpm", "RPM package"},
        {0, "\x7f" "ELF", 4, "elf", "ELF executable"},
        {0, "MZ", 2, "exe", "Windows PE / DOS executable"},
        {0, "\xca\xfe\xba\xbe", 4, "class", "Java class / Mach-O fat binary"},
        {0, "\xcf\xfa\xed\xfe", 4, "macho", "Mach-O 64-bit executable"},
        {0, "\xce\xfa\xed\xfe", 4, "macho", "Mach-O 32-bit executable"},
        {0, "\x00" "asm", 4, "wasm", "WebAssembly binary"},
        {0, "dex\n", 4, "dex", "Android DEX"},
        {0, "%PDF", 4, "pdf", "PDF document"},
        {0, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 8, "doc", "MS Office compound document (OLE2)"},
        {0, "{\\rtf", 5, "rtf", "Rich Text Format"},
        {0, "\x89PNG\r\n\x1a\n", 8, "png", "PNG image"},
        {0, "\xff\xd8\xff", 3, "jpg", "JPEG image"},
        {0, "GIF87a", 6, "gif", "GIF image"},
        {0, "GIF89a", 6, "gif", "GIF image"},
        {0, "BM", 2, "bmp", "BMP image"},
        {0, "II*\x00", 4, "tif", "TIFF image (little endian)"},
        {0, "MM\x00*", 4, "tif", "TIFF image (big endian)"},
        {0, "\x00\x00\x01\x00", 4, "ico", "Windows icon"},
        {8, "WEBP", 4, "webp", "WebP image"},
        {8, "WAVE", 4, "wav", "WAV audio"},
        {8, "AVI ", 4, "avi", "AVI video"},
        {0, "ID3", 3, "mp3", "MP3 audio (ID3)"},
        {0, "OggS", 4, "ogg", "Ogg container"},
        {0, "fLaC", 4, "flac", "FLAC audio"},
        {4, "ftyp", 4, "mp4", "MP4/QuickTime/HEIF media"},
        {0, "\x1a\x45\xdf\xa3", 4, "mkv", "Matroska/WebM video"},
        {0, "wOFF", 4, "woff", "WOFF font"},
        {0, "wOF2", 4, "woff2", "WOFF2 font"},
        {0, "SQLite format 3\x00", 16, "sqlite", "SQLite database"},
        {0, "\xd4\xc3\xb2\xa1", 4, "pcap", "pcap capture (little endian)"},
        {0, "\xa1\xb2\xc3\xd4", 4, "pcap", "pcap capture (big endian)"},
        {0, "\x0a\x0d\x0d\x0a", 4, "pcapng", "pcapng capture"},
        {0, "-----BEGIN ", 11, "pem", "PEM encoded data"},
        {0, "\x30\x82", 2, "der", "DER encoded ASN.1 (certificate/key?)"},
        {0, "<?xml", 5, "xml", "XML document"},
        {0, "<!DOCTYPE html", 14, "html", "HTML document"},
        {0, "<html", 5, "html", "HTML document"},
        {0, "#!", 2, "sh", "Script with shebang"},
        {0, "\xef\xbb\xbf", 3, "txt", "UTF-8 text with BOM"},
        {0, "\xff\xfe", 2, "txt", "UTF-16LE text (BOM)"},
        {0, "\xfe\xff", 2, "txt", "UTF-16BE text (BOM)"},
        {0, NULL, 0, NULL, NULL},
    };
    for (int k = 0; sigs[k].magic; k++) {
        if (n >= sigs[k].off + sigs[k].len && !memcmp(p + sigs[k].off, sigs[k].magic, sigs[k].len)) {
            if (!strcmp(sigs[k].ext, "lzma") && (n < 13))
                continue;
            if (ext)
                *ext = sigs[k].ext;
            return sigs[k].desc;
        }
    }
    if (n >= 2 && (p[0] == 0x78) && ((p[0] << 8 | p[1]) % 31 == 0)) {
        if (ext)
            *ext = "zlib";
        return "Zlib compressed data";
    }
    if (n && (p[0] == '{' || p[0] == '[') && is_printable_text(p, n)) {
        if (ext)
            *ext = "json";
        return "JSON (probably)";
    }
    if (is_printable_text(p, n)) {
        if (ext)
            *ext = "txt";
        return "Text";
    }
    if (ext)
        *ext = "bin";
    return "Unknown binary data";
}

/* ---------- UTF-8 ---------- */
uint32_t utf8_decode(const uint8_t *p, size_t n, size_t *len)
{
    uint8_t c = p[0];
    *len = 1;
    if (c < 0x80)
        return c;
    int need;
    uint32_t cp;
    if (c >= 0xC2 && c <= 0xDF) {
        need = 1;
        cp = c & 0x1F;
    } else if (c >= 0xE0 && c <= 0xEF) {
        need = 2;
        cp = c & 0x0F;
    } else if (c >= 0xF0 && c <= 0xF4) {
        need = 3;
        cp = c & 0x07;
    } else {
        return c;
    }
    if ((size_t)need >= n)
        return c;
    for (int k = 1; k <= need; k++) {
        if ((p[k] & 0xC0) != 0x80)
            return c;
        cp = (cp << 6) | (p[k] & 0x3F);
    }
    if ((need == 2 && cp < 0x800) || (need == 3 && (cp < 0x10000 || cp > 0x10FFFF)))
        return c;
    *len = (size_t)need + 1;
    return cp;
}

void buf_put_utf8(buf_t *b, uint32_t cp)
{
    if (cp < 0x80) {
        buf_putc(b, (int)cp);
    } else if (cp < 0x800) {
        buf_putc(b, 0xC0 | (cp >> 6));
        buf_putc(b, 0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        buf_putc(b, 0xE0 | (cp >> 12));
        buf_putc(b, 0x80 | ((cp >> 6) & 0x3F));
        buf_putc(b, 0x80 | (cp & 0x3F));
    } else {
        buf_putc(b, 0xF0 | (cp >> 18));
        buf_putc(b, 0x80 | ((cp >> 12) & 0x3F));
        buf_putc(b, 0x80 | ((cp >> 6) & 0x3F));
        buf_putc(b, 0x80 | (cp & 0x3F));
    }
}

void expand_alphabet(const char *s, buf_t *out)
{
    size_t n = strlen(s);
    buf_clear(out);
    for (size_t i = 0; i < n; i++) {
        if (i + 2 < n && s[i + 1] == '-' && s[i] != '\\') {
            for (int c = (unsigned char)s[i]; c <= (unsigned char)s[i + 2]; c++)
                buf_putc(out, c);
            i += 2;
        } else if (i + 2 < n && s[i] == '\\' && s[i + 1] == '-') {
            buf_putc(out, '-');
            i++;
        } else {
            buf_putc(out, (unsigned char)s[i]);
        }
    }
    buf_cstr(out);
}
