/* mini-cyberchef: shared definitions */
#ifndef MCC_H
#define MCC_H

#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>

#include "compat.h"

#define MCC_VERSION "0.1.0"

#if defined(__MINGW32__)
/* MinGW: check against C99 printf (the Makefile sets __USE_MINGW_ANSI_STDIO), not the Microsoft dialect */
#define NORETURN __attribute__((noreturn))
#define PRINTF_LIKE(f, a) __attribute__((format(gnu_printf, f, a)))
#elif defined(__GNUC__)
#define NORETURN __attribute__((noreturn))
#define PRINTF_LIKE(f, a) __attribute__((format(printf, f, a)))
#else
#define NORETURN
#define PRINTF_LIKE(f, a)
#endif

/* ---------- growable byte buffer ---------- */
typedef struct {
    uint8_t *p;
    size_t n;
    size_t cap;
} buf_t;

void buf_init(buf_t *b);
void buf_free(buf_t *b);
void buf_reserve(buf_t *b, size_t extra);
void buf_put(buf_t *b, const void *data, size_t n);
void buf_putc(buf_t *b, int c);
void buf_puts(buf_t *b, const char *s);
void buf_printf(buf_t *b, const char *fmt, ...) PRINTF_LIKE(2, 3);
void buf_clear(buf_t *b);
void buf_swap(buf_t *a, buf_t *b);
void buf_set(buf_t *b, const void *data, size_t n);
char *buf_cstr(buf_t *b); /* NUL-terminates (not counted in n) and returns p */

void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t sz);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);

/* ---------- errors ---------- */
extern const char *g_current_op;
NORETURN void fail(const char *fmt, ...) PRINTF_LIKE(1, 2);
NORETURN void die(const char *fmt, ...) PRINTF_LIKE(1, 2);
void warnmsg(const char *fmt, ...) PRINTF_LIKE(1, 2);

/* ---------- operation arguments ---------- */
typedef struct {
    int argc;
    char **argv;
} args_t;

const char *arg_str(const args_t *a, int i, const char *def);
long long arg_int(const args_t *a, int i, long long def);
int arg_bool(const args_t *a, int i, int def);
/* bytes argument: "text", "hex:..", "b64:..", "utf8:..", "dec:1,2,3", "bin:0101" or
 * CyberChef object {'option':'Hex','string':'..'} (converted by the parser). */
void arg_bytes(const args_t *a, int i, const char *def, buf_t *out);
void parse_bytes_spec(const char *spec, buf_t *out);
/* delimiter argument: literal text or a CyberChef name like "Space", "Comma", "CRLF" */
const char *arg_delim(const args_t *a, int i, const char *def);
const char *delim_from_name(const char *s);
int arg_choice(const args_t *a, int i, const char *def, const char *const *choices);
int streq_ci(const char *a, const char *b);
int strstarts_ci(const char *s, const char *prefix);

/* ---------- operation registry ---------- */
typedef void (*op_fn)(const buf_t *in, buf_t *out, const args_t *a);

typedef struct {
    const char *name;     /* canonical snake_case name */
    const char *aliases;  /* space separated, may be NULL */
    const char *category;
    const char *args;     /* argument synopsis */
    const char *desc;
    op_fn fn;
} op_def;

const op_def *op_find(const char *name);
void op_list(const char *filter);
void op_help(const op_def *op);
/* examples.c */
void op_examples(const char *op);
int op_count(void);
void print_cookbook(void);
void dump_examples(void);
int examples_check(void);

/* ops that the executor treats specially */
#define OPF_FORK  "fork"
#define OPF_MERGE "merge"

/* ---------- shared helpers ---------- */
int hexval(int c);
void hex_decode_lenient(const uint8_t *s, size_t n, buf_t *out);
void hex_encode(const uint8_t *s, size_t n, buf_t *out, const char *sep, int upper);
void b64_encode(const uint8_t *s, size_t n, buf_t *out, const char *alphabet);
void b64_decode(const uint8_t *s, size_t n, buf_t *out, const char *alphabet, int strict);
uint32_t crc32_update(uint32_t crc, const uint8_t *p, size_t n);
int is_printable_text(const uint8_t *p, size_t n);
double shannon_entropy(const uint8_t *p, size_t n);
const char *detect_file_type(const uint8_t *p, size_t n, const char **ext);
uint64_t rand_u64(void);
void rand_bytes(uint8_t *p, size_t n);
void split_lines(const buf_t *in, const char *delim, char ***parts, size_t **lens, size_t *count);

/* UTF-8 */
uint32_t utf8_decode(const uint8_t *p, size_t n, size_t *len); /* invalid byte -> its value, len 1 */
void buf_put_utf8(buf_t *b, uint32_t cp);
/* expand CyberChef alphabet ranges like "A-Za-z0-9+/=" (\- is a literal dash) */
void expand_alphabet(const char *spec, buf_t *out);

/* hashing interface shared by hash/hmac/kdf ops */
typedef struct hash_alg {
    const char *name;
    size_t digest_len;
    size_t block_len;
    size_t ctx_size;
    void (*init)(void *ctx);
    void (*update)(void *ctx, const uint8_t *p, size_t n);
    void (*final)(void *ctx, uint8_t *out);
} hash_alg;
const hash_alg *hash_find(const char *name);
void hash_list_names(buf_t *out);
void hash_compute(const hash_alg *h, const uint8_t *p, size_t n, uint8_t *out);
void hmac_compute(const hash_alg *h, const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t *out);
void pbkdf2(const hash_alg *h, const uint8_t *pw, size_t pwlen, const uint8_t *salt, size_t slen,
            uint32_t iters, uint8_t *out, size_t outlen);

/* compression primitives */
void huff_build_lengths(const uint32_t *freq, int n, int limit, uint8_t *len);
void deflate_raw(const uint8_t *in, size_t n, buf_t *out, int level);
int inflate_raw(const uint8_t *in, size_t n, buf_t *out, size_t *consumed);
int bzip2_decompress(const uint8_t *in, size_t n, buf_t *out);
void bzip2_compress(const uint8_t *in, size_t n, buf_t *out, int level);
int lzma_alone_decompress(const uint8_t *in, size_t n, buf_t *out);
int xz_decompress(const uint8_t *in, size_t n, buf_t *out);
int lz4_frame_decompress(const uint8_t *in, size_t n, buf_t *out);
void lz4_frame_compress(const uint8_t *in, size_t n, buf_t *out);
int lz4_block_decompress(const uint8_t *in, size_t n, buf_t *out);
void lz4_block_compress(const uint8_t *in, size_t n, buf_t *out);
uint64_t crc64_xz(uint64_t crc, const uint8_t *p, size_t n);

/* module op tables, each terminated by an entry with name == NULL */
extern const op_def ops_encoding[];
extern const op_def ops_text[];
extern const op_def ops_bitwise[];
extern const op_def ops_hash[];
extern const op_def ops_crypto[];
extern const op_def ops_compress[];
extern const op_def ops_misc[];

#endif
