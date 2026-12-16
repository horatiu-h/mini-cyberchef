/* mini-cyberchef: hash context types and extra primitives */
#ifndef MCC_HASH_H
#define MCC_HASH_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[8];
    uint8_t buf[64];
    uint64_t len;
    size_t blen;
} md_ctx;

typedef struct {
    uint64_t h[8];
    uint8_t buf[128];
    uint64_t len;
    size_t blen;
} sha512_ctx;

typedef struct {
    uint64_t st[25];
    size_t rate, pos, outlen;
    uint8_t ds;
} keccak_ctx;

typedef struct {
    uint8_t b[128];
    uint64_t h[8];
    uint64_t t[2];
    size_t c, outlen;
} blake2b_ctx;

typedef struct {
    uint8_t b[64];
    uint32_t h[8];
    uint32_t t[2];
    size_t c, outlen;
} blake2s_ctx;

void keccak_init(keccak_ctx *c, size_t rate, uint8_t dsbyte, size_t outlen);
void keccak_update(keccak_ctx *c, const uint8_t *p, size_t n);
void keccak_final(keccak_ctx *c, uint8_t *out, size_t outlen);
void blake2b_init_key(blake2b_ctx *c, size_t outlen, const uint8_t *key, size_t keylen);
void blake2b_update(blake2b_ctx *c, const uint8_t *p, size_t n);
void blake2b_final(blake2b_ctx *c, uint8_t *out);
void blake2s_init_key(blake2s_ctx *c, size_t outlen, const uint8_t *key, size_t keylen);
void blake2s_update(blake2s_ctx *c, const uint8_t *p, size_t n);
void blake2s_final(blake2s_ctx *c, uint8_t *out);

typedef struct {
    const char *name;
    int width;
    uint64_t poly, init;
    int refin, refout;
    uint64_t xorout;
} crc_params;

uint64_t crc_generic(const crc_params *p, const uint8_t *d, size_t n);
const crc_params *crc_find(const char *name);
const crc_params *crc_at(int i);

struct hash_alg;
const struct hash_alg *hash_at(int i);

#endif
