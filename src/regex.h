/* mini-cyberchef: small backtracking regex engine (JavaScript-like syntax) */
#ifndef MCC_REGEX_H
#define MCC_REGEX_H

#include <stddef.h>
#include <stdint.h>

#define RX_ICASE     1
#define RX_MULTILINE 2
#define RX_DOTALL    4

typedef struct rx rx_t;

rx_t *rx_compile(const char *pattern, int flags, char *err, size_t errlen);
/* caps must hold 2*(rx_ngroups+1) longs; unmatched groups are -1. Returns 1 on match. */
int rx_search(const rx_t *rx, const uint8_t *s, size_t n, size_t start, long *caps);
int rx_ngroups(const rx_t *rx);
void rx_free(rx_t *rx);

#endif
