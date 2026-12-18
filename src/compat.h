/* mini-cyberchef: portability shims. Linux and macOS need none of this; Windows (MinGW-w64) gets the
 * few POSIX functions mcc uses that the Windows C runtime lacks. Implementations: compat_win.c */
#ifndef MCC_COMPAT_H
#define MCC_COMPAT_H

#ifdef _WIN32
#include <direct.h>
#include <fcntl.h>
#include <io.h>
#include <stddef.h>
#include <sys/stat.h>
#include <time.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0 /* Windows handles are not inherited unless asked for */
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#define mkdir(path, mode) _mkdir(path)
#define timegm(tm) ((time_t)_mkgmtime(tm))

struct tm;
char *strptime(const char *s, const char *fmt, struct tm *tm);
void *memmem(const void *hay, size_t hn, const void *needle, size_t nn);
char *strndup(const char *s, size_t n);
char *strcasestr(const char *hay, const char *needle);
int fnmatch(const char *pattern, const char *name, int flags);
struct tm *mcc_gmtime_r(const time_t *t, struct tm *tm);
struct tm *mcc_localtime_r(const time_t *t, struct tm *tm);
int mcc_clock_gettime(struct timespec *ts); /* CLOCK_REALTIME only, all mcc needs */
#define clock_gettime(clk, ts) mcc_clock_gettime(ts)
#define gmtime_r mcc_gmtime_r
#define localtime_r mcc_localtime_r
void win_init(void); /* binary stdio, UTF-8 console output */

/* magic: run an operation and recover from die()/fail() without fork() */
#include <setjmp.h>
extern jmp_buf *g_die_jmp;
#endif /* _WIN32 */

#ifndef O_BINARY
#define O_BINARY 0
#endif

#endif
