/* mini-cyberchef: POSIX functions missing from the Windows C runtime (built only on Windows) */
#include "mcc.h"

#ifdef _WIN32
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

jmp_buf *g_die_jmp = NULL;

static UINT saved_output_cp;
static void restore_console_cp(void)
{
    SetConsoleOutputCP(saved_output_cp);
}

static void ignore_invalid_parameter(const wchar_t *e, const wchar_t *f, const wchar_t *file, unsigned line,
                                     uintptr_t r)
{
    (void)e, (void)f, (void)file, (void)line, (void)r;
}

void win_init(void)
{
    /* bytes in, bytes out: no CRLF translation, no ^Z end of file */
    _setmode(0, _O_BINARY);
    _setmode(1, _O_BINARY);
    _setmode(2, _O_BINARY);
    /* the CRT aborts on e.g. an unknown strftime conversion; make it return an error instead */
    _set_invalid_parameter_handler(ignore_invalid_parameter);
    /* mcc writes UTF-8; tell the console so (restored on exit) */
    saved_output_cp = GetConsoleOutputCP();
    if (saved_output_cp && saved_output_cp != CP_UTF8 && SetConsoleOutputCP(CP_UTF8))
        atexit(restore_console_cp);
}

int mcc_clock_gettime(struct timespec *ts)
{
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft); /* 100 ns ticks since 1601-01-01 */
    unsigned long long t = ((unsigned long long)ft.dwHighDateTime << 32 | ft.dwLowDateTime) - 116444736000000000ULL;
    ts->tv_sec = (time_t)(t / 10000000ULL);
    ts->tv_nsec = (long)(t % 10000000ULL) * 100;
    return 0;
}

struct tm *mcc_gmtime_r(const time_t *t, struct tm *tm)
{
    return gmtime_s(tm, t) ? NULL : tm;
}

struct tm *mcc_localtime_r(const time_t *t, struct tm *tm)
{
    return localtime_s(tm, t) ? NULL : tm;
}

void *memmem(const void *hay, size_t hn, const void *needle, size_t nn)
{
    const unsigned char *h = hay, *n = needle;
    if (nn == 0)
        return (void *)h;
    if (hn < nn)
        return NULL;
    for (size_t i = 0; i + nn <= hn; i++)
        if (h[i] == n[0] && !memcmp(h + i, n, nn))
            return (void *)(h + i);
    return NULL;
}

char *strndup(const char *s, size_t n)
{
    size_t l = 0;
    while (l < n && s[l])
        l++;
    char *r = malloc(l + 1);
    if (r) {
        memcpy(r, s, l);
        r[l] = 0;
    }
    return r;
}

char *strcasestr(const char *hay, const char *needle)
{
    size_t nl = strlen(needle);
    for (; *hay; hay++)
        if (!_strnicmp(hay, needle, nl))
            return (char *)hay;
    return nl ? NULL : (char *)hay;
}

/* shell-style matching: * ? [set] [!set] [a-z], backslash escapes; enough for archive member names */
int fnmatch(const char *p, const char *s, int flags)
{
    (void)flags;
    for (;;) {
        switch (*p) {
        case 0:
            return *s ? 1 : 0;
        case '*':
            while (*p == '*')
                p++;
            if (!*p)
                return 0;
            for (; *s; s++)
                if (!fnmatch(p, s, flags))
                    return 0;
            return 1;
        case '?':
            if (!*s)
                return 1;
            p++, s++;
            break;
        case '[': {
            if (!*s)
                return 1;
            const char *q = p + 1;
            int neg = *q == '!' || *q == '^', match = 0;
            if (neg)
                q++;
            do {
                unsigned char lo = (unsigned char)*q, hi = lo;
                if (!lo)
                    return 1; /* unterminated set */
                if (q[1] == '-' && q[2] && q[2] != ']') {
                    hi = (unsigned char)q[2];
                    q += 2;
                }
                if ((unsigned char)*s >= lo && (unsigned char)*s <= hi)
                    match = 1;
                q++;
            } while (*q != ']');
            if (match == neg)
                return 1;
            p = q + 1, s++;
            break;
        }
        case '\\':
            if (p[1])
                p++;
            /* fall through */
        default:
            if (*p != *s)
                return 1;
            p++, s++;
        }
    }
}

/* ---------- strptime: the C99/POSIX conversions mcc's date operations use ---------- */
static const char *const wdays[] = {"sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"};
static const char *const months[] = {"january", "february", "march",     "april",   "may",      "june",
                                     "july",    "august",   "september", "october", "november", "december"};

static const char *get_num(const char *s, int min, int max, int width, int *out)
{
    int v = 0, k = 0;
    if (*s == '+' || *s == '-') /* only %Y may be signed in practice; keep it simple */
        return NULL;
    while (k < width && isdigit((unsigned char)s[k]))
        v = v * 10 + (s[k++] - '0');
    if (!k || v < min || v > max)
        return NULL;
    *out = v;
    return s + k;
}

/* full name or its first three letters, case-insensitive */
static const char *get_name(const char *s, const char *const *names, int count, int *out)
{
    for (int i = 0; i < count; i++) {
        size_t full = strlen(names[i]);
        if (!_strnicmp(s, names[i], full)) {
            *out = i;
            return s + full;
        }
        if (!_strnicmp(s, names[i], 3)) {
            *out = i;
            return s + 3;
        }
    }
    return NULL;
}

char *strptime(const char *s, const char *f, struct tm *tm)
{
    int v, pm = -1, century = -1, yy = -1;
    while (*f) {
        if (isspace((unsigned char)*f)) {
            while (isspace((unsigned char)*s))
                s++;
            f++;
            continue;
        }
        if (*f != '%') {
            if (*f++ != *s++)
                return NULL;
            continue;
        }
        f++;
        if (*f == 'E' || *f == 'O')
            f++;
        switch (*f++) {
        case 'Y': s = get_num(s, 0, 9999, 4, &v); if (s) tm->tm_year = v - 1900; break;
        case 'C': s = get_num(s, 0, 99, 2, &century); break;
        case 'y': s = get_num(s, 0, 99, 2, &yy); break;
        case 'm': s = get_num(s, 1, 12, 2, &v); if (s) tm->tm_mon = v - 1; break;
        case 'd':
        case 'e':
            while (isspace((unsigned char)*s))
                s++;
            s = get_num(s, 1, 31, 2, &v);
            if (s)
                tm->tm_mday = v;
            break;
        case 'H':
        case 'k': s = get_num(s, 0, 23, 2, &v); if (s) tm->tm_hour = v; break;
        case 'I':
        case 'l': s = get_num(s, 1, 12, 2, &v); if (s) tm->tm_hour = v % 12; break;
        case 'M': s = get_num(s, 0, 59, 2, &v); if (s) tm->tm_min = v; break;
        case 'S': s = get_num(s, 0, 61, 2, &v); if (s) tm->tm_sec = v; break;
        case 'j': s = get_num(s, 1, 366, 3, &v); if (s) tm->tm_yday = v - 1; break;
        case 'w': s = get_num(s, 0, 6, 1, &v); if (s) tm->tm_wday = v; break;
        case 'u': s = get_num(s, 1, 7, 1, &v); if (s) tm->tm_wday = v % 7; break;
        case 'a':
        case 'A': s = get_name(s, wdays, 7, &v); if (s) tm->tm_wday = v; break;
        case 'b':
        case 'B':
        case 'h': s = get_name(s, months, 12, &v); if (s) tm->tm_mon = v; break;
        case 'p':
            if (!_strnicmp(s, "am", 2))
                pm = 0;
            else if (!_strnicmp(s, "pm", 2))
                pm = 1;
            else
                return NULL;
            s += 2;
            break;
        case 's': {
            char *e;
            long long t = strtoll(s, &e, 10);
            if (e == s)
                return NULL;
            time_t tt = (time_t)t;
            if (gmtime_s(tm, &tt))
                return NULL;
            s = e;
            break;
        }
        case 'T': s = strptime(s, "%H:%M:%S", tm); break;
        case 'R': s = strptime(s, "%H:%M", tm); break;
        case 'D': s = strptime(s, "%m/%d/%y", tm); break;
        case 'F': s = strptime(s, "%Y-%m-%d", tm); break;
        case 'n':
        case 't':
            while (isspace((unsigned char)*s))
                s++;
            break;
        case '%':
            if (*s++ != '%')
                return NULL;
            break;
        default:
            return NULL; /* conversion not supported */
        }
        if (!s)
            return NULL;
    }
    if (yy >= 0)
        tm->tm_year = century >= 0 ? century * 100 + yy - 1900 : (yy < 69 ? yy + 100 : yy);
    else if (century >= 0)
        tm->tm_year = century * 100 - 1900;
    if (pm == 1)
        tm->tm_hour += 12;
    return (char *)s;
}
#else
typedef int mcc_compat_win_unused; /* ISO C forbids an empty translation unit */
#endif
