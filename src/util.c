/* util.c - UTF-8 validation, matching, time, locking, and allocation helpers.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "internal.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

struct dm_mutex {
    CRITICAL_SECTION cs;
};

dm_mutex *dm_mutex_create(void)
{
    dm_mutex *m = (dm_mutex *)dm_malloc(sizeof(*m));

    if (m == NULL) return NULL;
    InitializeCriticalSection(&m->cs);
    return m;
}

void dm_mutex_destroy(dm_mutex *m)
{
    if (m == NULL) return;
    DeleteCriticalSection(&m->cs);
    dm_free(m);
}

void dm_mutex_lock(dm_mutex *m)
{
    if (m != NULL) EnterCriticalSection(&m->cs);
}

void dm_mutex_unlock(dm_mutex *m)
{
    if (m != NULL) LeaveCriticalSection(&m->cs);
}

#else
#include <pthread.h>
#include <time.h>

struct dm_mutex {
    pthread_mutex_t mu;
};

dm_mutex *dm_mutex_create(void)
{
    dm_mutex *m = (dm_mutex *)dm_malloc(sizeof(*m));
    pthread_mutexattr_t attr;
    int rc;

    if (m == NULL) return NULL;
    rc = pthread_mutexattr_init(&attr);
    if (rc != 0) { dm_free(m); return NULL; }
    rc = pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    if (rc == 0) rc = pthread_mutex_init(&m->mu, &attr);
    pthread_mutexattr_destroy(&attr);
    if (rc != 0) { dm_free(m); return NULL; }
    return m;
}

void dm_mutex_destroy(dm_mutex *m)
{
    if (m == NULL) return;
    (void)pthread_mutex_destroy(&m->mu);
    dm_free(m);
}

void dm_mutex_lock(dm_mutex *m)
{
    if (m != NULL) (void)pthread_mutex_lock(&m->mu);
}

void dm_mutex_unlock(dm_mutex *m)
{
    if (m != NULL) (void)pthread_mutex_unlock(&m->mu);
}

#endif

/* ------------------------------------------------------------------ */
/* Strict UTF-8 validation                                             */
/* ------------------------------------------------------------------ */
/*
 * Validates per RFC 3629:
 *   - 1-byte:  0xxxxxxx
 *   - 2-byte:  110xxxxx 10xxxxxx        (U+0080..U+07FF, no overlongs)
 *   - 3-byte:  1110xxxx 10xxxxxx x2     (no surrogates D800..DFFF)
 *   - 4-byte:  11110xxx 10xxxxxx x3     (max U+10FFFF, no overlongs)
 */

int dm_utf8_valid(const unsigned char *buf, size_t len)
{
    size_t i = 0;

    while (i < len) {
        unsigned char b = buf[i];

        if (b < 0x80u) {
            i++;
        } else if ((b & 0xE0u) == 0xC0u) {
            if (i + 1 >= len) return 0;
            if ((buf[i + 1] & 0xC0u) != 0x80u) return 0;
            if (b < 0xC2u) return 0; /* overlong encoding */
            i += 2;
        } else if ((b & 0xF0u) == 0xE0u) {
            if (i + 2 >= len) return 0;
            if ((buf[i + 1] & 0xC0u) != 0x80u) return 0;
            if ((buf[i + 2] & 0xC0u) != 0x80u) return 0;
            if (b == 0xE0u && buf[i + 1] < 0xA0u) return 0; /* overlong */
            if (b == 0xEDu && buf[i + 1] >= 0xA0u) return 0; /* surrogate */
            i += 3;
        } else if ((b & 0xF8u) == 0xF0u) {
            if (i + 3 >= len) return 0;
            if ((buf[i + 1] & 0xC0u) != 0x80u) return 0;
            if ((buf[i + 2] & 0xC0u) != 0x80u) return 0;
            if ((buf[i + 3] & 0xC0u) != 0x80u) return 0;
            if (b == 0xF0u && buf[i + 1] < 0x90u) return 0;  /* overlong */
            if (b > 0xF4u) return 0;                        /* > U+10FFFF */
            if (b == 0xF4u && buf[i + 1] > 0x8Fu) return 0;
            i += 4;
        } else {
            return 0; /* continuation byte or 0xF8..0xFF lead byte */
        }
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Wildcard matching                                                   */
/* ------------------------------------------------------------------ */

int dm_wildcard_match(const char *pattern, const char *s)
{
    if (pattern == NULL || s == NULL) return 0;

    /* Iterative wildcard match (greedy backtracking, O(n*m) worst case,
     * safe for the short policy strings Doorman uses). */
    const char *p = pattern;
    const char *x = s;
    const char *star = NULL;
    const char *star_x = NULL;

    while (*x != '\0') {
        if (*p == *x) {
            p++;
            x++;
        } else if (*p == '*') {
            star = p++;
            star_x = x;
        } else if (star != NULL) {
            p = star + 1;
            x = ++star_x;
        } else {
            return 0;
        }
    }
    while (*p == '*') p++;
    return *p == '\0';
}

/* ------------------------------------------------------------------ */
/* Case-insensitive substring (ASCII)                                  */
/* ------------------------------------------------------------------ */

static int ascii_lower(int c)
{
    if (c >= 'A' && c <= 'Z') return c + ('a' - 'A');
    return c;
}

const char *dm_strcasestr(const char *haystack, const char *needle)
{
    if (haystack == NULL || needle == NULL) return NULL;
    if (*needle == '\0') return haystack;

    for (; *haystack != '\0'; haystack++) {
        const char *h = haystack;
        const char *n = needle;

        while (*h != '\0' && *n != '\0' &&
               ascii_lower((unsigned char)*h) == ascii_lower((unsigned char)*n)) {
            h++;
            n++;
        }
        if (*n == '\0') return haystack;
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Time                                                                */
/* ------------------------------------------------------------------ */

int dm_time_now_ns(uint64_t *out)
{
#ifdef _WIN32
    static LARGE_INTEGER freq = { { 0, 0 } };
    LARGE_INTEGER now;

    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    if (!QueryPerformanceCounter(&now)) return -1;
    *out = ((uint64_t)now.QuadPart * 1000000000ULL) / (uint64_t)freq.QuadPart;
    return 0;
#else
    struct timespec ts;
    if (timespec_get(&ts, TIME_UTC) != TIME_UTC) return -1;
    *out = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    return 0;
#endif
}

/* ------------------------------------------------------------------ */
/* Strings                                                             */
/* ------------------------------------------------------------------ */

int dm_strlcpy(char *dst, const char *src, size_t dst_size)
{
    size_t n;

    if (dst == NULL || dst_size == 0) return -1;
    if (src == NULL) {
        dst[0] = '\0';
        return -1;
    }
    for (n = 0; n + 1 < dst_size && src[n] != '\0'; n++) {
        dst[n] = src[n];
    }
    dst[n] = '\0';
    return src[n] == '\0' ? 0 : -1; /* -1 signals truncation */
}

/* ------------------------------------------------------------------ */
/* Allocation                                                          */
/* ------------------------------------------------------------------ */

void *dm_malloc(size_t n)
{
    return n == 0 ? NULL : malloc(n);
}

void *dm_calloc(size_t n, size_t sz)
{
    return (n == 0 || sz == 0) ? NULL : calloc(n, sz);
}

char *dm_strdup(const char *s)
{
    size_t n;
    char *copy;

    if (s == NULL) return NULL;
    n = strlen(s);
    copy = (char *)dm_malloc(n + 1);
    if (copy == NULL) return NULL;
    memcpy(copy, s, n + 1);
    return copy;
}

char *dm_strndup(const char *s, size_t n)
{
    char *copy;
    size_t len = 0;

    if (s == NULL) return NULL;
    while (len < n && s[len] != '\0') len++;
    copy = (char *)dm_malloc(len + 1);
    if (copy == NULL) return NULL;
    memcpy(copy, s, len);
    copy[len] = '\0';
    return copy;
}

void dm_free(void *p)
{
    free(p);
}
