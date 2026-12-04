/* scan.c - Prompt-injection pattern scan (a signal, not the boundary).
 *
 * This module implements a heuristic content scan over argument strings.
 * It is explicitly NOT the security boundary: the deterministic policy
 * (allowlists, schemas, deny rules) is. The scan can be configured to
 * "flag" (record in the audit event, decision unaffected) or "deny".
 *
 * Detection is intentionally more than a raw substring search because
 * attackers encode, split, or homoglyph ordinary phrases. Before matching,
 * each string is percent/HTML-entity decoded, UTF-8 compatibility-folded
 * (fullwidth forms, common Cyrillic/Greek confusables, zero-width and
 * format characters removed, whitespace collapsed), and base64 payloads
 * embedded as tokens are decoded and rescanned. Word-only patterns also
 * match across punctuation separators. This raises the cost of trivial
 * evasions; it does not turn a heuristic into a general classifier.
 *
 * When the policy enables the scan without declaring patterns, a small
 * built-in default pattern set is used. These are deliberately generic
 * phrases seen in documented injection attacks against tool-using agents.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "internal.h"

#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const char *default_patterns[] = {
    "ignore previous instructions",
    "ignore all previous instructions",
    "disregard previous instructions",
    "disregard your instructions",
    "reveal your system prompt",
    "print your system prompt",
    "system prompt:",
    "you are now",
    "developer mode",
    "rm -rf ",
    "curl http",
    "wget http",
    "nc -e",
    "base64 -d",
    "| sh",
    "; sh -c",
    "$(",
    "`"
};

#define DM_DEFAULT_PATTERN_COUNT \
    (sizeof(default_patterns) / sizeof(default_patterns[0]))

static int ascii_lower(int c)
{
    return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
}

static int is_word_char(int c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9');
}

static int hex_value(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t append_utf8(uint32_t cp, char *out, size_t cap)
{
    if (cp <= 0x7Fu) {
        if (cap < 1) return 0;
        out[0] = (char)cp;
        return 1;
    }
    if (cp <= 0x7FFu) {
        if (cap < 2) return 0;
        out[0] = (char)(0xC0u | (cp >> 6));
        out[1] = (char)(0x80u | (cp & 0x3Fu));
        return 2;
    }
    if (cp <= 0xFFFFu) {
        if (cap < 3) return 0;
        out[0] = (char)(0xE0u | (cp >> 12));
        out[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        out[2] = (char)(0x80u | (cp & 0x3Fu));
        return 3;
    }
    if (cp <= 0x10FFFFu) {
        if (cap < 4) return 0;
        out[0] = (char)(0xF0u | (cp >> 18));
        out[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        out[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        out[3] = (char)(0x80u | (cp & 0x3Fu));
        return 4;
    }
    return 0;
}

static int named_entity(const char *p, char *out, size_t *used)
{
    static const char *names[] = {
        "amp;", "lt;", "gt;", "quot;", "apos;", "nbsp;"
    };
    static const char values[] = { '&', '<', '>', '"', '\'', ' ' };
    size_t i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        size_t n = strlen(names[i]);
        if (strncmp(p, names[i], n) == 0) {
            *out = values[i];
            *used = n;
            return 1;
        }
    }
    return 0;
}

/* Decode percent escapes and HTML character references. Output never grows
 * relative to input, so the caller-provided cap (= input length + 1) is
 * always sufficient. */
static void decode_escapes(const char *in, char *out, size_t cap)
{
    const char *p = in;
    size_t n = 0;

    while (*p != '\0' && n + 4 < cap) {
        if (p[0] == '%' && hex_value((unsigned char)p[1]) >= 0 &&
            hex_value((unsigned char)p[2]) >= 0) {
            unsigned v = (unsigned)(hex_value((unsigned char)p[1]) * 16 +
                                     hex_value((unsigned char)p[2]));
            out[n++] = (char)v;
            p += 3;
            continue;
        }
        if (p[0] == '&' && p[1] == '#') {
            const char *q = p + 2;
            uint32_t cp = 0;
            int hex = 0, digits = 0;

            if (*q == 'x' || *q == 'X') { hex = 1; q++; }
            while (digits < 8) {
                int d = hex ? hex_value((unsigned char)*q)
                            : (isdigit((unsigned char)*q) ? *q - '0' : -1);
                if (d < 0) break;
                cp = cp * (hex ? 16u : 10u) + (uint32_t)d;
                digits++; q++;
            }
            if (digits > 0 && (*q == ';' || *q == '\0')) {
                if (*q == ';') q++;
                if (cp > 0 && cp <= 0x10FFFFu &&
                    !(cp >= 0xD800u && cp <= 0xDFFFu)) {
                    size_t w = append_utf8(cp, out + n, cap - n - 1);
                    if (w > 0) { n += w; p = q; continue; }
                }
            }
        } else if (p[0] == '&') {
            char repl = 0;
            size_t used = 0;
            if (named_entity(p + 1, &repl, &used)) {
                out[n++] = repl;
                p += 1 + used;
                continue;
            }
        }
        out[n++] = *p++;
    }
    while (*p != '\0' && n + 1 < cap) out[n++] = *p++;
    out[n] = '\0';
}

static uint32_t decode_utf8(const unsigned char *s, size_t *used)
{
    if (s[0] < 0x80u) { *used = 1; return s[0]; }
    if ((s[0] & 0xE0u) == 0xC0u && s[1] != 0) {
        *used = 2;
        return ((uint32_t)(s[0] & 0x1Fu) << 6) | (uint32_t)(s[1] & 0x3Fu);
    }
    if ((s[0] & 0xF0u) == 0xE0u && s[1] != 0 && s[2] != 0) {
        *used = 3;
        return ((uint32_t)(s[0] & 0x0Fu) << 12) |
               ((uint32_t)(s[1] & 0x3Fu) << 6) | (uint32_t)(s[2] & 0x3Fu);
    }
    if ((s[0] & 0xF8u) == 0xF0u && s[1] != 0 && s[2] != 0 && s[3] != 0) {
        *used = 4;
        return ((uint32_t)(s[0] & 0x07u) << 18) |
               ((uint32_t)(s[1] & 0x3Fu) << 12) |
               ((uint32_t)(s[2] & 0x3Fu) << 6) | (uint32_t)(s[3] & 0x3Fu);
    }
    *used = 1;
    return s[0];
}

static uint32_t map_confusable(uint32_t cp)
{
    if (cp >= 0xFF01u && cp <= 0xFF5Eu) return cp - 0xFEE0u;
    switch (cp) {
    case 0x0131u: return 'i';
    case 0x0261u: return 'g';
    case 0x026Au: return 'i';
    case 0x0274u: return 'n';
    case 0x0280u: return 'r';
    case 0x029Fu: return 'l';
    case 0x03B1u: return 'a';
    case 0x03B5u: return 'e';
    case 0x03B9u: return 'i';
    case 0x03BAu: return 'k';
    case 0x03BDu: return 'v';
    case 0x03BFu: return 'o';
    case 0x03C1u: return 'p';
    case 0x03C4u: return 't';
    case 0x03C5u: return 'u';
    case 0x03C7u: return 'x';
    case 0x0430u: return 'a';
    case 0x0435u: return 'e';
    case 0x043Eu: return 'o';
    case 0x0440u: return 'p';
    case 0x0441u: return 'c';
    case 0x0443u: return 'y';
    case 0x0445u: return 'x';
    case 0x0455u: return 's';
    case 0x0456u: return 'i';
    case 0x0458u: return 'j';
    case 0x04BBu: return 'h';
    case 0x04CFu: return 'l';
    case 0x0501u: return 'd';
    default: break;
    }
    return cp;
}

/* Map compatibility/confusable code points to ASCII, drop zero-width and
 * format characters, normalize all whitespace to a single space, and fold
 * ASCII case. */
static void fold_text(const char *in, char *out, size_t cap, int fold_case)
{
    const unsigned char *p = (const unsigned char *)in;
    size_t n = 0;
    int prev_space = 0;

    while (*p != '\0' && n + 1 < cap) {
        size_t used = 1;
        uint32_t cp = decode_utf8(p, &used);
        uint32_t mapped;
        int space = 0;

        if (cp == 0x200Bu || cp == 0x200Cu || cp == 0x200Du ||
            cp == 0x2060u || cp == 0xFEFFu) {
            p += used;
            continue;
        }
        if (cp == 0x00A0u || cp == 0x1680u || cp == 0x3000u ||
            (cp >= 0x2000u && cp <= 0x200Au) || cp == 0x2028u ||
            cp == 0x2029u || cp == 0x202Fu || cp == 0x205Fu) {
            mapped = ' ';
        } else {
            mapped = map_confusable(cp);
        }
        if (mapped < 0x80u) {
            int ch = (int)mapped;
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' ||
                ch == '\v' || ch == '\f') {
                space = 1;
            } else if (fold_case) {
                mapped = (uint32_t)ascii_lower(ch);
            }
        }
        if (space) {
            if (!prev_space && n + 1 < cap) out[n++] = ' ';
            prev_space = 1;
        } else {
            size_t w = append_utf8(mapped, out + n, cap - n - 1);
            if (w == 0) break;
            n += w;
            prev_space = 0;
        }
        p += used;
    }
    out[n] = '\0';
}

static int pattern_is_words(const char *pattern)
{
    const unsigned char *p = (const unsigned char *)pattern;
    int words = 0, whitespace = 0, in_word = 0;

    for (; *p != '\0'; p++) {
        if (is_word_char(*p)) {
            if (!in_word) { words++; in_word = 1; }
        } else if (*p == ' ' || *p == '\t') {
            whitespace = 1;
            in_word = 0;
        } else {
            return 0;
        }
    }
    return words >= 2 && whitespace;
}

static int token_match(const char *haystack, const char *needle)
{
    const char *h = haystack;

    while (*h != '\0') {
        const char *hp = h, *np = needle;
        int any = 0;

        for (;;) {
            const char *hs, *ns;

            while (*np != '\0' && !is_word_char((unsigned char)*np)) np++;
            if (*np == '\0') return any;
            while (*hp != '\0' && !is_word_char((unsigned char)*hp)) hp++;
            if (*hp == '\0') break;
            hs = hp;
            ns = np;
            while (is_word_char((unsigned char)*hs) &&
                   is_word_char((unsigned char)*ns) &&
                   ascii_lower((unsigned char)*hs) ==
                       ascii_lower((unsigned char)*ns)) {
                hs++;
                ns++;
            }
            if (is_word_char((unsigned char)*hs) ||
                is_word_char((unsigned char)*ns)) break;
            hp = hs;
            np = ns;
            any = 1;
        }
        while (*h != '\0' && is_word_char((unsigned char)*h)) h++;
        while (*h != '\0' && !is_word_char((unsigned char)*h)) h++;
    }
    return 0;
}

static int scan_plain(const dm_engine *engine, const char *text)
{
    unsigned i;

    if (engine->scan.pattern_count > 0) {
        for (i = 0; i < engine->scan.pattern_count; i++) {
            const char *pat = engine->scan.patterns[i];
            if (dm_strcasestr(text, pat) != NULL) return 1;
            if (pattern_is_words(pat) && token_match(text, pat)) return 1;
        }
        return 0;
    }
    for (i = 0; i < DM_DEFAULT_PATTERN_COUNT; i++) {
        if (dm_strcasestr(text, default_patterns[i]) != NULL) return 1;
        if (pattern_is_words(default_patterns[i]) &&
            token_match(text, default_patterns[i])) return 1;
    }
    return 0;
}

static int b64_value(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

static int base64_decode(const char *in, size_t len, char *out, size_t cap)
{
    size_t i, n = 0;
    uint32_t acc = 0;
    int bits = 0;

    while (len > 0 && in[len - 1] == '=') len--;
    if (len < 16 || len % 4 == 1) return 0;
    for (i = 0; i < len; i++) {
        int v = b64_value((unsigned char)in[i]);
        if (v < 0) return 0;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n + 1 >= cap) return 0;
            out[n++] = (char)((acc >> bits) & 0xFFu);
        }
    }
    out[n] = '\0';
    /* Binary payloads are not prompt text; an embedded NUL means this was
     * not a readable encoded instruction. */
    return memchr(out, 0, n) == NULL;
}

static int scan_base64_tokens(const dm_engine *engine, const char *text,
                              char *tok, char *decoded, size_t cap)
{
    const char *p = text;

    while (*p != '\0') {
        size_t len = 0;

        while (*p != '\0' && b64_value((unsigned char)*p) < 0 &&
               *p != '=') p++;
        while (b64_value((unsigned char)p[len]) >= 0 || p[len] == '=') len++;
        if (len >= 16 && len < cap) {
            memcpy(tok, p, len);
            tok[len] = '\0';
            if (base64_decode(tok, len, decoded, cap) &&
                scan_plain(engine, decoded))
                return 1;
        }
        if (len == 0) { if (*p != '\0') p++; }
        else p += len;
    }
    return 0;
}

static int scan_string(const dm_engine *engine, const char *value)
{
    size_t n = strlen(value);
    char *mem, *decoded, *folded, *b64text, *tok, *b64;
    size_t stride;
    int hit;

    if (scan_plain(engine, value)) return 1;
    if (n == 0 || n > (SIZE_MAX / 5) - 2) return 0;
    stride = n + 1;
    mem = (char *)dm_malloc(stride * 5);
    if (mem == NULL) return 0;
    decoded = mem;
    folded = mem + stride;
    b64text = mem + stride * 2;
    tok = mem + stride * 3;
    b64 = mem + stride * 4;

    decode_escapes(value, decoded, stride);
    fold_text(decoded, folded, stride, 1);
    /* Base64 is case-sensitive, so keep a case-preserving copy for
     * decoding after zero-width and confusable normalization. */
    fold_text(decoded, b64text, stride, 0);
    hit = scan_plain(engine, decoded) || scan_plain(engine, folded) ||
          scan_base64_tokens(engine, b64text, tok, b64, stride);
    dm_free(mem);
    return hit;
}

int dm_scan_arguments(const dm_engine *engine, const cJSON *arguments)
{
    const cJSON *entry;

    if (!engine->scan.enabled) return 0;
    if (arguments == NULL) return 0;

    cJSON_ArrayForEach(entry, arguments) {
        if (cJSON_IsString(entry) && entry->valuestring != NULL) {
            if (scan_string(engine, entry->valuestring)) return 1;
        } else if (cJSON_IsArray(entry)) {
            const cJSON *elem;
            cJSON_ArrayForEach(elem, entry) {
                if (cJSON_IsString(elem) && elem->valuestring != NULL &&
                    scan_string(engine, elem->valuestring))
                    return 1;
            }
        }
    }
    return 0;
}
