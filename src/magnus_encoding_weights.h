#ifndef MAGNUS_ENCODING_WEIGHTS_H
#define MAGNUS_ENCODING_WEIGHTS_H

#include "magnus_compression.h"

/* RT-180: fold each complete field before generic header truncation.
 * Zero-initialized slots mean absent. Store refusals as -1 so neither
 * another occurrence nor a wildcard can revive a refused coding. */
typedef struct {
    int gzip, br, zstd, wildcard, identity;
} magnus_encoding_weights_t;

static inline int
magnus_encoding_weight(const char *p, const char *end)
{
    if (p == NULL || end == NULL || p > end) return -1;
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    if (p == end) return 1000;
    if (*p++ != ';') return -1;
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    if (end - p < 3 || (*p != 'q' && *p != 'Q') || p[1] != '=') return -1;
    p += 2;
    if (*p != '0' && *p != '1') return -1;
    int q = *p++ == '1' ? 1000 : 0;
    if (p < end && *p == '.') {
        p++;
        for (int scale = 100; scale > 0 && p < end; scale /= 10) {
            if (*p < '0' || *p > '9') break;
            q += (*p++ - '0') * scale;
        }
    }
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    return p == end && q > 0 && q <= 1000 ? q : -1;
}

static inline void
magnus_encoding_collect(magnus_encoding_weights_t *w, const char *value, size_t len)
{
    if (w == NULL || value == NULL) return;
    const char *p = value;
    const char *limit = value + len;
    while (p < limit) {
        while (p < limit && (*p == ' ' || *p == '\t' || *p == ',')) p++;
        const char *start = p;
        while (p < limit && *p != ';' && *p != ',' && *p != ' ' && *p != '\t') p++;
        size_t n = (size_t)(p - start);
        int *slot = NULL;
        if ((n == 4 && strncasecmp(start, "gzip", 4) == 0)
            || (n == 6 && strncasecmp(start, "x-gzip", 6) == 0)) slot = &w->gzip;
        else if (n == 2 && strncasecmp(start, "br", 2) == 0) slot = &w->br;
        else if (n == 4 && strncasecmp(start, "zstd", 4) == 0) slot = &w->zstd;
        else if (n == 8 && strncasecmp(start, "identity", 8) == 0) slot = &w->identity;
        else if (n == 1 && *start == '*') slot = &w->wildcard;
        const char *params = p;
        while (p < limit && *p != ',') p++;
        if (slot != NULL && *slot >= 0) {
            int q = magnus_encoding_weight(params, p);
            if (q < 0 || q > *slot) *slot = q;
        }
    }
}

/* Explicit entries override '*'. Prefer the highest positive weight,
 * breaking ties in server order. Identity remains the fallback. */
static inline magnus_encoding_t
magnus_encoding_select(const magnus_encoding_weights_t *w)
{
    if (w == NULL) return MAGNUS_ENCODING_NONE;
    int zstd = w->zstd ? w->zstd : w->wildcard;
    int br = w->br ? w->br : w->wildcard;
    int gzip = w->gzip ? w->gzip : w->wildcard;
    int floor = w->identity > 0 ? w->identity : 1;
    if (zstd >= floor && zstd >= br && zstd >= gzip) return MAGNUS_ENCODING_ZSTD;
    if (br >= floor && br >= gzip) return MAGNUS_ENCODING_BROTLI;
    return gzip >= floor ? MAGNUS_ENCODING_GZIP : MAGNUS_ENCODING_NONE;
}
#endif
