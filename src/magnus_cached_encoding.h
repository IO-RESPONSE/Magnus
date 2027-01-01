#ifndef MAGNUS_CACHED_ENCODING_H
#define MAGNUS_CACHED_ENCODING_H

#include "magnus_cache.h"
#include "magnus_compression.h"
#include "magnus_proxy.h"
#include "magnus_quic.h"
#include <string.h>
#include <stdlib.h>

/* RT-164. The proxy strips every Accept-Encoding before upstream dispatch.
 * Its value at the origin is always absent. Only identity bytes can enter
 * this cache. Reject other axes and leave streaming to the MISS path.
 * The generic cache policy stays strict for callers without this contract. */
static inline bool
magnus_proxy_cache_identity(const magnus_proxy_response_info_t *info)
{
    if (info == NULL || info->cache_header_overflow || info->has_content_encoding
        || (info->can_encode && info->content_length > MAGNUS_COMPRESSION_MAX_SIZE))
        return false;
    const char *p = info->vary;
    while (*p != 0) {
        p += strspn(p, " \t,");
        if (*p == 0) break;
        if (strncasecmp(p, "Accept-Encoding", 15) != 0) return false;
        p += 15;
        p += strspn(p, " \t");
        if (*p != 0 && *p != ',') return false;
    }
    return true;
}

/* RT-204 (RFC 9110 8.8.3.3). Filter only the private response
 * after successful compression. Keep weak tags and the cached identity.
 * The input is a sanitized sequence of CRLF-terminated lines. */
static inline size_t
magnus_encoded_headers(char *block, size_t length)
{
    size_t used = 0;
    if (block == NULL) return 0;
    for (size_t pos = 0; pos < length;) {
        char *end = memchr(block + pos, '\n', length - pos);
        if (end == NULL) break;
        size_t len = (size_t)(end - (block + pos)) + 1;
        if (len > length - pos || used > pos) break;
        if (len >= 5 && strncasecmp(block + pos, "etag:", 5) == 0) {
            size_t i = pos + 5;
            while (i < pos + len && (block[i] == ' ' || block[i] == '\t')) i++;
            if (pos + len - i < 2 || memcmp(block + i, "W/", 2) != 0) {
                pos += len;
                continue;
            }
        }
        if (used != pos) memmove(block + used, block + pos, len);
        used += len;
        pos += len;
    }
    return used;
}

/* The returned allocation replaces the normal per-client body copy.
 * On failure leave the original length intact for identity fallback. */
static inline unsigned char *
magnus_cached_encode(const magnus_cache_entry_t *entry,
                     magnus_encoding_t encoding, const char *body, size_t *length)
{
    unsigned char *encoded = NULL;
    size_t size = 0;
    if (body == NULL || length == NULL || encoding == MAGNUS_ENCODING_NONE
        || !magnus_cache_entry_can_encode(entry)
        || *length < MAGNUS_COMPRESSION_MIN_SIZE
        || *length > MAGNUS_COMPRESSION_MAX_SIZE
        || !magnus_turn_compress_available()) return NULL;
    magnus_turn_compress_charge(*length);
    if (magnus_compress(encoding, (const unsigned char *)body, *length,
                        &encoded, &size) != 0 || encoded == NULL || size == 0) {
        free(encoded);
        return NULL;
    }
    *length = size;
    return encoded;
}
#endif
