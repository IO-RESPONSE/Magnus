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
