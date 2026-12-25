#include "magnus_realip.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static const char MAGNUS_PROXY_V1_SIG[] = "PROXY ";
static const unsigned char MAGNUS_PROXY_V2_SIG[] = {
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A
};

bool
magnus_realip_is_trusted(const magnus_cidr_t *trusted, size_t count,
                         struct in_addr ip)
{
    if (trusted == NULL || count == 0) return false;
    for (size_t i = 0; i < count; i++) {
        uint32_t mask = trusted[i].prefix_length == 0
            ? 0 : htonl(0xFFFFFFFFu << (32 - trusted[i].prefix_length));
        if ((ip.s_addr & mask) == (trusted[i].network.s_addr & mask))
            return true;
    }
    return false;
}

/* Parses an IP string token into a struct in_addr.
 * Handles:
 *   "1.2.3.4"
 *   "\"1.2.3.4\"" (quoted)
 *   "1.2.3.4:8080" (with port)
 *   "\"1.2.3.4:8080\"" (quoted with port)
 *   "[1.2.3.4]:8080" (IPv4 in brackets with port)
 * Returns true on successful IPv4 parse, false otherwise.
 */
static bool
magnus_parse_ip_token(const char *token, size_t token_len, struct in_addr *out_ip)
{
    char buf[64];
    const char *start = token;
    const char *end = token + token_len;

    while (start < end && (*start == ' ' || *start == '\t' || *start == '"'))
        start++;
    while (end > start && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '"'))
        end--;

    if (start >= end) return false;

    size_t len = (size_t) (end - start);
    if (len >= sizeof(buf)) return false;
    memcpy(buf, start, len);
    buf[len] = '\0';

    /* Handle [ip] or [ip]:port */
    if (buf[0] == '[') {
        char *close_bracket = strchr(buf, ']');
        if (close_bracket == NULL) return false;
        *close_bracket = '\0';
        return inet_pton(AF_INET, buf + 1, out_ip) == 1;
    }

    /* Handle ip:port (only if single colon and all digits after colon) */
    char *colon = strchr(buf, ':');
    if (colon != NULL) {
        /* Check if there's a second colon (IPv6 address literal) */
        if (strchr(colon + 1, ':') != NULL) return false;
        char *port_scan = colon + 1;
        if (*port_scan == '\0') return false;
        while (*port_scan != '\0') {
            if (!isdigit((unsigned char) *port_scan)) return false;
            port_scan++;
        }
        *colon = '\0';
    }

    return inet_pton(AF_INET, buf, out_ip) == 1;
}

/* Resolves Real IP from X-Forwarded-For header value, walking from right to left. */
static bool
magnus_realip_resolve_xff(const char *header_val,
                          const magnus_cidr_t *trusted, size_t count,
                          struct in_addr *out_real_ip)
{
    size_t len = strlen(header_val);
    const char *cursor = header_val + len;
    struct in_addr candidate = {0};
    bool found_candidate = false;

    while (cursor > header_val) {
        const char *token_end = cursor;
        while (cursor > header_val && cursor[-1] != ',') cursor--;
        const char *token_start = cursor;
        size_t token_len = (size_t) (token_end - token_start);

        struct in_addr parsed_ip;
        if (magnus_parse_ip_token(token_start, token_len, &parsed_ip)) {
            if (!magnus_realip_is_trusted(trusted, count, parsed_ip)) {
                *out_real_ip = parsed_ip;
                return true;
            }
            candidate = parsed_ip;
            found_candidate = true;
        }

        if (cursor > header_val && cursor[-1] == ',')
            cursor--;
    }

    if (found_candidate) {
        *out_real_ip = candidate;
        return true;
    }
    return false;
}

/* Resolves Real IP from Forwarded (RFC 7239) header value, walking from right to left. */
static bool
magnus_realip_resolve_forwarded(const char *header_val,
                                const magnus_cidr_t *trusted, size_t count,
                                struct in_addr *out_real_ip)
{
    size_t len = strlen(header_val);
    const char *cursor = header_val + len;
    struct in_addr candidate = {0};
    bool found_candidate = false;

    while (cursor > header_val) {
        const char *elem_end = cursor;
        while (cursor > header_val && cursor[-1] != ',') cursor--;
        const char *elem_start = cursor;

        /* Find "for=" in elem */
        const char *scan = elem_start;
        const char *stop = elem_end;
        while (scan + 4 <= stop) {
            bool is_param_start = (scan == elem_start || scan[-1] == ';'
                                   || scan[-1] == ' ' || scan[-1] == '\t');
            if (is_param_start && strncasecmp(scan, "for=", 4) == 0) {
                const char *val_start = scan + 4;
                const char *val_end = val_start;
                while (val_end < stop && *val_end != ';' && *val_end != ' '
                       && *val_end != '\t') {
                    if (*val_end == '"') {
                        val_end++;
                        while (val_end < stop && *val_end != '"') {
                            if (*val_end == '\\' && val_end + 1 < stop) val_end++;
                            val_end++;
                        }
                        if (val_end < stop && *val_end == '"') val_end++;
                    } else {
                        val_end++;
                    }
                }

                struct in_addr parsed_ip;
                if (magnus_parse_ip_token(val_start, (size_t) (val_end - val_start),
                                          &parsed_ip)) {
                    if (!magnus_realip_is_trusted(trusted, count, parsed_ip)) {
                        *out_real_ip = parsed_ip;
                        return true;
                    }
                    candidate = parsed_ip;
                    found_candidate = true;
                }
                break;
            }
            scan++;
        }

        if (cursor > header_val && cursor[-1] == ',')
            cursor--;
    }

    if (found_candidate) {
        *out_real_ip = candidate;
        return true;
    }
    return false;
}

bool
magnus_realip_resolve_headers(const magnus_http_request_t *request,
                              const magnus_cidr_t *trusted, size_t count,
                              struct in_addr *out_real_ip)
{
    /* Cycle1031 H-2: both chains are read from the request's own combined
     * buffers (magnus_http_collect_field()), never from
     * magnus_http_header_find(). That lookup answered with the *first*
     * occurrence's first 191 bytes, which got this exactly backwards for
     * a hop chain: the trustworthy end of X-Forwarded-For is its
     * right-hand side (each proxy appends), so truncating from the right
     * and ignoring later occurrences left the client-controlled left-hand
     * end as the only thing the right-to-left walk below could ever
     * reach. A second `X-Forwarded-For:` field -- which any client may
     * simply send, and which every proxy and framework downstream
     * combines with the first -- was invisible outright. */
    if (request->forwarded[0] != '\0'
        && magnus_realip_resolve_forwarded(request->forwarded, trusted, count,
                                           out_real_ip))
        return true;

    if (request->x_forwarded_for[0] != '\0'
        && magnus_realip_resolve_xff(request->x_forwarded_for, trusted, count,
                                     out_real_ip))
        return true;

    return false;
}

/* Splits one strictly single-SP-delimited field out of a PROXY v1 body
 * (no leading SP, no double SP, no trailing SP or extra fields on `last`). */
static char *
magnus_proxy_v1_field(char **cursor, bool last)
{
    char *start = *cursor;
    char *scan = start;
    if (*start == '\0' || *start == ' ') return NULL;
    while (*scan != '\0' && *scan != ' ') scan++;
    if (last) {
        if (*scan != '\0') return NULL;
        *cursor = scan;
        return start;
    }
    if (*scan != ' ') return NULL;
    *scan = '\0';
    *cursor = scan + 1;
    return start;
}

/* HAProxy PROXY protocol v1 section 2.1 port rule: decimal 1..65535 with no
 * sign and no leading zeros. */
static bool
magnus_proxy_v1_port(const char *token)
{
    unsigned long port = 0;
    size_t len = strlen(token);
    if (len == 0 || len > 5 || token[0] == '0') return false;
    for (size_t i = 0; i < len; i++) {
        if (token[i] < '0' || token[i] > '9') return false;
        port = port * 10 + (unsigned long) (token[i] - '0');
    }
    return port >= 1 && port <= 65535;
}

/* Standard Castagnoli CRC-32C (RFC 3720 / HAProxy PROXY protocol v2 section
 * 2.2.1): reflected polynomial 0x82F63B78, initial ~0, final XOR ~0. Check
 * value for ASCII "123456789" is 0xE3069283. */
static uint32_t
magnus_crc32c_update(uint32_t crc, const unsigned char *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; bit++) {
            crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
        }
    }
    return crc;
}

/* Validates a HAProxy PROXY protocol v2 TLV block (section 2.2).
 * Each TLV is 1-byte type + 2-byte big-endian length + `length` value bytes.
 * Enforces exact consumption (no trailing 1..2 truncated header bytes and no
 * length overflowing the block), validates known fixed/structured TLVs
 * (at most one PP2_TYPE_CRC32C of exact length 4 whose value offset is
 * reported back for full-header CRC-32C verification, PP2_TYPE_UNIQUE_ID
 * <= 128 bytes, and PP2_TYPE_SSL >= 5 bytes for client+verify followed by
 * one non-recursive level of well-formed sub-TLVs), and skips unknown TLV
 * types per spec. */
static bool
magnus_proxy_v2_validate_tlvs(const unsigned char *tlvs, size_t len,
                              bool is_ssl_subtlv, bool *has_crc32c,
                              size_t *crc32c_val_offset)
{
    size_t offset = 0;

    while (offset < len) {
        uint8_t type;
        uint16_t tlv_len;

        if (len - offset < 3) return false;
        type = tlvs[offset];
        tlv_len = (uint16_t) (((uint16_t) tlvs[offset + 1] << 8)
                              | (uint16_t) tlvs[offset + 2]);
        offset += 3;
        if (tlv_len > len - offset) return false;

        if (is_ssl_subtlv) {
            /* Nested PP2_TYPE_SSL (0x20) inside SSL sub-TLVs is invalid. */
            if (type == 0x20) return false;
        } else {
            if (type == 0x03) {
                /* PP2_TYPE_CRC32C: single 32-bit checksum (4 bytes). */
                if (tlv_len != 4) return false;
                if (has_crc32c != NULL) {
                    if (*has_crc32c) return false;
                    *has_crc32c = true;
                    if (crc32c_val_offset != NULL)
                        *crc32c_val_offset = offset;
                }
            } else if (type == 0x05) {
                /* PP2_TYPE_UNIQUE_ID: maximum 128 bytes per spec 2.2. */
                if (tlv_len > 128) return false;
            } else if (type == 0x20) {
                /* PP2_TYPE_SSL: 1-byte client bitmask + 4-byte verify +
                 * zero or more nested sub-TLVs. */
                if (tlv_len < 5) return false;
                if (!magnus_proxy_v2_validate_tlvs(tlvs + offset + 5,
                                                   (size_t) tlv_len - 5, true,
                                                   NULL, NULL))
                    return false;
            }
        }
        offset += tlv_len;
    }
    return true;
}

magnus_proxy_proto_result_t
magnus_proxy_proto_parse(const char *buffer, size_t length,
                         size_t *out_consumed, struct in_addr *out_src_ip)
{
    if (length == 0) return MAGNUS_PROXY_PROTO_INCOMPLETE;

    bool could_be_v1 = (length < 6)
        ? (memcmp(buffer, MAGNUS_PROXY_V1_SIG, length) == 0)
        : (memcmp(buffer, MAGNUS_PROXY_V1_SIG, 6) == 0);

    bool could_be_v2 = (length < 12)
        ? (memcmp(buffer, MAGNUS_PROXY_V2_SIG, length) == 0)
        : (memcmp(buffer, MAGNUS_PROXY_V2_SIG, 12) == 0);

    if (!could_be_v1 && !could_be_v2) {
        return MAGNUS_PROXY_PROTO_NOT_PROXY;
    }

    if (could_be_v1) {
        if (length < 6) return MAGNUS_PROXY_PROTO_INCOMPLETE;

        /* Max PROXY v1 line length is 107 bytes including \r\n */
        size_t scan_limit = length < 107 ? length : 107;
        const char *crlf = NULL;
        for (size_t i = 0; i + 1 < scan_limit; i++) {
            if (buffer[i] == '\r' && buffer[i + 1] == '\n') {
                crlf = buffer + i;
                break;
            }
        }

        if (crlf == NULL) {
            if (length >= 107) return MAGNUS_PROXY_PROTO_ERROR;
            return MAGNUS_PROXY_PROTO_INCOMPLETE;
        }

        size_t body_len = (size_t) (crlf - buffer);
        size_t line_len = body_len + 2;
        char line[108];
        /* Reject embedded NUL or bare CR/LF inside the PROXY v1 line body
         * before CRLF, and parse strictly on single SP separators (no
         * double/trailing SP, no leading-zero ports, validated TCP6). */
        for (size_t i = 0; i < body_len; i++) {
            if (buffer[i] == '\0' || buffer[i] == '\r' || buffer[i] == '\n')
                return MAGNUS_PROXY_PROTO_ERROR;
        }
        memcpy(line, buffer, body_len);
        line[body_len] = '\0';

        char *cursor = line + 6; /* right after verified "PROXY " */
        if (strncmp(cursor, "UNKNOWN", 7) == 0
            && (cursor[7] == '\0' || cursor[7] == ' ')) {
            /* HAProxy v1 spec 2.1: UNKNOWN may carry optional opaque text
             * after a single SP up to CRLF (already screened for NUL/CR/LF). */
            *out_consumed = line_len;
            return MAGNUS_PROXY_PROTO_OK;
        }

        bool is_tcp4 = strncmp(cursor, "TCP4 ", 5) == 0;
        bool is_tcp6 = !is_tcp4 && strncmp(cursor, "TCP6 ", 5) == 0;
        if (!is_tcp4 && !is_tcp6) {
            return MAGNUS_PROXY_PROTO_ERROR;
        }
        cursor += 5;

        char *token_src = magnus_proxy_v1_field(&cursor, false);
        char *token_dst = token_src != NULL
            ? magnus_proxy_v1_field(&cursor, false) : NULL;
        char *token_sport = token_dst != NULL
            ? magnus_proxy_v1_field(&cursor, false) : NULL;
        char *token_dport = token_sport != NULL
            ? magnus_proxy_v1_field(&cursor, true) : NULL;
        if (token_dport == NULL) {
            return MAGNUS_PROXY_PROTO_ERROR;
        }
        if (!magnus_proxy_v1_port(token_sport)
            || !magnus_proxy_v1_port(token_dport)) {
            return MAGNUS_PROXY_PROTO_ERROR;
        }

        if (is_tcp4) {
            struct in_addr src_addr;
            struct in_addr dst_addr;
            if (inet_pton(AF_INET, token_src, &src_addr) != 1
                || inet_pton(AF_INET, token_dst, &dst_addr) != 1) {
                return MAGNUS_PROXY_PROTO_ERROR;
            }
            *out_consumed = line_len;
            *out_src_ip = src_addr;
            return MAGNUS_PROXY_PROTO_OK;
        } else {
            struct in6_addr src_addr6;
            struct in6_addr dst_addr6;
            if (inet_pton(AF_INET6, token_src, &src_addr6) != 1
                || inet_pton(AF_INET6, token_dst, &dst_addr6) != 1) {
                return MAGNUS_PROXY_PROTO_ERROR;
            }
            /* Valid TCP6 format; preserve peer address in IPv4 engine. */
            *out_consumed = line_len;
            return MAGNUS_PROXY_PROTO_OK;
        }
    }

    if (could_be_v2) {
        if (length < 16) return MAGNUS_PROXY_PROTO_INCOMPLETE;

        uint8_t ver_cmd = (uint8_t) buffer[12];
        uint8_t fam_proto = (uint8_t) buffer[13];
        uint16_t addr_len = (((uint8_t) buffer[14]) << 8) | ((uint8_t) buffer[15]);

        if ((ver_cmd & 0xF0) != 0x20) {
            return MAGNUS_PROXY_PROTO_ERROR;
        }
        if (addr_len > 1024) {
            return MAGNUS_PROXY_PROTO_ERROR;
        }

        size_t total_len = 16 + addr_len;
        if (length < total_len) {
            return MAGNUS_PROXY_PROTO_INCOMPLETE;
        }

        uint8_t cmd = ver_cmd & 0x0F;
        if (cmd != 0x00 && cmd != 0x01) {
            return MAGNUS_PROXY_PROTO_ERROR;
        }

        /* Enforce HAProxy v2 spec 2.1/2.2 family + transport nibbles,
         * per-family minimum address-block length, and exact TLV framing
         * across the remaining bytes (addr_len - base_addr_len) for both
         * PROXY (0x01) and LOCAL (0x00). */
        {
            uint8_t fam = fam_proto & 0xF0;
            uint8_t proto = fam_proto & 0x0F;
            size_t base_addr_len = 0;

            if (fam == 0x00) {
                if (proto != 0x00) return MAGNUS_PROXY_PROTO_ERROR;
                base_addr_len = 0;
            } else {
                if (proto != 0x01 && proto != 0x02)
                    return MAGNUS_PROXY_PROTO_ERROR;
                if (fam == 0x10) {
                    /* AF_INET: 4+4+2+2 = 12 bytes */
                    base_addr_len = 12;
                } else if (fam == 0x20) {
                    /* AF_INET6: 16+16+2+2 = 36 bytes */
                    base_addr_len = 36;
                } else if (fam == 0x30) {
                    /* AF_UNIX: 108+108 = 216 bytes */
                    base_addr_len = 216;
                } else {
                    return MAGNUS_PROXY_PROTO_ERROR;
                }
            }

            if (addr_len < base_addr_len) return MAGNUS_PROXY_PROTO_ERROR;
            {
                bool has_crc32c = false;
                size_t crc32c_val_offset = 0;
                if (!magnus_proxy_v2_validate_tlvs(
                        (const unsigned char *) buffer + 16 + base_addr_len,
                        (size_t) addr_len - base_addr_len, false,
                        &has_crc32c, &crc32c_val_offset))
                    return MAGNUS_PROXY_PROTO_ERROR;

                /* HAProxy PROXY protocol v2 section 2.2.1: when PP2_TYPE_CRC32C
                 * is present, compute Castagnoli CRC-32C over the entire header
                 * [0 .. total_len) with the 4-byte checksum value zeroed, and
                 * compare against the 32-bit big-endian value in the TLV. */
                if (has_crc32c) {
                    size_t crc_abs = 16 + base_addr_len + crc32c_val_offset;
                    const unsigned char *raw = (const unsigned char *) buffer;
                    static const unsigned char zeros[4] = { 0, 0, 0, 0 };
                    uint32_t expected = ((uint32_t) raw[crc_abs] << 24)
                        | ((uint32_t) raw[crc_abs + 1] << 16)
                        | ((uint32_t) raw[crc_abs + 2] << 8)
                        | (uint32_t) raw[crc_abs + 3];
                    uint32_t computed = 0xFFFFFFFFu;
                    computed = magnus_crc32c_update(computed, raw, crc_abs);
                    computed = magnus_crc32c_update(computed, zeros, 4);
                    computed = magnus_crc32c_update(computed,
                                                    raw + crc_abs + 4,
                                                    total_len - (crc_abs + 4));
                    computed ^= 0xFFFFFFFFu;
                    if (computed != expected)
                        return MAGNUS_PROXY_PROTO_ERROR;
                }
            }

            if (cmd == 0x01 && fam == 0x10) {
                memcpy(out_src_ip, buffer + 16, 4);
            }
            *out_consumed = total_len;
            return MAGNUS_PROXY_PROTO_OK;
        }
    }

    return MAGNUS_PROXY_PROTO_NOT_PROXY;
}

size_t
magnus_proxy_proto_build(magnus_proxy_protocol_mode_t mode,
                         struct in_addr src_addr, uint16_t src_port,
                         struct in_addr dst_addr, uint16_t dst_port,
                         unsigned char *out, size_t out_capacity)
{
    if (mode == MAGNUS_PROXY_PROTOCOL_V1) {
        /* "PROXY TCP4 " (11) + up to 15 + " " + up to 15 + " " + up to 5
         * + " " + up to 5 + "\r\n" (2) = 56 bytes worst case, well under
         * MAGNUS_PROXY_PROTO_BUILD_MAX. Ports are printed as plain host-
         * order decimal, exactly what "%u" already expects. */
        char src_text[INET_ADDRSTRLEN];
        char dst_text[INET_ADDRSTRLEN];
        int length;
        if (inet_ntop(AF_INET, &src_addr, src_text, sizeof(src_text)) == NULL
            || inet_ntop(AF_INET, &dst_addr, dst_text, sizeof(dst_text)) == NULL)
            return 0;
        length = snprintf((char *) out, out_capacity,
                          "PROXY TCP4 %s %s %u %u\r\n",
                          src_text, dst_text, src_port, dst_port);
        if (length <= 0 || (size_t) length >= out_capacity) return 0;
        return (size_t) length;
    }
    if (mode == MAGNUS_PROXY_PROTOCOL_V2) {
        /* Fixed 28-byte layout for TCP-over-IPv4 (RFC-less, but this is
         * the widely-implemented HAProxy PROXY protocol v2 spec): the
         * same 12-byte signature magnus_proxy_proto_parse() above
         * already recognizes on the receiving side, then version+command
         * (0x21 = v2, PROXY), address-family+transport (0x11 = AF_INET,
         * STREAM), a 2-byte big-endian address-block length (12), and
         * the address block itself (src addr, dst addr, src port, dst
         * port -- ports in network byte order on the wire, per spec,
         * hence the explicit htons() here even though this function's
         * own parameters are host order). */
        uint16_t src_port_be = htons(src_port);
        uint16_t dst_port_be = htons(dst_port);
        if (out_capacity < 28) return 0;
        memcpy(out, MAGNUS_PROXY_V2_SIG, 12);
        out[12] = 0x21;
        out[13] = 0x11;
        out[14] = 0x00;
        out[15] = 12;
        memcpy(out + 16, &src_addr, 4);
        memcpy(out + 20, &dst_addr, 4);
        memcpy(out + 24, &src_port_be, 2);
        memcpy(out + 26, &dst_port_be, 2);
        return 28;
    }
    return 0;
}
