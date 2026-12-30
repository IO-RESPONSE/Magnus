#include "magnus_base64.h"

#include <limits.h>

static int
magnus_base64_value(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

int
magnus_base64url_decode(const char *input, size_t input_length,
                        unsigned char *out, size_t out_capacity)
{
    size_t length = 0;
    size_t pad = 0;
    size_t out_length = 0;
    size_t full_quads = 0;
    size_t tail = 0;
    size_t index = 0;

    /* Fail closed on a missing buffer, and cap the input at INT_MAX:
     * the decoded length is returned as int and never exceeds the
     * input length, so the cap keeps every length computation below
     * (index*4, out_length+3, length+pad) far from size_t overflow. */
    if (input == NULL || out == NULL) return -1;
    if (input_length > (size_t) INT_MAX) return -1;
    length = input_length;

    /* RFC 4648 section 3.2 / section 5: unpadded base64url is accepted, and
     * when trailing '=' padding IS present it must strictly complete a 4-char
     * quantum (2 data chars + "==" or 3 data chars + "="). Reject bare "="
     * runs ("=", "==", "===="), spurious padding after a full 4-char quantum
     * ("Zm9v=", "AAMAAABk=="), and mismatched counts ("Zg=", "Zm8==").
     * input is non-NULL above and length > 0 is checked before the
     * length-1 index is formed, so the access stays inside the
     * caller-declared input_length bytes. */
    while (length > 0 && input[length - 1] == '=') {
        length--;
        pad++;
    }
    if (length % 4 == 1) return -1;
    if (pad > 0
        && (length == 0 || (length % 4) == 0 || pad > 2
            || input_length % 4 != 0))
        return -1;

    full_quads = length / 4;
    tail = length % 4;

    for (index = 0; index < full_quads; index++) {
        size_t base = index * 4;
        int a = -1;
        int b = -1;
        int c = -1;
        int d = -1;
        if (base > length || length - base < 4) return -1;
        a = magnus_base64_value(input[base + 0]);
        b = magnus_base64_value(input[base + 1]);
        c = magnus_base64_value(input[base + 2]);
        d = magnus_base64_value(input[base + 3]);
        if (a < 0 || a > 63 || b < 0 || b > 63 || c < 0 || c > 63
            || d < 0 || d > 63)
            return -1;
        if (out_length > out_capacity || out_capacity - out_length < 3)
            return -1;
        out[out_length] = (unsigned char) ((a << 2) | (b >> 4));
        out_length++;
        out[out_length] = (unsigned char) ((b << 4) | (c >> 2));
        out_length++;
        out[out_length] = (unsigned char) ((c << 6) | d);
        out_length++;
    }

    if (tail == 2) {
        size_t base = full_quads * 4;
        int a = -1;
        int b = -1;
        if (base > length || length - base < 2) return -1;
        a = magnus_base64_value(input[base + 0]);
        b = magnus_base64_value(input[base + 1]);
        if (a < 0 || a > 63 || b < 0 || b > 63) return -1;
        if (out_length > out_capacity || out_capacity - out_length < 1)
            return -1;
        out[out_length] = (unsigned char) ((a << 2) | (b >> 4));
        out_length++;
    } else if (tail == 3) {
        size_t base = full_quads * 4;
        int a = -1;
        int b = -1;
        int c = -1;
        if (base > length || length - base < 3) return -1;
        a = magnus_base64_value(input[base + 0]);
        b = magnus_base64_value(input[base + 1]);
        c = magnus_base64_value(input[base + 2]);
        if (a < 0 || a > 63 || b < 0 || b > 63 || c < 0 || c > 63)
            return -1;
        if (out_length > out_capacity || out_capacity - out_length < 2)
            return -1;
        out[out_length] = (unsigned char) ((a << 2) | (b >> 4));
        out_length++;
        out[out_length] = (unsigned char) ((b << 4) | (c >> 2));
        out_length++;
    }

    if (out_length > (size_t) INT_MAX) return -1;
    return (int) out_length;
}
