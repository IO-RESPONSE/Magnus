/* Bounded formatting for diagnostics and configuration errors.
 *
 * This is deliberately not a general printf(3) replacement.  The
 * format is parsed here, conversion by conversion, and only the
 * conversions Magnus actually uses are rendered: strings, characters,
 * signed/unsigned integers, pointers and floating point.  The
 * exploitable shapes -- %n, caller-supplied '*' width/precision and
 * positional %N$ arguments -- are rejected outright, as is any
 * unknown conversion.  No non-literal format string is ever handed
 * to a stdio formatting function: the only stdio rendering left is
 * floating point, selected from literal templates below after the
 * precision has been parsed and bounded by this code.
 *
 * Semantics follow snprintf(3) where it matters to callers: the
 * destination is always NUL-terminated when capacity > 0, and the
 * return value is the length that would have been written (excluding
 * the NUL) had the destination been large enough, or -1 for a NULL /
 * unsupported format.  Width and precision are capped; no caller
 * comes near the cap, and an absurd value is refused rather than
 * counted. */
#ifndef MAGNUS_FORMAT_H
#define MAGNUS_FORMAT_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MAGNUS_FORMAT_MAX_FIELD 4096

typedef struct {
    char *dst;
    size_t capacity;
    size_t total; /* would-be length, excluding the NUL */
} magnus_format_sink_t;

static inline void
magnus_format_put(magnus_format_sink_t *sink, const char *data, size_t length)
{
    if (sink->capacity > 0 && sink->total < sink->capacity - 1) {
        size_t room = sink->capacity - 1 - sink->total;
        size_t copy = length < room ? length : room;
        memcpy(sink->dst + sink->total, data, copy);
    }
    sink->total += length;
}

static inline void
magnus_format_repeat(magnus_format_sink_t *sink, char c, size_t count)
{
    char block[32] = {0};
    memset(block, c, sizeof(block));
    while (count > 0) {
        size_t chunk = count < sizeof(block) ? count : sizeof(block);
        magnus_format_put(sink, block, chunk);
        count -= chunk;
    }
}

/* Emit one rendered field: sign/prefix first, then zero padding (when
 * requested and meaningful), then the body, with space padding on the
 * side the '-' flag selects.  `body` is already precision-adjusted. */
static inline void
magnus_format_field(magnus_format_sink_t *sink, const char *prefix,
                    const char *body, size_t body_length, int width,
                    bool left_justify, bool zero_pad)
{
    size_t prefix_length = strlen(prefix);
    size_t field_length = prefix_length + body_length;
    size_t padding = 0;

    if (width > 0 && (size_t) width > field_length)
        padding = (size_t) width - field_length;
    if (!left_justify && !zero_pad)
        magnus_format_repeat(sink, ' ', padding);
    magnus_format_put(sink, prefix, prefix_length);
    if (!left_justify && zero_pad)
        magnus_format_repeat(sink, '0', padding);
    magnus_format_put(sink, body, body_length);
    if (left_justify)
        magnus_format_repeat(sink, ' ', padding);
}

static inline bool
magnus_format_parse_number(const char **cursor, int *out)
{
    long value = 0;
    bool any = false;

    while (**cursor >= '0' && **cursor <= '9') {
        any = true;
        value = value * 10 + (**cursor - '0');
        if (value > MAGNUS_FORMAT_MAX_FIELD) return false;
        (*cursor)++;
    }
    *out = any ? (int) value : -1;
    return true;
}

enum magnus_format_length {
    MAGNUS_FORMAT_LEN_NONE,
    MAGNUS_FORMAT_LEN_HH,
    MAGNUS_FORMAT_LEN_H,
    MAGNUS_FORMAT_LEN_L,
    MAGNUS_FORMAT_LEN_LL,
    MAGNUS_FORMAT_LEN_Z,
    MAGNUS_FORMAT_LEN_J,
    MAGNUS_FORMAT_LEN_T,
    MAGNUS_FORMAT_LEN_CAP_L
};

static inline unsigned long long
magnus_format_unsigned_arg(va_list args, enum magnus_format_length length)
{
    switch (length) {
    case MAGNUS_FORMAT_LEN_L:
        return va_arg(args, unsigned long);
    case MAGNUS_FORMAT_LEN_LL:
        return va_arg(args, unsigned long long);
    case MAGNUS_FORMAT_LEN_Z:
        return (unsigned long long) va_arg(args, size_t);
    case MAGNUS_FORMAT_LEN_J:
        return (unsigned long long) va_arg(args, uintmax_t);
    case MAGNUS_FORMAT_LEN_T:
        return (unsigned long long) va_arg(args, ptrdiff_t);
    default: /* hh/h/none all arrive promoted to unsigned int */
        return va_arg(args, unsigned int);
    }
}

static inline long long
magnus_format_signed_arg(va_list args, enum magnus_format_length length)
{
    switch (length) {
    case MAGNUS_FORMAT_LEN_L:
        return va_arg(args, long);
    case MAGNUS_FORMAT_LEN_LL:
        return va_arg(args, long long);
    case MAGNUS_FORMAT_LEN_Z:
        return (long long) va_arg(args, ptrdiff_t);
    case MAGNUS_FORMAT_LEN_J:
        return (long long) va_arg(args, intmax_t);
    case MAGNUS_FORMAT_LEN_T:
        return (long long) va_arg(args, ptrdiff_t);
    default: /* hh/h/none all arrive promoted to int */
        return va_arg(args, int);
    }
}

/* Render an unsigned magnitude in `base`, honouring precision as the
 * minimum digit count (precision 0 with value 0 renders empty, as in
 * printf).  Returns the digit count written to `digits`. */
static inline size_t
magnus_format_digits(char *digits, size_t capacity,
                     unsigned long long value, unsigned base, bool upper,
                     int precision)
{
    char reversed[32] = {0};
    size_t count = 0;
    size_t written = 0;

    if (value == 0 && precision != 0)
        reversed[count++] = '0';
    while (value > 0) {
        unsigned digit = (unsigned) (value % base);
        reversed[count++] = (char) (digit < 10 ? '0' + digit
                                    : (upper ? 'A' : 'a') + digit - 10);
        value /= base;
    }
    if (precision > (int) count) {
        size_t zeros = (size_t) precision - count;
        if (zeros > capacity) zeros = capacity;
        memset(digits, '0', zeros);
        written = zeros;
    }
    while (count > 0 && written < capacity)
        digits[written++] = reversed[--count];
    return written;
}

static inline int
magnus_format_bounded(char *dst, size_t capacity, const char *format,
                      va_list args)
{
    magnus_format_sink_t sink = {dst, capacity, 0};
    const char *p = format;

    if (format == NULL) return -1;
    if (dst == NULL) capacity = 0;
    sink.capacity = capacity;

    while (*p != '\0') {
        const char *literal = p;
        bool left_justify = false;
        bool force_sign = false;
        bool space_sign = false;
        bool alternate = false;
        bool zero_pad = false;
        int width = -1;
        int precision = -1;
        enum magnus_format_length length = MAGNUS_FORMAT_LEN_NONE;
        char conversion = '\0';

        while (*p != '\0' && *p != '%') p++;
        if (p > literal)
            magnus_format_put(&sink, literal, (size_t) (p - literal));
        if (*p == '\0') break;
        p++; /* consume '%' */
        if (*p == '%') {
            magnus_format_put(&sink, "%", 1);
            p++;
            continue;
        }
        for (;;) {
            if (*p == '-') left_justify = true;
            else if (*p == '+') force_sign = true;
            else if (*p == ' ') space_sign = true;
            else if (*p == '#') alternate = true;
            else if (*p == '0') zero_pad = true;
            else break;
            p++;
        }
        if (*p == '*') return -1;
        if (!magnus_format_parse_number(&p, &width)) return -1;
        if (*p == '$') return -1;
        if (*p == '.') {
            p++;
            if (*p == '*') return -1;
            if (!magnus_format_parse_number(&p, &precision)) return -1;
            if (precision < 0) precision = 0;
        }
        if (p[0] == 'h' && p[1] == 'h') {
            length = MAGNUS_FORMAT_LEN_HH;
            p += 2;
        } else if (p[0] == 'l' && p[1] == 'l') {
            length = MAGNUS_FORMAT_LEN_LL;
            p += 2;
        } else if (*p == 'h') {
            length = MAGNUS_FORMAT_LEN_H;
            p++;
        } else if (*p == 'l') {
            length = MAGNUS_FORMAT_LEN_L;
            p++;
        } else if (*p == 'z') {
            length = MAGNUS_FORMAT_LEN_Z;
            p++;
        } else if (*p == 'j') {
            length = MAGNUS_FORMAT_LEN_J;
            p++;
        } else if (*p == 't') {
            length = MAGNUS_FORMAT_LEN_T;
            p++;
        } else if (*p == 'L') {
            length = MAGNUS_FORMAT_LEN_CAP_L;
            p++;
        }
        conversion = *p;
        if (conversion == '\0') return -1;
        p++;

        if (conversion == 's') {
            const char *text = NULL;
            size_t text_length = 0;
            if (length != MAGNUS_FORMAT_LEN_NONE) return -1;
            text = va_arg(args, const char *);
            if (text == NULL) text = "(null)";
            while (text[text_length] != '\0'
                   && (precision < 0
                       || text_length < (size_t) precision))
                text_length++;
            magnus_format_field(&sink, "", text, text_length, width,
                                left_justify, false);
        } else if (conversion == 'c') {
            char ch = '\0';
            if (length != MAGNUS_FORMAT_LEN_NONE) return -1;
            ch = (char) va_arg(args, int);
            magnus_format_field(&sink, "", &ch, 1, width,
                                left_justify, false);
        } else if (conversion == 'd' || conversion == 'i') {
            long long value = 0;
            unsigned long long magnitude = 0;
            char digits[MAGNUS_FORMAT_MAX_FIELD + 32] = {0};
            size_t digit_count = 0;
            const char *sign = "";
            if (length == MAGNUS_FORMAT_LEN_CAP_L) return -1;
            value = magnus_format_signed_arg(args, length);
            if (value < 0) {
                sign = "-";
                magnitude = (unsigned long long) (-(value + 1)) + 1;
            } else {
                magnitude = (unsigned long long) value;
                if (force_sign) sign = "+";
                else if (space_sign) sign = " ";
            }
            digit_count = magnus_format_digits(
                digits, sizeof(digits), magnitude, 10, false, precision);
            magnus_format_field(&sink, sign, digits, digit_count, width,
                                left_justify,
                                zero_pad && precision < 0);
        } else if (conversion == 'u' || conversion == 'o'
                   || conversion == 'x' || conversion == 'X') {
            unsigned long long value = 0;
            unsigned base = conversion == 'u' ? 10
                            : conversion == 'o' ? 8 : 16;
            char digits[MAGNUS_FORMAT_MAX_FIELD + 32] = {0};
            size_t digit_count = 0;
            const char *prefix = "";
            if (length == MAGNUS_FORMAT_LEN_CAP_L) return -1;
            value = magnus_format_unsigned_arg(args, length);
            if (alternate && value != 0
                && (conversion == 'x' || conversion == 'X'))
                prefix = conversion == 'x' ? "0x" : "0X";
            digit_count = magnus_format_digits(
                digits, sizeof(digits), value, base,
                conversion == 'X', precision);
            if (alternate && conversion == 'o'
                && (digit_count == 0 || digits[0] != '0')) {
                /* '#' forces a leading zero on octal. */
                if (digit_count < sizeof(digits)) {
                    memmove(digits + 1, digits, digit_count);
                    digits[0] = '0';
                    digit_count++;
                }
            }
            magnus_format_field(&sink, prefix, digits, digit_count, width,
                                left_justify,
                                zero_pad && precision < 0);
        } else if (conversion == 'p') {
            const void *pointer = NULL;
            char digits[32] = {0};
            size_t digit_count = 0;
            if (length != MAGNUS_FORMAT_LEN_NONE) return -1;
            pointer = va_arg(args, const void *);
            if (pointer == NULL) {
                magnus_format_field(&sink, "", "(nil)", 5, width,
                                    left_justify, false);
            } else {
                digit_count = magnus_format_digits(
                    digits, sizeof(digits),
                    (unsigned long long) (uintptr_t) pointer, 16, false,
                    precision);
                magnus_format_field(&sink, "0x", digits, digit_count,
                                    width, left_justify,
                                    zero_pad && precision < 0);
            }
        } else if (conversion == 'f' || conversion == 'F'
                   || conversion == 'e' || conversion == 'E'
                   || conversion == 'g' || conversion == 'G'
                   || conversion == 'a' || conversion == 'A') {
            /* Floating point is rendered by stdio from a literal
             * template chosen here; the caller's format text never
             * reaches stdio.  Precision is bounded first so the
             * rendered field fits the stack buffer. */
            char rendered[512] = {0};
            int rendered_length = 0;
            int use_precision = precision < 0 ? 6 : precision;
            bool finite = true;
            size_t body_length = 0;
            const char *body = rendered;
            char sign[2] = {0, 0};

            if (length != MAGNUS_FORMAT_LEN_NONE
                && length != MAGNUS_FORMAT_LEN_L
                && length != MAGNUS_FORMAT_LEN_CAP_L)
                return -1;
            if (use_precision > 64) return -1;
            /* Each stdio call below carries its format as a
             * literal in the call itself, selected by the
             * conversion this parser already validated. */
            if (length == MAGNUS_FORMAT_LEN_CAP_L) {
                long double value = va_arg(args, long double);
                if ((conversion == 'f') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*Lf",
                        use_precision, value);
                else if ((conversion == 'f') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*Lf",
                        use_precision, value);
                else if ((conversion == 'F') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*LF",
                        use_precision, value);
                else if ((conversion == 'F') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*LF",
                        use_precision, value);
                else if ((conversion == 'e') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*Le",
                        use_precision, value);
                else if ((conversion == 'e') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*Le",
                        use_precision, value);
                else if ((conversion == 'E') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*LE",
                        use_precision, value);
                else if ((conversion == 'E') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*LE",
                        use_precision, value);
                else if ((conversion == 'g') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*Lg",
                        use_precision, value);
                else if ((conversion == 'g') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*Lg",
                        use_precision, value);
                else if ((conversion == 'G') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*LG",
                        use_precision, value);
                else if ((conversion == 'G') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*LG",
                        use_precision, value);
                else if ((conversion == 'a') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*La",
                        use_precision, value);
                else if ((conversion == 'a') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*La",
                        use_precision, value);
                else if ((conversion == 'A') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*LA",
                        use_precision, value);
                else if ((conversion == 'A') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*LA",
                        use_precision, value);
            } else {
                double value = va_arg(args, double);
                if ((conversion == 'f') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*f",
                        use_precision, value);
                else if ((conversion == 'f') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*f",
                        use_precision, value);
                else if ((conversion == 'F') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*F",
                        use_precision, value);
                else if ((conversion == 'F') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*F",
                        use_precision, value);
                else if ((conversion == 'e') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*e",
                        use_precision, value);
                else if ((conversion == 'e') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*e",
                        use_precision, value);
                else if ((conversion == 'E') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*E",
                        use_precision, value);
                else if ((conversion == 'E') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*E",
                        use_precision, value);
                else if ((conversion == 'g') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*g",
                        use_precision, value);
                else if ((conversion == 'g') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*g",
                        use_precision, value);
                else if ((conversion == 'G') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*G",
                        use_precision, value);
                else if ((conversion == 'G') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*G",
                        use_precision, value);
                else if ((conversion == 'a') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*a",
                        use_precision, value);
                else if ((conversion == 'a') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*a",
                        use_precision, value);
                else if ((conversion == 'A') && !alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%.*A",
                        use_precision, value);
                else if ((conversion == 'A') && alternate)
                    rendered_length = snprintf(
                        rendered, sizeof(rendered), "%#.*A",
                        use_precision, value);
            }
            if (rendered_length < 0
                || (size_t) rendered_length >= sizeof(rendered))
                return -1;
            body_length = (size_t) rendered_length;
            if (body_length > 0 && rendered[0] == '-') {
                sign[0] = '-';
                body = rendered + 1;
                body_length--;
            } else if (force_sign) {
                sign[0] = '+';
            } else if (space_sign) {
                sign[0] = ' ';
            }
            finite = !(body_length >= 3
                       && (memcmp(body, "inf", 3) == 0
                           || memcmp(body, "INF", 3) == 0
                           || memcmp(body, "nan", 3) == 0
                           || memcmp(body, "NAN", 3) == 0));
            magnus_format_field(&sink, sign, body, body_length, width,
                                left_justify, zero_pad && finite);
        } else {
            return -1;
        }
    }

    if (capacity > 0) {
        size_t end = sink.total < capacity - 1 ? sink.total
                                               : capacity - 1;
        dst[end] = '\0';
    }
    if (sink.total > (size_t) INT32_MAX) return -1;
    return (int) sink.total;
}

#endif /* MAGNUS_FORMAT_H */
