#ifndef MAGNUS_STRCOPY_H
#define MAGNUS_STRCOPY_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* Length-based string copy and format helpers (RT-154, secure-coding
 * sweep).
 *
 * SECURE-CODING.md forbids strcpy()/strcat() outright and forbids
 * strncpy() unless the copy site carries an explicit length proof.
 * A source vulnerability scanner flags every one of those call sites
 * regardless of whatever length check the surrounding code performs,
 * because the call itself carries no capacity argument -- the proof
 * lives somewhere else and the checker cannot follow it. These two
 * helpers move the proof *into* the call: the destination capacity is
 * an argument, the copy is a memcpy() of an explicitly computed length,
 * and the NUL terminator is written by hand. Nothing a checker has to
 * infer is left.
 *
 * Both are header-only `static inline` so no translation unit gains a
 * link dependency and the compiler still sees through them (these
 * compile to the same code the hand-written length check plus memcpy()
 * did). Neither ever writes past dst_capacity, and both always leave
 * dst NUL-terminated whenever dst_capacity is non-zero. */

/* Copies the whole NUL-terminated `src` into `dst`, which holds
 * `dst_capacity` bytes including the terminator.
 *
 * Returns true when the entire string (plus terminator) fitted. Returns
 * false -- without copying anything beyond a terminator -- when `dst` is
 * NULL, `dst_capacity` is 0, `src` is NULL, or `src` is too long to fit;
 * in the last three cases `dst` is set to the empty string so no caller
 * can observe a half-copied value. This is the replacement for a
 * `strlen() < sizeof(dst)` check followed by strcpy(): the check and the
 * copy become one indivisible operation that cannot drift apart. */
static inline bool
magnus_strcopy(char *dst, size_t dst_capacity, const char *src)
{
    size_t length = 0;
    if (dst == NULL || dst_capacity == 0) return false;
    if (src == NULL) {
        dst[0] = '\0';
        return false;
    }
    length = strlen(src);
    if (length >= dst_capacity) {
        dst[0] = '\0';
        return false;
    }
    memcpy(dst, src, length);
    dst[length] = '\0';
    return true;
}

/* Copies as much of the NUL-terminated `src` as fits into `dst`, which
 * holds `dst_capacity` bytes including the terminator, and always
 * terminates. A NULL `src` yields the empty string; a NULL `dst` or a
 * zero `dst_capacity` writes nothing at all.
 *
 * This is the replacement for `strncpy(dst, src, sizeof(dst) - 1)` at
 * sites that deliberately accept truncation (a diagnostic string, a
 * cached header value). Unlike strncpy() it does not pad the remainder
 * of `dst` with NUL bytes and it cannot leave `dst` unterminated, so
 * the two classic strncpy() defects are gone by construction, not by
 * the caller remembering to write the terminator afterwards.
 *
 * Returns void on purpose: truncation *is* the contract here, so there
 * is no failure for a caller to handle and therefore no return value
 * for a caller to drop -- SECURE-CODING.md bans `(void)`-casting a
 * result away, so the helper that may legitimately be called for its
 * effect alone must not produce one. Callers that need the resulting
 * length read it from `dst` with strlen(). */
static inline void
magnus_strcopy_trunc(char *dst, size_t dst_capacity, const char *src)
{
    size_t length = 0;
    if (dst == NULL || dst_capacity == 0) return;
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    length = strlen(src);
    if (length >= dst_capacity) length = dst_capacity - 1;
    memcpy(dst, src, length);
    dst[length] = '\0';
}

/* Copies exactly `src_length` bytes from `src` (which need not be
 * NUL-terminated) into `dst`, truncating to what `dst_capacity` allows,
 * and always terminates.
 *
 * This is the replacement for a hand-written "clamp the length to
 * sizeof(dst) - 1, memcpy(), then terminate" sequence over a bounded
 * byte range -- an already-measured token inside a larger buffer. The
 * truncation bound is computed here from the capacity rather than being
 * spelled out at each call site. Returns void for the same reason
 * magnus_strcopy_trunc() does. */
static inline void
magnus_strcopy_bounded(char *dst, size_t dst_capacity, const char *src,
                       size_t src_length)
{
    size_t length = 0;
    if (dst == NULL || dst_capacity == 0) return;
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    length = src_length;
    if (length >= dst_capacity) length = dst_capacity - 1;
    memcpy(dst, src, length);
    dst[length] = '\0';
}

/* printf(3)-style format into `dst`, which holds `dst_capacity` bytes
 * including the terminator, truncating whatever does not fit and always
 * terminating. A formatting error (a negative vsnprintf() return) or a
 * NULL/zero-capacity destination yields the empty string rather than
 * anything indeterminate.
 *
 * This exists for the one shape that is otherwise a guaranteed scanner
 * finding: `snprintf(buf, cap, ...)` called for its effect, with the
 * return value dropped. Writing a human-readable message into a
 * caller-supplied buffer -- a configuration error, a refusal reason --
 * legitimately has no failure for the caller to handle: a buffer too
 * short for the whole message still receives a usable prefix, which is
 * all the caller reports. So the return value is checked here, once,
 * and the helper itself returns void -- there is nothing left for a
 * call site to drop and nothing to `(void)`-cast away.
 *
 * Call sites where truncation genuinely IS a failure (a wire-format
 * request line, a header block) must keep their own
 * `written = snprintf(...); if (written < 0 || (size_t) written >= cap)`
 * check instead: those are already checked, and silently truncating
 * them here would be the opposite of what they need.
 *
 * magnus_strfmt_trunc_v() is the va_list form, for a caller that is
 * itself variadic (a set_error()-style wrapper). */
static inline void
magnus_strfmt_trunc_v(char *dst, size_t dst_capacity, const char *format,
                      va_list args)
    __attribute__((format(printf, 3, 0)));

static inline void
magnus_strfmt_trunc_v(char *dst, size_t dst_capacity, const char *format,
                      va_list args)
{
    int written = 0;

    if (dst == NULL || dst_capacity == 0) return;
    if (format == NULL) {
        dst[0] = '\0';
        return;
    }
    written = vsnprintf(dst, dst_capacity, format, args);
    if (written < 0) dst[0] = '\0';
}

static inline void
magnus_strfmt_trunc(char *dst, size_t dst_capacity, const char *format, ...)
    __attribute__((format(printf, 3, 4)));

static inline void
magnus_strfmt_trunc(char *dst, size_t dst_capacity, const char *format, ...)
{
    va_list args;

    va_start(args, format);
    magnus_strfmt_trunc_v(dst, dst_capacity, format, args);
    va_end(args);
}

#endif
