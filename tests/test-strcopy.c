/* cycle0631 RT-154: the length-based copy/format helpers every former
 * strcpy()/strncpy()/unchecked-snprintf() site in src/ was rewritten
 * onto (src/magnus_strcopy.h).
 *
 * What these cases pin is the part the rewrite depended on: that each
 * helper writes exactly what the call it replaced wrote, never past the
 * capacity it is handed, and always leaves a NUL-terminated
 * destination. The guard byte past each destination is checked on every
 * case -- a helper that wrote one byte too far is the one failure that
 * would turn a whole class of "fixed" call sites into a worse bug than
 * the one they started with. */

#include "magnus_strcopy.h"

#include <assert.h>
#include <string.h>

/* A destination plus a one-byte canary immediately after it, so an
 * off-by-one write past `dst` is caught rather than tolerated. */
struct guarded {
    char dst[8];
    char canary;
};

static void
guarded_init(struct guarded *g)
{
    memset(g->dst, 'Z', sizeof(g->dst));
    g->canary = '#';
}

int
main(void)
{
    struct guarded g;
    char wide[64];

    /* ---- magnus_strcopy(): all-or-nothing ------------------------- */

    guarded_init(&g);
    assert(magnus_strcopy(g.dst, sizeof(g.dst), "abc"));
    assert(strcmp(g.dst, "abc") == 0);
    assert(g.canary == '#');

    /* Exactly fills the buffer (7 characters + terminator == 8). */
    guarded_init(&g);
    assert(magnus_strcopy(g.dst, sizeof(g.dst), "1234567"));
    assert(strcmp(g.dst, "1234567") == 0);
    assert(g.canary == '#');

    /* One byte too long: refused, and the destination is left as the
     * empty string rather than a half-copied value. */
    guarded_init(&g);
    assert(!magnus_strcopy(g.dst, sizeof(g.dst), "12345678"));
    assert(g.dst[0] == '\0');
    assert(g.canary == '#');

    /* NULL source is a refusal, not a crash, and also empties dst. */
    guarded_init(&g);
    assert(!magnus_strcopy(g.dst, sizeof(g.dst), NULL));
    assert(g.dst[0] == '\0');
    assert(g.canary == '#');

    /* Degenerate destinations touch nothing. */
    guarded_init(&g);
    assert(!magnus_strcopy(g.dst, 0, "abc"));
    assert(g.dst[0] == 'Z' && g.canary == '#');
    assert(!magnus_strcopy(NULL, sizeof(g.dst), "abc"));

    /* ---- magnus_strcopy_trunc(): truncate, always terminate ------- */

    guarded_init(&g);
    magnus_strcopy_trunc(g.dst, sizeof(g.dst), "abc");
    assert(strcmp(g.dst, "abc") == 0);
    assert(g.canary == '#');
    /* Unlike strncpy(), the tail is NOT NUL-padded: the bytes past the
     * terminator are whatever was already there. */
    assert(g.dst[4] == 'Z');

    guarded_init(&g);
    magnus_strcopy_trunc(g.dst, sizeof(g.dst), "123456789abc");
    assert(strcmp(g.dst, "1234567") == 0);
    assert(g.canary == '#');

    guarded_init(&g);
    magnus_strcopy_trunc(g.dst, sizeof(g.dst), NULL);
    assert(g.dst[0] == '\0');
    assert(g.canary == '#');

    guarded_init(&g);
    magnus_strcopy_trunc(g.dst, 0, "abc");
    assert(g.dst[0] == 'Z' && g.canary == '#');
    magnus_strcopy_trunc(NULL, sizeof(g.dst), "abc");

    /* ---- magnus_strcopy_bounded(): a byte range, not a string ----- */

    /* The source need not be NUL-terminated within the range copied. */
    guarded_init(&g);
    magnus_strcopy_bounded(g.dst, sizeof(g.dst), "abcdef", 3);
    assert(strcmp(g.dst, "abc") == 0);
    assert(g.canary == '#');

    guarded_init(&g);
    magnus_strcopy_bounded(g.dst, sizeof(g.dst), "0123456789", 10);
    assert(strcmp(g.dst, "1234567") != 0);     /* it is a prefix, not a tail */
    assert(strcmp(g.dst, "0123456") == 0);
    assert(g.canary == '#');

    guarded_init(&g);
    magnus_strcopy_bounded(g.dst, sizeof(g.dst), "abc", 0);
    assert(g.dst[0] == '\0');
    assert(g.canary == '#');

    guarded_init(&g);
    magnus_strcopy_bounded(g.dst, sizeof(g.dst), NULL, 4);
    assert(g.dst[0] == '\0');
    assert(g.canary == '#');

    /* ---- magnus_strfmt_trunc(): checked, truncating format ------- */

    guarded_init(&g);
    magnus_strfmt_trunc(g.dst, sizeof(g.dst), "%s-%d", "ab", 7);
    assert(strcmp(g.dst, "ab-7") == 0);
    assert(g.canary == '#');

    guarded_init(&g);
    magnus_strfmt_trunc(g.dst, sizeof(g.dst), "%s", "0123456789");
    assert(strcmp(g.dst, "0123456") == 0);
    assert(g.canary == '#');

    guarded_init(&g);
    magnus_strfmt_trunc(g.dst, 0, "%s", "abc");
    assert(g.dst[0] == 'Z' && g.canary == '#');
    magnus_strfmt_trunc(NULL, sizeof(g.dst), "%s", "abc");

    /* A destination roomy enough for the whole conversion keeps it. */
    memset(wide, 'Z', sizeof(wide));
    magnus_strfmt_trunc(wide, sizeof(wide), "bytes %d-%d/%d", 0, 99, 100);
    assert(strcmp(wide, "bytes 0-99/100") == 0);

    return 0;
}
