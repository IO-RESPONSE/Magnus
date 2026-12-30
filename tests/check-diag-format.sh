#!/bin/sh
# cycle1631 RT-112 risk 4: a static ceiling on every diagnostic's length.
#
# magnus_diag_v() formats into a fixed char[MAGNUS_DIAG_MAX] buffer
# (PIPE_BUF, 4096) and, when vsnprintf() reports that the message did not
# fit, falls back to a BLOCKING vfprintf(stderr, ...). That fallback is
# deliberate -- publishing a silently cut line would be worse -- but it is
# also the one hole in the no-stall contract src/magnus_diag.h states:
# a single over-long diagnostic parks the process on a stalled consumer
# again, which on the log cell means magnusd's 15s watchdog SIGKILLs it
# (cycle1431 RT-111 measured exactly that, one layer up). Nothing in the
# tree stopped someone from adding such a message; the RT-111 report left
# "no static length check" as its residual risk 4. This is that check.
#
# WHAT IT PROVES. For every magnus_diag()/magnus_diag_v() call site in
# src/, the format argument is a string LITERAL (so its worst case is
# knowable at all), and the worst-case expansion of that literal fits in
# MAGNUS_DIAG_MAX. Worst case = the literal's own bytes, with each
# conversion specifier replaced by the widest output its type can
# produce:
#
#   %%            1     %c              1
#   %d %i        11     ("-2147483648")
#   %u           10     %x %X          16
#   %ld %li %lu  20     %lld %llu %zu  20     ("-9223372036854775808")
#   %lx %llx     20     %p             18     ("0x" + 16 hex digits)
#   %f %g %e    320     (%f of DBL_MAX is 309 integer digits + '.' + 6)
#   %Lf %LF    4950     (LDBL_MAX is ~4932 digits -- i.e. never fits, by
#                        design: a %Lf diagnostic cannot be bounded here)
#   %s        STRING_BUDGET
#
# A numeric field width raises the budget to it (`%200s` is 200 bytes
# wide whatever the argument), and a `*` width or precision is rejected
# outright: its value is a runtime argument, so nothing static bounds it.
#
# %s is the only one with no type-derived bound, so it carries an
# explicit budget of 1024 bytes and that budget is the contract: a
# diagnostic's %s argument must be bounded by 1024 bytes. Every one in
# this tree is, and by construction rather than by habit -- strerror()
# text (<= ~110 on glibc), an AF_UNIX path (<= sizeof(sun_path), 108),
# the config/control error buffers (char[192], char[256]), and route,
# host and header tokens bounded by the fixed parse buffers they were
# copied out of. The single argument no parse buffer bounds is argv[0]
# in main()'s usage line, and that one is emitted before
# magnus_diag_set_bounded(true), i.e. on the path whose contract is
# already "block until delivered in full".
#
# A %s written with an explicit PRECISION is budgeted at that precision
# instead (cycle1231 RT-123): printf copies at most that many bytes for
# a string conversion, so `%.192s` is a 192-byte field whatever is
# passed to it. That moves the bound from the caller's buffer -- which
# this check cannot see and has to take on trust -- into the format
# string, which is the one thing it can prove. It is the right spelling
# for a diagnostic carrying SEVERAL bounded strings at once: five
# unqualified %s exceeds the 4 KiB ceiling on budget alone even though
# every argument is a char[64] or smaller. (A precision on a NUMERIC
# conversion is a minimum digit count and bounds nothing, so it is
# ignored there.)
#
# WHAT IT DOES NOT PROVE. That an in-bounds message is not itself
# truncated (vsnprintf's own job), and that no caller passes a longer
# %s than the budget. The second is why the budget is written down
# here instead of being inferred: raising it is a deliberate edit that
# shows up in review next to the message that needed it.
set -eu

SRC_DIR=${SRC_DIR:-src}
STRING_BUDGET=${STRING_BUDGET:-1024}

# The ceiling is read out of the source, not hard-coded: changing either
# MAGNUS_DIAG_MAX's definition or PIPE_BUF must change this check too.
grep -q '^#define MAGNUS_DIAG_MAX ((size_t) PIPE_BUF)$' "$SRC_DIR/magnus_diag.c" \
  || { echo "check-diag-format: MAGNUS_DIAG_MAX is no longer '((size_t) PIPE_BUF)'; re-derive the ceiling below" >&2; exit 1; }
DIAG_MAX=$(printf '#include <limits.h>\nMAGNUS_DIAG_MAX_IS PIPE_BUF\n' \
  | ${CC:-cc} -E -P -xc - \
  | awk '/MAGNUS_DIAG_MAX_IS/ { print $2 }')
case "$DIAG_MAX" in
  ''|*[!0-9]*) echo "check-diag-format: could not resolve PIPE_BUF" >&2; exit 1;;
esac

DIAG_MAX="$DIAG_MAX" STRING_BUDGET="$STRING_BUDGET" \
SRC_DIR="$SRC_DIR" python3 -I - <<'PYEOF'
import glob, os, re, sys

DIAG_MAX = int(os.environ["DIAG_MAX"])
S_BUDGET = int(os.environ["STRING_BUDGET"])
SRC_DIR = os.environ["SRC_DIR"]

# Floor on the number of call sites with a literal format. Not an exact
# count (every new diagnostic would have to edit it), but enough that a
# call regex which has quietly stopped matching -- the way this check
# turns into a silent no-op -- fails loudly instead.
CALL_SITE_FLOOR = 140

BUDGET = {
    "%%": 1, "c": 1, "d": 11, "i": 11, "u": 10,
    "ld": 20, "li": 20, "lu": 20, "lld": 20, "lli": 20, "llu": 20,
    "zu": 20, "zd": 20, "jd": 20, "ju": 20, "td": 20,
    "x": 16, "X": 16, "lx": 20, "lX": 20, "llx": 20, "llX": 20, "zx": 20,
    "o": 22, "lo": 22, "llo": 22, "p": 18,
    "f": 320, "F": 320, "g": 320, "G": 320, "e": 320, "E": 320,
    "a": 320, "A": 320,
    "Lf": 4950, "LF": 4950,       # LDBL_MAX has ~4932 integer digits
    "Lg": 320, "LG": 320, "Le": 320, "LE": 320, "La": 320, "LA": 320,
    "s": S_BUDGET,
}

# The occurrences of the call tokens that are NOT a call with a literal
# format: the two prototypes, the two definitions, and the one forwarding
# call between them. Pinned as an exact set -- a non-literal format
# anywhere else is a diagnostic whose length cannot be bounded at all,
# and a prototype that stops appearing here means the scanner's idea of
# the source has drifted.
NON_LITERAL = {
    ("magnus_diag.h", "magnus_diag(const char *format, ...) "
                      "__attribute__((format(printf, 1, 2)))"),
    ("magnus_diag.h", "magnus_diag_v(const char *format, va_list args) "
                      "__attribute__((format(printf, 1, 0)))"),
    ("magnus_diag.c", "magnus_diag_v(const char *format, va_list args)"),
    ("magnus_diag.c", "magnus_diag(const char *format, ...)"),
    ("magnus_diag.c", "magnus_diag_v(format, args)"),
}


def strip_comments(text):
    """Blank out /* */ and // comments, keeping byte offsets and line
    numbers intact, so prose that merely NAMES magnus_diag() (this tree
    has a lot of it) is not scanned as a call site. String and character
    literals are respected -- a "/*" inside one is not a comment."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '"' or c == "'":
            quote, out, i = c, out + [c], i + 1
            while i < n:
                out.append(text[i])
                if text[i] == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append(" ".join("" for _ in range(1)))
            out.append("".join("\n" if ch == "\n" else " "
                               for ch in text[i:end]))
            i = end
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i)
            end = n if end < 0 else end
            out.append(" " * (end - i))
            i = end
            continue
        out.append(c)
        i += 1
    return "".join(out)

call = re.compile(r"\bmagnus_diag(?:_v)?\s*\(")
literal = re.compile(r'"(?:[^"\\]|\\.)*"')
spec = re.compile(
    r"%(?:[-+ #0']*)([0-9]+|\*)?(?:\.([0-9]+|\*))?"
    r"(hh|h|ll|l|z|j|t|L|q)?([diouxXeEfFgGaAcspn%])")
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v",
           "a": "\a", "b": "\b", "0": "\0", "\\": "\\", '"': '"', "'": "'"}


def unescape(token):
    body, out, i = token[1:-1], [], 0
    while i < len(body):
        if body[i] == "\\" and i + 1 < len(body):
            i += 1
            out.append(ESCAPES.get(body[i], body[i]))
        else:
            out.append(body[i])
        i += 1
    return "".join(out)


seen = 0
failures = []
widest = []
non_literal_seen = set()
for path in sorted(glob.glob(os.path.join(SRC_DIR, "*.c"))
                   + glob.glob(os.path.join(SRC_DIR, "*.h"))):
    text = strip_comments(
        open(path, encoding="utf-8", errors="surrogateescape").read())
    for m in call.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        i, parts = m.end(), []
        while True:
            while i < len(text) and text[i] in " \t\n":
                i += 1
            piece = literal.match(text, i)
            if piece is None:
                break
            parts.append(unescape(piece.group(0)))
            i = piece.end()
        if not parts:
            stop = text.find(";", m.start())
            brace = text.find("{", m.start())
            if brace >= 0 and (stop < 0 or brace < stop):
                stop = brace
            tail = " ".join(text[m.start():stop].split())
            key = (os.path.basename(path), tail)
            if key in NON_LITERAL:
                non_literal_seen.add(key)
                continue
            failures.append(f"{path}:{line}: format argument is not a string "
                            f"literal, so its length cannot be bounded: {tail!r}")
            continue
        seen += 1
        fmt, worst, cut, used = "".join(parts), 0, 0, []
        for sm in spec.finditer(fmt):
            worst += sm.start() - cut
            cut = sm.end()
            width, precision = sm.group(1), sm.group(2)
            mod, conv = sm.group(3) or "", sm.group(4)
            if "*" in (width, precision):
                failures.append(
                    f"{path}:{line}: {sm.group(0)!r} takes its width or "
                    f"precision from a runtime argument, so nothing static "
                    f"bounds this diagnostic's length")
                used.append(sm.group(0))
                continue
            if conv == "%":
                key = "%%"
            elif mod + conv in BUDGET:
                key = mod + conv
            elif conv in BUDGET:
                key = conv
            else:
                failures.append(f"{path}:{line}: no length budget for "
                                f"conversion {sm.group(0)!r}; add one above")
                key = None
            if key is not None:
                field = BUDGET[key]
                # A PRECISION caps %s, and only %s: for a string
                # conversion printf copies at most that many bytes, so
                # `%.192s` is a 192-byte field whatever the argument is
                # -- the bound becomes a property of the FORMAT, which
                # is the only thing this check can see, instead of a
                # property of a caller's buffer that it cannot. For
                # every numeric conversion a precision is a MINIMUM
                # number of digits and bounds nothing, so it is ignored
                # there. Added in cycle1231 RT-123, whose per-certificate
                # diagnostics carry five bounded strings each (a chain
                # position, a subject, a duration and two rendered
                # dates): five unqualified %s is 5 KiB of budget against
                # a 4 KiB ceiling, while the same line written with the
                # precisions its own buffers already guarantee is under
                # 500 bytes and provably so.
                if conv == "s" and precision is not None:
                    field = int(precision)
                if width is not None and int(width) > field:
                    field = int(width)
                worst += field
                used.append(sm.group(0))
        worst += len(fmt) - cut
        widest.append((worst, path, line, fmt.split("\n")[0][:48], used))
        if worst > DIAG_MAX:
            failures.append(
                f"{path}:{line}: worst-case diagnostic is {worst} bytes "
                f"(ceiling {DIAG_MAX}), so magnus_diag_v() would fall back to "
                f"the BLOCKING vfprintf: {fmt.split(chr(10))[0][:60]!r} {used}")

if non_literal_seen != NON_LITERAL:
    failures.append(
        f"the pinned non-literal sites no longer match the source: missing "
        f"{sorted(NON_LITERAL - non_literal_seen)}")
if seen < CALL_SITE_FLOOR:
    failures.append(f"only {seen} call site(s) with a literal format found, "
                    f"below the floor of {CALL_SITE_FLOOR}: this check has "
                    f"gone blind")

widest.sort(reverse=True)
for worst, path, line, head, used in widest[:3]:
    print(f"check-diag-format: widest {worst}B/{DIAG_MAX}B  {path}:{line} "
          f"{head!r} {used}")
if failures:
    for line in failures:
        print(f"check-diag-format: FAIL {line}", file=sys.stderr)
    sys.exit(1)
print(f"check-diag-format: {seen} diagnostic(s), all within {DIAG_MAX}B "
      f"(%s budget {S_BUDGET}B); the blocking vfprintf fallback is "
      f"unreachable from this tree")
PYEOF
