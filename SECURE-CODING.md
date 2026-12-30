# Magnus Secure Coding Rules (mandatory for all AI and human contributors)

Magnus must pass any source vulnerability scanner (Sparrow, Flawfinder,
Semgrep, CodeQL, Cppcheck) with no findings in `src/`. A finding is
never dismissed as a false positive by explanation. If a checker
reports it, the cause is removed in code so the finding itself
disappears. Defense coding that a checker cannot prove is not done.

## Forbidden functions (never use, no exceptions)

- `strcpy`, `strcat`, `sprintf`, `vsprintf`, `gets`
- `strncpy` without explicit length proof at the copy site
- `rand`/`srand` for anything security-relevant
- `system`, `popen`, `mktemp`, `tmpnam`, `alloca`
- `scanf` family without field width limits

Use length-based copies instead: `memcpy` with an explicit length,
`snprintf` with checked return value, or a project helper that takes
the destination capacity.

## The project helpers (`src/magnus_strcopy.h`)

Added by cycle0631 RT-154, which rewrote every `strcpy`, `strncpy` and
return-value-dropping `snprintf` call site in `src/` except the two
largest files onto them. Header-only `static inline`, so no translation
unit gains a link dependency and the compiler still sees through them.

| Helper | Use for | Returns |
| --- | --- | --- |
| `magnus_strcopy(dst, cap, src)` | a copy that must fit whole | `bool`: false if it did not fit (`dst` left empty), so the caller has a failure arm |
| `magnus_strcopy_trunc(dst, cap, src)` | a copy where truncation is the contract | `void` |
| `magnus_strcopy_bounded(dst, cap, src, n)` | an already-measured byte range that need not be NUL-terminated | `void` |
| `magnus_strfmt_trunc(dst, cap, fmt, ...)` | a formatted message into a caller-supplied buffer | `void` |
| `magnus_strfmt_trunc_v(dst, cap, fmt, args)` | the `va_list` form, for a variadic `set_error()`-style wrapper | `void` |

Two rules about them, both load-bearing:

- **The `void` returns are deliberate.** Truncation *is* the contract at
  those sites, so there is no failure for a caller to handle and
  therefore no return value for a caller to drop -- which is what keeps
  the ban on `(void)`-casting a result away from colliding with a helper
  that is legitimately called for its effect alone. The underlying
  `vsnprintf`/length check happens inside the helper, once.
- **They do not replace a checked `snprintf` where truncation is a real
  failure.** A wire-format request line, a header value, a protocol
  frame: those keep their own
  `written = snprintf(...); if (written < 0 || (size_t) written >= cap)`
  check. Silently truncating one of those would be the opposite of what
  it needs. `src/magnus_quic.c`'s seven header-value renders and
  `src/magnusctl.c`'s command frame are the worked examples.

An existing length check at a call site is *not* a reason to keep a
`strcpy`: the check stays (it is what turns an over-long value into a
refusal with a message instead of a truncation) and the copy becomes
capacity-carrying as well, because a checker cannot follow the proof
from the check to the copy. `tests/test-strcopy.c` pins the bounds and
the terminator, with a canary byte past every destination.

## Mandatory checks

- Check the return value of every function that can fail:
  `fprintf`, `snprintf`, `pthread_mutex_lock`, `pthread_create`,
  allocation, I/O, and parsing functions. Handle the failure path
  explicitly; do not cast to `(void)` to silence it.
- Initialize every variable at declaration.
- Check for NULL before dereferencing.
- Do not use `sizeof(pointer)` or array-size idioms a checker reads
  as pointer sizeof. Declare array sizes explicitly and loop with
  explicit bounds.
- Every `switch` has a `default` branch.
- Free every resource on every exit path.
- Guard integer arithmetic against overflow/underflow before it happens.

## Process

- New code must introduce zero new scanner findings in `src/`.
- `tests/` and `tools/` are not production code and are kept out of
  the production scan scope.
- Issue-by-issue remediation is tracked in the Sparrow ledger;
  each issue ID records problem, action, and verification.
- The sweep is counted by pattern class, so a round can state what it
  cleared rather than only what it touched. RT-154 fixed the classes
  as: **A** forbidden functions, **B** `strncpy`/`strncat`, **C**
  dropped return value on `snprintf`/`fprintf`/`printf`/
  `pthread_mutex_*`/`pthread_cond_*`/`setsockopt`/`dup2`, **D** dropped
  return value on `close`/`fclose`/`unlink`, **E** `(void)`-cast call
  results. Counts are taken over comment-stripped sources, so prose
  *about* a removed `strcpy` never counts as one.
