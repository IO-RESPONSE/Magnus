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
