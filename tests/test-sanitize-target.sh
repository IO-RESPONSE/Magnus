#!/usr/bin/env bash
# Cycle2042 (ASan/UBSan sweep) regression, enforced on the source and on
# the Makefile rather than on the wire.
#
# `make sanitize` builds the whole suite with -fsanitize=address,undefined.
# The AddressSanitizer runtime and its shadow map add roughly 5 MiB of
# resident memory to every process before a single line of Magnus code
# runs -- the log, dns and health cells measured 16.7-17.0 MiB each under
# instrumentation. magnusd polices exactly that number against its
# 12/14/16 MiB cell budget (MAGNUSD_CELL_RSS_*_KB, src/magnusd.c), so an
# instrumented supervisor kills and respawns all three cells in a loop
# and tests/test-control-plane.sh dies inside its log-cell `kill -9`
# section with "kill: No such process" -- the supervisor had already
# replaced the pid under the test. That is the instrumentation's weight,
# not a defect in the cell, and before this cycle it made the entire
# control plane unrunnable under ASan.
#
# The fix is two halves that only work together:
#   1. src/magnusd.c guards the three constants with #ifndef, so a build
#      may state its own floor;
#   2. the Makefile's `sanitize` target passes -D for all three.
# Either half alone is useless: without (1) the -D is a redefinition,
# without (2) the sweep hits the kill line again. Hence this check, which
# pins both halves and the product default between them.
#
# What is deliberately NOT asserted: the override *values*. 32/40/48 MiB
# is a judgement about one toolchain's runtime overhead and may need to
# move; what may not move is that the override exists, covers all three
# thresholds, and never changes what a plain `make` compiles.
#
# Negative controls, both verified this cycle:
#   * dropping the #ifndef guards makes clause 4 fail -- the compile with
#     -D emits "MAGNUSD_CELL_RSS_KILL_KB redefined", which -Werror turns
#     into the error the real `make sanitize` would hit;
#   * dropping the Makefile's SANITIZE_CELL_RSS_CPPFLAGS makes clause 3
#     fail, which is the state that produced the control-plane failure
#     this cycle actually observed.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_dir"

fail() { echo "test-sanitize-target: $1" >&2; exit 1; }

macros="MAGNUSD_CELL_RSS_WARN_KB MAGNUSD_CELL_RSS_HARD_KB MAGNUSD_CELL_RSS_KILL_KB"

# 1. Every threshold is #ifndef-guarded, so a build can override it.
for macro in $macros; do
  grep -q "^#ifndef $macro\$" src/magnusd.c || fail \
    "$macro is not #ifndef-guarded in src/magnusd.c: an instrumented build cannot budget for its own runtime"
done

# 2. ...and the product default is still exactly 12/14/16 MiB. A plain
#    `make` must compile the same numbers it compiled before the guards.
grep -q '^#define MAGNUSD_CELL_RSS_WARN_KB (12 \* 1024)$' src/magnusd.c || fail \
  'default cell RSS warn threshold is no longer 12 MiB'
grep -q '^#define MAGNUSD_CELL_RSS_HARD_KB (14 \* 1024)$' src/magnusd.c || fail \
  'default cell RSS hard threshold is no longer 14 MiB'
grep -q '^#define MAGNUSD_CELL_RSS_KILL_KB (16 \* 1024)$' src/magnusd.c || fail \
  'default cell RSS kill threshold is no longer 16 MiB'

# 3. The `sanitize` target overrides all three, and routes them through
#    CPPFLAGS of the nested `make test` (a -D in CFLAGS would be dropped
#    by that target's own CFLAGS override).
for macro in $macros; do
  grep -q -- "-D$macro=" Makefile || fail \
    "the sanitize target does not override $macro; an ASan build's cells sit above the shipped 16 MiB kill line"
done
grep -q 'CPPFLAGS="$(CPPFLAGS) $(SANITIZE_CELL_RSS_CPPFLAGS)"' Makefile || fail \
  'the sanitize target does not pass SANITIZE_CELL_RSS_CPPFLAGS to the nested `make test` via CPPFLAGS'

# 4. The guards actually work: magnusd.c compiles clean with all three
#    overridden. Without the #ifndef this is a redefinition warning, and
#    -Werror makes it the hard error `make sanitize` would hit. Syntax
#    check only -- no link, no sanitizer runtime needed, so this stays a
#    sub-second check on any host that can build the tree at all. -O1 is
#    for _FORTIFY_SOURCE, which warns when it sees no optimization level.
cc_bin=${CC:-cc}
"$cc_bin" ${CPPFLAGS:-} -D_GNU_SOURCE -Isrc -std=c17 -O1 -Werror \
  -DMAGNUSD_CELL_RSS_WARN_KB="(32 * 1024)" \
  -DMAGNUSD_CELL_RSS_HARD_KB="(40 * 1024)" \
  -DMAGNUSD_CELL_RSS_KILL_KB="(48 * 1024)" \
  -fsyntax-only src/magnusd.c || fail \
  'src/magnusd.c does not compile with the cell RSS budget overridden: the #ifndef guards are not effective'

# 5. The kill path reports the build's own budget. A hard-coded "16MiB"
#    in the audit reason makes an overridden build's audit log state a
#    threshold that build does not enforce.
if grep -q 'rss over 16MiB budget' src/magnusd.c; then
  fail 'the cell-kill audit reason hard-codes "16MiB"; it must be formatted from MAGNUSD_CELL_RSS_KILL_KB'
fi
grep -q 'snprintf(reason, sizeof(reason), "rss over %dkB budget",' src/magnusd.c || fail \
  'the cell-kill audit reason is not formatted from MAGNUSD_CELL_RSS_KILL_KB'

echo 'test-sanitize-target: cell RSS budget overridable, product default 12/14/16 MiB intact, sanitize target wires all three ok'
