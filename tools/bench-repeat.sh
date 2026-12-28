#!/bin/bash
# Repeat tools/bench.py under ONE hold of the test lock and emit a single
# JSONL stream on stdout that tools/bench-summary.py reads as N runs of
# three samples per case. Provenance goes to stderr.
#
# Round 50 added this because the three samples inside one bench.py run
# are three consecutive windows against one pair of server processes:
# they share a page cache, a set of warmed sockets and one scheduling
# episode, so they measure repeatability WITHIN a run and say nothing
# about repeatability ACROSS runs. Round 47's retained raw lines showed
# a 12% range in h1 rate and 32% in h1 p99 inside a single run, against
# a 10%/20% regression gate -- a difference of a few percent cannot be
# settled from one run at that dispersion, so the asset has to make
# repetition the cheap default rather than a thing to remember.
#
#   BENCH_RUNS   how many bench.py invocations (default 3)
#   BENCH_CPUS   front,back,client logical CPUs; see tools/bench.py
#   BENCH_BINARY executable under test (default build/magnus)
#   BENCH_LOCK   lock path (default /tmp/magnus-test.lock)
#
# The lock is taken ONCE for the whole sequence, not per run: another
# tenant landing between two runs would put them in different machines
# as far as the medians are concerned. It is taken with flock -o so the
# magnus children bench.py starts cannot inherit the lock descriptor --
# round 49 lost 22 minutes to exactly that, with five leftover
# processes holding a lock no live script owned.
set -eu

if [ "${BENCH_REPEAT_LOCKED:-}" != 1 ]; then
    export BENCH_REPEAT_LOCKED=1
    # `bash "$0"` and not `"$0"`: tools/pair.sh is invoked as
    # `bash tools/...` too and carries no execute bit, so this script
    # must not depend on one either.
    exec flock -o "${BENCH_LOCK:-/tmp/magnus-test.lock}" bash "$0" "$@"
fi

runs=${BENCH_RUNS:-3}
case "$runs" in
    '' | *[!0-9]* | 0) echo "BENCH_RUNS must be a positive integer" >&2; exit 2 ;;
esac
binary=${BENCH_BINARY:-build/magnus}
test -x "$binary" || { echo "no executable at $binary" >&2; exit 2; }

{
    echo "# bench-repeat $(date -Is)"
    echo "# host $(uname -srm) cpus $(nproc) load $(cut -d' ' -f1-3 /proc/loadavg)"
    echo "# binary $binary $(sha256sum "$binary" | cut -c1-64)"
    echo "# version $("$binary" --version 2>&1 | head -1)"
    echo "# python $(python3 -V 2>&1) node $(node -v 2>/dev/null || echo none)"
    echo "# BENCH_CPUS=${BENCH_CPUS:-unset} BENCH_RUNS=$runs sections=${*:-web zip rss}"
} >&2

for i in $(seq 1 "$runs"); do
    echo "# run $i/$runs start load $(cut -d' ' -f1 /proc/loadavg)" >&2
    BENCH_BINARY="$binary" python3 tools/bench.py "$@"
    echo "# run $i/$runs done" >&2
done
echo "# bench-repeat end $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)" >&2
