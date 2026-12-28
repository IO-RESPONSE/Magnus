#!/bin/bash
# Run under the test lock, which must be taken with `flock -o` so the
# magnus children started below cannot inherit the lock descriptor (see
# tools/README.md). Both trees must be disposable clean-build copies.
#
# BENCH_PAIR_REPEAT (round 50, default 1) repeats the eight-group
# measurement sequence after the single pair of builds. The sequence
# already alternates and reverses variant order inside one pass, which
# cancels a monotonic drift; repeating it is what gives the medians in
# tools/pair-summary.py enough samples to separate a few percent from
# the host's own range. Rebuilding between passes would not, so the
# builds stay outside the loop.
set -eu
export BENCH_CPUS=${BENCH_CPUS:-0,1,2}
export CC=${CC:-cc} CFLAGS="${CFLAGS:--O2 -pipe -std=c17 -Wall -Wextra -Werror -Wpedantic}"
old=$(realpath "${1:?comparison source tree}")
test "$old" != "$PWD" || exit 2
repeat=${BENCH_PAIR_REPEAT:-1}
case "$repeat" in
    '' | *[!0-9]* | 0) echo "BENCH_PAIR_REPEAT must be a positive integer" >&2; exit 2 ;;
esac
for tree in "$old" "$PWD"; do
    make -C "$tree" clean >&2
    make -C "$tree" -j4 build/magnus >&2
done
for pass in $(seq 1 "$repeat"); do
    echo "pass $pass/$repeat" >&2
    for tree in "$old" "$PWD" "$PWD" "$old" "$old" "$PWD" "$PWD" "$old"; do
        echo "$tree" >&2
        variant=current
        if [[ "$tree" == "$old" ]]; then variant=reference; fi
        BENCH_PAIR=$variant BENCH_BINARY="$tree/build/magnus" python3 tools/bench.py split
    done
done
