"""Read a complete tools/bench.py JSONL run on stdin. Exit 1 for regression.

Several runs may be concatenated: every case must then carry the same
multiple of three samples (tools/bench-repeat.sh produces that shape).
The verdict stays on the per-column median of all samples, which is what
every historical table in this tree reports; the indented line under
each case adds the dispersion that median hides. Round 47's h1 case is
the standing example -- its three samples ran 13993.0/15645.9/15877.0
req/s, so the median alone understates how much a single shared-CPU
trial can move.
"""

import argparse
import json
import math
import sys
from statistics import median

# Dec 23 shared-CPU reference, req/s and p99 ms. No historical probe p99.
reference = {
    ("h1", 1, 16): (15101.1, 1.968),
    ("h2", 1, 64): (20974.7, 4.170),
    ("direct", 1, 1): (8649.9, 0.154),
    ("proxy", 1, 1): (6199.5, 0.228),
}
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--baseline",
                    choices=("historical", "2.55.0", "2.62.0"),
                    default="historical")
baseline = parser.parse_args().baseline
if baseline == "2.55.0":
    # Round 40 final shared-CPU medians, req/s and p99 ms.
    reference = {
        ("h1", 1, 16): (15483.4, 2.02755),
        ("h2", 1, 64): (19513.6, 4.46155),
        ("direct", 1, 1): (9015.9, 0.13576),
        ("proxy", 1, 1): (5948.5, 0.21823),
    }
elif baseline == "2.62.0":
    # Round 47 final shared-CPU medians, req/s and p99 ms, recomputed
    # from that round's retained raw lines at this script's own
    # precision (0.1 req/s, five decimals in ms). Informational
    # companions from the same run: proxy delta 55.07 us, TLS idle
    # 40.40 KiB/connection.
    reference = {
        ("h1", 1, 16): (15645.9, 1.99154),
        ("h2", 1, 64): (19441.0, 4.54000),
        ("direct", 1, 1): (8814.0, 0.15785),
        ("proxy", 1, 1): (5933.5, 0.22054),
    }
groups = {key: [] for key in reference}
for size in (256, 5120):
    for codec in ("gzip", "br", "zstd"):
        groups[codec, size] = []
groups["rss",] = []

for line in sys.stdin:
    row = json.loads(line)
    if len(row) == 3:
        key, values = ("rss",), row
    elif len(row) in (6, 7):
        key, values = tuple(row[:-4]), row[-4:]
    else:
        sys.exit(2)
    if key not in groups or not all(math.isfinite(x) and x > 0 for x in values):
        sys.exit(2)
    groups[key].append(values)


def spread(column):
    """Full range of a sample column as a fraction of its median.

    Deliberately the range and not a standard deviation: at three
    samples per run a deviation estimate is noise, while the range is
    exactly the claim a reader needs -- how far the worst trial sat from
    the number the verdict used.
    """
    low, high = min(column), max(column)
    mid = median(column)
    return low, high, (high - low) / mid if mid else math.inf


runs = None
failed = False
means = {}
for key, rows in groups.items():
    if len(rows) < 3 or len(rows) % 3:
        print(f"Expected a positive multiple of three samples for {key}, "
              f"got {len(rows)}", file=sys.stderr)
        sys.exit(2)
    if runs is None:
        runs = len(rows) // 3
    elif runs != len(rows) // 3:
        # A truncated tail would otherwise be averaged away silently.
        print(f"Uneven sample counts: {key} has {len(rows)} where an "
              f"earlier case had {3 * runs}", file=sys.stderr)
        sys.exit(2)
    columns = list(zip(*rows))
    values = list(map(median, columns))
    if key in reference:
        rate, mean, p99, _ = values
        means[key[0]] = mean
        base_rate, base_p99 = reference[key]
        # Reference precision is 0.1 req/s and up to five decimals in ms. Keep equality passing.
        bad = rate < round(0.90 * base_rate, 2) or p99 > round(1.20 * base_p99, 6)
        failed |= bad
        print(
            *key,
            f"{rate:.1f} req/s ({rate/base_rate:.2%}) mean {mean:.5f} ms",
            f"p99 {p99:.5f} ms ({p99/base_p99:.2%})",
            "FAIL" if bad else "PASS",
        )
        rate_low, rate_high, rate_spread = spread(columns[0])
        p99_low, p99_high, p99_spread = spread(columns[2])
        print(f"    n={len(rows)} rate [{rate_low:.1f}, {rate_high:.1f}] "
              f"spread {rate_spread:.2%} | p99 [{p99_low:.5f}, "
              f"{p99_high:.5f}] spread {p99_spread:.2%}")
    elif key == ("rss",):
        print(f"TLS idle {values[-1]:.2f} KiB/connection")
        low, high, width = spread(columns[-1])
        print(f"    n={len(rows)} [{low:.2f}, {high:.2f}] spread {width:.2%}")
    else:
        print(*key, f"max {values[2]:.3f} ms p99 {values[3]:.3f} ms")
        low, high, width = spread(columns[3])
        print(f"    n={len(rows)} p99 [{low:.3f}, {high:.3f}] "
              f"spread {width:.2%}")
print(f"Proxy delta {1000*(means['proxy']-means['direct']):.2f} us")
print(f"Baseline {baseline}, {runs} run(s) of three samples per case")
sys.exit(int(failed))
