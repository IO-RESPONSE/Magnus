"""Read a complete tools/bench.py JSONL run on stdin. Exit 1 for regression."""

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

failed = False
means = {}
for key, rows in groups.items():
    if len(rows) != 3:
        print(f"Expected three samples for {key}", file=sys.stderr)
        sys.exit(2)
    values = list(map(median, zip(*rows)))
    if key in reference:
        rate, mean, p99, _ = values
        means[key[0]] = mean
        base_rate, base_p99 = reference[key]
        # Reference precision is 0.1 req/s and 0.001 ms. Keep equality passing.
        bad = rate < round(0.90 * base_rate, 2) or p99 > round(1.20 * base_p99, 4)
        failed |= bad
        print(
            *key,
            f"{rate:.1f} req/s ({rate/base_rate:.2%}) mean {mean:.5f} ms",
            f"p99 {p99:.5f} ms ({p99/base_p99:.2%})",
            "FAIL" if bad else "PASS",
        )
    elif key == ("rss",):
        print(f"TLS idle {values[-1]:.2f} KiB/connection")
    else:
        print(*key, f"max {values[2]:.3f} ms p99 {values[3]:.3f} ms")
print(f"Proxy delta {1000*(means['proxy']-means['direct']):.2f} us")
sys.exit(int(failed))
