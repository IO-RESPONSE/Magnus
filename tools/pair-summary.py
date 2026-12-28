"""Read tools/pair.sh JSON lines on stdin and report the paired comparison.

Round 50 added this. tools/README.md used to hand the reader the raw
pair.jsonl and four instructions -- pair adjacent groups by protocol,
compare front for H1/H2, back for direct and front for proxy, and
subtract direct wall from proxy wall WITHIN a group before comparing
variants. Those are mechanical and order-sensitive, and doing them by
hand is where a paired run stops being reproducible: the subtraction has
to happen inside a group because front and back wall clocks drift
against each other between groups, and nothing in the raw file stops a
reader from differencing across groups instead.

Exit 2 for input this cannot pair. With --tolerance PCT, exit 1 when a
primary metric of the current tree exceeds the reference by more than
PCT; without it the report is informational, which is what the timing
sections of tools/README.md already say about a shared-CPU host.
"""

import argparse
import json
import sys
from statistics import median

# Per README: the role whose CPU clock answers the question for each
# protocol. front is the proxy/listener process, back the origin.
PRIMARY = {"h1": "front", "h2": "front", "direct": "back", "proxy": "front"}
ORDER = ("h1", "h2", "direct", "proxy")

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--tolerance", type=float, default=None,
                    help="percent the current tree may exceed the reference "
                         "on a primary CPU metric or the proxy delta")
tolerance = parser.parse_args().tolerance

rows = []
for line in sys.stdin:
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    try:
        row = json.loads(line)
    except ValueError:
        sys.exit(2)
    if not isinstance(row, dict) or "proto" not in row or "variant" not in row:
        sys.exit(2)
    rows.append(row)

# Chunk into groups of one process invocation. pair.sh runs bench.py
# once per variant with BENCH_PAIR set, which emits the four cases in
# ORDER; a repeated proto therefore starts the next group.
groups, current = [], {}
for row in rows:
    if row["proto"] in current:
        groups.append(current)
        current = {}
    current[row["proto"]] = row
if current:
    groups.append(current)
if not groups:
    sys.exit(2)
for group in groups:
    if set(group) != set(ORDER) or len({r["variant"] for r in group.values()}) != 1:
        print(f"Group is not one variant's four cases: {sorted(group)}",
              file=sys.stderr)
        sys.exit(2)

series = {}
for group in groups:
    variant = next(iter(group.values()))["variant"]
    for proto in ORDER:
        row = group[proto]
        for field in (PRIMARY[proto], "rate", "wall"):
            series.setdefault((variant, proto, field), []).append(row[field])
    # The subtraction that has to stay inside the group.
    series.setdefault((variant, "proxy-direct", "wall"), []).append(
        group["proxy"]["wall"] - group["direct"]["wall"])

variants = sorted({key[0] for key in series})
if variants != ["current", "reference"]:
    print(f"Expected reference and current variants, got {variants}",
          file=sys.stderr)
    sys.exit(2)

failed = False
metrics = [(proto, PRIMARY[proto]) for proto in ORDER]
metrics += [(proto, "rate") for proto in ORDER] + [("proxy-direct", "wall")]
print(f"{len(groups)} groups ({len(groups) // 2} per variant)")
for proto, field in metrics:
    line = f"{proto} {field}"
    values = {}
    for variant in ("reference", "current"):
        column = series[variant, proto, field]
        mid, low, high = median(column), min(column), max(column)
        values[variant] = mid
        width = (high - low) / mid if mid else float("inf")
        line += (f" | {variant} {mid:.3f} [{low:.3f}, {high:.3f}]"
                 f" spread {width:.2%}")
    base = values["reference"]
    ratio = values["current"] / base if base else float("inf")
    line += f" | current/reference {ratio:.2%}"
    # Rate is better when higher; every other column is a cost.
    if tolerance is not None and field != "rate":
        bad = ratio > 1 + tolerance / 100
        failed |= bad
        line += " FAIL" if bad else " PASS"
    print(line)
print("CPU and wall columns are microseconds per request; rate is req/s.")
sys.exit(int(failed))
