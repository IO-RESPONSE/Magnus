"""Read a tools/soak.py JSONL run on stdin and re-derive its verdict.

    python3 tools/soak-summary.py < /tmp/soak.jsonl

Mirrors bench-summary.py's contract: the summary is recomputed from the
raw lines (thresholds come from the meta line, so the verdict matches the
original run), exit 1 means FAIL, exit 2 means the input is not a soak
run. A trailing summary line in the input is checked against the
recomputed verdict; a mismatch also exits 2. Pass --strict to exit 1 on
WARN too.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import soak  # noqa: E402


def main(argv):
    strict = argv == ["--strict"]
    if argv and not strict:
        print("usage: soak-summary.py [--strict] < soak.jsonl",
              file=sys.stderr)
        return 2
    meta = None
    samples = []
    recorded = None
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            print("not JSON: %r" % line[:80], file=sys.stderr)
            return 2
        kind = row.get("type") if isinstance(row, dict) else None
        if kind == "meta" and meta is None:
            meta = row
        elif kind == "sample":
            samples.append(row)
        elif kind == "summary":
            recorded = row.get("verdict")
        else:
            print("unexpected line type: %r" % (kind,), file=sys.stderr)
            return 2
    if meta is None or not samples:
        print("expected one meta line and at least one sample line",
              file=sys.stderr)
        return 2
    checks, overall = soak.analyze(samples, meta)
    if recorded is not None and recorded != overall:
        print("recorded verdict %s != recomputed %s"
              % (recorded, overall), file=sys.stderr)
        return 2
    print(soak.format_summary(meta, samples, checks, overall))
    if overall == "FAIL" or (overall == "WARN" and strict):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
