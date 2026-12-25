#!/usr/bin/env bash
# Cycle0031 item 1 regression, enforced on the source rather than on the
# wire: in a cached-response builder, `copy` must outlive the submit
# call.
#
# magnus_h2_submit_cached_response() and
# magnus_quic_submit_cached_response() both tokenize the stored header
# block in place inside a malloc()ed `copy` and then hand nghttp2/nghttp3
# an nv array whose every .value still points into it -- only the names
# are copied out, into name_storage. nghttp2_submit_response2() and
# nghttp3_conn_submit_response() copy each name/value pair into their own
# storage synchronously, within the call, so `copy` may be released the
# moment the submit returns and not one line sooner.
#
# 2.31.0's h3 builder got that backwards on exactly one branch: its
# `stream->head_only` early return did `free(copy)` and *then* submitted
# the same nv array, a read of freed heap. It was unreachable only
# because both of its call sites gate the reverse-proxy cache on
# `method == "GET"`, so head_only was never true there -- an H3 HEAD
# cache lookup would have made it live. A wire test cannot reach it,
# which is precisely why this check exists at the source level instead.
#
# The invariant asserted, per builder:
#   * exactly one call to this protocol's submit helper;
#   * the function's LAST `free(copy);` comes after that call;
#   * every EARLIER `free(copy);` is an allocation-failure bail-out --
#     it is followed, within three lines, by a `return`, so it cannot be
#     on the path that reaches the submit at all.
#
# Negative control: restoring 2.31.0's `if (stream->head_only) { free(copy);
# ... submit ...; return; }` branch fails the third clause (that free is
# followed by a submit, not a return) and the second (it is no longer the
# last one only by accident of ordering).
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

check() {
  python3 -I - "$project_dir/$1" "$2" "$3" <<'PY'
import re
import sys

path, function, submit = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(path).read().split("\n")

start = None
for i, line in enumerate(lines):
    if line.startswith(function + "("):
        start = i
        break
if start is None:
    sys.exit(f"{path}: function {function}() not found")
end = None
for i in range(start, len(lines)):
    if lines[i] == "}":
        end = i
        break
if end is None:
    sys.exit(f"{path}: {function}() has no closing brace at column 0")

body = lines[start:end + 1]
frees = [i for i, line in enumerate(body)
         if re.search(r"\bfree\(copy\);", line)]
# Comment lines are skipped: these functions name each other's helpers
# in prose, and a doc comment is not a call.
def is_comment(line):
    return line.lstrip().startswith(("*", "/*", "//"))


submits = [i for i, line in enumerate(body)
           if submit + "(" in line and not is_comment(line)]

if len(submits) != 1:
    sys.exit(f"{function}(): expected exactly 1 {submit}() call, "
             f"found {len(submits)}")
if not frees:
    sys.exit(f"{function}(): no free(copy) at all -- `copy` is leaked")
if frees[-1] < submits[0]:
    sys.exit(f"{function}(): the last free(copy) (line "
             f"{start + frees[-1] + 1}) precedes {submit}() (line "
             f"{start + submits[0] + 1}): every headers[].value still "
             f"points into `copy` at that point")
for f in frees[:-1]:
    window = " ".join(body[f:f + 4])
    if "return" not in window:
        sys.exit(f"{function}(): free(copy) at line {start + f + 1} is not "
                 "an allocation-failure bail-out (no return within three "
                 "lines), so it can reach the submit call with `copy` "
                 "already released")
print(f"  {function}(): copy outlives {submit}() on every path")
PY
}

check src/magnus.c magnus_h2_submit_cached_response magnus_h2_submit_response
check src/magnus_quic.c magnus_quic_submit_cached_response \
  magnus_quic_submit_response

echo 'test-cached-response-lifetime: ok'
