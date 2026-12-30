#!/bin/sh
# cycle0631 RT-154: per-file count of the secure-coding pattern classes
# SECURE-CODING.md defines, over src/ only.
#
# Counted on COMMENT-STRIPPED sources (tools/strip-c-comments.py), which
# is the whole reason this is a script and not a one-line grep: once a
# removed strcpy() is replaced by a comment saying it was removed, a
# naive grep reports the remediated file as still having the finding.
# String and character literals are kept, since a format string is code.
#
#   A  forbidden functions (strcpy, strcat, sprintf, vsprintf, gets,
#      alloca, system, popen, mktemp, tmpnam, rand/srand)
#   B  strncpy / strncat
#   C  dropped return value: snprintf, vsnprintf, fprintf, printf,
#      vfprintf, vprintf, pthread_mutex_lock/unlock,
#      pthread_cond_wait/signal, setsockopt, dup2
#   D  dropped return value: close, fclose, unlink
#   E  (void)-cast call results
#
# C, D and E are detected positionally (a call that opens a statement
# has nowhere for its result to go), which is an approximation of what a
# real checker does -- it is a ledger for tracking a sweep, not a
# replacement for Sparrow. Usage: tools/secure-coding-count.sh [files...]
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
strip="$root/tools/strip-c-comments.py"
if [ "$#" -gt 0 ]; then files="$*"; else files=$(ls "$root"/src/*.c "$root"/src/*.h); fi
printf '%-24s %4s %4s %4s %4s %4s\n' FILE A B C D E
ta=0; tb=0; tc=0; td=0; te=0
for f in $files; do
	t=$(python3 -I "$strip" "$f")
	a=$(printf '%s' "$t" | grep -cE '\b(strcpy|strcat|sprintf|vsprintf|gets|alloca|system|popen|mktemp|tmpnam|srand)[[:space:]]*\(|[^a-zA-Z_]rand[[:space:]]*\(' || true)
	b=$(printf '%s' "$t" | grep -cE '\bstrn(cpy|cat)[[:space:]]*\(' || true)
	c=$(printf '%s' "$t" | grep -cE '^[[:space:]]*(snprintf|vsnprintf|fprintf|printf|vfprintf|vprintf|pthread_mutex_lock|pthread_mutex_unlock|pthread_cond_wait|pthread_cond_signal|setsockopt|dup2)[[:space:]]*\(' || true)
	d=$(printf '%s' "$t" | grep -cE '^[[:space:]]*(close|fclose|unlink)[[:space:]]*\(' || true)
	e=$(printf '%s' "$t" | grep -cE '\(void\)[[:space:]]*[a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*\(' || true)
	ta=$((ta+a)); tb=$((tb+b)); tc=$((tc+c)); td=$((td+d)); te=$((te+e))
	[ $((a+b+c+d+e)) -gt 0 ] && printf '%-24s %4s %4s %4s %4s %4s\n' "$(basename "$f")" "$a" "$b" "$c" "$d" "$e"
done
printf '%-24s %4s %4s %4s %4s %4s\n' TOTAL "$ta" "$tb" "$tc" "$td" "$te"
