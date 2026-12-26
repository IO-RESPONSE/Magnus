#!/usr/bin/env bash
# Auth-0 follow-up (roadmap R4, first half): the build profile --
# `make PROFILE=default|off|required`, magnus_auth_profile_t in
# src/magnus_phase.h -- must make a PROFILE=required build refuse to
# start when no MAGNUS_PHASE_AUTH hook is registered, and must leave the
# default and PROFILE=off builds behaving exactly as they always have.
#
# Background. 2.40.0 wired MAGNUS_PHASE_AUTH into all three dispatchers
# and shipped with zero hooks registered, so the phase admits
# unconditionally and the release binary's behaviour is unchanged. That
# is the right default and it is also the dangerous one once an Auth
# cell exists: a hook that was *meant* to register and did not -- a
# #ifdef that stopped matching, a registration whose return value was
# dropped, a cell that failed to link -- leaves a gateway that admits
# every request and looks perfectly healthy doing it. No request, log
# line or metric distinguishes "allowed by policy" from "never asked".
# PROFILE=required turns that into a start failure.
#
# The profile is a *build* property, not a config key, on purpose: "this
# binary must never serve a request no Auth hook has seen" belongs to
# the artifact an operator ships, not to a file that can be edited or
# reloaded with a typo on the box. See magnus_auth_profile_t's own doc
# comment.
#
# Binaries driven here (all built by the Makefile's `test` target, each
# one src/magnus.c recompiled with a profile baked in and the other
# objects reused -- the same shape build/magnus-phase-block has):
#
#   build/magnus                     the default profile, shipped hook
#                                    set (zero AUTH hooks)
#   build/magnus-profile-off         PROFILE=off, same hook set
#   build/magnus-profile-required    PROFILE=required, same hook set
#   build/magnus-phase-block-required
#                                    PROFILE=required plus
#                                    -DMAGNUS_PHASE_BLOCK_TEST, which
#                                    registers one AUTH hook
#
# What is asserted:
#   1. PROFILE=required with zero AUTH hooks refuses to start: non-zero
#      exit, a reason on stderr naming the profile and the hook count,
#      no "listening" line, and nothing answering on the port
#      afterwards. The refusal happens after main() has created its
#      listeners but before it announces itself, writes its readiness
#      byte or enters the reactor -- so the port is briefly bound and
#      then released by the process exiting, and not one request is
#      ever served on it.
#   2. PROFILE=required *is satisfiable*: the same profile with one
#      registered AUTH hook starts, says so once, and serves normally.
#      Without this, assertion 1 would also pass for a profile that can
#      never boot at all.
#   3. PROFILE=off with zero AUTH hooks starts and serves -- the
#      explicit spelling of the default, not a stricter mode.
#   4. The default build's startup output is unchanged: no "auth
#      profile" line at all, and byte-identical to PROFILE=off's. This
#      is the "off/기본 프로필은 현행 불변" invariant, asserted on the
#      observable rather than argued from the source.
#   5. `make PROFILE=<anything else>` fails at parse time rather than
#      silently building the default -- a typo'd profile must not
#      produce a binary that quietly admits everything.
#
# tests/test-auth-profile.c carries the policy half (the hook counting,
# the per-phase scoping, the fail-closed guards) without a server.
#
# Negative control (verified by hand, see the cycle report): making
# magnus_phase_profile_check() return true unconditionally makes
# assertion 1 fail with a started server and rc 0 -- i.e. the gateway
# this profile exists to refuse.
set -euo pipefail
[ -n "${TRACE:-}" ] && set -x

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
port=${MAGNUS_AUTH_PROFILE_TEST_PORT:-${MAGNUS_TEST_PORT:-19080}}
test_port=$((port + 280))

work=$(mktemp -d)
web_root="$work/root"
mkdir -p "$web_root"
printf 'auth profile static\n' >"$web_root/hello.txt"

server_pid=

cleanup() {
  local status=$?
  if [ -n "$server_pid" ]; then
    kill -TERM "$server_pid" >/dev/null 2>&1 || true
    wait "$server_pid" 2>/dev/null || true
  fi
  if [ "$status" -ne 0 ]; then
    cat "$work"/*.log >/tmp/magnus-test-auth-profile-failure.log 2>/dev/null \
      || true
    echo "test-auth-profile.sh failed; magnus stderr preserved at" \
      "/tmp/magnus-test-auth-profile-failure.log" >&2
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# Start one listener in the background and wait for it to answer. Prints
# nothing; returns 1 if it never came up.
start_server() {
  local binary="$1" log="$2"
  : >"$log"
  "$binary" --port "$test_port" --root "$web_root" 2>>"$log" &
  server_pid=$!
  local attempt
  for attempt in 1 2 3 4 5 6 7 8 9 10 11 12; do
    if [ "$(curl --silent --output /dev/null --write-out '%{http_code}' \
         "http://127.0.0.1:$test_port/hello.txt" || true)" = 200 ]; then
      return 0
    fi
    sleep 1
  done
  return 1
}

stop_server() {
  kill -TERM "$server_pid" >/dev/null 2>&1 || true
  wait "$server_pid" 2>/dev/null || true
  server_pid=
}

# ---- 1) required + zero AUTH hooks -> refuse to start -----------------
# Run in the foreground: a refusal is an exit, so there is nothing to
# wait for. `|| rc=$?` keeps `set -e` out of it.
rc=0
"$project_dir/build/magnus-profile-required" --port "$test_port" \
  --root "$web_root" >"$work/required.out" 2>"$work/required.log" || rc=$?
test "$rc" -ne 0 \
  || { echo "PROFILE=required with 0 AUTH hooks started anyway (rc 0)" >&2
       cat "$work/required.log" >&2; exit 1; }
grep -q "auth profile 'required'" "$work/required.log" \
  || { echo "refusal did not name the profile:" >&2
       cat "$work/required.log" >&2; exit 1; }
grep -q '0 MAGNUS_PHASE_AUTH hooks' "$work/required.log" \
  || { echo "refusal did not name the hook count:" >&2
       cat "$work/required.log" >&2; exit 1; }
# It refused *before* announcing itself, so it never reached the
# reactor: a request-serving generation always prints this line first.
! grep -q 'native engine listening' "$work/required.log" \
  || { echo "refusing build still announced its listener" >&2; exit 1; }
# ...and nothing is answering on the port it briefly bound.
test "$(curl --silent --max-time 3 --output /dev/null \
  --write-out '%{http_code}' "http://127.0.0.1:$test_port/hello.txt" \
  || true)" = 000 \
  || { echo "something answered on $test_port after the refusal" >&2
       exit 1; }

# ---- 2) required + one AUTH hook -> starts and serves -----------------
start_server "$project_dir/build/magnus-phase-block-required" \
  "$work/block-required.log" \
  || { echo "PROFILE=required with 1 AUTH hook failed to start" >&2
       cat "$work/block-required.log" >&2; exit 1; }
grep -q "auth profile 'required' satisfied (1 MAGNUS_PHASE_AUTH hook(s))" \
  "$work/block-required.log" \
  || { echo "satisfied build did not report its profile:" >&2
       cat "$work/block-required.log" >&2; exit 1; }
# Exactly once -- a per-request or per-reload message would be a log
# flood, and this line is a startup fact.
test "$(grep -c 'auth profile' "$work/block-required.log")" = 1
stop_server

# ---- 3) off + zero AUTH hooks -> starts and serves --------------------
start_server "$project_dir/build/magnus-profile-off" "$work/off.log" \
  || { echo "PROFILE=off failed to start" >&2; cat "$work/off.log" >&2
       exit 1; }
stop_server

# ---- 4) the default build is untouched --------------------------------
start_server "$project_dir/build/magnus" "$work/default.log" \
  || { echo "default build failed to start" >&2; cat "$work/default.log" >&2
       exit 1; }
stop_server
# No profile line at all in either -- PROFILE=off is the default said
# out loud, so it must not add output of its own either.
! grep -q 'auth profile' "$work/default.log" \
  || { echo "the default build printed a profile line" >&2; exit 1; }
! grep -q 'auth profile' "$work/off.log" \
  || { echo "PROFILE=off printed a profile line" >&2; exit 1; }
# ...and their startup output is identical line for line. The
# per-request `access ...` lines are stripped first: what is being
# pinned is that the profile adds nothing to the *startup* output, not
# that two runs served the identical number of readiness probes.
diff <(grep -v '^access ' "$work/default.log") \
     <(grep -v '^access ' "$work/off.log") >/dev/null \
  || { echo "PROFILE=off startup output differs from the default build:" >&2
       diff "$work/default.log" "$work/off.log" >&2 || true; exit 1; }

# ---- 5) an unknown profile is a build error ---------------------------
# Parse-time ($(error) in the Makefile), so `make -n` is enough and
# nothing is compiled. The `required` case is included so this asserts a
# real validation rather than "make -n always fails".
rc=0
MAKEFLAGS= make -C "$project_dir" -n PROFILE=totally-bogus all >/dev/null \
  2>"$work/mk.log" || rc=$?
test "$rc" -ne 0 \
  || { echo "make accepted PROFILE=totally-bogus" >&2; exit 1; }
grep -q 'PROFILE must be one of' "$work/mk.log" \
  || { echo "make rejected the profile without saying why:" >&2
       cat "$work/mk.log" >&2; exit 1; }
for good in default off required; do
  MAKEFLAGS= make -C "$project_dir" -n PROFILE="$good" all >/dev/null 2>&1 \
    || { echo "make rejected PROFILE=$good" >&2; exit 1; }
done

echo "test-auth-profile.sh: ok"
