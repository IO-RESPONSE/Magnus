#!/bin/bash
# Offline checks for the packaging assets (no root, no rpmbuild needed).
#
#   packaging/check-assets.sh BIN_OFF_DIR [BIN_ON_DIR]
#
# BIN_OFF_DIR: directory with magnus, magnusd, magnusctl built HTTP3=off.
# BIN_ON_DIR : optional, the same built HTTP3=on.
# Prints one line per check and exits non-zero if any check failed. Tools that
# are missing (rpm python module, systemd-analyze) are reported as SKIP, not
# silently passed.
set -u
export LC_ALL=C
here=$(cd "$(dirname "$0")" && pwd)
off=${1:?usage: $0 BIN_OFF_DIR [BIN_ON_DIR]}
on=${2:-}
off=$(realpath -e "$off") || exit 1
if [ -n "$on" ]; then on=$(realpath -e "$on") || exit 1; fi
tmp=$(mktemp -d "${TMPDIR:-/tmp}/magnus-pkg.XXXXXX") || exit 1
trap 'rm -rf "$tmp"' EXIT
fail=0
# Every version-dependent check below reads this, never a literal: a hardcoded
# version is exactly the drift this script is supposed to catch.
spec_version=$(awk '/^Version:/ { print $2; exit }' "$here/magnus.spec")
ok()   { echo "PASS  $*"; }
bad()  { echo "FAIL  $*"; fail=1; }
skip() { echo "SKIP  $*"; }
if [ -z "$spec_version" ]; then
    bad "no Version: in $here/magnus.spec"
    exit 1
fi

# 1. default config through the real parser (root rewritten to the tree's copy:
#    the shipped /usr/share/magnus/html exists only after installation).
sed "s|^root = .*|root = $here/html|" "$here/magnus.conf" > "$tmp/default.conf"
if out=$("$off/magnusctl" check "$tmp/default.conf" 2>&1); then ok "default config (HTTP3=off magnusctl): $out"; else bad "default config rejected: $out"; fi
if [ -n "$on" ]; then
    if out=$("$on/magnusctl" check "$tmp/default.conf" 2>&1); then ok "default config (HTTP3=on magnusctl): $out"; else bad "default config rejected by HTTP3=on: $out"; fi
fi

# 2. every commented example key must itself be a key the parser accepts:
#    uncomment all `#key = value` lines except the QUIC ones, give tls_* real files.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/k.pem" -out "$tmp/c.pem" -subj /CN=localhost -days 2 >/dev/null 2>&1
sed -e "s|^root = .*|root = $here/html|" \
    -e '/^#quic_/! s|^#\([a-z_0-9]* = \)|\1|' \
    -e "s|/etc/pki/tls/certs/magnus.crt|$tmp/c.pem|" \
    -e "s|/etc/pki/tls/private/magnus.key|$tmp/k.pem|" "$here/magnus.conf" > "$tmp/examples.conf"
if out=$("$off/magnusctl" check "$tmp/examples.conf" 2>&1); then ok "all commented examples (non-QUIC) accepted: $out"; else bad "example keys rejected: $out"; fi

# 3. QUIC keys: HTTP3=off must reject, HTTP3=on must accept (with the TLS pair).
sed -e "s|^root = .*|root = $here/html|" -e 's|^#\([a-z_0-9]* = \)|\1|' \
    -e "s|/etc/pki/tls/certs/magnus.crt|$tmp/c.pem|" \
    -e "s|/etc/pki/tls/private/magnus.key|$tmp/k.pem|" "$here/magnus.conf" > "$tmp/quic.conf"
if out=$("$off/magnusctl" check "$tmp/quic.conf" 2>&1); then bad "HTTP3=off magnusctl accepted quic keys: $out"; elif [[ "$out" == *HTTP3=off* ]]; then ok "HTTP3=off magnusctl rejects quic keys: $out"; else bad "unexpected rejection: $out"; fi
if [ -n "$on" ]; then
    if out=$("$on/magnusctl" check "$tmp/quic.conf" 2>&1); then ok "HTTP3=on magnusctl accepts quic keys: $out"; else bad "HTTP3=on magnusctl rejects quic keys: $out"; fi
fi

# 4. units: verify against a copy whose binary paths point at the given build dirs.
if command -v systemd-analyze >/dev/null; then
    mkdir -p "$tmp/u/magnusd.service.d"
    sed "s|/usr/sbin/|$off/|g" "$here/systemd/magnusd.service" > "$tmp/u/magnusd.service"
    if out=$(systemd-analyze verify "$tmp/u/magnusd.service" 2>&1); then ok "systemd-analyze verify magnusd.service"; else bad "verify magnusd.service: $out"; fi
    if [ -n "$on" ]; then
        sed "s|/usr/libexec/magnus-http3/|$on/|g" "$here/systemd/10-http3.conf" > "$tmp/u/magnusd.service.d/10-http3.conf"
        if out=$(systemd-analyze verify "$tmp/u/magnusd.service" 2>&1); then ok "systemd-analyze verify magnusd.service + http3 drop-in"; else bad "verify with drop-in: $out"; fi
    fi
    # The drop-in must repeat ExecStart/ExecReload identically apart from the binary directory.
    norm() { sed -e 's|/usr/sbin/|BIN/|g' -e 's|/usr/libexec/magnus-http3/|BIN/|g' | grep -E '^(Exec(Start|StartPre|Reload)=|    --)' | grep -v '=$'; }
    if [ "$(norm < "$here/systemd/magnusd.service")" = "$(norm < "$here/systemd/10-http3.conf")" ]; then ok "http3 drop-in Exec lines match base unit"; else bad "http3 drop-in Exec lines drifted from base unit"; fi
else
    skip "systemd-analyze not installed"
fi
# A Condition*= on the config would turn a missing/renamed config into a
# successful `systemctl start` with a dead unit; the config check belongs in
# ExecStartPre=, where a failure is a failure.
if grep -qE '^Condition[A-Za-z]*=.*magnus\.conf' "$here/systemd/magnusd.service"; then
    bad "magnusd.service gates the config with a Condition*= (silent no-op start); use ExecStartPre= instead"
else
    ok "magnusd.service has no Condition*= on the config (a missing config fails the unit)"
fi
if grep -q '^ExecStartPre=.*magnusctl check /etc/magnus/magnus\.conf$' "$here/systemd/magnusd.service"; then
    ok "magnusd.service validates the config in ExecStartPre= (real parser)"
else
    bad "magnusd.service has no ExecStartPre= config check"
fi

# 4b. version agreement: spec Version vs the built binaries vs the tree header.
#     Nothing here may hardcode a version (see $spec_version at the top).
bin_version=$("$off/magnus" --version 2>/dev/null | awk '{ print $4 }')
if [ -z "$bin_version" ]; then
    bad "could not read a version from $off/magnus --version"
elif [ "$bin_version" = "$spec_version" ]; then
    ok "spec Version matches the HTTP3=off binary ($spec_version)"
else
    bad "spec Version ($spec_version) != $off/magnus --version ($bin_version)"
fi
if [ -n "$on" ]; then
    on_version=$("$on/magnus" --version 2>/dev/null | awk '{ print $4 }')
    if [ "$on_version" = "$spec_version" ]; then ok "spec Version matches the HTTP3=on binary ($spec_version)"
    else bad "spec Version ($spec_version) != $on/magnus --version ($on_version)"; fi
fi
if [ -f "$here/../src/magnus_quic.h" ]; then
    tree_version=$(sed -n 's/^#define MAGNUS_VERSION "\(.*\)"/\1/p' "$here/../src/magnus_quic.h")
    if [ "$tree_version" = "$spec_version" ]; then ok "spec Version matches src/magnus_quic.h MAGNUS_VERSION ($spec_version)"
    else bad "spec Version ($spec_version) != src/magnus_quic.h MAGNUS_VERSION ($tree_version)"; fi
else
    skip "src/magnus_quic.h not next to packaging/: tree version not compared"
fi

# 4c. Source0 must name something that can exist at build time: either the
#     snapshot tarball prepare-sources.sh writes, or -- once the tree is tagged
#     -- a tag tarball whose tag really is in this repository.
source0=$(awk '/^Source0:/ { print $2; exit }' "$here/magnus.spec")
spec_url=$(awk '/^URL:/ { print $2; exit }' "$here/magnus.spec")
source0=${source0//'%{name}'/magnus}
source0=${source0//'%{version}'/$spec_version}
source0=${source0//'%{url}'/$spec_url}
case $source0 in
    *://*)
        if git -C "$here/.." rev-parse -q --verify "refs/tags/v$spec_version" >/dev/null 2>&1; then
            ok "Source0 is a tag tarball and tag v$spec_version exists: $source0"
        else
            bad "Source0 points at tag v$spec_version, which does not exist in this repository: $source0"
        fi
        ;;
    magnus-$spec_version.tar.gz)
        if grep -q 'magnus-\$version\.tar\.gz' "$here/prepare-sources.sh"; then
            ok "Source0 is the snapshot tarball prepare-sources.sh writes: $source0"
        else
            bad "Source0 names $source0 but prepare-sources.sh does not produce that file"
        fi
        ;;
    *) bad "Source0 is neither a tag tarball nor the snapshot tarball: $source0" ;;
esac

# 4d. the spec's %build QUIC guards, extracted from the spec and run against the
#     binaries given on the command line -- in BOTH directions, because a guard
#     that cannot fire proves nothing. rpmbuild is not needed for this.
#     The RPATH/RUNPATH loops are NOT run here: a development build legitimately
#     carries -Wl,-rpath for libraries under the developer's prefix, while that
#     guard is about what rpmbuild produces. Hence the spec keeps them in
#     separate loops and marks the QUIC ones with BEGIN/END-GUARD.
guard() { # $1 = guard name as marked in the spec
    awk -v b="# BEGIN-GUARD $1" -v e="# END-GUARD $1" '
        $0 == b { on = 1; next }
        $0 == e { exit }
        on { print }
    ' "$here/magnus.spec"
}
guard_off=$tmp/guard-off.sh; guard quic-off > "$guard_off"
guard_on=$tmp/guard-on.sh;  guard quic-on  > "$guard_on"
if [ ! -s "$guard_off" ] || [ ! -s "$guard_on" ]; then
    bad "could not extract the %build QUIC guards from the spec"
else
    run_guard() { sed "s|stage/$1/|$2/|g" "$3" > "$tmp/g.sh"; bash "$tmp/g.sh" >"$tmp/g.out" 2>&1; }
    if run_guard off "$off" "$guard_off"; then ok "%build HTTP3=off QUIC guard accepts the HTTP3=off binaries"
    else bad "%build HTTP3=off QUIC guard rejects the HTTP3=off binaries: $(cat "$tmp/g.out")"; fi
    if [ -n "$on" ]; then
        if run_guard off "$on" "$guard_off"; then
            bad "%build HTTP3=off QUIC guard accepts the HTTP3=on binaries: it cannot fire"
        elif grep -q 'links QUIC libraries' "$tmp/g.out"; then
            ok "%build HTTP3=off QUIC guard rejects the HTTP3=on binaries (negative control)"
        else
            bad "%build HTTP3=off QUIC guard failed for the wrong reason: $(cat "$tmp/g.out")"
        fi
        if run_guard on "$on" "$guard_on"; then ok "%build HTTP3=on guard accepts the HTTP3=on binaries (ngtcp2 + crypto_ossl + nghttp3)"
        else bad "%build HTTP3=on guard rejects the HTTP3=on binaries: $(cat "$tmp/g.out")"; fi
        if run_guard on "$off" "$guard_on"; then
            bad "%build HTTP3=on guard accepts the HTTP3=off binaries: it cannot fire"
        elif grep -q 'does not link' "$tmp/g.out"; then
            ok "%build HTTP3=on guard rejects the HTTP3=off binaries (negative control)"
        else
            bad "%build HTTP3=on guard failed for the wrong reason: $(cat "$tmp/g.out")"
        fi
    fi
fi

# 4d. magnus-http3 scriptlets, executed for real against a stub `systemctl`.
#     The spec text is the only source: the bodies are extracted, not re-typed.
scriptlet() { # $1 = section name, e.g. "post http3"
    awk -v want="%$1" '
        $0 == want { on = 1; next }
        on && /^%/ { exit }
        on { print }
    ' "$here/magnus.spec"
}
mkdir -p "$tmp/bin" "$tmp/etc/magnus"
cat > "$tmp/bin/systemctl" <<'STUB'
#!/bin/sh
echo "systemctl $*" >> "$SYSTEMCTL_LOG"
STUB
chmod 0755 "$tmp/bin/systemctl"
run_scriptlet() { # $1 = section, $2 = the $1 the scriptlet sees, $3 = log file
    scriptlet "$1" | sed "s|%{_sysconfdir}|$tmp/etc|g" > "$tmp/s.sh"
    : > "$3"
    SYSTEMCTL_LOG=$3 PATH="$tmp/bin:$PATH" bash "$tmp/s.sh" "$2" 2> "$3.err"
    echo $? > "$3.rc"
}
if [ -z "$(scriptlet 'post http3')" ]; then
    bad "spec has no %post http3: installing the subpackage leaves the drop-in without a daemon-reload"
else
    run_scriptlet 'post http3' 1 "$tmp/post.log"
    if grep -q 'systemctl daemon-reload' "$tmp/post.log" && grep -q 'try-restart magnusd.service' "$tmp/post.log" && [ "$(cat "$tmp/post.log.rc")" = 0 ]; then
        ok "%post http3 reloads systemd and restarts magnusd ($(tr '\n' ';' < "$tmp/post.log"))"
    else
        bad "%post http3 did not reload+restart: rc=$(cat "$tmp/post.log.rc") log=$(tr '\n' ';' < "$tmp/post.log") err=$(cat "$tmp/post.log.err")"
    fi
fi
if [ -z "$(scriptlet 'postun http3')" ]; then
    bad "spec has no %postun http3"
else
    # (a) final removal with the QUIC keys gone: restarting onto the base
    #     (HTTP3=off) binaries is safe, and necessary -- the running magnusd
    #     otherwise keeps executing the just-deleted HTTP3=on images.
    sed 's|^quic_|#quic_|' "$here/magnus.conf" > "$tmp/etc/magnus/magnus.conf"
    run_scriptlet 'postun http3' 0 "$tmp/postun-clean.log"
    if grep -q 'systemctl daemon-reload' "$tmp/postun-clean.log" && grep -q 'try-restart magnusd.service' "$tmp/postun-clean.log"; then
        ok "%postun http3 (removal, no QUIC keys) reloads and restarts onto the base binaries"
    else
        bad "%postun http3 (removal, no QUIC keys) did not reload+restart: log=$(tr '\n' ';' < "$tmp/postun-clean.log") err=$(cat "$tmp/postun-clean.log.err")"
    fi
    # (b) final removal with quic_listen still set: the base binaries reject the
    #     key, so a restart would fail ExecStartPre and take the gateway down
    #     during a package removal. Warn, leave the running service alone.
    printf 'quic_listen = 8443\n' >> "$tmp/etc/magnus/magnus.conf"
    run_scriptlet 'postun http3' 0 "$tmp/postun-quic.log"
    if grep -q 'try-restart' "$tmp/postun-quic.log"; then
        bad "%postun http3 restarts magnusd although quic_listen is still configured: it would fail ExecStartPre"
    elif grep -q 'quic_listen' "$tmp/postun-quic.log.err"; then
        ok "%postun http3 (removal, quic_listen still set) warns and does not restart"
    else
        bad "%postun http3 (removal, quic_listen still set) is silent: log=$(tr '\n' ';' < "$tmp/postun-quic.log") err=$(cat "$tmp/postun-quic.log.err")"
    fi
    # (c) upgrade ($1 >= 1): the new subpackage's %post http3 does the work.
    run_scriptlet 'postun http3' 1 "$tmp/postun-upg.log"
    if [ -s "$tmp/postun-upg.log" ]; then
        bad "%postun http3 acts on an upgrade (\$1=1): $(tr '\n' ';' < "$tmp/postun-upg.log")"
    else
        ok "%postun http3 does nothing on an upgrade (\$1 >= 1)"
    fi
    # The scriptlet must never rewrite the %config(noreplace) file.
    if grep -qx 'quic_listen = 8443' "$tmp/etc/magnus/magnus.conf"; then
        ok "%postun http3 leaves %config(noreplace) /etc/magnus/magnus.conf untouched"
    else
        bad "%postun http3 modified /etc/magnus/magnus.conf"
    fi
fi

# 5. sysusers/tmpfiles syntax. Real creation needs root, so: sysusers into an
#    empty scratch root (works unprivileged), tmpfiles --create where an
#    EPERM from chown() (we are not root) still proves the lines parsed.
mkdir -p "$tmp/sysroot/etc"
if command -v systemd-sysusers >/dev/null; then
    if out=$(systemd-sysusers --root="$tmp/sysroot" "$here/sysusers.d/magnus.conf" 2>&1) && grep -q '^magnus:' "$tmp/sysroot/etc/passwd"; then
        ok "sysusers.d/magnus.conf creates user magnus in an empty root ($(grep '^magnus:' "$tmp/sysroot/etc/passwd"))"
    else bad "sysusers: $out"; fi
else skip "systemd-sysusers not installed"; fi
if command -v systemd-tmpfiles >/dev/null; then
    out=$(systemd-tmpfiles --root="$tmp/sysroot" --create "$here/tmpfiles.d/magnus.conf" 2>&1); rc=$?
    if [ $rc -eq 0 ]; then ok "tmpfiles.d/magnus.conf applied in scratch root"
    elif echo "$out" | grep -q 'fchownat.*Operation not permitted' && ! echo "$out" | grep -qi 'invalid\|syntax\|unknown'; then ok "tmpfiles.d/magnus.conf parsed (only the chown to magnus was refused: not root)"
    else bad "tmpfiles: $out"; fi
else skip "systemd-tmpfiles not installed"; fi

# 6. spec: parse with the rpm python bindings (rpmspec is part of rpm-build).
#    %sysusers_create_package/%tmpfiles_create_package cat their Source files at
#    parse time, so stage them under the names the spec uses.
mkdir -p "$tmp/SOURCES"
install -p -m 0644 "$here/sysusers.d/magnus.conf" "$tmp/SOURCES/magnus.sysusers"
install -p -m 0644 "$here/tmpfiles.d/magnus.conf" "$tmp/SOURCES/magnus.tmpfiles"

# 6a. End-to-end Source0: prepare-sources.sh must write exactly the file the
#     spec names, and the spec must then parse with its sources RESOLVED (rpm
#     refuses a spec whose Source0 is absent, which is what a Source0 naming a
#     tag that does not exist amounts to). Also assert %prep really unpacks that
#     file into %{upstream_dir}.
src0_base=${source0##*/}
if [ -d "$here/../.git" ] && command -v git >/dev/null; then
    if out=$("$here/prepare-sources.sh" "$tmp/SOURCES" 2>&1); then
        if [ -f "$tmp/SOURCES/$src0_base" ]; then
            ok "prepare-sources.sh wrote the Source0 the spec names ($src0_base, $(stat -c %s "$tmp/SOURCES/$src0_base") bytes)"
        else
            bad "prepare-sources.sh did not write $src0_base: $out"
        fi
    else
        bad "prepare-sources.sh failed: $out"
    fi
else
    skip "not a git worktree: prepare-sources.sh not run, Source0 existence not checked end to end"
fi
if [ -f "$tmp/SOURCES/$src0_base" ] && python3 -c 'import rpm' 2>/dev/null; then
    if out=$(python3 -I -c '
import sys, rpm
spec, sourcedir, tarball, topdir = sys.argv[1:5]
rpm.reloadConfig(); rpm.addMacro("_sourcedir", sourcedir)
s = rpm.spec(spec, rpm.RPMSPEC_ANYARCH)          # no RPMSPEC_FORCE: sources must exist
prep = s.prep
assert tarball in prep, "%prep does not unpack " + tarball
assert "'"'"'" + topdir + "'"'"'" in prep, "%prep does not cd into " + topdir
print("ok")
' "$here/magnus.spec" "$tmp/SOURCES" "$tmp/SOURCES/$src0_base" "Magnus-$spec_version" 2>&1); then
        ok "spec parses with sources resolved and %prep unpacks $src0_base into Magnus-$spec_version/"
    else
        bad "strict spec parse (%prep / Source0): $(echo "$out" | tail -2 | tr '\n' ' ')"
    fi
else
    skip "strict %prep/Source0 parse (needs the prepared tarball and python3-rpm)"
fi
if command -v rpmspec >/dev/null; then
    for w in "" "--with http3"; do
        if out=$(rpmspec -P $w -D "_sourcedir $tmp/SOURCES" "$here/magnus.spec" >/dev/null 2>&1); then ok "rpmspec -P $w"; else bad "rpmspec -P $w failed"; fi
    done
    # One build root: `--with http3` raises the OpenSSL floor for the base
    # binaries too, so the two base RPMs must not share a Release.
    rel_plain=$(rpmspec -q --qf '%{release}\n' -D "_sourcedir $tmp/SOURCES" "$here/magnus.spec" 2>/dev/null | head -1)
    rel_http3=$(rpmspec -q --with http3 --qf '%{release}\n' -D "_sourcedir $tmp/SOURCES" "$here/magnus.spec" 2>/dev/null | head -1)
    if [ -n "$rel_plain" ] && [ "$rel_plain" != "$rel_http3" ]; then
        ok "base Release distinguishes the bcond ($rel_plain vs $rel_http3 with --with http3)"
    else
        bad "base Release is the same with and without --with http3 ($rel_plain): the two are built against different OpenSSL floors"
    fi
elif python3 -c 'import rpm' 2>/dev/null; then
    python3 - "$here/magnus.spec" "$tmp/SOURCES" "$spec_version" <<'PY' || fail=1
import os, re, sys, rpm
spec, sourcedir, version = sys.argv[1], sys.argv[2], sys.argv[3]
def parse(with_h3):
    rpm.reloadConfig()
    rpm.addMacro("_sourcedir", sourcedir)
    if with_h3: rpm.addMacro("_with_http3", "--with-http3")
    s = rpm.spec(spec, rpm.RPMSPEC_ANYARCH | rpm.RPMSPEC_FORCE)
    names = [p.header[rpm.RPMTAG_NAME] for p in s.packages]
    rpm.delMacro("_with_http3") if with_h3 else None
    return s, names
releases = {}
for w in (False, True):
    s, names = parse(w)
    want = ["magnus", "magnus-http3"] if w else ["magnus"]
    print(("PASS" if names == want else "FAIL"), f" spec parses (rpm python bindings, with http3={w}): packages={names}")
    if names != want: sys.exit(1)
    releases[w] = s.packages[0].header[rpm.RPMTAG_RELEASE]
    if isinstance(releases[w], bytes): releases[w] = releases[w].decode()
# One build root: `--with http3` raises the OpenSSL floor for the base binaries
# too, so the two base RPMs must not share a Release (they are not the same
# artefact and must never substitute for each other in a repository).
distinct = releases[False] != releases[True]
print("PASS" if distinct else "FAIL", f" base Release distinguishes the bcond ({releases[False]} vs {releases[True]} with --with http3)")
if not distinct: sys.exit(1)
# %install destinations must all appear in %files (and vice versa), after macro expansion.
text = open(spec).read()
for w in (True,):
    rpm.reloadConfig()
    if w: rpm.addMacro("_with_http3", "--with-http3")
    rpm.addMacro("buildroot", "BR")
    # The version comes from the spec itself (argv[3]); a literal here would
    # compare %install against %files with the wrong paths the moment the spec
    # is version-bumped.
    rpm.addMacro("name", "magnus"); rpm.addMacro("version", version)
    body = rpm.expandMacro(text.split("%install", 1)[1].split("%check", 1)[0])
    dests = set(re.findall(r"install -[dD]\s+(?:-p\s+)?-m\s+\d+\s+(?:\S+\s+)?BR(\S+)", body))
    files = rpm.expandMacro(text.split("\n%files", 1)[1].split("%changelog", 1)[0])
    listed, dirs = set(), set()
    for line in files.splitlines():
        words = line.strip().split()
        if not words or not words[-1].startswith("/"): continue
        (dirs if "%dir" in words or any(x.startswith("%dir") for x in words) else listed).add(words[-1])
    # Every %dir must be created by `install -d` or be a parent of an installed file.
    orphan_dirs = sorted(d for d in dirs if d not in dests and not any(x.startswith(d + "/") for x in dests))
    miss = sorted(x for x in dests if x not in listed and x not in dirs)
    extra = sorted(x for x in listed if x not in dests)
    ok_ = not miss and not extra and not orphan_dirs
    print("PASS" if ok_ else "FAIL", f" %install vs %files (all %if branches, {len(dests)} install targets, {len(listed)+len(dirs)} files entries): installed-not-listed={miss} listed-not-installed={extra} orphan-%dir={orphan_dirs}")
    if not ok_: sys.exit(1)
    rpm.delMacro("buildroot")
    if w: rpm.delMacro("_with_http3")
PY
else
    skip "neither rpmspec nor python3-rpm available: spec not parsed"
fi

exit $fail
