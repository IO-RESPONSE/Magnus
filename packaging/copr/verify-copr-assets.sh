#!/bin/bash
# Offline COPR-readiness checks for packaging/magnus.spec.
#
#   packaging/copr/verify-copr-assets.sh [--strict]
#
# What this proves without a COPR account and without submitting anything:
#   * the spec's identity fields (Name/Version/License/Source0..6) parse and
#     Version agrees with src/magnus_quic.h;
#   * the base build's BuildRequires carry no QUIC library, the http3 ones
#     are all behind the (default-off) http3 bcond;
#   * prepare-sources.sh produces exactly the Source0..Source6 file names
#     the spec declares, and the Source0 tarball has the Magnus-<version>/
#     top directory %autosetup expects, carries the build inputs, and
#     carries no build output or .git;
#   * nothing in the spec or the top-level Makefile fetches from the
#     network, so a COPR/mock chroot build needs no network access;
#   * if rpmbuild is present, a real SRPM is built (build-srpm.sh) and its
#     payload listed. If rpmbuild is absent that step is reported as SKIP,
#     not as success; --strict turns the skip into a failure.
#
# What this does NOT prove: that BuildRequires resolve in any particular
# COPR chroot (only a chroot build proves that), that the package builds,
# or that it may be submitted (license/tag blockers live in COPR.md).
# packaging/check-assets.sh covers the spec guards and scriptlets; run both.
set -uo pipefail

strict=0
[ "${1:-}" = "--strict" ] && strict=1

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
spec=$root/packaging/magnus.spec

fail=0
ok()   { echo "ok   - $*"; }
bad()  { echo "FAIL - $*"; fail=1; }
skip() { echo "skip - $*"; }
note() { echo "note - $*"; }

field() { awk -v k="$1" '$0 ~ "^" k ":" { print $2; exit }' "$spec"; }

name=$(field Name)
version=$(field Version)
license=$(field License)
tree_version=$(sed -n 's/^#define MAGNUS_VERSION "\(.*\)"/\1/p' "$root/src/magnus_quic.h")

[ "$name" = "magnus" ] && ok "Name: $name" || bad "Name is '$name', expected magnus"
[ -n "$version" ] && ok "Version: $version" || bad "no Version: in spec"
if [ "$version" = "$tree_version" ]; then
    ok "spec Version == MAGNUS_VERSION ($tree_version)"
else
    bad "spec Version ($version) != MAGNUS_VERSION ($tree_version)"
fi
if [ "$license" = "Apache-2.0" ]; then
    ok "License: $license"
else
    note "License: $license (not Apache-2.0; see COPR.md)"
fi

# --- BuildRequires: base vs http3 -------------------------------------------
# Track the %if %{with http3} ... %endif regions so a QUIC BuildRequires
# outside them (which would drag EPEL/nghttp3 into every COPR chroot build)
# is caught here rather than in a failed chroot.
br_report=$(awk '
    /^%if %\{with http3\}/ { in_http3 = 1; next }
    /^%endif/              { in_http3 = 0; next }
    /^BuildRequires:/      { print (in_http3 ? "http3" : "base") " " $2 }
' "$spec")
echo "$br_report" | awk '{ printf "       BuildRequires[%s] %s\n", $1, $2 }'

base_br=$(echo "$br_report" | awk '$1 == "base" { print $2 }')
http3_br=$(echo "$br_report" | awk '$1 == "http3" { print $2 }')
if echo "$base_br" | grep -qE 'ngtcp2|nghttp3'; then
    bad "base BuildRequires mention a QUIC library; COPR base build must not need EPEL/nghttp3"
else
    ok "base BuildRequires carry no ngtcp2/nghttp3"
fi
for lib in libngtcp2 libngtcp2_crypto_ossl libnghttp3; do
    if echo "$http3_br" | grep -q "pkgconfig($lib)"; then
        ok "http3 BuildRequires declare pkgconfig($lib) (behind the bcond)"
    else
        bad "http3 BuildRequires are missing pkgconfig($lib)"
    fi
done
if grep -q '^%bcond_with http3' "$spec"; then
    ok "%bcond_with http3: a plain SRPM/COPR build is HTTP3=off, base only"
else
    bad "http3 bcond is not default-off; COPR would try to build magnus-http3"
fi

# --- Sources: declared names vs prepare-sources.sh output --------------------
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

declared=$(awk '/^Source[0-9]+:/ { print $2 }' "$spec" \
    | sed "s/%{name}/$name/g; s/%{version}/$version/g")
if "$root/packaging/prepare-sources.sh" "$tmp/SOURCES" >"$tmp/prepare.log" 2>&1; then
    ok "prepare-sources.sh ran: $(cat "$tmp/prepare.log")"
else
    bad "prepare-sources.sh failed: $(cat "$tmp/prepare.log")"
fi

for src in $declared; do
    case $src in
        http://*|https://*)
            note "$src is a URL Source; COPR would download it at SRPM time"
            ;;
        *)
            if [ -f "$tmp/SOURCES/$src" ]; then
                ok "declared source present in SOURCES: $src"
            else
                bad "declared source missing from SOURCES: $src"
            fi
            ;;
    esac
done
extra=$(comm -13 <(echo "$declared" | sort) \
                 <(find "$tmp/SOURCES" -maxdepth 1 -type f -printf '%f\n' | sort))
[ -z "$extra" ] && ok "SOURCES holds no undeclared files" \
                || bad "SOURCES holds undeclared file(s): $extra"

# --- Source0 tarball composition ---------------------------------------------
tarball=$tmp/SOURCES/$name-$version.tar.gz
if [ -f "$tarball" ]; then
    members=$(tar -tzf "$tarball")
    top=$(echo "$members" | sed 's,/.*,,' | sort -u)
    if [ "$top" = "Magnus-$version" ]; then
        ok "Source0 unpacks into the single top directory Magnus-$version/"
    else
        bad "Source0 top-level entries are not just Magnus-$version/: $top"
    fi
    for f in Makefile LICENSE README.md src/magnus_quic_stub.c \
             src/magnus_quic.c src/magnus_config.c packaging/magnus.spec; do
        if echo "$members" | grep -qx "Magnus-$version/$f"; then
            ok "Source0 carries $f"
        else
            bad "Source0 is missing $f"
        fi
    done
    if echo "$members" | grep -qE "^Magnus-$version/(build/|\.git/)|\.o$"; then
        bad "Source0 carries build output or .git"
    else
        ok "Source0 carries no build/ output, .git, or object files"
    fi
    note "Source0 members: $(echo "$members" | wc -l), size: $(stat -c %s "$tarball") bytes"
fi

# --- Networkless build --------------------------------------------------------
# COPR/mock chroot builds run without network (project --enable-net off).
# The spec and the Makefile it drives must therefore never fetch anything;
# all inputs arrive via the SRPM or the chroot's declared BuildRequires.
if grep -nE '\b(curl|wget)\b|git[[:space:]]+(clone|fetch|pull)' \
        "$spec" "$root/Makefile" >"$tmp/net.log" 2>&1; then
    bad "network fetch found in spec/Makefile:"; cat "$tmp/net.log"
else
    ok "no curl/wget/git-fetch in magnus.spec or Makefile (networkless build)"
fi

# --- Spec parse + real SRPM, when the tools exist -----------------------------
if command -v rpmspec >/dev/null 2>&1; then
    if rpmspec -P "$spec" >"$tmp/spec-parsed.txt" 2>"$tmp/spec-parse.err"; then
        ok "rpmspec -P parses the spec"
    else
        bad "rpmspec -P failed: $(tail -2 "$tmp/spec-parse.err" | tr '\n' ' ')"
    fi
elif python3 -c 'import rpm' >/dev/null 2>&1; then
    if python3 - "$spec" <<'PYEOF'
import rpm, sys
rpm.spec(sys.argv[1])
PYEOF
    then
        ok "python3-rpm parses the spec"
    else
        bad "python3-rpm failed to parse the spec"
    fi
else
    skip "spec parse (no rpmspec, no python3-rpm on this host; field checks above are the fallback)"
fi

if command -v rpmbuild >/dev/null 2>&1; then
    if "$here/build-srpm.sh" "$tmp/SRPMS" "$spec" >"$tmp/srpm.log" 2>&1; then
        ok "SRPM built: $(sed -n 's/^SRPM: //p' "$tmp/srpm.log")"
        srpm=$(sed -n 's/^SRPM: //p' "$tmp/srpm.log")
        if command -v rpm >/dev/null 2>&1; then
            echo "       SRPM payload:"
            rpm -qpl "$srpm" | sed 's/^/         /'
            echo "       SRPM BuildRequires:"
            rpm -qpR "$srpm" | sed 's/^/         /'
        fi
    else
        bad "build-srpm.sh failed:"; cat "$tmp/srpm.log"
    fi
else
    if [ "$strict" -eq 1 ]; then
        bad "rpmbuild not found and --strict given: SRPM generation unproven"
    else
        skip "SRPM generation (rpmbuild not found on this host; install rpm-build or run in a Fedora/EL container)"
    fi
fi

echo
if [ "$fail" -eq 0 ]; then
    echo "verify-copr-assets: all checks passed (skips above are unproven, not passed)"
else
    echo "verify-copr-assets: FAILURES above"
fi
exit "$fail"
