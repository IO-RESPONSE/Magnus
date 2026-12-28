#!/bin/bash
# Build the magnus SRPM that COPR (or mock) then rebuilds per chroot.
#
#   packaging/copr/build-srpm.sh [OUTDIR] [SPEC]
#
# OUTDIR defaults to ./dist-srpm, SPEC to packaging/magnus.spec. The argument
# shape matches what COPR's "make srpm" method passes to .copr/Makefile
# (outdir=... spec=...), so packaging/copr/Makefile can forward them verbatim.
#
# This script is deliberately networkless: every source comes from this git
# checkout (packaging/prepare-sources.sh writes Source0..Source6 into a temp
# SOURCES dir) and rpmbuild -bs only packs them with the spec. It never
# downloads a tarball and never installs packages; if a tool is missing it
# says so and exits. Installing SRPM-generation tools, where that is wanted
# at all, is the caller's job (see packaging/copr/Makefile, which does it
# only inside COPR's SRPM-generation chroot).
#
# Base package only: --with http3 is never passed, so the SRPM carries the
# spec's default (%bcond_with http3) and a COPR/mock rebuild produces the
# HTTP3=off magnus package with no ngtcp2/nghttp3 dependency. See
# packaging/COPR.md "What a COPR build does and does not validate".
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

outdir=${1:-${outdir:-$root/dist-srpm}}
spec=${2:-${spec:-$root/packaging/magnus.spec}}

# COPR passes spec as a path relative to the SCM subdirectory (the repo root
# for Magnus) or as an absolute path; a human may pass it relative to cwd.
# Resolve the first interpretation that names a real file.
if [ ! -f "$spec" ]; then
    for candidate in "$root/$spec" "$root/packaging/$spec"; do
        if [ -f "$candidate" ]; then
            spec=$candidate
            break
        fi
    done
fi
if [ ! -f "$spec" ]; then
    echo "ERROR: spec file not found: $spec" >&2
    exit 2
fi
spec=$(realpath "$spec")

missing=
for tool in git tar gzip rpmbuild; do
    command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
done
if [ -n "$missing" ]; then
    echo "ERROR: missing tool(s) for SRPM generation:$missing" >&2
    echo "       On Fedora/EL: dnf install rpm-build git tar gzip" >&2
    echo "       (This script installs nothing and uses no network.)" >&2
    exit 3
fi

# prepare-sources.sh reads the tree through git (tracked files plus
# untracked-but-not-ignored build inputs), so a bare export without .git
# cannot produce Source0. Fail here with that reason instead of inside tar.
if ! git -C "$root" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "ERROR: $root is not a git work tree; prepare-sources.sh needs git" >&2
    echo "       to enumerate the Source0 snapshot. Clone the repository" >&2
    echo "       instead of building from an exported tarball." >&2
    exit 2
fi

# Pin the SRPM build timestamp to the checkout's HEAD commit when the caller
# has not chosen one, so repeated SRPM builds from the same commit agree on
# the embedded build time. (The Source0 tarball itself still carries file
# mtimes; bit-for-bit reproducibility is not claimed - see COPR.md.)
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(git -C "$root" log -1 --format=%ct)
    export SOURCE_DATE_EPOCH
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

"$root/packaging/prepare-sources.sh" "$tmp/SOURCES"

mkdir -p "$outdir" "$tmp/SRPMS"
outdir=$(realpath "$outdir")

# Build into a temp SRPMS dir first: OUTDIR may already hold an SRPM of the
# same name from a previous run, and the check below must count what this
# run produced, not what was lying there.
rpmbuild -bs "$spec" \
    --define "_topdir $tmp/rpmbuild" \
    --define "_sourcedir $tmp/SOURCES" \
    --define "_specdir $(dirname "$spec")" \
    --define "_srcrpmdir $tmp/SRPMS"

count=$(find "$tmp/SRPMS" -maxdepth 1 -name '*.src.rpm' | wc -l)
if [ "$count" -ne 1 ]; then
    echo "ERROR: expected exactly one SRPM from rpmbuild -bs, found $count" >&2
    find "$tmp/SRPMS" -maxdepth 1 -name '*.src.rpm' >&2
    exit 1
fi

srpm=$(find "$tmp/SRPMS" -maxdepth 1 -name '*.src.rpm')
install -p -m 0644 "$srpm" "$outdir/$(basename "$srpm")"
echo "SRPM: $outdir/$(basename "$srpm")"
