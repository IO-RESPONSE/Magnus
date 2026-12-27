#!/bin/bash
# Populate an rpmbuild SOURCES directory for packaging/magnus.spec.
#
#   packaging/prepare-sources.sh [SOURCES_DIR]      (default: ./rpmbuild-sources)
#
# Source0 is a snapshot of the working tree with the Magnus-<version>/ top
# directory that GitHub tag tarballs use, i.e. exactly the file name the spec's
#   Source0: %{name}-%{version}.tar.gz
# names. There is no v<version> tag yet, and no existing tag carries the
# HTTP3=on|off axis the spec requires, so the snapshot IS the release path for
# now (packaging/README.md "Building" documents the one-line switch back to a
# tag tarball once the tree is committed and tagged).
#
# The snapshot deliberately includes untracked-but-not-ignored files: the HTTP3
# axis currently lives partly in untracked sources such as src/magnus_quic_stub.c,
# and a tarball without them builds binaries that still link ngtcp2/nghttp3 and
# then trip the spec's own %build guard. Ignored files (build/, *.o, ...) stay
# out via --exclude-standard, and untracked files are taken only from the source
# directories listed in $untracked_paths below -- a scratch/output directory in
# the work tree (packaging/check-assets.sh makes one under TMPDIR, which may be
# the tree itself) must never end up inside Source0.
#
# Source1..Source6 are the files below packaging/, renamed because three of them
# are all called magnus.conf and rpmbuild flattens SOURCES to basenames.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
out=${1:-./rpmbuild-sources}
version=$(awk '/^Version:/ { print $2; exit }' "$here/magnus.spec")

# Fail early rather than produce a tarball whose contents disagree with the RPM
# metadata: the spec's Version must equal the tree's MAGNUS_VERSION.
tree_version=$(sed -n 's/^#define MAGNUS_VERSION "\(.*\)"/\1/p' "$root/src/magnus_quic.h")
if [ "$version" != "$tree_version" ]; then
    echo "ERROR: magnus.spec Version ($version) != src/magnus_quic.h MAGNUS_VERSION ($tree_version)" >&2
    exit 1
fi

mkdir -p "$out"
out=$(realpath "$out")
install -p -m 0644 "$here/systemd/magnusd.service" "$out/magnusd.service"
install -p -m 0644 "$here/sysusers.d/magnus.conf"  "$out/magnus.sysusers"
install -p -m 0644 "$here/tmpfiles.d/magnus.conf"  "$out/magnus.tmpfiles"
install -p -m 0644 "$here/magnus.conf"             "$out/magnus.conf"
install -p -m 0644 "$here/systemd/10-http3.conf"   "$out/magnusd-http3.conf"
install -p -m 0644 "$here/html/index.html"         "$out/magnus-index.html"

# Tracked files from the whole tree; untracked ones only from the directories
# that hold build inputs (plus the top-level Makefile).
untracked_paths=(Makefile src tests docs packaging)

cd "$root"
{ git ls-files -z --cached
  git ls-files -z --others --exclude-standard -- "${untracked_paths[@]}"; } \
    | tar --no-recursion --null -T - --transform "s,^,Magnus-$version/," \
          -czf "$out/magnus-$version.tar.gz"

# The spec refuses to build without the HTTP3 axis (its %build fails when the
# HTTP3=off binaries still link ngtcp2/nghttp3). Prove the tarball carries that
# axis here, where the error can still name the missing file, instead of after a
# full compile inside rpmbuild.
missing=
for f in Makefile src/magnus_quic_stub.c src/magnus_quic.c src/magnus_config.c; do
    tar -tzf "$out/magnus-$version.tar.gz" "Magnus-$version/$f" >/dev/null 2>&1 \
        || missing="$missing $f"
done
if [ -n "$missing" ]; then
    echo "ERROR: Source0 snapshot is missing:$missing" >&2
    exit 1
fi
# (Read the member into a variable: `tar ... | grep -q` would SIGPIPE tar and,
# under `set -o pipefail`, fail this script on a perfectly good tarball.)
makefile_text=$(tar -xzOf "$out/magnus-$version.tar.gz" "Magnus-$version/Makefile")
case $makefile_text in
    *HTTP3_SOURCE*) ;;
    *)
        echo "ERROR: Source0 snapshot has a Makefile without the HTTP3=on|off axis;" >&2
        echo "       the spec's %build QUIC guard would fail the build. Keep the" >&2
        echo "       round 36 Makefile changes in the working tree." >&2
        exit 1
        ;;
esac

echo "sources written to $out (magnus-$version.tar.gz + 6 packaging files)"
