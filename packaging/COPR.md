# Magnus COPR pre-validation

Preparation for validating the RPM packaging in Fedora COPR before any
EPEL submission. **Nothing has been submitted**: no COPR project, package,
or build exists, no account was used, and every `copr-cli` command below is
a template with placeholders, to be run deliberately by the maintainer
when the blockers in the next section are cleared.

## Blockers before any submission

1. **License.** This tree still declares
   `License: LicenseRef-Magnus-Proprietary` and the root `LICENSE` is
   proprietary; `packaging/README.md` states this blocks Fedora/EPEL
   submission. The core is to become Apache-2.0, but until that change is
   merged into the tree being built *and* the spec's `License:` is updated
   to the SPDX identifier `Apache-2.0`, do not submit to COPR. That change
   is deliberately not made here, to avoid colliding with the parallel
   license work.
2. **No release tag.** `Source0` is the snapshot tarball written by
   `prepare-sources.sh`, because no published tag carries the HTTP3
   on/off axis (see README "Building"). COPR can build a snapshot SRPM
   fine, but repeated snapshot builds all carry the same
   `Version-Release`, so each submission would replace the previous one
   in the COPR repository. Before enabling regular SCM rebuilds, decide
   snapshot versioning (for example a `0.1.<date>git<sha>`-style Release
   for snapshots) or cut the `v<version>` tag and switch `Source0` to the
   tag tarball as README describes.
3. **Account/project.** A FAS account, a `~/.config/copr` API token, and
   a project name are maintainer decisions. No credential belongs in this
   repository.

## What a COPR build does and does not validate

The spec defaults to `%bcond_with http3`, and COPR has no per-build
`rpmbuild --with` switch, so **a COPR build validates the base package
only**: HTTP3=off binaries, no ngtcp2/nghttp3 dependency, resolvable from
BaseOS/AppStream/CRB alone. That is exactly the EPEL-candidate artefact,
and it is the right first validation.

`magnus-http3` is **not** validated by this path. Building it needs
`--with http3`, which additionally requires `pkgconfig(libngtcp2)`,
`pkgconfig(libngtcp2_crypto_ossl)`, `pkgconfig(libnghttp3)` and
`pkgconfig(openssl) >= 3.5` for the whole build root. Per the spec and
Makefile comments, ngtcp2 comes from EPEL (EL10), no EL provider of
libnghttp3 is assumed, and stock EL9/EL10 OpenSSL is below 3.5 - so an
http3 validation would need a Fedora chroot that provides all four, or a
separate spec/package whose bcond defaults the other way. That is a
later decision; nothing here pre-empts it.

## Assets

| File | Purpose |
| --- | --- |
| `packaging/copr/build-srpm.sh` | Networkless SRPM generation: `prepare-sources.sh` + `rpmbuild -bs`, base package only. Takes `[OUTDIR] [SPEC]`, matching COPR's `outdir=`/`spec=` parameters. Installs nothing, downloads nothing, fails clearly if `rpmbuild`/`git`/`tar`/`gzip` is missing. |
| `packaging/copr/verify-copr-assets.sh` | Offline checks (spec fields, base-vs-http3 BuildRequires, Source0..6 names and tarball composition, networkless build, real SRPM build when `rpmbuild` exists). `--strict` fails instead of skipping when `rpmbuild` is absent. |
| `packaging/copr/Makefile` | Template for the `.copr/Makefile` COPR's SCM `make_srpm` method requires at the repository root. Not live until copied there (Route B). |
| `packaging/prepare-sources.sh` | Existing snapshot Source0 + renamed Source1..6 producer, reused as-is. |
| `packaging/check-assets.sh` | Existing offline spec-guard/scriptlet checks; run alongside the COPR checks. |

## Build dependencies and repositories

Declared in the spec; nothing is vendored and no `RPATH`/`RUNPATH` is
allowed (the spec's `%build` guards fail on one).

Base build (what COPR will resolve):

| BuildRequires | Notes |
| --- | --- |
| `gcc`, `make`, `binutils` | `binutils` provides the `readelf` the `%build` guards use |
| `openssl` | CLI used by `%check` to mint the throwaway test certificate |
| `systemd-rpm-macros` | unit/sysusers/tmpfiles macros and directory definitions |
| `pkgconfig(openssl)`, `pkgconfig(zlib)`, `pkgconfig(libzstd)`, `pkgconfig(libbrotlienc)` | system shared libraries only |
| `pkgconfig(libnghttp2)` | `libnghttp2-devel` lives in **CRB** on EL9; this is the canary for CRB being present in the chroot |

All of these must come from BaseOS/AppStream/CRB in an `epel-9` chroot -
no EPEL package may enter the base build. Whether the COPR `epel-9`
chroot's repository set includes CRB must be confirmed from the first
build's `root.log` (the log lists the enabled repositories and every
package installed into the build root). If `pkgconfig(libnghttp2)` fails
to resolve there, that log is the evidence, and the fix is a chroot
repository adjustment on the COPR project, not a spec change.

http3 build (not exercised by COPR, for reference): the four extra
`pkgconfig(...)` requirements listed above, behind the bcond.

## Networkless build assumption

COPR/mock chroot builds run without network access; keep it that way
(`--enable-net off` on project creation below). The packaging already
satisfies this:

- every source arrives inside the SRPM (`Source0` snapshot tarball plus
  `Source1`..`Source6`); no `Source` is a URL;
- `%prep`/`%build`/`%check` and the top-level `Makefile` fetch nothing -
  `verify-copr-assets.sh` greps for `curl`/`wget`/`git clone|fetch|pull`
  and fails if any appear;
- build dependencies resolve only from the chroot's repositories via the
  declared `BuildRequires`.

The one exception is COPR's SRPM-generation step for the SCM method,
which runs in a Fedora mock chroot with network available.
`packaging/copr/Makefile` uses it only to `dnf install` the
SRPM-generation tools (`rpm-build git tar gzip`) if they are missing;
the sources still come from the checkout alone. Route A needs no network
at all beyond the upload itself.

## Route A: SRPM upload (works today, packaging-only)

Build the SRPM on any Fedora/EL host (or container) with `rpm-build`:

```sh
packaging/copr/verify-copr-assets.sh --strict
packaging/copr/build-srpm.sh ~/srpms packaging/magnus.spec
# -> SRPM: ~/srpms/magnus-<version>-1.src.rpm   (dist tag comes from the chroot)
```

Optionally rebuild it locally in mock first, with the mock config that
matches the target chroot on that host, and run `rpmlint` on the SRPM
and the resulting RPMs.

Then, once the blockers are cleared and a project exists (templates -
replace `OWNER/PROJECT`, do not run before then):

```sh
copr-cli create OWNER/PROJECT \
    --chroot epel-9-x86_64 \
    --enable-net off
copr-cli build OWNER/PROJECT ~/srpms/magnus-<version>-1.src.rpm
```

`epel-9-x86_64` is the primary target because the spec's dependency
notes are written against EL9. Add `epel-10-x86_64` and a current Fedora
chroot only as secondary, explicitly unverified targets; add `aarch64`
chroots after x86_64 is green.

## Route B: SCM `make_srpm` (needs one file outside packaging/)

COPR's SCM method with `--method make_srpm` looks for `.copr/Makefile`
at the **repository root** and invokes
`make -f <cloned_repodir>/.copr/Makefile srpm outdir="<outdir>" spec="<spec_path>"`
from the configured subdirectory. The template in `packaging/copr/Makefile`
is written for exactly that invocation (and also runs in place for a
local dry run), but it is not live until promoted:

```sh
mkdir -p .copr && cp packaging/copr/Makefile .copr/Makefile
```

That copy is outside `packaging/`, so it is a deliberate submission-time
step, not part of this preparation. With it pushed, the package
definition is (template, placeholders as above):

```sh
copr-cli add-package-scm OWNER/PROJECT \
    --name magnus \
    --clone-url https://github.com/IO-RESPONSE/Magnus.git \
    --commit <branch-or-tag> \
    --spec packaging/magnus.spec \
    --method make_srpm \
    --webhook-rebuild off
copr-cli build-package OWNER/PROJECT --name magnus
```

Notes: no `--subdir`, so the SRPM step runs at the repository root where
`prepare-sources.sh`'s git enumeration works; `--spec` is relative to
that root. Keep `--webhook-rebuild off` until snapshot versioning
(blocker 2) is decided, so pushes do not silently replace the published
build. The clone must be the public repository - COPR clones without
credentials - which is another reason the license blocker comes first.

## Local verification log

First local check, 2026-12-27, on the preparation host (Ubuntu 24.04.5,
no `rpmbuild`, `rpmspec`, `python3-rpm`, `copr-cli`, or `mock`):

- `packaging/copr/verify-copr-assets.sh` - all checks passed, with two
  explicit skips: spec parse (no `rpmspec`/`python3-rpm`; the script's
  field/BuildRequires parsing is the fallback) and SRPM generation (no
  `rpmbuild`). Confirmed in that run: spec `Version` 2.61.0 equals
  `MAGNUS_VERSION`; base `BuildRequires` carry no ngtcp2/nghttp3 and all
  three QUIC requirements sit behind the default-off bcond;
  `prepare-sources.sh` produced exactly the declared `Source0`..`Source6`
  names; the Source0 tarball unpacks into the single top directory
  `Magnus-2.61.0/`, carries `Makefile`, `LICENSE`, `README.md`,
  `src/magnus_quic_stub.c`, `src/magnus_quic.c`, `src/magnus_config.c`
  and `packaging/magnus.spec`, and carries no `build/`, `.git`, or object
  files; no network fetch exists in the spec or `Makefile`.
- `packaging/copr/build-srpm.sh` and `make -f packaging/copr/Makefile srpm`
  were both attempted and failed cleanly with the recorded reason:
  `rpmbuild` is not installed on this host (and there is no `dnf` to
  install it). No SRPM was produced locally; SRPM generation is therefore
  **unproven** until run on a Fedora/EL host or in a container with
  `rpm-build`. `verify-copr-assets.sh --strict` fails on this host for
  the same reason, by design.
- `packaging/check-assets.sh` was not run: it needs HTTP3=off binaries
  and this host lacks the nghttp2/zstd development headers to build them.
  This preparation changed no file that script checks (spec and assets
  untouched; additions are under `packaging/copr/` plus this document).

## Remaining before submission

- [ ] Apache-2.0 core merged; spec `License:` updated to `Apache-2.0`;
      root `LICENSE`/`README.md` license statements agree.
- [ ] SRPM actually built with `build-srpm.sh` on Fedora/EL
      (`verify-copr-assets.sh --strict` green there), payload and
      `BuildRequires` inspected (`rpm -qpl` / `rpm -qpR` on the SRPM).
- [ ] Local mock rebuild for the EL9 target and `rpmlint` clean (or
      findings triaged) before involving COPR.
- [ ] `check-assets.sh` green against HTTP3=off (and ideally HTTP3=on)
      binaries from the same tree.
- [ ] Snapshot versioning decided, or `v<version>` tagged and `Source0`
      switched to the tag tarball.
- [ ] FAS account, COPR project name, and chroot set decided by the
      maintainer; project created with `--enable-net off`.
- [ ] If Route B: `.copr/Makefile` promoted to the repository root and
      pushed; webhook rebuild left off until versioning is settled.
- [ ] First COPR build's `root.log` checked for the CRB repository and
      for no EPEL package entering the base build root.
- [ ] Separate decision on `magnus-http3` validation (Fedora chroot with
      OpenSSL >= 3.5 + nghttp3 provider, or a second spec/package).
