# Magnus RPM / EPEL packaging

Internal candidate. Magnus is licensed under Apache-2.0 (see `../LICENSE`);
Fedora/EPEL submission still requires the release and review steps below.
No published tag carries the HTTP3 switch, so `Source0` is a snapshot of this
working tree - see "Building". The spec's `Version:` must equal `MAGNUS_VERSION`
in `src/magnus_quic.h` (currently **2.102.0**); `check-assets.sh` compares the
spec, the tree header and `magnus --version` and fails on any drift, so no
version is hardcoded anywhere except the one `Version:` line.

## Contents

| File | Purpose |
| --- | --- |
| `magnus.spec` | Base package `magnus` (HTTP3=off) + optional subpackage `magnus-http3` (`--with http3`) |
| `systemd/magnusd.service` | The one service unit (supervisor `magnusd`; see "Why one unit") |
| `systemd/10-http3.conf` | Drop-in shipped by `magnus-http3`; points the unit at the HTTP3=on binaries |
| `sysusers.d/magnus.conf` | `magnus` system user/group |
| `tmpfiles.d/magnus.conf` | `/var/lib/magnus`, `/var/log/magnus` (persistent dirs) |
| `magnus.conf` | Default `/etc/magnus/magnus.conf` (plain HTTP on 8080, no certificate needed) |
| `html/index.html` | Placeholder document root `/usr/share/magnus/html` (the config's `root` must exist) |
| `prepare-sources.sh` | Fills an rpmbuild `SOURCES/` dir (tarball + renamed copies of the files above) |
| `check-assets.sh` | Offline checks: config parser, unit verify, sysusers/tmpfiles, spec parse, `%install` vs `%files`, version agreement, `Source0` existence, and the spec's own `%build` guards and `magnus-http3` scriptlets executed for real. Two opt-in knobs: `CHECK_BASE_RPATH=1` (package-only base-binary guards) and `CHECK_RPMBUILD=1` (a real `rpmbuild -bb`) |
| `check-start.py` | Runs the spec's `%install` body into a scratch tree and smoke-tests check/start/status/reload/shutdown against the staged unit, unprivileged (see "First start") |
| `COPR.md` | COPR pre-validation procedure: blockers, SRPM-upload and SCM routes, chroots, networkless-build assumption |
| `copr/build-srpm.sh` | Networkless SRPM generation for COPR/mock (base package only) |
| `copr/verify-copr-assets.sh` | Offline COPR-readiness checks (BuildRequires split, Source0 composition, real SRPM when `rpmbuild` exists) |
| `copr/Makefile` | Template for the repository-root `.copr/Makefile` the SCM `make_srpm` method needs; not live until copied there (see `COPR.md`) |

## Build combinations

The Makefile has one packaging-relevant axis, `HTTP3=on|off` (default `on`).
`HTTP3=off` compiles `src/magnus_quic_stub.c` instead of `src/magnus_quic.c`, does
not link ngtcp2/nghttp3, and rejects `quic_listen`, `quic_max_connections` and
`--quic-port`. **That axis comes from round 36: it is in this working tree but in
no published tag**, which is why `Source0` is a snapshot (see "Building"). The
spec refuses to build without the axis - its `%build` fails if the HTTP3=off
binaries still link ngtcp2/nghttp3, and `prepare-sources.sh` fails earlier if the
snapshot it just wrote has a `Makefile` without `HTTP3_SOURCE` or is missing
`src/magnus_quic_stub.c`.

Only `build/magnus` compiles the HTTP3 source and links `$(LDLIBS)`; the
Makefile's `build/magnusd` and `build/magnusctl` recipes compile neither file in
either mode. The `%build` QUIC guard loops over all three binaries anyway (to
catch a recipe that starts linking them), but the axis itself is proven by
`magnus` plus the real-parser QUIC rejection in `%check`.

Because there is one build root, `--with http3` raises the OpenSSL floor
(`>= 3.5`) for the **whole** build including the base binaries. A base RPM from a
`--with http3` build is therefore not the same artefact as one from a plain
build, and gets a distinct `Release` (`1.http3%{?dist}` vs `1%{?dist}`).

That makes the two **tellable apart** - distinct NEVRA, distinct file names,
`rpm -q` names the flavour. It does **not** make them non-substitutable, and an
earlier version of this file and of the spec claimed it did. Measured with
`rpm.labelCompare()` in round 50:

```
labelCompare(("0","2.65.0","1.el9"), ("0","2.65.0","1.http3.el9")) == -1
```

i.e. `2.65.0-1.http3.el9` sorts **strictly newer** than `2.65.0-1.el9` ('h' > 'e'
in the first differing `Release` segment). In a repository holding both, a plain
install would be *upgraded* onto the http3-flavoured base by `dnf update`, and
only `dnf downgrade` or a versionlock gets it back. No `Release` format avoids
this (`1.el9.http3` also sorts newer), so the rule is operational, not
mechanical: **never publish the two base flavours in the same repository.**
`check-assets.sh` pins the measured ordering, so a `Release` change that inverts
it fails the checks and forces this paragraph to be revisited.

There is **no `LINK` axis** in the Makefile (and never was). "System link" is simply the only mode: the default `LDLIBS` link the system
shared libraries dynamically. Nothing is bundled or vendored, and the packages
must never carry an `RPATH`/`RUNPATH` (the spec's `%build` fails on one).

| HTTP3 | LINK | Used for | Packaged? |
| --- | --- | --- | --- |
| `off` | system (shared) | `magnus` base package | yes |
| `on`  | system (shared) | `magnus-http3` subpackage | yes, only with `--with http3` and a `libnghttp3` in the build root |
| `on`  | source-built nghttp3 in `/usr/local` (Dockerfile) | container image | **no** - bundling/`/usr/local` is not allowed in Fedora/EPEL |
| (static / vendored) | - | - | not supported by the Makefile, not allowed by policy |

`PROFILE` (the auth-profile build knob) is left at `default`.

## EL9 dependencies

Both builds need OpenSSL, zlib, zstd, Brotli and nghttp2. Enable CRB for
libnghttp2-devel. The base build supports stock EL9 1.43 through the
nghttp2_session_mem_recv compatibility mapping in src/magnus.c - confirmed by
compiling against the packaged `libnghttp2-devel-1.43.0-8.el9` in round 50, not
against the newer library used in development.
`redhat-rpm-config` is a `BuildRequires` even though it is normally implicit:
`rpm-build` does not require it, and without it `%set_build_flags` hands the
Makefile an **empty** `LDFLAGS` (which still overrides the Makefile's own
`LDFLAGS ?=` default) and an `%optflags` of just `-O2 -g`. Measured result of
that build root: a non-PIE RPM with no `BIND_NOW`, no `-D_FORTIFY_SOURCE` and no
`-fstack-protector-strong`. The `%build` hardening guard is the backstop.

Measured BuildRequires resolution on an EL9 host (Rocky 9, BaseOS + AppStream +
CRB + EPEL), `rpmbuild -br`:

| bcond | result |
| --- | --- |
| plain | every `BuildRequires` resolves; SRPM written, rc 0 |
| `--with http3` | one unmet line: `pkgconfig(libnghttp3) is needed by magnus-...` |

So for the subpackage, EPEL 9 now *does* carry `ngtcp2-devel` and
`ngtcp2-crypto-ossl-devel` 1.22.1-1.el9 (older notes here said EL10 only), and
`openssl-devel` 3.5.10 clears the `>= 3.5` floor. **nghttp3 is the single
remaining blocker**: no enabled EL9 repository provides
`pkgconfig(libnghttp3)`, so `--with http3` cannot be built in a
dependency-resolving root (mock/koji) until nghttp3 is packaged. A source-built
nghttp3 in `/usr/lib64` (which is what the development host has) links fine but
is owned by no package and therefore establishes nothing for RPM.

## First start and upgrades (2.102.0)

The spec substitutes RPM's `%{_sbindir}` in the base unit. Use `/usr/bin` on
merged builds or `/usr/libexec/magnus-http3` with the drop-in in place of
`/usr/sbin` below. Check the effective commands with `systemctl cat magnusd`.
Run as root on the target host after installation.

```sh
runuser -u magnus -- /usr/sbin/magnusctl check /etc/magnus/magnus.conf
systemctl start magnusd
runuser -u magnus -- /usr/sbin/magnusctl status --socket /run/magnus/magnusd.sock
curl -fsS http://127.0.0.1:8080/index.html
```

Before upgrading, check the retained configuration with the incoming parser
in a staging environment. Merge any `.rpmnew` deliberately. Config and
last-good snapshot reads require regular files of at most 1 MiB (1,048,576
bytes including comments). The health probe's certificate read uses the same
limit. Paths opened by OpenSSL undergo a readable regular-file precheck.
Keep the config readable by magnus after edits. Atomic restore can replace
the initial root-owned inode with a private file owned by magnus. Verify
status after the transaction even when a scriptlet requested a restart.

For edits, install the validated file as root:magnus 0640 and use
`systemctl reload magnusd`. The unit passes no positional candidate.
With a candidate, `magnusctl reload` requires a writable destination and
refuses an existing config of 65,536 bytes or more for its local rollback
buffer. The initial root-owned config is read-only to the service account.
Request `/index.html` explicitly. The worker does not append it to `/`.

The unit creates `/run/magnus` (0750). The control socket is a Unix stream.
Append `.log`, `.dns` and `.health` to its full name for the three Unix
SEQPACKET cell sockets. Never rotate these as files. A live listener on
any of them blocks startup. Worker handoff uses `.upgrade.<pid>`.
Access logs go to the journal. Rotate `/var/log/magnus/audit.log` by rename
and let magnusd reopen on the next event (0600 under the unit umask).
Audit records escape control bytes in actor/detail as `%XX` and end in LF.
Slow pipes can lose records after the 200 ms retry budget. Monitor stderr
and subsequent `action=audit result=warn` loss summaries. Regular file I/O
can still stall on storage.

Run `python3 packaging/check-start.py BIN_OFF_DIR [BIN_ON_DIR]` as a
non-root build user with Python 3.9+ and a short executable TMPDIR. It runs
the trusted spec's install commands with test macro values, redirects paths
into a temporary tree and uses an ephemeral loopback port. It checks RPM
ownership declarations separately from live check/start/status/reload/shutdown.
Target systemd sandboxing, RPM ownership application and SELinux need a VM.


## Installed layout

Base package `magnus`:

```
/usr/sbin/magnus  /usr/sbin/magnusd  /usr/sbin/magnusctl      (HTTP3=off)
/usr/lib/systemd/system/magnusd.service
/usr/lib/sysusers.d/magnus.conf   /usr/lib/tmpfiles.d/magnus.conf
/etc/magnus/magnus.conf           (%config(noreplace), root:magnus 0640; dir root:magnus 0770)
/usr/share/magnus/html/index.html
/var/lib/magnus  /var/log/magnus  (magnus:magnus 0750);  /run/magnus is a RuntimeDirectory
```

Subpackage `magnus-http3` (built with `--with http3`), installed **beside** the base binaries:

```
/usr/libexec/magnus-http3/{magnus,magnusd,magnusctl}          (HTTP3=on)
/usr/lib/systemd/system/magnusd.service.d/10-http3.conf       (switches ExecStartPre/ExecStart/ExecReload)
```

All three binaries switch together. `magnusd` and `magnusctl` link the same
`src/magnus_config.c` as the worker; in an HTTP3=off build that parser rejects
`quic_listen`/`quic_max_connections`, so an HTTP3=on worker supervised by an
HTTP3=off `magnusd` (or checked with an HTTP3=off `magnusctl`) would be refused
at config load. For QUIC configuration checks use
`/usr/libexec/magnus-http3/magnusctl check /etc/magnus/magnus.conf`.

The subpackage's scriptlets do the systemd bookkeeping themselves - no manual
`daemon-reload` is needed:

| Event | What `magnus-http3` does |
| --- | --- |
| install / upgrade (`%post http3`) | `systemctl daemon-reload` + `try-restart magnusd.service`, so the drop-in and the new HTTP3=on binaries actually take effect. Safe in the config direction: the HTTP3=on parser accepts every key the HTTP3=off parser accepts, plus `quic_*`. |
| upgrade (`%postun http3`, `$1 >= 1`) | nothing - the new subpackage's `%post` already did it |
| removal, no `quic_*` keys in `/etc/magnus/magnus.conf` | `daemon-reload` + `try-restart`, which is **necessary**: the running `magnusd` is still executing the `/usr/libexec/magnus-http3` images the removal deleted, and `ExecReload=` is now the base `magnusctl` |
| removal, `quic_listen`/`quic_max_connections` still set | `daemon-reload`, then a warning on stderr and **no restart**. A restart would fail `ExecStartPre=` (the base parser rejects those keys) and take the gateway down during a package removal, so the running process is left alone until the operator removes the keys and restarts. |

The scriptlet deliberately **never edits `/etc/magnus/magnus.conf`**: it is
`%config(noreplace)` operator state, rewriting it would discard settings that a
reinstall of the subpackage would need, would make `rpm -V magnus` report the
config as modified, and would race with `magnusd`'s own atomic in-place rollback
rewrite of that same file. `check-assets.sh` runs all four cases above against a
stub `systemctl` and fails if any of them regresses (including any edit of the
config file).

## Why one unit, and how it is hardened

`magnusd` is the supervisor: it forks the log/dns/health cells (re-executing
itself), starts the `magnus` worker named by `--magnus-binary`, restarts it from
the last-good snapshot after a crash, and owns the control socket used by
`magnusctl`. One unit for one `magnusd` process tree is therefore the right
granularity; a separate `magnus.service` would run an unsupervised worker without
cells, rollback or control socket, so none is shipped. `Type=simple` fits:
`magnusd` stays in the foreground, has no `sd_notify`, and logs to stderr (journal).
`--workers` is left at its default (single instance); with `--workers N` the
control sockets become `<socket>.w<i>` and `ExecReload=` (which addresses one
socket) no longer reloads the pool - use a drop-in and loop over the sockets.

Constraints found in the source that the unit respects (and the operator must know):

- **Admin commands only work as the `magnus` user.** The control socket only
  accepts peers with magnusd's own uid, so root is rejected:
  `runuser -u magnus -- /usr/sbin/magnusctl status --socket /run/magnus/magnusd.sock`.
  `ExecReload=` already runs as `magnus`.
- **`/etc/magnus` must be writable by the service** even though the unit uses
  `ProtectSystem=strict`. `magnusd` restores the config file in place (temp file in
  the same directory + `rename`) from the last-good snapshot after a worker crash
  or a failed reload. If that write fails the worker is **not** restarted: `magnusd`
  stays up in state `DRAINED` with no worker, so systemd does not restart it either
 . Hence `ReadWritePaths=/etc/magnus` and
  mode `0770 root:magnus` on the directory. The rollback snapshot itself is kept
  in `/var/lib/magnus` (`--rollback-path`) so `/etc/magnus` only sees the rare restore.
- No privilege drop exists in the code, so the service runs as `magnus` from the
  start; `AmbientCapabilities=CAP_NET_BIND_SERVICE` allows ports < 1024.
- **A missing config must fail, not be skipped.** The unit deliberately has no
  `ConditionPathExists=/etc/magnus/magnus.conf`: an unmet condition makes
  `systemctl start magnusd` exit 0 and leaves the unit `inactive (dead)`, i.e. a
  moved or deleted config would be reported as success while nothing is served.
  `ExecStartPre=` runs the real parser instead, so the unit fails loudly with the
  reason in the journal.
- A TLS private key must be readable by `magnus` (group read, never world read) and
  every path used by the config must be reachable under the sandbox
  (`ProtectHome=yes` hides `/home`; relax it if content or keys live there).

## Building

Check for the build executable with `command -v rpmbuild`. The rpm Python
bindings and rpm-build-libs alone can parse the spec but cannot supply the
CLI. `%build` clears ambient shell `CFLAGS`, `CXXFLAGS`, `FFLAGS`, `FCFLAGS`,
`LDFLAGS` and `LDLIBS` before calling `%set_build_flags` (and pins
`PROFILE=default`), so an exported developer `LDFLAGS` carrying a private rpath
cannot bypass the distribution `%{optflags}`/`%{build_ldflags}` macros.

### Checking inputs without the build CLI

On EL9 with the RPM Python bindings, run this from the repository root.
Prepare the sources first because the sysusers and tmpfiles macros read
Source2 and Source3 during parsing. Use a fresh interpreter for each flavour
to isolate the RPM macros.

```bash
set -e
top=$(mktemp -d "$HOME/magnus-rpm.XXXXXXXX")
packaging/prepare-sources.sh "$top/SOURCES"
for mode in off on; do
    /usr/bin/python3 - "$top" "$mode" <<'PY'
import pathlib
import rpm
import sys

top, mode = sys.argv[1:]
rpm.addMacro("_topdir", top)
if mode == "on":
    rpm.addMacro("_with_http3", "1")
spec = rpm.spec("packaging/magnus.spec")
for name, _, _ in spec.sources:
    path = pathlib.Path(top, "SOURCES", name)
    if not path.is_file() or not path.stat().st_size:
        raise SystemExit(f"Missing or empty source: {path}")
names = sorted(pkg.header["name"] for pkg in spec.packages)
expected = ["magnus", "magnus-http3"] if mode == "on" else ["magnus"]
if names != expected:
    raise SystemExit(f"HTTP3={mode}: unexpected packages {names}")
print(mode, len(spec.sources), names)
PY
done
```

This checks source availability and package selection only. On a build
host with the base dependencies, use the same directory for the full build
and inventory both binary and source RPMs.

```bash
set -e
rpmbuild -ba --define "_topdir $top" packaging/magnus.spec
for file in "$top"/RPMS/*/*.rpm "$top"/SRPMS/*.rpm; do
    stat -c '%n %s bytes' "$file"
    rpm -qlp "$file"
done
```

### Measured (round 50 and round 60 RT-149 real rpmbuild)

Until round 50 the spec had only ever been *parsed*; "does it actually produce
an RPM" was a pending item. It does, and round 60 (RT-149) re-verified the full
build, metadata, scriptlets and isolated payload startup on 2.76.0 on an EL9
host with rpm 4.16.1.3 (including with developer `CPPFLAGS`/`LDFLAGS` exported,
and fixing `magnus-http3`'s `Requires(post)`/`Requires(postun)` for `systemd`
and a stray diff marker in `%changelog`):

| command | rc | artefacts |
| --- | --- | --- |
| `rpmbuild -bb packaging/magnus.spec` | 0 | `magnus-2.65.0-1.el9.x86_64.rpm` |
| `rpmbuild -bb --with http3 packaging/magnus.spec` | 0 | `magnus-2.65.0-1.http3.el9.x86_64.rpm` + `magnus-http3-2.65.0-1.http3.el9.x86_64.rpm` |
| `rpmbuild -br packaging/magnus.spec` | 0 | SRPM; all `BuildRequires` resolved |
| `rpmbuild -br --with http3 packaging/magnus.spec` | - | fails on `pkgconfig(libnghttp3)` only |

`%prep`, `%build` (both QUIC guards, the RPATH guard and the hardening guard),
`%install` and `%check` all ran; `%check`'s `magnusctl check` accepted the
shipped default config and the HTTP3=off binaries rejected `quic_listen` with
the expected `HTTP3=off` message. The payload matches `%files` exactly
(`check-files` found nothing unpackaged) and the base RPM's generated `Requires`
contain no ngtcp2/nghttp3.

Two things a real build root adds that the offline checks never see:

- With `redhat-rpm-config` present, `%debug_package` injects `magnus-debuginfo`
  and `magnus-debugsource` subpackages (and `/usr/lib/.build-id/*` links) that
  appear in no `%files` section of this spec. That is correct and automatic -
  but it means anything parsing `rpmspec -P` output must anchor on `^%files$`,
  because `%files debuginfo -f debugfiles.list` is emitted *before* `%install`.
- `mock` is packaged in EPEL but is **not** usable here: it needs root (or the
  `mock` group) to build its chroot, and this host runs with `no_new_privs`, so
  the clean-root build remains untested. A privileged build host is still
  required before release, and so are `rpmlint` and a package review.

Snapshot build - the only path that works today, and the one the spec is written
for:

```sh
packaging/prepare-sources.sh ~/rpmbuild/SOURCES      # magnus-<version>.tar.gz (working tree) + renamed packaging files
rpmbuild -ba packaging/magnus.spec                   # base package only
rpmbuild -ba --with http3 packaging/magnus.spec      # + magnus-http3 (needs libnghttp3 in the build root)
```

Or let `check-assets.sh` do the whole thing, which is the repeatable form of
the table above (it prepares `SOURCES`, runs `rpmbuild -bb`, compares the
payload against `%files`, checks the `Requires` for QUIC libraries and re-runs
the spec's package-only guards on the binaries unpacked from the RPM):

```sh
CHECK_RPMBUILD=1 packaging/check-assets.sh <HTTP3=off bin dir> [<HTTP3=on bin dir>]
```

For a trusted local base RPM, set RPM to its absolute path and run from
the repository root. Compare the file list and scriptlets with the base
sections in the spec. Check the version against the spec and verify that
the requirements contain no QUIC libraries. The opt-in flag runs the
spec's package-only base guards - no RPATH/RUNPATH, and PIE with a non-executable GNU_STACK (NX), full RELRO
and BIND_NOW - on the extracted binaries. Do not point it at a development
build: the plain Makefile links neither `-pie` nor the distribution hardening
flags, so both guards fail there by construction.

```bash
(
    set -eo pipefail
    rpm -qp --qf '%{NAME} %{VERSION}-%{RELEASE}\n' "$RPM"
    rpm -qpl "$RPM"
    rpm -qp --scripts "$RPM"
    rpm -qpR "$RPM"
    dest=$(mktemp -d)
    trap 'rm -rf "$dest"' EXIT
    rpm2cpio "$RPM" | (cd "$dest" && cpio -id --no-absolute-filenames)
    CHECK_BASE_RPATH=1 packaging/check-assets.sh "$dest/usr/sbin"
)
```

`Source0: %{name}-%{version}.tar.gz` names exactly the file `prepare-sources.sh`
writes into `SOURCES/`, and that tarball unpacks into `Magnus-<version>/` (what
`%autosetup -n %{upstream_dir}` expects and what a GitHub tag tarball would also
give). The snapshot is every tracked file plus the untracked-but-not-ignored files
under `Makefile src tests docs packaging`, because part of the HTTP3 axis
currently lives in untracked sources such as `src/magnus_quic_stub.c`; a tarball
without them builds binaries that still link ngtcp2/nghttp3 and then trip the
spec's own `%build` guard. Ignored files (`build/`, objects) stay out via
`--exclude-standard`, and the path list keeps a scratch or output directory in
the work tree out of `Source0` (`check-assets.sh` creates one under `TMPDIR`,
which may be the tree itself). Keep new build inputs inside those directories,
or commit them.

Release build (once the tree is committed and `v<version>` is tagged and pushed):
change the single `Source0:` line to

```
Source0:        %{url}/archive/v%{version}/%{name}-%{version}.tar.gz
```

and keep `prepare-sources.sh` only for `Source1`..`Source6`. Nothing else in the
spec changes - the top directory is the same either way. `check-assets.sh` follows
that switch: with a URL `Source0` it requires `refs/tags/v<version>` to exist in
this repository and fails if it does not, which is exactly the pre-round-38 state
(`Source0` named a `v2.51.0` tag that was never created).

EL9 build roots need CRB enabled (`libnghttp2-devel`) and, for `--with http3`, EPEL
plus a packaged nghttp3 that does not exist yet (see "EL9 dependencies").
Offline checks: `packaging/check-assets.sh <HTTP3=off bin dir> [<HTTP3=on bin dir>]`
(pass both directories to get the negative controls; `rpmbuild` is not required -
the spec is parsed with `rpmspec` **and** with the `rpm` python bindings, and the
`%build` QUIC guards and `magnus-http3` scriptlets are extracted from the spec
and executed). The two parsers are run independently on purpose: they used to be
an `if rpmspec / elif python3-rpm` chain, so a host with `rpm-build` installed -
a build host, by definition - silently skipped the `%install`-vs-`%files` and
package-list checks, which live only in the python half.

## Configuration defaults vs. what the check can prove

`magnus.conf` contains only keys accepted by `src/magnus_config.c`. The parser
checks `root` (must be an existing, non-symlink directory) and `tls_cert`/`tls_key`
(must exist, must come as a pair) **at load time**, and `magnusctl check` then loads
the TLS material itself through the same loaders the worker uses (RT-119): an
encrypted key, a mismatched pair, an oversize certificate, or a CA bundle with no
anchor fails the check with the offending config key named, exactly as worker
startup would refuse it. The OK line reports what was loaded as `tls_material=`. `check` also warns
(on stderr, without failing) when a presented certificate is expired, not
yet valid, or expiring within 30 days on a lifetime longer than that window;
the worker still serves such a certificate rather than dying at expiry.
So `magnusctl check` fails on a config that names a missing or unusable
certificate or a missing document root. Consequently:

- The shipped **default** (`port = 8080`, `root = /usr/share/magnus/html`, no TLS)
  is the smallest config that starts on a fresh install: the document root is
  shipped by the package and no certificate is assumed.
- The **TLS** block is commented out. Enabling it requires real files at the named
  paths; with placeholder paths `magnusctl check` (and therefore the unit's
  `ExecStartPre=`) fails by design.
- `quic_listen` / `quic_max_connections` are commented out and only valid with
  `magnus-http3` (HTTP3=on `magnusctl`).
- When checking the default file in a build tree, rewrite `root` to a directory that
  exists (the packaged path does not exist before installation); `check-assets.sh` does this.

## Release checks

Confirm Source0 layout and license eligibility. Run mock, rpmlint and package
review before submission. Test actual systemd start, reload, crash recovery,
SELinux access and QUIC in a target VM. Plan audit log rotation.
The offline checks do not exercise the running service or its sandbox.

What `check-assets.sh` can and cannot prove, stated so nobody reads more into a
green run than is there. By default it parses the spec (`rpmspec` and the `rpm`
python bindings), compares `%install` against `%files`, pins the `Release`
ordering of the two base flavours, verifies the units with `systemd-analyze`,
runs the real config parser, and executes the spec's `%build` guards and
`magnus-http3` scriptlets with a stub `systemctl`. With `CHECK_RPMBUILD=1` it
additionally runs `rpmbuild -bb` for real, so `%prep`, `%build`, `%install` and
`%check` do execute and the payload is compared with `%files`.

It still does **not**: resolve `BuildRequires` (that is `rpmbuild -br` or mock,
and `--with http3` fails there today); build in a clean root (no mock here);
build the `--with http3` combination at all under `CHECK_RPMBUILD=1` (no
packaged nghttp3); call the real `systemctl`; test `%pre`/`%post` of the base
package or the `sysusers`/`tmpfiles` creation as root; check that the default
config's commented examples are a *complete* list of the parser's keys (it only
proves the listed ones parse); or say anything about the systemd sandbox,
SELinux, or `rpmlint`. A privileged build host is still required before release.
