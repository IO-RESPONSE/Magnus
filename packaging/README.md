# Magnus RPM / EPEL packaging

Internal candidate. The proprietary LICENSE blocks Fedora/EPEL submission.
No published tag carries the HTTP3 switch, so `Source0` is a snapshot of this
working tree - see "Building". The spec's `Version:` must equal `MAGNUS_VERSION`
in `src/magnus_quic.h` (currently **2.56.0**); `check-assets.sh` compares the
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
| `check-assets.sh` | Offline checks: config parser, unit verify, sysusers/tmpfiles, spec parse, `%install` vs `%files`, version agreement, `Source0` existence, and the spec's own `%build` guards and `magnus-http3` scriptlets executed for real |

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
build, and gets a distinct `Release` (`1.http3%{?dist}` vs `1%{?dist}`) so the two
can never silently substitute for each other in a repository.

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
libnghttp2-devel. The stock 1.43 headers lack nghttp2_session_mem_recv2.
A compatible packaged nghttp2 is needed even for the base build.
The optional build also needs EPEL ngtcp2 with its OpenSSL backend,
OpenSSL 3.5+ and a packaged provider of pkgconfig(libnghttp3).
No EL provider for nghttp3 is assumed. Verify in the target build root.
Local libraries used in development do not establish RPM availability.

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
  `runuser -u magnus -- magnusctl status --socket /run/magnus/magnusd.sock`.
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

Snapshot build - the only path that works today, and the one the spec is written
for:

```sh
packaging/prepare-sources.sh ~/rpmbuild/SOURCES      # magnus-<version>.tar.gz (working tree) + renamed packaging files
rpmbuild -ba packaging/magnus.spec                   # base package only
rpmbuild -ba --with http3 packaging/magnus.spec      # + magnus-http3 (needs libnghttp3 in the build root)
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

EL9 build roots need CRB enabled (`libnghttp2-devel`) and, for `--with http3`, EPEL.
Offline checks: `packaging/check-assets.sh <HTTP3=off bin dir> [<HTTP3=on bin dir>]`
(pass both directories to get the negative controls; `rpmbuild` is not required -
the spec is parsed with `rpmspec` or the `rpm` python bindings, and the `%build`
QUIC guards and `magnus-http3` scriptlets are extracted from the spec and
executed).

## Configuration defaults vs. what the check can prove

`magnus.conf` contains only keys accepted by `src/magnus_config.c`. The parser
checks `root` (must be an existing, non-symlink directory) and `tls_cert`/`tls_key`
(must exist, must come as a pair) **at load time**, so `magnusctl check` fails on a
config that names a missing certificate or document root. Consequently:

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
green run than is there: it parses the spec (`rpmspec` or the `rpm` python
bindings), compares `%install` against `%files`, verifies the units with
`systemd-analyze`, runs the real config parser, and executes the spec's `%build`
QUIC guards and `magnus-http3` scriptlets with a stub `systemctl`. It does **not**
compile anything through `rpmbuild`, does not resolve `BuildRequires`, does not
run `%prep`/`%install`, never calls the real `systemctl`, and cannot test
`%pre`/`%post` of the base package (those need root and a live systemd). A build
host with `rpmbuild` and `mock` is still required before release.
