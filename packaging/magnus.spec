# Internal packaging candidate only. Magnus is Apache-2.0 licensed;
# Fedora/EPEL submission still requires release and package review.
# Requires the HTTP3=on|off build axis (round 36). It IS present in this tree
# (Makefile + src/magnus_quic_stub.c) but not in any published git tag, which is
# why Source0 is a snapshot tarball and not a tag tarball -- see below and
# packaging/README.md "Building".
# magnus (HTTP3=off) needs nghttp2 development headers from EL9 CRB.
# src/magnus.c maps recv2 to nghttp2_session_mem_recv on stock EL9 1.43.
# Optional magnus-http3 (HTTP3=on) additionally needs ngtcp2 and its
# OpenSSL backend plus a packaged pkgconfig(libnghttp3) provider.
# Never use private RPATHs. Confirm tag and archive layout before release.
#
# Measured on an EL9 (Rocky 9, rpm 4.16.1.3) host, round 50 -- this is the
# first time the spec was fed to a real rpmbuild rather than only parsed:
#   * plain          `rpmbuild -bb`                -> rc 0, magnus-2.65.0-1.el9.x86_64.rpm
#   * `--with http3` `rpmbuild -bb --with http3`   -> rc 0, base + magnus-http3 RPMs
#   * `rpmbuild -br` resolves every base BuildRequires from BaseOS/AppStream/CRB.
#   * `rpmbuild -br --with http3` fails on exactly one line:
#       "pkgconfig(libnghttp3) is needed by magnus-...". ngtcp2-devel and
#       ngtcp2-crypto-ossl-devel 1.22.1-1.el9 ARE in EPEL 9 now (an earlier
#       comment here said EL10 only) and openssl-devel 3.5.10 clears the
#       >= 3.5 floor, so nghttp3 is the single remaining blocker for the
#       subpackage in a dependency-resolving build root (mock/koji).
#   * The host's own libnghttp3 is a source build owned by no package, which
#     is why the measurement above can link it but a mock root cannot.
# packaging/README.md "Building" carries the full evidence and the rc values.
%bcond_with http3

# There is one build root and one set of compiler invocations, so `--with http3`
# raises the OpenSSL floor (>= 3.5, below) for the WHOLE build -- the base
# binaries included. A base RPM from a `--with http3` build is therefore not the
# same artefact as one from a plain build, and the extra Release component keeps
# the two TELLABLE APART (distinct NEVRA, distinct file names, `rpm -q` names
# the flavour).
#
# What it does NOT do -- measured with rpm.labelCompare(), round 50 -- is stop
# them substituting for each other: 2.65.0-1.http3.el9 sorts strictly NEWER than
# 2.65.0-1.el9 ('h' > 'e' in the first differing Release segment), so in a
# repository holding both, `dnf update` on a plain install would pull the
# http3-flavoured base and `dnf downgrade`/versionlock would be needed to get
# back. No Release format fixes that (1.el9.http3 sorts newer too), so the rule
# is operational and belongs in the release procedure: never publish the two
# base flavours in the same repository. check-assets.sh pins the measured
# ordering so a Release change that silently inverts it is caught.
%if %{with http3}
%global http3_rel .http3
%endif

# Snapshot/tag tarballs alike unpack into <repo>-<version>.
%global upstream_dir Magnus-%{version}

Name:           magnus
# Must equal MAGNUS_VERSION in src/magnus_quic.h. RPM cannot read the tree at
# parse time, so packaging/check-assets.sh compares the two (and the built
# `magnus --version`) and fails on drift instead of shipping a mislabelled RPM.
Version:        2.102.0
Release:        1%{?http3_rel}%{?dist}
Summary:        Native C17/epoll web gateway and reverse proxy

License:        Apache-2.0
URL:            https://github.com/IO-RESPONSE/Magnus
# No upstream tag exists for this version (the newest is v2.7.0) and the HTTP3
# axis this spec requires is not in any tag, so a tag tarball would not build.
# Source0 is the snapshot tarball that packaging/prepare-sources.sh writes into
# %%{_sourcedir}; it unpacks into Magnus-%%{version}/, the same layout a GitHub
# tag tarball uses. Once v%%{version} is tagged and pushed, the release build
# changes this one line (and nothing else) to:
#   Source0:        %%{url}/archive/v%%{version}/%%{name}-%%{version}.tar.gz
Source0:        %{name}-%{version}.tar.gz
Source1:        magnusd.service
Source2:        magnus.sysusers
Source3:        magnus.tmpfiles
Source4:        magnus.conf
Source5:        magnusd-http3.conf
Source6:        magnus-index.html

BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  binutils
BuildRequires:  openssl
# NOT redundant, measured round 50: rpm-build does not require
# redhat-rpm-config, and in a build root without it %%set_build_flags exports an
# EMPTY LDFLAGS plus an %%optflags of just "-O2 -g". The empty export still
# counts as "set" for the Makefile's own `LDFLAGS ?=` default, so the project
# hardening floor is overridden by nothing at all and the resulting RPM shipped
# non-PIE binaries with no BIND_NOW, no -D_FORTIFY_SOURCE and no
# -fstack-protector-strong. With this package present the same build produces
# ET_DYN + full RELRO + BIND_NOW. The %%build hardening guard below is the
# backstop for a --nodeps build; this line is what makes it not fire.
BuildRequires:  redhat-rpm-config
BuildRequires:  systemd-rpm-macros
BuildRequires:  pkgconfig(openssl)
BuildRequires:  pkgconfig(libnghttp2)
BuildRequires:  pkgconfig(zlib)
BuildRequires:  pkgconfig(libzstd)
BuildRequires:  pkgconfig(libbrotlienc)
%if %{with http3}
# NOTE: this floor applies to the whole build root, base binaries included
# (see %%{?http3_rel} at the top of this spec).
BuildRequires:  pkgconfig(openssl) >= 3.5
BuildRequires:  pkgconfig(libngtcp2)
BuildRequires:  pkgconfig(libngtcp2_crypto_ossl)
BuildRequires:  pkgconfig(libnghttp3)
%endif

%{?sysusers_requires_compat}
%{?systemd_requires}

%description
Magnus is a gateway written in C17 on epoll: static files, HTTP/1.1, HTTP/2,
TLS, reverse proxy / load balancing with health checks, gRPC, FastCGI/SCGI/uwsgi
dispatch, L4 TCP/UDP passthrough, response compression and rate limiting. The
magnusd supervisor runs the data-plane worker plus its log, DNS and health
cells, keeps a last-good configuration snapshot and offers reload, drain,
upgrade and shutdown through magnusctl.

This package is built without HTTP/3 (QUIC). The optional magnus-http3 package
provides the HTTP/3-capable binaries.

%if %{with http3}
%package        http3
Summary:        HTTP/3 (QUIC) build of the Magnus data plane
Requires:       %{name}%{?_isa} = %{version}-%{release}
# %%post http3 and %%postun http3 invoke systemctl (daemon-reload / try-restart);
# declare scriptlet ordering explicitly like the base package's %%systemd_requires.
Requires(post): systemd
Requires(postun): systemd

%description    http3
HTTP3=on build of magnus, magnusd and magnusctl, installed beside (not over)
the base binaries in %{_libexecdir}/magnus-http3/. Installing this package adds a
systemd drop-in that makes magnusd.service use them, which enables the
`quic_listen` and `quic_max_connections` configuration keys (the HTTP3=off
binaries of the base package reject them). Linked against libngtcp2,
libngtcp2_crypto_ossl and libnghttp3 from the system; nothing is bundled.
%endif

%prep
%autosetup -n %{upstream_dir}

%build
# Clear ambient shell flags before %%set_build_flags: the macro expands with
# ${CFLAGS:-...} / ${LDFLAGS:-...} defaults, so an exported developer LDFLAGS
# (e.g. carrying a private -Wl,-rpath or lacking redhat-hardened-ld) would
# bypass the distribution %%{optflags}/%%{build_ldflags} macros. Overriding via
# rpmbuild --define 'optflags ...' / 'build_ldflags ...' still works as usual.
unset CFLAGS CXXFLAGS FFLAGS FCFLAGS LDFLAGS LDLIBS
%set_build_flags
# Keep the language level the code is written and tested against; leave
# CPPFLAGS to the Makefile's own -D_GNU_SOURCE (fortification and hardening come
# from the distribution CFLAGS/LDFLAGS, not from the Makefile defaults).
export CFLAGS="${CFLAGS} -std=c17"
export CPPFLAGS="-D_GNU_SOURCE"

# --- body: HTTP3=off, system libraries only ---
%make_build HTTP3=off PROFILE=default all
mkdir -p stage/off
install -p -m 0755 build/magnus build/magnusd build/magnusctl stage/off/
# Guard: the body must not link QUIC. Fails if the HTTP3=off axis is missing.
#
# Scope, stated honestly: only build/magnus compiles the HTTP3 source
# (src/magnus_quic.c with HTTP3=on, src/magnus_quic_stub.c with HTTP3=off) and
# only it links $(LDLIBS); the Makefile's own build/magnusd and build/magnusctl
# recipes compile neither in either mode, so `magnus` is the one binary where
# the ngtcp2/nghttp3 test can actually fire. The other two are still checked --
# it costs nothing and it is exactly the regression (a recipe that starts
# linking them against QUIC) that would otherwise go unnoticed -- but the
# confidence this loop gives about the axis itself comes from `magnus` alone,
# plus the real-parser QUIC rejection in %%check.
#
# The BEGIN/END-GUARD markers are load-bearing: packaging/check-assets.sh
# extracts the blocks between them and runs them verbatim against a development
# build (in both directions, so a guard that cannot fire is caught). Keep them
# plain shell, with no rpmbuild-only construct and no %%{macro} inside.
# BEGIN-GUARD quic-off
for bin in stage/off/magnus stage/off/magnusd stage/off/magnusctl; do
    # Vacuity guard: an empty readelf output (wrong file, readelf failure)
    # would make the QUIC grep below "pass" for anything.
    if ! readelf -d "$bin" | grep -qE 'NEEDED.*libc\.so'; then
        echo "ERROR: $bin has no readable dynamic section; the QUIC guard would be vacuous" >&2
        exit 1
    fi
    if readelf -d "$bin" | grep -E 'NEEDED.*(ngtcp2|nghttp3)'; then
        echo "ERROR: $bin links QUIC libraries; HTTP3=off not honoured by the Makefile" >&2
        exit 1
    fi
done
# END-GUARD quic-off

# RPATH/RUNPATH is a packaging rule about what rpmbuild produces, not about the
# HTTP3 axis, so it is a separate loop: a development build may legitimately
# carry -Wl,-rpath for libraries under the developer's prefix, and
# check-assets.sh runs this loop only with CHECK_BASE_RPATH=1.
# BEGIN-GUARD rpath-off
for bin in stage/off/magnus stage/off/magnusd stage/off/magnusctl; do
    if readelf -d "$bin" | grep -E '\((RPATH|RUNPATH)\)'; then
        echo "ERROR: $bin carries an RPATH/RUNPATH (forbidden in Fedora/EPEL)" >&2
        exit 1
    fi
done
# END-GUARD rpath-off

# Link hardening. Like the RPATH loop this is a property of a PACKAGE build
# (it comes from redhat-rpm-config's %%optflags/%%build_ldflags, BuildRequires'd
# above), not of the HTTP3 axis, so check-assets.sh runs it only together with
# the RPATH guard under CHECK_BASE_RPATH=1 -- a development build from the plain
# Makefile is ET_EXEC and would fail the PIE half for no good reason.
# Measured need: without redhat-rpm-config in the build root this loop is the
# only thing between the repository and a non-PIE, no-BIND_NOW gateway RPM.
# BEGIN-GUARD hardening-off
for bin in stage/off/magnus stage/off/magnusd stage/off/magnusctl; do
    if [ "$(readelf -hW "$bin" | awk '/^ *Type:/ { print $2 }')" != DYN ]; then
        echo "ERROR: $bin is not a position-independent executable (no -pie); the build root lacks the distribution hardening flags" >&2
        exit 1
    fi
    # Fail closed if GNU_STACK is absent or requests executable memory.
    if ! readelf -lW "$bin" | awk '$1 == "GNU_STACK" { seen = 1; if ($7 ~ /E/) exit 1 } END { if (!seen) exit 1 }'; then
        echo "ERROR: $bin needs a non-executable GNU_STACK (NX)" >&2
        exit 1
    fi
    if ! readelf -lW "$bin" | grep -q GNU_RELRO; then
        echo "ERROR: $bin has no GNU_RELRO segment (no -Wl,-z,relro)" >&2
        exit 1
    fi
    if ! readelf -dW "$bin" | grep -qE 'BIND_NOW|FLAGS.*NOW'; then
        echo "ERROR: $bin has no BIND_NOW (no -Wl,-z,now); only partial RELRO" >&2
        exit 1
    fi
done
# END-GUARD hardening-off

%if %{with http3}
# --- subpackage: HTTP3=on, system libraries only ---
make clean
%make_build HTTP3=on PROFILE=default all
mkdir -p stage/on
install -p -m 0755 build/magnus build/magnusd build/magnusctl stage/on/
# The subpackage binaries are shipped too, so they get the same RPATH and
# link-hardening treatment as the base ones (inline, not a BEGIN/END-GUARD
# block: check-assets.sh already covers both properties through the base
# guards, and an HTTP3=on development build is ET_EXEC like any other).
for bin in stage/on/magnus stage/on/magnusd stage/on/magnusctl; do
    if readelf -d "$bin" | grep -E '\((RPATH|RUNPATH)\)'; then
        echo "ERROR: $bin carries an RPATH/RUNPATH (forbidden in Fedora/EPEL)" >&2
        exit 1
    fi
    if [ "$(readelf -hW "$bin" | awk '/^ *Type:/ { print $2 }')" != DYN ]; then
        echo "ERROR: $bin is not a position-independent executable (no -pie)" >&2
        exit 1
    fi
    # Fail closed if GNU_STACK is absent or requests executable memory.
    if ! readelf -lW "$bin" | awk '$1 == "GNU_STACK" { seen = 1; if ($7 ~ /E/) exit 1 } END { if (!seen) exit 1 }'; then
        echo "ERROR: $bin needs a non-executable GNU_STACK (NX)" >&2
        exit 1
    fi
    if ! readelf -lW "$bin" | grep -q GNU_RELRO; then
        echo "ERROR: $bin has no GNU_RELRO segment (no -Wl,-z,relro)" >&2
        exit 1
    fi
    if ! readelf -dW "$bin" | grep -qE 'BIND_NOW|FLAGS.*NOW'; then
        echo "ERROR: $bin has no BIND_NOW (no -Wl,-z,now); only partial RELRO" >&2
        exit 1
    fi
done
# Positive control for the HTTP3=on axis: all three QUIC libraries must be
# there, not just nghttp3 (ngtcp2 and its OpenSSL crypto backend are what
# src/magnus_quic.c actually calls; nghttp3 alone would not prove the axis).
# BEGIN-GUARD quic-on
for lib in libngtcp2 libngtcp2_crypto_ossl libnghttp3; do
    if ! readelf -d stage/on/magnus | grep -qE "NEEDED.*${lib}\.so"; then
        echo "ERROR: stage/on/magnus does not link $lib; HTTP3=on not honoured by the Makefile" >&2
        exit 1
    fi
done
# END-GUARD quic-on
%endif

%install
install -D -p -m 0755 stage/off/magnus   %{buildroot}%{_sbindir}/magnus
install -D -p -m 0755 stage/off/magnusd  %{buildroot}%{_sbindir}/magnusd
install -D -p -m 0755 stage/off/magnusctl %{buildroot}%{_sbindir}/magnusctl

# The shipped unit hardcodes /usr/sbin; rewrite to the real %%{_sbindir}
# (differs from /usr/sbin where bin and sbin are merged at the file level).
install -D -p -m 0644 %{SOURCE1} %{buildroot}%{_unitdir}/magnusd.service
sed -i 's|/usr/sbin/|%{_sbindir}/|g' %{buildroot}%{_unitdir}/magnusd.service
install -D -p -m 0644 %{SOURCE2} %{buildroot}%{_sysusersdir}/magnus.conf
install -D -p -m 0644 %{SOURCE3} %{buildroot}%{_tmpfilesdir}/magnus.conf
install -d -m 0770 %{buildroot}%{_sysconfdir}/magnus
install -D -p -m 0640 %{SOURCE4} %{buildroot}%{_sysconfdir}/magnus/magnus.conf
install -D -p -m 0644 %{SOURCE6} %{buildroot}%{_datadir}/magnus/html/index.html
install -d -m 0750 %{buildroot}%{_sharedstatedir}/magnus
install -d -m 0750 %{buildroot}%{_localstatedir}/log/magnus

%if %{with http3}
install -D -p -m 0755 stage/on/magnus    %{buildroot}%{_libexecdir}/magnus-http3/magnus
install -D -p -m 0755 stage/on/magnusd   %{buildroot}%{_libexecdir}/magnus-http3/magnusd
install -D -p -m 0755 stage/on/magnusctl %{buildroot}%{_libexecdir}/magnus-http3/magnusctl
install -D -p -m 0644 %{SOURCE5} %{buildroot}%{_unitdir}/magnusd.service.d/10-http3.conf
sed -i 's|/usr/libexec/|%{_libexecdir}/|g' %{buildroot}%{_unitdir}/magnusd.service.d/10-http3.conf
%endif

%check
# Packaging smoke test only (the full `make test` needs ports and a live
# stack and is run upstream). Confirm the built binary version agrees with the
# spec and that the shipped default config passes the real parser (its `root`
# exists only after installation, so point it at the tree's copy for the check).
stage/off/magnus --version | grep -Fq ' %{version} '
sed 's|^root = .*|root = %{buildroot}%{_datadir}/magnus/html|' \
    %{SOURCE4} > default-check.conf
stage/off/magnusctl check default-check.conf
# The base build must refuse QUIC keys (the HTTP3=off contract).
openssl req -x509 -newkey rsa:2048 -nodes -keyout test.key -out test.crt -subj /CN=localhost -days 1
cp default-check.conf quic-check.conf
echo "tls_cert = $PWD/test.crt" >> quic-check.conf
echo "tls_key = $PWD/test.key" >> quic-check.conf
echo 'quic_listen = 8443' >> quic-check.conf
if stage/off/magnusctl check quic-check.conf >check.log 2>&1; then
    exit 1
fi
grep -F 'HTTP3=off' check.log
%if %{with http3}
stage/on/magnus --version | grep -Fq ' %{version} '
stage/on/magnusctl check default-check.conf
stage/on/magnusctl check quic-check.conf
%endif

%pre
%sysusers_create_package %{name} %{SOURCE2}

%post
%tmpfiles_create_package %{name} %{SOURCE3}
%systemd_post magnusd.service

%preun
%systemd_preun magnusd.service

%postun
%systemd_postun_with_restart magnusd.service

%if %{with http3}
%post http3
# This subpackage ships only binaries plus the drop-in that points
# magnusd.service at them. A drop-in reaches systemd only after a
# daemon-reload, and reaches the *running* service only after a restart; the
# systemd macros have no %%post counterpart of %%systemd_postun_with_restart, so
# the same pair is written out here. Both install ($1 == 1) and upgrade
# ($1 == 2) need it -- on an upgrade the HTTP3=on binaries under
# %{_libexecdir}/magnus-http3 changed even if the drop-in did not.
# Switching a running magnusd onto the HTTP3=on binaries is always safe in the
# config direction: the HTTP3=on parser accepts every key the HTTP3=off parser
# accepts, plus the quic_* ones.
systemctl daemon-reload >/dev/null 2>&1 || :
systemctl try-restart magnusd.service >/dev/null 2>&1 || :

%postun http3
# $1 >= 1 is an upgrade: the new subpackage's %%post http3 does the
# reload/restart, so nothing to do here.
# $1 == 0 is the final removal: the drop-in is gone, so magnusd.service reverts
# to the base HTTP3=off binaries in %{_sbindir}, whose config parser REJECTS
# quic_listen / quic_max_connections.
#
# This scriptlet deliberately does NOT edit %{_sysconfdir}/magnus/magnus.conf.
# That file is %%config(noreplace) operator state: rewriting it from a scriptlet
# would discard settings the operator may still want (reinstalling the
# subpackage is the normal way back), make `rpm -V magnus` report the config as
# modified, and race with magnusd's own atomic in-place rollback rewrite of the
# very same file. So the two cases are separated instead:
#
#   * No QUIC keys left -> restart onto the base binaries. This is not just
#     safe, it is needed: the running magnusd still executes the images under
#     %{_libexecdir}/magnus-http3 that this removal just deleted, and the unit's
#     ExecReload= is now the base magnusctl, so every later
#     `systemctl reload magnusd` would run the HTTP3=off control binary.
#   * QUIC keys still set -> a restart would fail ExecStartPre (fail-closed by
#     design) and take the gateway down during a package removal. Leave the
#     running process alone and tell the operator exactly what to do; the
#     service keeps serving until they decide.
if [ "$1" -eq 0 ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    if grep -Eqs '^[[:space:]]*quic_(listen|max_connections)[[:space:]]*=' %{_sysconfdir}/magnus/magnus.conf; then
        cat >&2 <<'MAGNUS_HTTP3_WARN'
warning: magnus-http3 was removed while /etc/magnus/magnus.conf still sets
warning: quic_listen or quic_max_connections. The base (HTTP3=off) binaries
warning: reject those keys, so magnusd.service would fail its ExecStartPre
warning: config check. The running magnusd was left untouched and still uses
warning: the removed HTTP/3 binaries. To finish: comment out the quic_* keys,
warning: then run `systemctl restart magnusd`.
MAGNUS_HTTP3_WARN
    else
        systemctl try-restart magnusd.service >/dev/null 2>&1 || :
    fi
fi
%endif

%files
%license LICENSE
%doc README.md
%{_sbindir}/magnus
%{_sbindir}/magnusd
%{_sbindir}/magnusctl
%{_unitdir}/magnusd.service
%{_sysusersdir}/magnus.conf
%{_tmpfilesdir}/magnus.conf
# magnusd rewrites the config in place when it restores the last-good snapshot,
# so the service group needs write access to the directory (see the unit).
%dir %attr(0770,root,magnus) %{_sysconfdir}/magnus
%config(noreplace) %attr(0640,root,magnus) %{_sysconfdir}/magnus/magnus.conf
%dir %{_datadir}/magnus
%dir %{_datadir}/magnus/html
%{_datadir}/magnus/html/index.html
%dir %attr(0750,magnus,magnus) %{_sharedstatedir}/magnus
%dir %attr(0750,magnus,magnus) %{_localstatedir}/log/magnus

%if %{with http3}
%files http3
%license LICENSE
%dir %{_libexecdir}/magnus-http3
%{_libexecdir}/magnus-http3/magnus
%{_libexecdir}/magnus-http3/magnusd
%{_libexecdir}/magnus-http3/magnusctl
%dir %{_unitdir}/magnusd.service.d
%{_unitdir}/magnusd.service.d/10-http3.conf
%endif

%changelog
* Sat Jan 02 2027 Magnus Packaging <ai@magnus.local> - 2.102.0-1
- Release 2.102.0 (RT-231 QUIC stream successor saved before free; RT-232 realpath replaces canonicalize_file_name).

* Sat Jan 02 2027 Magnus Packaging <ai@magnus.local> - 2.101.0-1
+- Release 2.101.0 (RT-225 RPM spec input check procedure without rpmbuild).
+
* Sat Jan 02 2027 Magnus Packaging <ai@magnus.local> - 2.100.0-1
+- Release 2.100.0 (RT-223 pentest harness split-request consumption and distinct port allocation).
+
* Fri Jan 01 2027 Magnus Packaging <ai@magnus.local> - 2.99.0-1
+- Release 2.99.0 (RT-221 empty-config diagnostic, RT-222 redundant extern removal; sanitizer unit run clean).
+
* Fri Jan 01 2027 Magnus Packaging <ai@magnus.local> - 2.98.0-1
+- Release 2.98.0 (RT-219/220 tests secure-coding findings to zero, src+tests count zero).
+
* Fri Jan 01 2027 Magnus Packaging <ai@magnus.local> - 2.97.0-1
+- Release 2.97.0 (RT-217/218 magnus.c unchecked return values to zero, src secure-coding count zero).
+
* Fri Jan 01 2027 Magnus Packaging <ai@magnus.local> - 2.96.0-1
+- Release 2.96.0 (RT-213 active-request gauge leak, RT-215/216 unchecked return values to zero).
+
* Fri Jan 01 2027 Magnus Packaging <ai@magnus.local> - 2.95.0-1
+- Release 2.95.0 (RT-208 HTTP/1.0 hop-by-hop and Keep-Alive max, RT-212 100-continue filtering, RT-214 permission warnings).
+
* Fri Jan 01 2027 Magnus Packaging <ai@magnus.local> - 2.94.0-1
+- Release 2.94.0 (RT-206 cache revalidation, RT-209 admin routing, RT-210 gRPC fixture, RT-211 conditional dates).

* Fri Jan 01 2027 Magnus Packaging <ai@magnus.local> - 2.93.0-1
+- Release 2.93.0 (RT-202 CGI env, RT-203 gRPC media type, RT-204 cache ETag, RT-207 trailer filtering).

* Fri Jan 01 2027 Magnus Packaging <ai@magnus.local> - 2.92.0-1
+- Release 2.92.0 (RT-190R Expect+trailer, RT-196 FastCGI long headers, RT-197 cache stampede, RT-198 prometheus series, RT-199 healthcheck cooldown, RT-200 drain keep-alive, RT-201 SCGI/uWSGI).

* Thu Dec 31 2026 Magnus Packaging <ai@magnus.local> - 2.91.0-1
+- Release 2.91.0 (RT-192 grpc-timeout OWS, RT-193 H2 WINDOW_UPDATE stream error, RT-195 SIGUSR2 ignore, chunk_trailers build repair).

* Thu Dec 31 2026 Magnus Packaging <ai@magnus.local> - 2.90.0-1
+- Release 2.90.0 (RT-181 Expect, RT-185 cache revalidation, RT-186 Connection/OPTIONS, RT-187 request id, RT-188 ratelimit burst, RT-189/190 trailers, RT-191 UDP, RT-194 SNI wildcard, RT-205 Forwarded ratelimit).

* Thu Dec 31 2026 Magnus Packaging <ai@magnus.local> - 2.89.0-1
+- Release 2.89.0 (RT-182 chunked framing, RT-183 TLS cert duplicates and SNI, RT-184 CONNECT and query validation).

* Thu Dec 31 2026 Magnus Packaging <ai@magnus.local> - 2.88.0-1
+- Release 2.88.0 (RT-178 magnus_config checked close, RT-179 TLS Range over-send, RT-180 compression negotiation).

* Thu Dec 31 2026 Magnus Packaging <ai@magnus.local> - 2.87.0-1
+- Release 2.87.0 (RT-172 TLS cert expiry freshness, RT-175 EMFILE 503 classification, RT-177 magnusctl checked cleanup).

* Thu Dec 31 2026 Magnus Packaging <ai@magnus.local> - 2.86.0-1
+- Release 2.86.0 (RT-173 Proxy header dropped from CGI env and SERVER_NAME port stripped, RT-174 SIGXFSZ ignored, RT-176 cache Age and admin 405 Allow headers).

* Thu Dec 31 2026 Magnus Packaging <ai@magnus.local> - 2.86.0-1
+- Release 2.86.0 (RT-170 control bytes in HTTP/2 and HTTP/3 header values rejected, RT-171 canonical proxy target shared by built-in and route proxy modes).

* Thu Dec 31 2026 Magnus Packaging <ai@magnus.local> - 2.84.0-1
+- Release 2.84.0 (RT-166 header 431 / URI 414 limits and ALPN selection, RT-168 HTTP/3 Content-Length stream isolation and HTTP/2 PRIORITY stream-0 GOAWAY).

* Wed Dec 30 2026 Magnus Packaging <ai@magnus.local> - 2.83.0-1
+- Release 2.83.0 (RT-167 static directory index and slow-client 408, RT-169 rate-limit millisecond refill and Retry-After, IPv6 test harness quote fix).

* Wed Dec 30 2026 Magnus Packaging <ai@magnus.local> - 2.82.0-1
+- Release 2.82.0 (RT-162 magnusd.c D-class, RT-163 gRPC timeout/status, RT-164 Vary/cache compression, RT-165 stream/udp bind and PROXY destination).

* Wed Dec 30 2026 Magnus Packaging <ai@magnus.local> - 2.81.0-1
+- Release 2.81.0 (RT-159 TLS pending-plaintext stall, RT-160 WebSocket 101 frame preservation/validation, RT-161 CGI Location/Content-Length handling).

* Wed Dec 30 2026 Magnus Packaging <ai@magnus.local> - 2.80.0-1
- Release 2.80.0 (RT-156 upstream 1xx interim responses, RT-158 affinity cookie Secure/bare-LF 400).

* Wed Dec 30 2026 Magnus Packaging <ai@magnus.local> - 2.79.0-1
- Release 2.79.0 (RT-150 H2/H3 auth gating audit, RT-152 RT-93 harness race, RT-154 secure-coding sweep 1, RT-155 client cache directives/OPTIONS */absolute-form).

* Wed Dec 30 2026 Magnus Packaging <ai@magnus.local> - 2.78.0-1
- Release 2.78.0 (RT-146 trailer propagation, RT-147 H3 body streaming, RT-151 cert expiry warnings, RT-153 cache invalidation).

* Wed Dec 30 2026 Magnus Packaging <ai@magnus.local> - 2.77.0-1
- Release 2.77.0 (RT-148 soak verification, RT-149 rpmbuild real-build fixes).

* Tue Dec 29 2026 Magnus Packaging <ai@magnus.local> - 2.76.0-1
- Release 2.76.0 (RT-142 error diagnostics/431, RT-143 conditional requests, RT-144 H2 control-frame limits).

* Tue Dec 29 2026 Magnus Packaging <ai@magnus.local> - 2.75.0-1
- Release 2.75.0 (RT-138 affinity cookie MAC, RT-141 slow-read write deadline).

* Tue Dec 29 2026 Magnus Packaging <ai@magnus.local> - 2.74.0-1
- Release 2.74.0 (RT-139 Accept-Encoding q-values, RT-140 QUIC bind address).

* Tue Dec 29 2026 Magnus Packaging <ai@magnus.local> - 2.73.0-1
- Release 2.73.0 (RT-134 cache-key poisoning, RT-135 websocket/CGI headers, RT-137 Expect 100-continue).

* Tue Dec 29 2026 Magnus Packaging <ai@magnus.local> - 2.72.0-1
- Release 2.72.0 (RT-136 method token 405, H2 concurrent stream cap, explicit /healthz route).

* Tue Dec 29 2026 Magnus Packaging <ai@magnus.local> - 2.71.0-1
- Release 2.71.0 (RT-131 upstream HTTP/1.1 chunked, RT-132 chunked request bodies, RT-133 upstream early close).

* Mon Dec 28 2026 Magnus Packaging <ai@magnus.local> - 2.70.0-1
- Release 2.70.0 (RT-128 proxy header forwarding, RT-129 static dotfile/Range/MIME, RT-130 conditional 304).

* Mon Dec 28 2026 Magnus Packaging <ai@magnus.local> - 2.69.0-1
- Release 2.69.0 (RT-124 deny case/backslash, RT-125 fragment/Vary, RT-127 config reconciliation).

* Mon Dec 28 2026 Magnus Packaging <ai@magnus.local> - 2.68.0-1
- Release 2.68.0 (RT-126 magnusctl finite control-plane waits).

* Mon Dec 28 2026 Magnus Packaging <ai@magnus.local> - 2.67.0-1
- Release 2.67.0 (RT-122 inherited-fd sweep edges, RT-123 in-service certificate expiry reporting, packaging NX guard).

* Mon Dec 28 2026 Magnus Packaging <ai@magnus.local> - 2.66.0-1
- Release 2.66.0 (RT-121 inherited fd closure, RT-82 deterministic pentest waits, rpmbuild packaging hardening, benchmark dispersion).

* Mon Dec 28 2026 Magnus Packaging <ai@magnus.local> - 2.65.0-1
- Release 2.65.0 (RT-120 magnusctl check certificate validity warnings, deterministic M4/h2ops rate-limit tests).

* Mon Dec 28 2026 Magnus Packaging <ai@magnus.local> - 2.64.0-1
- Release 2.64.0 (RT-119 magnusctl check loads TLS material, deterministic rate-limit tests).

* Mon Dec 28 2026 Magnus Packaging <ai@magnus.local> - 2.63.0-1
- Release 2.63.0 (RT-118 TLS material caps, encrypted-key and CRL-only CA refusal, bench baseline).

* Mon Dec 28 2026 Magnus Packaging <ai@magnus.local> - 2.62.0-1
- Release 2.62.0 (RT-117 TLS memory-BIO loading, finite magnusctl opens, packaging first-start check).

* Sun Dec 27 2026 Magnus Packaging <ai@magnus.local> - 2.61.0-1
- Release 2.61.0 (RT-116 audit one-line guarantee, bounded config/cert reads, RT-92 drain test fix).

* Sun Dec 27 2026 Magnus Packaging <ai@magnus.local> - 2.60.0-1
- Release 2.60.0 (RT-113 log-cell abandon accounting, RT-115 audit-log bounded write).

* Sun Dec 27 2026 Magnus Packaging <ai@magnus.local> - 2.59.0-1
- Release 2.59.0 (RT-112 log-cell relay heartbeat, request-context cost).

* Sun Dec 27 2026 Magnus Packaging <ai@magnus.local> - 2.58.0-1
- Release 2.58.0 (RT-111 diagnostic output contract, core-pinned pair measurement).

* Sun Dec 27 2026 Magnus Packaging <ai@magnus.local> - 2.57.0-1
- Release 2.57.0 (RT-110 stderr fallback, bench split mode).

* Sun Dec 27 2026 Magnus Packaging <ai@magnus.local> - 2.56.0-1
- Release 2.56.0 (RT-109 cross red-team, performance regression harness).

* Sun Dec 27 2026 Magnus Packaging <ai@magnus.local> - 2.55.0-1
- Release 2.55.0 (RT-105..108 cross red-team, static-analysis sweep).
  Version follows the tree MAGNUS_VERSION.

* Sun Dec 27 2026 Magnus Packaging <ai@magnus.local> - 2.54.0-1
- Release 2.54.0 (packaging PKG-1..6 fixes, RT-101..104 compatibility
  verification). Version follows the tree MAGNUS_VERSION.

* Sun Dec 27 2026 Magnus Packaging <ai@magnus.local> - 2.53.0-1
- Version follows the tree (MAGNUS_VERSION 2.53.0); check-assets.sh now fails on
  spec/tree/binary version drift instead of trusting a hardcoded string.
- Source0 is the prepare-sources.sh snapshot tarball (no v2.53.0 tag exists and
  no tag carries the HTTP3 axis), so the documented build path works as written.
- magnus-http3: added %%post (daemon-reload + try-restart) and made %%postun do
  what its comment promises, without editing the operator's %%config file.
- Build guards: documented their real scope, added a vacuity check and the
  ngtcp2/ngtcp2_crypto_ossl positive controls for HTTP3=on.
- `--with http3` base RPMs get a distinct Release (.http3): one build root means
  its OpenSSL floor applies to the base binaries too.
