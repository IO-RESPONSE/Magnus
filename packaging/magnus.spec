# Internal packaging candidate only. Proprietary LICENSE blocks submission.
# Requires the HTTP3=on|off build axis (round 36). It IS present in this tree
# (Makefile + src/magnus_quic_stub.c) but not in any published git tag, which is
# why Source0 is a snapshot tarball and not a tag tarball -- see below and
# packaging/README.md "Building".
# magnus (HTTP3=off) needs nghttp2 development headers from EL9 CRB.
# Stock 1.43 lacks the required nghttp2_session_mem_recv2 API.
# Optional magnus-http3 (HTTP3=on) additionally needs ngtcp2 and its
# OpenSSL backend from EPEL plus a packaged pkgconfig(libnghttp3)
# provider. Do not assume one exists on EL. Never use private RPATHs.
# Confirm tag and archive layout before release.
%bcond_with http3

# There is one build root and one set of compiler invocations, so `--with http3`
# raises the OpenSSL floor (>= 3.5, below) for the WHOLE build -- the base
# binaries included. A base RPM from a `--with http3` build is therefore not the
# same artefact as one from a plain build; the extra Release component keeps the
# two from silently substituting for each other in a repository.
%if %{with http3}
%global http3_rel .http3
%endif

# Snapshot/tag tarballs alike unpack into <repo>-<version>.
%global upstream_dir Magnus-%{version}

Name:           magnus
# Must equal MAGNUS_VERSION in src/magnus_quic.h. RPM cannot read the tree at
# parse time, so packaging/check-assets.sh compares the two (and the built
# `magnus --version`) and fails on drift instead of shipping a mislabelled RPM.
Version:        2.56.0
Release:        1%{?http3_rel}%{?dist}
Summary:        Native C17/epoll web gateway and reverse proxy

License:        LicenseRef-Magnus-Proprietary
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
%set_build_flags
# Keep the language level the code is written and tested against; leave
# CPPFLAGS to the Makefile's own -D_GNU_SOURCE (fortification and hardening come
# from the distribution CFLAGS/LDFLAGS, not from the Makefile defaults).
export CFLAGS="${CFLAGS} -std=c17"
export CPPFLAGS="-D_GNU_SOURCE"

# --- body: HTTP3=off, system libraries only ---
%make_build HTTP3=off all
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
# check-assets.sh therefore does not run this one.
for bin in stage/off/magnus stage/off/magnusd stage/off/magnusctl; do
    if readelf -d "$bin" | grep -E '\((RPATH|RUNPATH)\)'; then
        echo "ERROR: $bin carries an RPATH/RUNPATH (forbidden in Fedora/EPEL)" >&2
        exit 1
    fi
done

%if %{with http3}
# --- subpackage: HTTP3=on, system libraries only ---
make clean
%make_build HTTP3=on all
mkdir -p stage/on
install -p -m 0755 build/magnus build/magnusd build/magnusctl stage/on/
for bin in stage/on/magnus stage/on/magnusd stage/on/magnusctl; do
    if readelf -d "$bin" | grep -E '\((RPATH|RUNPATH)\)'; then
        echo "ERROR: $bin carries an RPATH/RUNPATH (forbidden in Fedora/EPEL)" >&2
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
# stack and is run upstream). The shipped default config must pass the real
# parser; its `root` is a path that exists only after installation, so point it
# at the tree's copy for the check.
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
