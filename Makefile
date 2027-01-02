QUIC_INSECURE = 1
export QUIC_INSECURE
MAGNUS_TEST_INSECURE = 1
export MAGNUS_TEST_INSECURE
CC ?= cc
CFLAGS ?= -O2 -pipe -std=c17 -Wall -Wextra -Werror -Wpedantic
CPPFLAGS ?= -D_GNU_SOURCE -D_FORTIFY_SOURCE=2
LDFLAGS ?= -Wl,-z,relro,-z,now
# ngtcp2/ngtcp2_crypto_ossl/nghttp3 (Phase 4, roadmap): see
# docs/phase4-http3-quic-dependency-evaluation.md for why this stack and
# docs/phase4-spike-results.md for it verified working against this
# host's OpenSSL. EPEL packages ngtcp2/ngtcp2-crypto-ossl for EL10;
# nghttp3 has no EL package and needs a source build. The Dockerfile's
# own Debian 13 builder needs ngtcp2 built from source too (instead of
# its apt package): Debian's version (1.11.0) is below the >=1.12.0
# floor libngtcp2_crypto_ossl needs for OpenSSL 3.5+ -- see Dockerfile.
# nghttp3 joined this list in 4b (HTTP/3 request/response, src/
# magnus_quic.c) -- 4a linked nothing from it (confirmed via the
# shipped binary's own dynamic dependency list), per Section 5's own
# "record a dependency when it's actually adopted, not before" rule.
# -lzstd joined in 2a-5 (Zstandard response compression,
# src/magnus_compression.c) -- its runtime library was already bundled
# into the Docker image (Dockerfile's own libzstd.so.1 copy predates
# this: a transitive OpenSSL 3.5+ dependency, unused by Magnus's own
# code until now), so this is a build-time-only addition for the image,
# not a new runtime footprint. -lbrotlienc/-lbrotlicommon joined in 2a-6
# (Brotli response compression) -- unlike zstd, this *does* add two new
# runtime libraries to the image (Dockerfile's own new cp -L lines);
# only the encoder is linked, never the decoder (libbrotlidec), since
# Magnus only ever compresses, never decompresses, a response body.
LDLIBS ?= -lssl -lcrypto -lpthread -lnghttp2 -lz -lzstd -lbrotlienc \
          -lbrotlicommon $(HTTP3_LIBS)

# HTTP3=off needs neither QUIC headers nor libraries, including for make test.
HTTP3 ?= on
ifeq ($(HTTP3),on)
HTTP3_LIBS := -lngtcp2 -lngtcp2_crypto_ossl -lnghttp3
HTTP3_SOURCE := src/magnus_quic.c
HTTP3_CLIENT := build/quic-handshake-check
HTTP3_UNIT := build/test-rt215
else ifeq ($(HTTP3),off)
override CPPFLAGS += -DMAGNUS_NO_HTTP3
HTTP3_SOURCE := src/magnus_quic_stub.c
else
$(error HTTP3 must be on or off)
endif

SOURCES := src/magnus.c src/magnus_base64.c src/magnus_cache.c \
           src/magnus_cell.c src/magnus_cell_proto.c src/magnus_diag.c \
           src/magnus_epoll.c \
           src/magnus_compression.c \
           src/magnus_config.c src/magnus_dns.c src/magnus_fastcgi.c \
           src/magnus_fdguard.c \
           src/magnus_h2.c \
           src/magnus_http.c src/magnus_phase.c src/magnus_policy.c \
           src/magnus_proxy.c $(HTTP3_SOURCE) src/magnus_realip.c \
           src/magnus_route.c src/magnus_scgi.c src/magnus_sni.c \
           src/magnus_tls_pem.c \
           src/magnus_uwsgi.c src/magnus_ws.c
OBJECTS := $(SOURCES:src/%.c=build/%.o)

# ---- Build profile (roadmap R4/R5) ---------------------------------
# What a build asserts about its own authentication posture. The full
# rationale is magnus_auth_profile_t's doc comment in src/magnus_phase.h;
# the short form:
#
#   PROFILE=default   (the default) No assertion. Identical in every
#                     respect to every build before this knob existed:
#                     no -D is added, so src/magnus.c compiles with
#                     MAGNUS_AUTH_PROFILE undefined, which magnus_phase.h
#                     defines to MAGNUS_AUTH_PROFILE_OFF.
#   PROFILE=off       The same behaviour, stated explicitly, so a
#                     deployment can record the choice rather than
#                     inherit it. Differs from `default` only in that it
#                     compiles the constant in by hand.
#   PROFILE=required  Fail closed at startup: build/magnus refuses to
#                     start at all if no MAGNUS_PHASE_AUTH hook is
#                     registered by the end of main()'s registration
#                     block. A shipped build registers none, so a plain
#                     `make PROFILE=required` produces a binary that
#                     deliberately will not boot -- that is the point: it
#                     is for a build that also links an Auth cell, and it
#                     turns "the hook silently did not register" from a
#                     gateway that admits everything into a start
#                     failure.
#
# Only src/magnus.c reads the macro (main()'s startup gate), so only its
# object carries the -D -- everything else, src/magnus_phase.c's policy
# function included, is compiled once and is profile-agnostic. That is
# also why tests/test-auth-profile.c can exercise both profiles in a
# single process.
PROFILE ?= default
ifeq ($(PROFILE),default)
PROFILE_CPPFLAGS :=
else ifeq ($(PROFILE),off)
PROFILE_CPPFLAGS := -DMAGNUS_AUTH_PROFILE=MAGNUS_AUTH_PROFILE_OFF
else ifeq ($(PROFILE),required)
PROFILE_CPPFLAGS := -DMAGNUS_AUTH_PROFILE=MAGNUS_AUTH_PROFILE_REQUIRED
else
$(error PROFILE must be one of: default, off, required (got '$(PROFILE)'))
endif

.PHONY: all clean test sanitize tsan FORCE
all: build/magnus build/magnusd build/magnusctl

# Switching PROFILE must rebuild build/magnus.o: the macro reaches the
# preprocessor only, so neither the .c nor any .d would otherwise look
# stale and `make PROFILE=required` after a plain `make` would silently
# relink the old object. The stamp holds the profile name and is
# rewritten only when it actually changes, so a repeat build of the same
# profile is still a no-op.
FORCE:
build/profile.stamp: FORCE
	@mkdir -p build
	@printf '%s\n' '$(PROFILE)' | cmp -s - $@ || printf '%s\n' '$(PROFILE)' >$@
build/magnus.o: build/profile.stamp

# Recompile every consumer of the HTTP3 flag on a mode switch.
build/http3.stamp: FORCE
	@mkdir -p build
	@printf '%s\n' '$(HTTP3)' | cmp -s - $@ || printf '%s\n' '$(HTTP3)' >$@
build/magnus.o build/magnus_config.o build/magnusd build/magnusctl \
build/magnus-phase-block.o build/magnus-phase-block-required.o \
build/magnus-profile-required.o build/magnus-profile-off.o \
build/test-config build/fuzz-config: build/http3.stamp

# Full test suite built with ASan+UBSan instead of the normal optimized
# build. Enforce -O1 -g and -fno-sanitize-recover=all with halt_on_error
# so any ASan/LSan/UBSan finding immediately aborts the run (non-zero rc)
# while avoiding -O0 timing distortion and keeping _FORTIFY_SOURCE active.
SANITIZE_ASAN_OPTIONS ?= detect_leaks=1:detect_stack_use_after_return=1:check_initialization_order=1:strict_init_order=1:abort_on_error=1:halt_on_error=1
SANITIZE_UBSAN_OPTIONS ?= print_stacktrace=1:halt_on_error=1:report_error_type=1
TSAN_OPTIONS ?= halt_on_error=1:second_deadlock_stack=1:history_size=7

# cycle2042: the one -D this target MUST add. magnusd polices each cell's
# RSS against a 12/14/16 MiB budget (MAGNUSD_CELL_RSS_*_KB in
# src/magnusd.c), and the AddressSanitizer runtime plus its shadow map
# add ~5 MiB of residency to every process before any cell code runs --
# measured 16.7-17.0 MiB for the log/dns/health cells here against a
# 16 MiB kill line. Without this override a `make sanitize` watches
# magnusd kill and respawn all three cells in a loop, and
# tests/test-control-plane.sh fails inside the log-cell kill -9 section
# ("kill: No such process") because the supervisor replaced the pid
# under it -- an artifact of the instrumentation, not a finding. The
# three constants are #ifndef-guarded for exactly this; the product
# build's defaults are untouched (a plain `make` still compiles
# 12/14/16 MiB), and the budget is still enforced here, just at a floor
# that leaves room for the runtime. tests/test-sanitize-target.sh pins
# the pairing so neither half can drift away from the other.
SANITIZE_CELL_RSS_CPPFLAGS ?= \
	-DMAGNUSD_CELL_RSS_WARN_KB="(32 * 1024)" \
	-DMAGNUSD_CELL_RSS_HARD_KB="(40 * 1024)" \
	-DMAGNUSD_CELL_RSS_KILL_KB="(48 * 1024)"

sanitize:
	$(MAKE) clean
	ASAN_OPTIONS="$(SANITIZE_ASAN_OPTIONS)" \
	UBSAN_OPTIONS="$(SANITIZE_UBSAN_OPTIONS)" \
	$(MAKE) test \
		CPPFLAGS="$(CPPFLAGS) $(SANITIZE_CELL_RSS_CPPFLAGS)" \
		CFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -std=c17 -Wall -Wextra -Wpedantic" \
		LDFLAGS="$(LDFLAGS) -fsanitize=address,undefined"

# ThreadSanitizer, scoped to magnus_dns.c: the only module in this
# codebase with more than one thread ever touching shared state (its own
# request/result queues, behind its own mutex -- the worker thread never
# touches anything outside magnus_dns.c; only the main thread's
# magnus_dns_drain_results() callback reaches into the rest of magnus.c,
# so that boundary is where any race would have to be). ASan/UBSan and
# TSan instrumentation cannot be linked into the same binary, hence a
# separate target rather than folding this into `sanitize`.
tsan:
	mkdir -p build
	$(CC) $(CPPFLAGS) -O1 -g -fsanitize=thread -fno-omit-frame-pointer -std=c17 -Wall -Wextra -Wpedantic \
		-Isrc tests/test-dns.c src/magnus_dns.c $(LDFLAGS) -fsanitize=thread -lpthread \
		-o build/test-dns-tsan
	TSAN_OPTIONS="$(TSAN_OPTIONS)" ./build/test-dns-tsan

build/magnus: $(OBJECTS)
	$(CC) $(OBJECTS) $(LDFLAGS) $(LDLIBS) -o $@

build/%.o: src/%.c
	mkdir -p build
	$(CC) $(CPPFLAGS) $(if $(filter $@,build/magnus.o),$(PROFILE_CPPFLAGS)) \
		$(CFLAGS) -MMD -MP -c $< -o $@

# Cross-review H-1 end-to-end harness: a second magnus binary, identical
# to build/magnus in every respect except that src/magnus.c is compiled
# with -DMAGNUS_PHASE_BLOCK_TEST, which registers two deliberately
# *blocking* phase hooks (one on MAGNUS_PHASE_INGRESS, one on
# MAGNUS_PHASE_ROUTE -- see magnus_phase_block_test_ingress()/_route()).
# tests/test-phase-wiring.sh drives all four protocol entry points
# (HTTP/1.1, TLS+ALPN h2, cleartext h2c, HTTP/3) against it and asserts
# the same blocked response from every one of them. Without this, H-1's
# fix is unobservable end to end: the single hook a shipped build
# registers (request-trace) never blocks anything, so a protocol that
# bypasses the phase pipeline entirely looks exactly like one that runs
# it. Only magnus.c is affected by the define, so the other twenty
# objects are reused from the ordinary build rather than recompiled.
build/magnus-phase-block.o: src/magnus.c
	mkdir -p build
	$(CC) $(CPPFLAGS) -DMAGNUS_PHASE_BLOCK_TEST $(CFLAGS) -MMD -MP -c $< -o $@

build/magnus-phase-block: build/magnus-phase-block.o \
		$(filter-out build/magnus.o,$(OBJECTS))
	$(CC) $^ $(LDFLAGS) $(LDLIBS) -o $@

-include build/magnus-phase-block.d

# Build-profile end-to-end harness (roadmap R4/R5), three more magnus
# binaries built the same way build/magnus-phase-block is -- only
# src/magnus.c is recompiled, with a profile (and, for one of them, the
# block-test hooks) baked in; the other objects are reused. They exist
# because the profile is a *build* property: the only way to assert
# "PROFILE=required refuses to boot with no AUTH hook, PROFILE=off and
# the default do not" is to have all three artifacts on disk at once.
# tests/test-auth-profile.sh drives them; tests/test-auth-profile.c
# covers the policy function itself without a server.
#
#   magnus-profile-required       required + the shipped hook set (zero
#                                 AUTH hooks) -> must refuse to start.
#   magnus-profile-off            off, explicitly + the shipped hook set
#                                 -> must start and behave exactly like
#                                 build/magnus.
#   magnus-phase-block-required   required + -DMAGNUS_PHASE_BLOCK_TEST
#                                 (which registers one AUTH hook) ->
#                                 must start and serve normally, i.e.
#                                 required is satisfiable, not merely
#                                 refusing.
#
# None of these depend on build/profile.stamp: their profile comes from
# the recipe itself, not from $(PROFILE), so `make test` builds the same
# three binaries whatever profile the tree was last built under.
build/magnus-profile-required.o: src/magnus.c
	mkdir -p build
	$(CC) $(CPPFLAGS) -DMAGNUS_AUTH_PROFILE=MAGNUS_AUTH_PROFILE_REQUIRED \
		$(CFLAGS) -MMD -MP -c $< -o $@

build/magnus-profile-required: build/magnus-profile-required.o \
		$(filter-out build/magnus.o,$(OBJECTS))
	$(CC) $^ $(LDFLAGS) $(LDLIBS) -o $@

build/magnus-profile-off.o: src/magnus.c
	mkdir -p build
	$(CC) $(CPPFLAGS) -DMAGNUS_AUTH_PROFILE=MAGNUS_AUTH_PROFILE_OFF \
		$(CFLAGS) -MMD -MP -c $< -o $@

build/magnus-profile-off: build/magnus-profile-off.o \
		$(filter-out build/magnus.o,$(OBJECTS))
	$(CC) $^ $(LDFLAGS) $(LDLIBS) -o $@

build/magnus-phase-block-required.o: src/magnus.c
	mkdir -p build
	$(CC) $(CPPFLAGS) -DMAGNUS_PHASE_BLOCK_TEST \
		-DMAGNUS_AUTH_PROFILE=MAGNUS_AUTH_PROFILE_REQUIRED \
		$(CFLAGS) -MMD -MP -c $< -o $@

build/magnus-phase-block-required: build/magnus-phase-block-required.o \
		$(filter-out build/magnus.o,$(OBJECTS))
	$(CC) $^ $(LDFLAGS) $(LDLIBS) -o $@

-include build/magnus-profile-required.d
-include build/magnus-profile-off.d
-include build/magnus-phase-block-required.d

# Header-dependency tracking for the rule above: without this, editing a
# .h with no matching same-day .c change left `make` reporting "Nothing
# to be done" while a stale .o (compiled against the old struct layout)
# stayed linked into build/magnus -- a real incident, not a hypothetical
# one: magnus_policy.h's magnus_endpoint_t gained a field (TLS-upstream
# support, roadmap 1e-3) while magnus_policy.c itself never mentions TLS
# and so was never touched, and `make` alone did not know to recompile
# it -- silently corrupting every offset src/magnus_policy.c and
# src/magnus.c compute into the shared magnus_cluster_t global relative
# to each other. -MMD -MP emits build/%.d alongside build/%.o listing
# every header a given .c actually pulled in; `-include` below folds
# those back in as extra prerequisites so a header-only edit now forces
# exactly the .o files that need it, same as a .c edit always has.
# Silently ignored (`-include`, not `include`) before any .o has been
# built once to generate a first .d.
-include $(OBJECTS:.o=.d)

build/magnusd: src/magnusd.c src/magnus_cell.c src/magnus_cell_proto.c src/magnus_epoll.c \
		src/magnus_cell.h src/magnus_cell_proto.h src/magnus_epoll.h \
		src/magnus_diag.c src/magnus_diag.h \
		src/magnus_config.c src/magnus_config.h src/magnus_tls_pem.h \
		src/magnus_fdguard.c src/magnus_fdguard.h \
		src/magnus_route.c src/magnus_http.c src/magnusd_protocol.h \
		src/magnus_strcopy.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc src/magnusd.c src/magnus_cell.c \
		src/magnus_cell_proto.c src/magnus_epoll.c src/magnus_diag.c \
		src/magnus_config.c src/magnus_fdguard.c \
		src/magnus_route.c src/magnus_http.c $(LDFLAGS) -lssl -lcrypto -o $@

# cycle0231 RT-119: magnusctl now links the TLS loaders (and therefore
# -lssl -lcrypto) so that `magnusctl check` loads the certificate, key
# and CA bundle a config names instead of only stat()ing them -- fifteen
# measured configurations used to pass here and then stop the worker.
# The package pays nothing for it: build/magnus and build/magnusd in this
# same Makefile already link both and ship in the same RPM, so the
# generated ELF dependency is one the package already has. Still no
# QUIC and no $(LDLIBS) here -- packaging/magnus.spec's quic-off guard
# checks this binary too.
# cycle0631 RT-154: src/magnus_diag.c joins this link. magnusctl's 39
# diagnostics were plain fprintf(stderr, ...) whose return value was
# dropped at every site -- the shape SECURE-CODING.md forbids and a
# source scanner reports once per call. They are magnus_diag() now, the
# same writer build/magnusd already uses for the same purpose (its own
# recipe above links the same file), which returns void and so leaves
# nothing unchecked. No new library: magnus_diag.c needs none.
build/magnusctl: src/magnusctl.c src/magnus_config.c src/magnus_config.h \
		src/magnus_diag.c src/magnus_diag.h \
		src/magnus_strcopy.h \
		src/magnus_tls_pem.c src/magnus_tls_pem.h \
		src/magnus_fdguard.c src/magnus_fdguard.h \
		src/magnus_route.c src/magnus_http.c src/magnusd_protocol.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc src/magnusctl.c src/magnus_config.c \
		src/magnus_diag.c \
		src/magnus_tls_pem.c src/magnus_fdguard.c \
		src/magnus_route.c src/magnus_http.c $(LDFLAGS) -lssl -lcrypto \
		-o $@

# Cross-review H-1 static wiring guard (the first nine lines of the
# recipe below, right after the existing epoll_ctl one): the phase
# pipeline must stay wired into EVERY protocol dispatcher, not just
# HTTP/1.1 -- magnus_phase_admit() call sites in src/magnus.c
# (magnus_dispatch_request for HTTP/1.1, magnus_h2_dispatch for h2/h2c,
# plus the magnus_h1_reject_early INGRESS tail) and one per blocking
# phase in src/magnus_quic.c (magnus_quic_http_dispatch for HTTP/3). Deleting or forgetting one is exactly the H-1 bug;
# adding a fourth protocol must update these counts deliberately rather
# than by accident. The final `! grep` forbids any dispatcher from going
# back to calling the raw run loop against an engine of its own instead
# of the shared magnus_phase_admit()/magnus_phase_notify() entry points.
# tests/test-phase-wiring.sh proves the same thing behaviourally; this
# catches it a few seconds earlier and without a server.
#
# Cycle1631's follow-up round added the MAGNUS_PHASE_AUTH lines: the
# authentication/authorization-policy admission point exists on exactly
# the same three dispatchers ROUTE does (2 in src/magnus.c for HTTP/1.1
# and h2/h2c, 1 in src/magnus_quic.c for HTTP/3) -- never on the
# early-reject tails, which answer before routing and so never reach it
# on any protocol. The magnus_phase_request_credential() counts pin that
# each of those three seeds the shared view's Authorization-presence bit
# (a call site that forgets it would quietly report "no credential" for
# every request on its protocol -- fail-open for a hook that admits on
# credential presence), and the magnus_phase_denial() counts pin that
# all three resolve a denial through the one shared mapping instead of
# hard-coding a status of their own. tests/test-auth-phase.sh carries
# the behavioural half.
#
# The Auth-0 follow-up round (roadmap R4/R5) adds the
# magnus_phase_request_context()/decision.route_index counts, which are
# the same guard one layer up: the shared view's authority, effective
# client address and matched-route identifier must be seeded at all
# three AUTH call sites and from the shared routing decision, never
# re-derived per protocol. A protocol that drops the call hands every
# host-, peer- or route-keyed hook an empty string and a "no route"
# identifier, which such a hook reads as "no match -> admit": fail
# *open*, and indistinguishable from a legitimately allowed request
# from outside. tests/test-auth-view.sh carries the behavioural half
# (including the 503 fail-open detector that makes a missing call
# visible per protocol).
#
# The cycle2031 auth follow-up adds four more of the same kind. The
# `decision.route_name` counts extend the matched-route-identifier guard
# above to its *preferred* half: all three AUTH call sites must seed the
# route's configured name alongside its index, or a hook keyed on a name
# sees "" on one protocol and admits -- fail open again, one field over.
# The `if (magnus_http_auth_malformed(` counts pin the unified credential
# admission to exactly the same three dispatchers and nowhere else: two in
# src/magnus.c (HTTP/1.1 and h2/h2c), one in src/magnus_quic.c (HTTP/3).
# Dropping one brings back exactly the divergence the rule removed -- a
# duplicate/empty/OWS-only Authorization refused on two protocols and
# served on the third -- and adding a fourth site would mean a route kind
# deciding it for itself again. tests/test-auth-credential-reject.sh and
# tests/test-auth-route-name.sh carry the behavioural halves. The two
# `define ... 64` lines pin MAGNUS_ROUTE_NAME_MAX and its deliberate copy
# MAGNUS_PHASE_ROUTE_NAME_MAX to the same value: src/magnus_phase.h stays
# standalone (it is compiled with no route machinery at all by
# tests/test-phase.c), so the only thing keeping a configured name from
# silently truncating on its way into the shared view is that these two
# numbers agree.
#
# The `magnus_phase_profile_check(MAGNUS_AUTH_PROFILE` count pins the
# build-profile startup gate itself to exactly one call site, in main():
# a second one would mean a second place to get the ordering (before the
# readiness byte, before the reactor) wrong, and zero means a
# PROFILE=required build that boots anyway -- the exact failure the
# profile exists to prevent. tests/test-auth-profile.sh is the
# behavioural half.
#
# The last two: `out->route_index = ` twice pins magnus_route_decide()
# writing the identifier in both of its two places -- the
# MAGNUS_PHASE_ROUTE_NONE default right after the memset() and the
# matched index in the loop -- since dropping the first turns "no route
# matched" into "route 0 matched" for every unrouted request, and
# dropping the second reports "no route" for every routed one. The final
# `! grep` keeps the credential itself out of the shared view: the view
# is copied into *every* registered hook on every phase, log and trace
# hooks included, so an `Authorization` or `Cookie` value stored in it
# is one hook away from the access log (src/magnus_phase.h's own
# has_credential comment, docs/auth-phase.md section 2). A presence bit
# is deliberately all it carries.
#
# Cycle1631 added the MAGNUS_PHASE_RESPONSE half of the same guard.
# RESPONSE is blocking too now, and runs through
# magnus_phase_admit_once() at exactly two places in src/magnus.c
# (magnus_h1_response_admit for HTTP/1.1, magnus_h2_submit_response for
# h2/h2c) and one in src/magnus_quic.c (magnus_quic_submit_response).
# The HTTP/1.1 gate is in turn reached from exactly five response-head
# sites -- magnus_serve_cached_response, the reverse-proxy header-submit
# gate in magnus_proxy_receive_headers, magnus_prepare_file_response
# (covering the streaming-compressed shape too), magnus_prepare_response
# and, since cycle1831, magnus_gateway_submit_response -- which is the
# fifth count below, and those five are now every writer of an HTTP/1.1
# response head with no exceptions left.
#
# Cycle1831 closed the one gap 2.28.0 shipped with: the FastCGI, SCGI and
# uwsgi finish paths each wrote their own response head, so there was no
# single pre-submit point to gate. There is one now
# (magnus_gateway_submit_response), reached from exactly three callers --
# magnus_fastcgi_finish, magnus_scgi_finish, magnus_uwsgi_finish, the
# sixth count below -- and the two counts after it forbid any other site
# from installing a gateway response head directly: the only three
# `connection->{fastcgi,scgi,uwsgi}_response_headers =` assignments left
# in the file are the three `= NULL` releases in magnus_handle_write's own
# end-of-response tail, the funnel itself installing the head through the
# `char **head` it resolved from its `kind`. A fourth gateway protocol, or
# a finish path that goes back to building its own head, must update these
# deliberately rather than silently drop out of the gate again.
#
# Cycle2031 adds the two `grep -c magnus_responses_[45]xx++` lines, for
# the other half of the same funnel's job: observability. The status
# counters are bumped at exactly four places, each one a site that
# finishes a request and knows its final status -- magnus_record_request_
# result() (the shared h2/h3 funnel), magnus_proxy_receive_headers()
# (HTTP/1.1 reverse proxy), magnus_prepare_response() (everything
# synthesized in-process, including every gateway error path) and, since
# cycle2031, magnus_gateway_submit_response() (the gateway success
# path). They must always be bumped as a 4xx/5xx *pair* at the same
# place magnus_requests_total is, which is why the two counts are equal
# and pinned: a fifth response-finishing site that counts a request but
# no status, the way the gateway success path did through 2.29.0,
# silently makes /metrics under-report upstream errors on that path
# alone. gRPC's own grpc-status accounting (magnus_grpc_record_status)
# is deliberately NOT one of these -- see its own comment in
# src/magnus.c.
#
# The two
# `grep -c ..._submit_response2/..._conn_submit_response` lines are the
# structural half of it: each protocol must keep handing response heads
# to nghttp2/nghttp3 from its own single funnel -- 2 occurrences each
# (matched on the session/connection argument, so the many prose
# mentions of these names in comments do not count), both inside that
# funnel (the admitted submit and the blocked-500 one)
# -- because a new submit call site added anywhere else is a RESPONSE
# hook silently bypassed, which is H-1 all over again one phase later.
test: all build/magnus-phase-block build/magnus-phase-block-required \
		build/magnus-profile-required build/magnus-profile-off \
		build/test-epoll build/test-dispatch build/test-cell build/test-diag \
		build/test-fdguard \
		build/test-http \
		build/test-rt211 \
		build/test-phase build/test-auth-profile \
		build/test-policy build/test-proxy build/test-config \
		build/test-tls-pem \
		build/test-route build/test-dns build/test-ws build/test-h2 build/test-rt144 \
		build/test-rt162 build/test-rt217 \
		build/test-base64 build/test-rt180 build/test-compression build/test-realip build/test-rt205 \
		build/test-strcopy \
		build/test-ipv6-identity build/test-ipv6-cidr \
		build/test-ipv6-listener \
		build/test-cache build/test-sni build/test-fastcgi build/test-scgi \
		build/test-uwsgi \
		$(HTTP3_CLIENT) $(HTTP3_UNIT) \
		build/fuzz-http build/fuzz-route build/fuzz-ws build/fuzz-h2 \
		build/fuzz-base64 build/fuzz-compression build/fuzz-realip \
		build/fuzz-sni build/fuzz-fastcgi build/fuzz-scgi build/fuzz-uwsgi \
		build/fuzz-cache build/fuzz-config build/fuzz-cell-proto
	python3 tests/test-rt214.py
# The suite runs against a build/magnus whose profile admits by default
# (roadmap R4/R5): `PROFILE=required` deliberately produces a binary
# that refuses to boot with the shipped hook set, so every server-backed
# test below would fail for that one reason and say nothing useful. The
# required profile's own behaviour is covered without this knob, by the
# build/magnus-profile-* binaries tests/test-auth-profile.sh drives.
	node tests/test-rt186.mjs
	python3 -I tests/test-rt191.py
	python3 -I tests/test-rt165.py
	python3 -I tests/test-rt168.py
	python3 -I tests/test-rt174.py
	python3 -I tests/test-rt172.py
	python3 -I tests/test-rt175.py
	python3 -I tests/test-rt179.py
	python3 -I tests/test-rt181.py
	python3 -I tests/test-rt181.py --rt212
	python3 -I tests/test-rt183.py
	sh tests/test-rt188.sh
	HTTP3=$(HTTP3) python3 -I tests/test-rt185.py
	python3 -I tests/test-rt194.py
	python3 -I tests/test-rt195.py
	python3 -I tests/test-rt196.py
	python3 -I tests/test-rt196.py --rt202
	case '$(PROFILE)' in default|off) ;; *) \
		echo "make test runs against a bootable profile; PROFILE=$(PROFILE) is covered by tests/test-auth-profile.sh instead" >&2; \
		exit 1;; esac
	! grep -En 'epoll_ctl[[:space:]]*[(]|data[.](fd|ptr)' $(filter-out src/magnus_epoll.c,$(wildcard src/*.[ch]))
# cycle1831 RT-142: the two internal diagnostic headers are SUCCESS-PATH
# ONLY. Three code occurrences of the Engine header (the two static-file
# response builders, which are 200/206 by construction, plus
# magnus_response_diagnostic_headers(), which gates on status) and exactly
# one of the Phases header (that same gated helper) -- a fourth Engine
# literal or a second Phases literal is a new response builder that has
# not been through the gate, which is how the 400/404/405/414/416/431/
# 502/505 leak this cycle removed got there in the first place. The
# opening quote restricts the match to format strings, so the prose that
# names both headers in magnus_response_diagnostic_headers()' own comment
# does not count. Enforced as a source check because a leak reappearing
# on some less-travelled status would not necessarily be covered by the
# statuses tests/test-pentest.sh RT-142 can reach on its fixture.
	test "$$(grep -c '"X-Magnus-Engine' src/magnus.c)" = 3
	test "$$(grep -c '"X-Magnus-Phases' src/magnus.c)" = 1
# ...and neither header exists on the HTTP/2 or HTTP/3 side at all, which
# is what makes withholding them on H1 errors a convergence of the three
# protocols rather than a new divergence (RT-142).
	! grep -Ein 'x-magnus-(engine|phases)' src/magnus_h2.c src/magnus_quic.c
# Cycle0631 item 1: the cell transport reads exactly one clock. A
# time(NULL)/gettimeofday()/CLOCK_REALTIME anywhere in magnus_cell.c is
# a cell-IPC interval measured on a clock an NTP step moves -- the bug
# this cycle removed, which the negative control reproduced as a 10s DNS
# timeout firing after 1.7s. Enforced as a source check because the
# failure is invisible on a host whose clock never steps, i.e. in every
# test run.
	! grep -En 'time[[:space:]]*\([[:space:]]*NULL|gettimeofday|CLOCK_REALTIME' src/magnus_cell.c
# ...and the cell-IPC schedules in magnus.c read the shared monotonic
# helper. 8 call sites plus the 2 comments that name it; the second
# check keeps the pre-cycle1231 regression shape (`magnus_dns_tick(now)`
# / `magnus_health_tick(epoll_fd, now)`) unspellable even though there
# is no longer any `now` in main()'s loop for it to pick up.
	test "$$(grep -c 'magnus_cell_now_seconds()' src/magnus.c)" = 12
	! grep -En 'magnus_(dns|health)_tick\((epoll_fd, )?now\)' src/magnus.c
# Cycle0831/cycle1231: the *data plane* reads exactly one clock too, and
# as of cycle1231 src/magnus.c reads NO wall clock at all. The last
# time(NULL) in the file was `now = time(NULL)`, feeding main()'s 1 Hz
# sweep *gate*; the gate now compares `steady_now`, the same
# CLOCK_MONOTONIC second every expiry below it already took, so the
# allowed count went 2 -> 1 (cycle1031, `last_sweep`'s initializer
# became a "no sweep yet" sentinel) -> 0. The `^[^*]*` prefix excludes
# the prose that names time(NULL) in the comment blocks explaining all
# of this. Any new one is an HTTP/proxy/FastCGI/SCGI/uwsgi/stream/UDP
# duration measured on a clock an NTP step moves: a +1 h step cuts every
# live connection at once, a -1 h step parks every idle connection,
# pooled socket and UDP session an hour past its budget. The field check
# names the fields directly, so a new timeout field assigned from the
# wall clock is caught even if the gate is ever restructured; the
# positive check pins the gate itself onto the monotonic second, since
# re-introducing a wall-clock `now` beside it is exactly the regression
# (the only thing that ever made `magnus_quic_tick(..., now)` typeable).
# Enforced as a source check because the failure is invisible on a host
# whose clock never steps, i.e. in every test run -- tests/test-policy.c
# carries the behavioural half (the rate-limit bucket's own backwards
# step).
	! grep -En '^[^*]*\btime[[:space:]]*\([[:space:]]*NULL' src/magnus.c
	! grep -En '(_deadline|last_active|last_activity|idle_since|connect_started|peek_started|last_seen|window_start)[[:space:]]*=[[:space:]]*time[[:space:]]*\(' src/magnus.c
	grep -q 'magnus_steady_t last_sweep = MAGNUS_STEADY_NEVER;' src/magnus.c
	grep -q 'if (steady_now != last_sweep) {' src/magnus.c
# Cycle1031: ...and the HTTP/3 data plane reads the same one clock. Every
# duration and deadline in src/magnus_quic.c (both proxy-dispatch
# deadlines, the 120 s connection stale backstop) was a wall-clock
# interval until this cycle; the negative control stepped the wall clock
# forward 30 s under LD_PRELOAD one second into an H3 proxy request and
# watched the 10 s read budget 504 it at 3.0 s, against a backend that
# answered at 8 s (post-conversion: 200). Nothing in that file
# prints a date, so it may read no wall clock at all -- not time(NULL),
# not gettimeofday(), not CLOCK_REALTIME -- and the field check pins the
# two fields themselves, so a new assignment from the wall clock is
# caught even if the file ever grows a legitimate date printer.
	! grep -En '^[^*]*(\btime[[:space:]]*\([[:space:]]*NULL|gettimeofday|CLOCK_REALTIME)' src/magnus_quic.c
	! grep -En '(last_activity|connect_started)[[:space:]]*=[[:space:]]*time[[:space:]]*\(' src/magnus_quic.c
# ...the H3 tick takes magnus.c's own monotonic `steady_now`, never the
# sweep gate's wall-clock second -- handing it `now` is exactly the
# regression (two timelines compared: seconds-since-boot against
# seconds-since-1970, which expires every H3 connection on the first
# sweep). The int64_t parameter makes it a compiler diagnostic too; this
# catches it even if time_t and int64_t coincide.
	grep -q 'magnus_quic_tick(magnus_quic_listener, steady_now)' src/magnus.c
	! grep -En 'magnus_quic_tick\([^,]*, *now\)' src/magnus.c
# ...and the cycle0831 magnus_rate_allow_client(addr, time_t) shim, which
# existed only to accept and discard HTTP/3's wall-clock argument, stays
# gone: one shared per-client-IP bucket table, one entry point, one
# timeline.
	! grep -En '^[^*]*magnus_rate_allow_client[[:space:]]*\(' src/magnus.c src/magnus_quic.c src/magnus_static.h
# ...and no elapsed-time test may be computed through an unsigned cast:
# `(unsigned) (now - since)` turns a single backwards reading into a
# huge positive elapsed time and so into an instant expiry. This was
# magnus_udp_expire_idle()'s own shape until cycle0831; the signed
# magnus_steady_elapsed() helper replaced it.
	! grep -En '^[^*]*\((unsigned|size_t|uint32_t|uint64_t)\)[[:space:]]*\([[:space:]]*now' src/magnus.c
# Cycle1231 held item (b): the /metrics rate-limit exemption is scoped to
# the configurations where this listener actually SERVES /metrics. With an
# --admin-socket configured, /metrics is withdrawn from the regular
# listener (the dispatch branch is gated on !magnus_admin_enabled and the
# request falls through to ordinary routing, normally 404) -- exempting it
# from the per-client-IP bucket as well donated a free, unmetered,
# unauthenticated request slot per client IP for a path that answers
# nothing. The pre-fix shape was a bare `is_healthz_path ||
# is_metrics_path` (H2/H3) and a bare `"/healthz" == 0 || "/metrics" == 0`
# (H1); all three now carry the admin condition. tests/
# test-metrics-exemption.sh carries the behavioural half on all three
# protocols -- this pins the shape so a fourth protocol (or a refactor)
# cannot reintroduce the unconditional form silently.
	! grep -En 'is_healthz_path[[:space:]]*\|\|[[:space:]]*is_metrics_path' src/magnus.c src/magnus_quic.c
	test "$$(grep -c '|| (is_metrics_path' src/magnus.c)" = 1
	test "$$(grep -c '|| (is_metrics_path' src/magnus_quic.c)" = 1
	test "$$(grep -c '|| (strcmp(request.path, "/metrics") == 0' src/magnus.c)" = 1
	test "$$(grep -cE '^ +&& !magnus_admin_enabled\)\)$$' src/magnus.c)" = 2
# Cycle1231 RT-123: the served certificate's validity window is re-judged
# from the 1 Hz sweep and NOWHERE ELSE. The cost contract of the whole
# feature is that no request path reads a clock, calls OpenSSL or
# consults any of it -- a /metrics scrape loads integers the sweep
# already wrote -- so the scan has exactly one call site and it takes
# the sweep's own monotonic `steady_now`. Pinned positively (the call
# site, with its argument) and negatively (nothing anywhere else calls
# it), because the regression this forbids is a plausible one: dropping
# the same call into a TLS handshake or a dispatch branch would be a
# wall-clock read and an ASN.1 walk per connection, and nothing about
# the output would look different.
	test "$$(grep -c 'magnus_tls_validity_scan(steady_now);' src/magnus.c)" = 1
	test "$$(grep -cE '^[^*]*magnus_tls_validity_scan\(' src/magnus.c)" = 2
	! grep -En 'magnus_tls_validity_scan' $(filter-out src/magnus.c,$(wildcard src/*.[ch]))
# ...and the wall clock that a validity window inescapably needs stays
# in the file that owns dates. src/magnus.c is pinned at zero time(NULL)
# calls above; magnus_tls_pem_report_validity() reads it instead and
# hands back the absolute notAfter already resolved, which is why the
# gauge can publish a Unix timestamp from a file that may not read one.
	grep -q 'long long not_after_epoch;' src/magnus_tls_pem.h
	test "$$(grep -cE '^ +&& !magnus_admin_enabled\)\)$$' src/magnus_quic.c)" = 1
# Cycle1231 held item (c): no upgrade-path header check in src/magnus.c
# may be a substring search. `Connection: upgraded` / `not-upgrade` /
# `x-upgrade-hint` all satisfy strcasestr(value, "upgrade") while
# requesting no upgrade at all -- the h2c path answered 101 Switching
# Protocols and switched the connection to cleartext HTTP/2 for each of
# them -- and magnus_http_header_find() sees only the first occurrence, so
# the split form RFC 9110 5.3 allows was simultaneously missed. Both
# upgrade paths in this file (WebSocket and h2c) now go through
# magnus_http_header_has_token(). The `^[^*]*` prefix excludes the comment
# that names the removed call. tests/test-h2c-upgrade-tokens.sh carries
# the behavioural half.
	! grep -En '^[^*]*strcasestr' src/magnus.c
	test "$$(grep -c 'magnus_http_header_has_token(parsed, "connection", "upgrade")' src/magnus.c)" = 2
# Cycle1431 held item (a): ...and neither may an upgrade-path header check
# be a whole-value equality test. cycle1231 unified the Connection half
# above but left Upgrade on
# `strcasecmp(magnus_http_header_find(parsed, "upgrade"), "h2c")`, which
# declined every RFC 9110 7.8 preference list a real client may send
# (`Upgrade: h2c, h2`) and, since magnus_http_header_find() returns only
# the first occurrence, the split form 5.3 permits as well. All four
# upgrade-path header checks in this file (h2c and WebSocket, x Upgrade
# and Connection) now go through the one token helper; the header_find
# check below keeps the whole-value shape unspellable (the `^[^*]*`
# prefix excludes the comment that names the removed call).
# tests/test-h2c-upgrade-tokens.sh (sections D1-D4) and
# tests/test-ws-upgrade-tokens.sh carry the behavioural half on both paths.
	test "$$(grep -c 'magnus_http_header_has_token(parsed, "upgrade", "h2c")' src/magnus.c)" = 1
	test "$$(grep -c 'magnus_http_header_has_token(parsed, "upgrade", "websocket")' src/magnus.c)" = 1
	! grep -En '^[^*]*magnus_http_header_find\(parsed, "upgrade"\)' src/magnus.c
# Cycle1431 held item (b): a connection-level libnghttp3 error must ARM an
# application CONNECTION_CLOSE, not just drop the slot. Before this, a
# failing nghttp3_conn_read_stream() returned NGTCP2_ERR_CALLBACK_FAILURE
# with pending_app_close_error still 0, so magnus_quic_service()'s error
# branch took its silent `else` path and the peer -- whose request nghttp3
# had just rejected -- waited for its own idle timeout instead (measured:
# a 4 s client deadline fully consumed; 0.007 s after). The error code
# comes from nghttp3's own library-error mapping rather than a
# hand-maintained table, and the reason phrase stays a fixed string so the
# library symbol is neither duplicated into the operator log (RT-40 counts
# it) nor put on the wire. tests/test-h3-connection-close.sh carries the
# behavioural half.
	test "$$(grep -cE '^[^*]*nghttp3_err_infer_quic_app_error_code' src/magnus_quic.c)" = 1
	test "$$(grep -c '"h3 stream error"' src/magnus_quic.c)" = 1
	test "$$(grep -c 'magnus_quic_send_connection_close(' src/magnus_quic.c)" = 2
# cycle0031 RT-147: two things about HTTP/3 body streaming that a later
# edit could quietly undo, each caught here as well as behaviourally by
# tests/test-rt147.py:
#   1. The plain (uncompressed) proxy relay must disarm its upstream fd
#      for the duration of an ACK wait. Without it, a client slower than
#      the upstream makes every reactor turn wake on a level-triggered
#      EPOLLIN and return at the backpressure gate -- 99.9% of one core,
#      measured. Exactly two call sites: the gate itself and the
#      would-block re-arm.
#   2. That pause must NOT also exempt the stream from the upstream read
#      timeout the way a compression CPU wait does. `ack_paused` is what
#      keeps magnus_quic_proxy_tick() sweeping it, so the 10s abort a
#      slow-reading client already earned still fires -- which is why the
#      tick's condition must name it.
	test "$$(grep -cE '^[^*]*magnus_quic_proxy_pause_for_ack\(' src/magnus_quic.c)" = 2
	test "$$(grep -cE '^[^*]*magnus_quic_proxy_resume_after_ack\(' src/magnus_quic.c)" = 2
	test "$$(grep -c 'if (stream->paused && !stream->ack_paused) continue;' src/magnus_quic.c)" = 1

# Cycle1831: the HTTP/3 Shadow QPACK decoder that closes libnghttp3
# 1.9.0's invalid-header silent-drop boundary (docs/ARCHITECTURE.md,
# magnus_quic_shadow_observe()). Four source invariants it cannot work
# without, each enforced here because none of them fails loudly:
#   1. Exactly ONE merge point. magnus_quic_shadow_apply() must run at
#      the top of magnus_quic_http_dispatch() -- ahead of the
#      headers_overflow 431 check and of
#      magnus_realip_resolve_headers_observed(), the two things it feeds.
#      A second call site would double-apply (and free) a stream's latch.
#   2. The shadow is fed only bytes the real decoder already accepted,
#      i.e. from one site inside magnus_quic_recv_stream_data() after
#      nghttp3_conn_read_stream(), so every existing libnghttp3
#      connection error code and diagnostic is unchanged.
#   3. SETTINGS_QPACK_BLOCKED_STREAMS stays 0. A blocked stream is
#      a field section replayed out of wire order, which a single-pass
#      shadow cannot mirror; the pre-cycle1831 value of 100 would
#      silently reopen the hole for any encoder that used it.
#   4. The valid/invalid verdict comes from libnghttp3's own
#      nghttp3_check_header_value() -- the predicate
#      nghttp3_http_on_header() applies -- and from nowhere else, so no
#      parser differential can open up against the library actually
#      serving the request.
	test "$$(grep -c 'magnus_quic_shadow_apply(connection, stream);' src/magnus_quic.c)" = 1
	test "$$(grep -c 'magnus_quic_shadow_observe(connection, stream_id, offset, data,' src/magnus_quic.c)" = 1
	test "$$(grep -c 'settings.qpack_blocked_streams = 0;' src/magnus_quic.c)" = 1
	test "$$(grep -cE '^[^*]*nghttp3_check_header_value' src/magnus_quic.c)" = 1
	test "$$(grep -c 'magnus_phase_admit(MAGNUS_PHASE_INGRESS' src/magnus.c)" = 3
	test "$$(grep -c 'magnus_phase_admit(MAGNUS_PHASE_ROUTE' src/magnus.c)" = 2
	test "$$(grep -c 'magnus_phase_admit(MAGNUS_PHASE_AUTH' src/magnus.c)" = 2
	test "$$(grep -c 'magnus_phase_admit(MAGNUS_PHASE_INGRESS' src/magnus_quic.c)" = 1
	test "$$(grep -c 'magnus_phase_admit(MAGNUS_PHASE_ROUTE' src/magnus_quic.c)" = 1
	test "$$(grep -c 'magnus_phase_admit(MAGNUS_PHASE_AUTH' src/magnus_quic.c)" = 1
	test "$$(grep -c 'magnus_phase_request_credential(&' src/magnus.c)" = 2
	test "$$(grep -c 'magnus_phase_request_credential(&' src/magnus_quic.c)" = 1
	test "$$(grep -c 'magnus_phase_request_context(&' src/magnus.c)" = 2
	test "$$(grep -c 'magnus_phase_request_context(&' src/magnus_quic.c)" = 1
# Cycle1831 RT-113 item 2: ...and each of those three call sites is the
# ONE statement its needs_context gate guards. cycle1631's follow-up made
# the context snapshot conditional so a shipped build (one INGRESS hook,
# no AUTH/RESPONSE/LOG hook) stops paying for a view nothing can observe.
# Two ways that goes wrong, neither of which fails loudly: a protocol
# that keeps the gate but loses the call pays nothing and shows an AUTH
# hook an empty host/client_address/route_name/route_index -- which a
# host-, peer- or route-keyed hook reads as "no match -> admit", i.e. it
# fails OPEN on that protocol alone (the H-1 shape one layer up); and a
# protocol that keeps the call but loses the gate silently un-does the
# optimisation. The adjacency check is what pins both: the line
# immediately after each gate must be the context call itself.
# tests/test-phase.c carries the engine-side matrix (all 32 phase
# subsets x both registration orders, plus every registration-failure
# path) and tests/test-pentest.sh RT-114 the live, per-protocol half.
	test "$$(grep -c 'if (magnus_phase_engine.needs_context) {' src/magnus.c)" = 2
	test "$$(grep -c 'if (magnus_phase_engine.needs_context) {' src/magnus_quic.c)" = 1
	test "$$(grep -A1 'if (magnus_phase_engine.needs_context) {' src/magnus.c | grep -c 'magnus_phase_request_context(&')" = 2
	test "$$(grep -A1 'if (magnus_phase_engine.needs_context) {' src/magnus_quic.c | grep -c 'magnus_phase_request_context(&')" = 1
# Cycle1831 RT-113 item 1: the log cell counts every batch it gives up
# on, and publishes the aggregate only from a record boundary.
#   - Six mentions of magnusd_log_cell_note_abandon(): its definition
#     plus five give-up sites (fd 2 DEAD, poll() failure, poll errors,
#     RT-174 file limit, REFUSE_MS). Pin the limit branch separately.
#     A batch abandoned without accounting is a silently lost record,
#     the whole defect this closed -- a batch abandoned at offset 0
#     leaves no truncated record to notice and the cell has no /metrics.
#   - One report call, inside the one boundary gate. The report is the
#     second writer on fd 2, so publishing it mid-record (or ahead of a
#     parked diagnostic tail) is the forged record cycle1631 RT-112's
#     framing exists to prevent -- and moving it to the give-up site
#     itself, which is where it would naturally be written, is exactly
#     that mistake.
# tests/test-pentest.sh RT-113 carries the behavioural half.
	test "$$(grep -c 'magnusd_log_cell_note_abandon(' src/magnusd.c)" = 6
	test "$$(grep -A2 'if (limited) {' src/magnusd.c | grep -c 'magnusd_log_cell_note_abandon(')" = 1
	test "$$(grep -c 'magnusd_log_cell_report_abandon();' src/magnusd.c)" = 1
	test "$$(grep -c 'if (!sink_cut && !magnus_diag_parked()) {' src/magnusd.c)" = 1
# Cycle1831 RT-113 item 3: magnusd's audit log is written finitely.
# fopen(path, "a") blocks inside open(2) forever on a FIFO nobody reads
# and inside write(2) on any consumer that stops reading -- and the first
# caller on that path is magnusd_kill_cell(), so a stalled audit sink
# wedged the SUPERVISOR exactly when a cell had just been found stalled
# (RT-112's defect, one layer up). The open must stay O_NONBLOCK and no
# stdio handle may be opened on that path again. The DNS and health
# cells' replies carry MSG_DONTWAIT so their never-wait property is a
# property of the call rather than of a flag set three frames away in
# magnus_cell_accept_round(): 2 in magnusd_beat() + 1 dns reply + 1
# health reply, and 1 in magnus_cell_client_send().
# tests/test-pentest.sh RT-115 carries the behavioural half.
	! grep -nE 'f(open|printf|puts|write)[[:space:]]*\(.*magnusd_audit_log_path' src/magnusd.c
	test "$$(grep -c 'O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NONBLOCK' src/magnusd.c)" = 1
# Cycle2231 RT-117: ...and the worker's TLS material is READ finitely too.
# SSL_CTX_use_certificate_chain_file(), SSL_CTX_use_certificate_file(),
# SSL_CTX_use_PrivateKey_file(), SSL_CTX_load_verify_locations() and
# SSL_CTX_load_verify_file() all open their path through BIO_new_file(),
# i.e. fopen(), i.e. the same blocking open one layer further out --
# a FIFO with no writer parks the WORKER inside its TLS init, at startup
# before the listener exists and again on every SIGHUP reload.
# Cycle2031 RT-116 only stat()ed the path first, which left a stat/open
# window; src/magnus_tls_pem.c reads the bytes once and parses them from
# a memory BIO, so no path in this tree reaches an OpenSSL file loader
# at all. The leading character class excludes both the prose in
# src/magnus_tls_pem.h that names these functions to say what it
# replaced (a comment line reaches a `*`) and the two QUIC diagnostics
# whose own format strings still spell the OpenSSL name the operator
# used to see, for error-message compatibility (a string reaches a
# quote). A new real call anywhere is the window reopened.
# tests/test-pentest.sh RT-117 A carries the behavioural half, and
# tests/test-tls-pem.c pins the replacements' parity with them.
	! grep -nE '^[^*"]*SSL_CTX_(use_certificate(_chain)?_file|use_PrivateKey_file|load_verify_(locations|file))[[:space:]]*\(' $(wildcard src/*.c) $(wildcard src/*.h)
# ...and each of the three replacements stays on the one finite reader
# (magnus_config_read_file(), src/magnus_config.c) rather than growing an
# open(2) of its own: 3 loaders, 1 shared read helper, 1 call to the
# reader inside it.
	test "$$(grep -c 'pem = magnus_tls_pem_read(path, MAGNUS_TLS_PEM_' src/magnus_tls_pem.c)" = 3
	test "$$(grep -c 'magnus_config_read_file_limited(path, limit, out_length,' src/magnus_tls_pem.c)" = 1
	! grep -nE '^[^*]*\bopen[[:space:]]*\(' src/magnus_tls_pem.c
# ...and cycle0031 RT-118's three decisions, each of which is invisible
# in a run that only loads good material.
#   1. No TLS loader resolves its passphrase callback to OpenSSL's
#      PEM_def_callback, which opens /dev/tty and read(2)s it -- that is
#      what a NULL callback means, and all three loaders used to pass
#      SSL_CTX_get_default_passwd_cb()'s NULL straight through. Each one
#      must go through magnus_tls_pem_passphrase() (3 calls, one per
#      loader), which substitutes the refusal, and NOTHING under src/ may
#      install an SSL_CTX passphrase callback -- if one is ever added it
#      has to come with a passphrase SOURCE and its own tests, not quietly
#      re-enable the terminal read.
	test "$$(grep -c 'magnus_tls_pem_passphrase(context, &passphrase_demanded,' src/magnus_tls_pem.c)" = 3
	! grep -nE '^[^*"]*SSL_CTX_set_default_passwd_cb' $(wildcard src/*.c) $(wildcard src/*.h)
#   2. The CA bundle needs an ANCHOR, not merely an object: `added`
#      counts certificates and CRLs (OpenSSL's own zero-count rule),
#      `anchors` counts certificates only, and both gates stay.
	test "$$(grep -c 'if (anchors == 0) {' src/magnus_tls_pem.c)" = 1
	test "$$(grep -c 'if (added == 0) {' src/magnus_tls_pem.c)" = 1
#   3. TLS material no longer shares the config ceiling: the two TLS
#      numbers are defined in src/magnus_tls_pem.h and MAGNUS_CONFIG_FILE_MAX
#      stays 1 MiB for config text. A TLS loader naming the config
#      ceiling again is the coupling restored.
	test "$$(grep -c 'define MAGNUS_TLS_PEM_MATERIAL_MAX 65536u' src/magnus_tls_pem.h)" = 1
	test "$$(grep -c 'define MAGNUS_TLS_PEM_BUNDLE_MAX 1048576u' src/magnus_tls_pem.h)" = 1
	test "$$(grep -c 'define MAGNUS_CONFIG_FILE_MAX 1048576u' src/magnus_config.h)" = 1
	! grep -n 'MAGNUS_CONFIG_FILE_MAX' src/magnus_tls_pem.c
# ...and cycle0231 RT-119's three, which keep `magnusctl check` and the
# worker from drifting back apart.
#   1. `check` runs the material pass at all. Deleting the call turns
#      the command back into a stat() of three paths while still
#      printing OK -- the whole RT-119 defect, and invisible in any run
#      whose fixtures are valid PEM (which is nearly all of them).
	test "$$(grep -c 'magnus_tls_pem_check_config(&config, tls_error,' src/magnusctl.c)" = 1
#   2. The CA-bundle gating is ONE predicate, asked by both judges. A
#      worker reads upstream_tls_ca_file only when some upstream speaks
#      https AND upstream_tls_verify is on; a `check` that inlined its
#      own copy of that and got it wrong would reject configurations the
#      worker starts on, which is worse than the divergence it fixes
#      (tests/test-pentest.sh RT-119 A rows U6/U7 are the negative
#      controls). magnus.c asks for the https:// half, magnusctl.c for
#      the whole condition, and neither re-derives it.
	test "$$(grep -c 'magnus_tls_pem_config_has_tls_upstream(config)' src/magnus.c)" = 1
	test "$$(grep -c 'magnus_tls_pem_config_loads_ca_bundle(' src/magnusctl.c)" = 2
#      ...and the inline conditional the predicate replaced may not come
#      back. (The bare field read a few lines further down -- copying
#      .tls onto the cluster endpoint -- is a different question and is
#      deliberately not caught by this.)
	! grep -nE '^[^*]*if \(config->upstreams\[index\]\.tls\)' src/magnus.c
# ...and cycle0631 RT-121's four, which keep the inherited-descriptor
# sweep a sweep and keep the CLOEXEC audit from un-rotting.
#   1. BOTH binaries sweep, and each does it from the top of its own
#      main(). A binary that merely links the module and never calls it
#      keeps every stray for its whole life (the pre-RT-121 behaviour on
#      `magnus`, and the pre-RT-121 half-measure on `magnusd`, which only
#      marked them FD_CLOEXEC and so still pinned the invoker's lock
#      itself -- round 49's 22-minute wait).
	test "$$(grep -c 'magnus_close_inherited_fds(argc, argv);' src/magnus.c)" = 1
	test "$$(grep -c 'magnusd_close_inherited_fds(argc, argv);' src/magnusd.c)" = 1
#      ...and since cycle1231 RT-122, so does magnusctl -- the third
#      binary in the package. It never forks, so nothing propagates
#      through it, but magnusctl_command() blocks in recv(2) with no
#      timeout, so a control socket that accepts and never answers pins
#      the invoking deploy script's lock/log/socket for as long as the
#      operator leaves the command running. Its sweep takes nothing from
#      argv because nothing in this product hands magnusctl a descriptor
#      by number, and it has to precede the first thing main() does.
	test "$$(grep -c 'magnusctl_close_inherited_fds();' src/magnusctl.c)" = 1
	test "$$(grep -n 'magnusctl_close_inherited_fds();\|if (argc < 2) magnusctl_usage' src/magnusctl.c | head -1 | grep -c 'magnusctl_close_inherited_fds')" = 1
#   2. The keep set is derived from argv, not from the parsed globals.
#      magnus_parse_options() loads a config file and starts the first
#      hostname resolution before it ever writes `magnus_ready_fd`, so a
#      sweep ordered after it would already have closed the descriptor it
#      is trying to protect. Pinned as "the sweep call precedes the parse
#      call in main()" rather than by shape, because that ordering is the
#      whole correctness argument.
	test "$$(grep -n 'magnus_close_inherited_fds(argc, argv);\|port = magnus_parse_options(argc, argv);' src/magnus.c | head -1 | grep -c 'magnus_close_inherited_fds')" = 1
#   3. Nothing in this tree creates a descriptor with a loader that
#      cannot carry CLOEXEC. dup(2) never copies FD_CLOEXEC (the
#      duplicate always comes back with it clear) and mkstemp(3) never
#      sets it; F_DUPFD_CLOEXEC and mkostemp(O_CLOEXEC) are the
#      replacements. The `^[^*]*` prefix excludes the comment blocks that
#      name both to say what they replaced. A new call to either is the
#      audit hole reopened, and silently: the fd works perfectly, right
#      up until something in the tree exec()s.
	! grep -nE '^[^*]*[^_a-zA-Z]dup[[:space:]]*\(' $(wildcard src/*.c)
	! grep -nE '^[^*]*[^o]mkstemp[[:space:]]*\(' $(wildcard src/*.c)
#   4. ...and every socket() in the data plane asks for SOCK_CLOEXEC.
#      magnus_quic_create_listener() was the one that did not, which left
#      the HTTP/3 listener as the single data-plane descriptor that would
#      survive an exec() from a worker.
	! grep -nE '^[^*]*socket[[:space:]]*\([^)]*SOCK_(STREAM|DGRAM|SEQPACKET)[^)]*\)' $(wildcard src/*.c) | grep -v SOCK_CLOEXEC
#      cycle1231 RT-122: the regex above anchors on `socket` immediately
#      followed by `(`, so it never looked at socketpair(2) -- the one
#      other call in this tree that mints a descriptor with a per-call
#      CLOEXEC flag, and the one that mints the single descriptor magnusd
#      passes DOWN on purpose (a cell's heartbeat end). One that leaked
#      CLOEXEC would reach the magnus child and all three cells
#      unnoticed, since the cell dispatch re-marks only the end it was
#      told about. Both current call sites are correct; this line is what
#      stops the next one from not being. accept4() is deliberately NOT
#      pinned here: three of its five call sites wrap their flags onto a
#      following line, so any single-line grep over them is either a
#      false positive or a lie. Its CLOEXEC posture is covered
#      behaviourally instead -- tests/test-fd-inherit.sh section D walks
#      /proc for every process in a live supervised tree, which is where
#      an accepted peer that survived an exec() would show up.
	! grep -nE '^[^*]*socketpair[[:space:]]*\(' $(wildcard src/*.c) | grep -v SOCK_CLOEXEC
#   3. A parse failure names its cause on all three TLS call sites, and
#      the mismatched cert/key pair is its own message rather than a
#      shared one. _PARSE used to fall through to a silent return on the
#      two server-material paths, so an empty or non-PEM certificate
#      produced no reason anywhere -- the operator saw only the caller's
#      generic "a referenced root/tls resource could not be opened",
#      which is not what happened. The three are tls_cert/tls_key,
#      upstream_tls_ca_file, and the --tls-cert/--tls-key flag path.
	test "$$(grep -c 'is unusable ' src/magnus.c)" = 3
	test "$$(grep -cE 'tls.key do not ' src/magnus.c)" = 2
# ...and cycle0431 RT-120's four, which keep the validity report a
# REPORT and keep it quiet on healthy material.
#   1. The notice window is one number, named once, and the operator
#      text quotes the macro rather than a literal -- a warning that
#      said "30-day" while the code used another figure is worse than
#      no warning. (The second read of the material that would let the
#      dates and the verdict disagree is already impossible: the
#      "= 3" magnus_tls_pem_read() guard above is the whole budget, and
#      the report is taken from the SSL_CTX the pass filled.)
	test "$$(grep -c 'define MAGNUS_TLS_PEM_EXPIRY_NOTICE_DAYS 30' src/magnus_tls_pem.h)" = 1
	test "$$(grep -c 'define MAGNUS_TLS_PEM_SHORT_EXPIRY_NOTICE_PERCENT 20' src/magnus_tls_pem.h)" = 1
	test "$$(grep -c 'MAGNUS_TLS_PEM_EXPIRY_NOTICE_DAYS' src/magnusctl.c)" = 1
	test "$$(grep -c 'MAGNUS_TLS_PEM_SHORT_EXPIRY_NOTICE_PERCENT' src/magnusctl.c)" = 1
	! grep -nE '^[^*/]*"[^"]*30-day' src/magnusctl.c
	! grep -nE '^[^*/]*"[^"]*20%' src/magnusctl.c src/magnus.c
#   2. The report comes out of the loaded context, both halves of the
#      presented chain. Dropping SSL_CTX_get0_chain_certs() would make
#      an expired INTERMEDIATE silent while every assertion about the
#      leaf still passed.
	test "$$(grep -c 'magnus_tls_pem_judge_certificate(SSL_CTX_get0_certificate' src/magnus_tls_pem.c)" = 1
	test "$$(grep -c 'SSL_CTX_get0_chain_certs(context, &chain)' src/magnus_tls_pem.c)" = 1
#   3. The upcoming-expiry notice keeps BOTH conditions. With only the
#      "close to notAfter" half it fires on every short-lived
#      certificate from issuance to expiry -- including every `-days 1`
#      fixture in this tree -- which is the failure mode that teaches an
#      operator to skip warning lines (tests/test-pentest.sh RT-120 C,
#      tests/test-tls-pem.c J5).
	test "$$(grep -c 'gap <= window' src/magnus_tls_pem.c)" = 1
	test "$$(grep -c 'span > window' src/magnus_tls_pem.c)" = 1
#   4. The WORKER's BEHAVIOUR is not changed by any of this, which is
#      not the same statement as "the worker does not read the report"
#      -- and cycle1231 RT-123 is where the two came apart.
#
#      Up to 2.66.0 this was a flat `! grep magnus_tls_pem_validity
#      src/magnus.c`: the worker was not allowed to know about the
#      report at all. The property that gate was protecting is that
#      refusing an expired certificate in the worker would kill the
#      gateway at the instant of expiry and re-open the check/worker
#      divergence RT-119 closed. The property it actually ENCODED was
#      stronger -- that the worker never looks -- and that cost the one
#      thing RT-120 could not provide: a certificate window is the only
#      configuration property that goes bad with no configuration
#      change, so a pre-deployment judge answers it exactly once and a
#      worker that may not look crosses its own notAfter in silence,
#      which the 2.66.0 baseline measured (tests/test-pentest.sh
#      RT-123).
#
#      So the gate now pins the property instead of the proxy. The
#      worker reads the report from EXACTLY ONE place, that place is
#      the periodic scan, the scan returns void -- a function that
#      cannot hand a verdict back to its caller cannot gate a
#      connection, a dispatch decision or a reload on one -- and the
#      scan itself has exactly one call site, in main()'s sweep (pinned
#      with its argument in the cycle1231 RT-123 block above). The
#      behavioural half is RT-123 A, which measures a real worker
#      serving 200 on both sides of its own notAfter and never exiting.
	test "$$(grep -c 'magnus_tls_pem_report_validity(' src/magnus.c)" = 1
	test "$$(grep -c 'magnus_tls_pem_report_validity(magnus_tls_context, &report);' src/magnus.c)" = 1
	test "$$(grep -A1 '^static void$$' src/magnus.c | grep -c '^magnus_tls_validity_scan(magnus_steady_t steady_now)$$')" = 1
	test "$$(grep -c 'magnus_tls_pem_validity_report_t' src/magnusctl.c)" = 2
# ...and RT-151's two, which keep upstream CA anchor validity parity
# between `magnusctl check` and the running worker: one shared function
# (magnus_tls_pem_report_anchors()) called from magnus_tls_pem_check_config()
# and from magnus_tls_validity_scan(), with the worker calling it exactly
# once inside the periodic scan (never on a request path).
	test "$$(grep -c 'magnus_tls_pem_report_anchors(magnus_upstream_tls_context, &anchors);' src/magnus.c)" = 1
	test "$$(grep -c 'magnus_tls_pem_report_anchors(context, &report->anchors);' src/magnus_tls_pem.c)" = 1
# ...and RT-172's query-time /metrics freshness guard: magnus_format_metrics()
# refreshes TLS cert/CA gauges on scrape (`periodic_sweep = false`), while
# magnus_tls_validity_scan() runs periodic sweeps (`periodic_sweep = true`).
	test "$$(grep -c 'magnus_tls_validity_refresh(steady_now, true);' src/magnus.c)" = 1
	test "$$(grep -c 'magnus_tls_validity_refresh(magnus_steady_seconds(), false);' src/magnus.c)" = 1
# ...and magnusctl's three staged-reload opens stay finite the same way
# (cycle2231 RT-117 part 2): the rollback snapshot of the live config,
# the staged source, and the staged destination. A plain fopen() on any
# of the three parks the CLI inside open(2) on a FIFO -- milder than the
# supervisor's own grade, same defect -- so the file may contain no
# fopen() at all; magnusctl_fopen_regular() is the one way in, and its
# own open carries O_NONBLOCK with the fstat() on the fd it returned.
# tests/test-pentest.sh RT-117 D carries the behavioural half.
	! grep -nE '^[^*]*\bfopen[[:space:]]*\(' src/magnusctl.c
	test "$$(grep -c '= magnusctl_fopen_regular(' src/magnusctl.c)" = 3
	test "$$(grep -c 'O_CLOEXEC | O_NONBLOCK, 0666' src/magnusctl.c)" = 1
	test "$$(grep -c 'MSG_DONTWAIT | MSG_NOSIGNAL' src/magnusd.c)" = 4
	test "$$(grep -c 'MSG_DONTWAIT | MSG_NOSIGNAL' src/magnus_cell.c)" = 1
	test "$$(grep -c 'decision.route_index' src/magnus.c)" = 2
	test "$$(grep -c 'decision.route_index' src/magnus_quic.c)" = 1
	test "$$(grep -c 'out->route_index = ' src/magnus.c)" = 2
	test "$$(grep -c 'decision.route_name' src/magnus.c)" = 2
	test "$$(grep -c 'decision.route_name' src/magnus_quic.c)" = 1
	test "$$(grep -c 'if (magnus_http_auth_malformed(' src/magnus.c)" = 2
	test "$$(grep -c 'if (magnus_http_auth_malformed(' src/magnus_quic.c)" = 1
	test "$$(grep -c 'define MAGNUS_ROUTE_NAME_MAX 64' src/magnus_route.h)" = 1
	test "$$(grep -c 'define MAGNUS_PHASE_ROUTE_NAME_MAX 64' src/magnus_phase.h)" = 1
	test "$$(grep -c 'magnus_phase_profile_check(MAGNUS_AUTH_PROFILE' src/magnus.c)" = 1
	! grep -nE '^[[:space:]]*char[[:space:]]+(authorization|credential|cookie|token|bearer|secret)' src/magnus_phase.h
	test "$$(grep -c 'magnus_phase_denial(&' src/magnus.c)" = 2
	test "$$(grep -c 'magnus_phase_denial(&' src/magnus_quic.c)" = 1
	test "$$(grep -c 'magnus_phase_admit_once(MAGNUS_PHASE_RESPONSE' src/magnus.c)" = 2
	test "$$(grep -c 'magnus_phase_admit_once(MAGNUS_PHASE_RESPONSE' src/magnus_quic.c)" = 1
	test "$$(grep -c 'magnus_h1_response_admit(connection' src/magnus.c)" = 6
	test "$$(grep -c 'magnus_gateway_submit_response(epoll_fd, connection' src/magnus.c)" = 3
	test "$$(grep -cE 'connection->(fastcgi|scgi|uwsgi)_response_headers[[:space:]]*=' src/magnus.c)" = 3
	test "$$(grep -cE 'connection->(fastcgi|scgi|uwsgi)_response_headers[[:space:]]*=[[:space:]]*NULL;' src/magnus.c)" = 3
	test "$$(grep -c 'magnus_responses_4xx++' src/magnus.c)" = 5
	test "$$(grep -c 'magnus_responses_5xx++' src/magnus.c)" = 4
	test "$$(grep -c 'nghttp2_submit_response2(connection->h2_session' src/magnus.c)" = 2
	test "$$(grep -c 'nghttp3_conn_submit_response(connection->http3_conn' src/magnus_quic.c)" = 2
	! grep -n 'magnus_phase_run[[:space:]]*(' src/magnus.c src/magnus_quic.c
# Cycle0831: the direct IPv6 listener's three load-bearing invariants,
# each invisible on a run that never binds an IPv6 socket.
#   1. The accept-time PROXY-protocol trust gate asks the FAMILY-TAGGED
#      question. magnus_realip_is_trusted() (the IPv4-only entry point)
#      must have no caller left in the data plane at all: asked about an
#      IPv6 peer it would compare that peer's deliberately-zeroed `v4`,
#      so a `trusted_proxies` containing 0.0.0.0/0 would trust every IPv6
#      client on the box and believe its X-Forwarded-For. The `^[^*]*`
#      prefix excludes the prose in src/magnus_realip.h that names it.
#   2. Both HTTP and stream accept into sockaddr_storage and normalize
#      mapped IPv4 peers. A sockaddr_in would truncate native IPv6 peers.
#   3. IPV6_V6ONLY is set explicitly, exactly once, in
#      magnus_bind_listener(). Dropping the setsockopt leaves the
#      dual-stack policy to the host's net.ipv6.bindv6only sysctl, so the
#      same config would serve both families on one box and refuse IPv4
#      on the next. The `^[^*]*` prefix excludes the four comment blocks
#      that name the flag while explaining the policy.
# tests/test-ipv6-listener.sh and tests/test-ipv6-listener.c carry the
# behavioural halves.
	! grep -En '^[^*]*magnus_realip_is_trusted[[:space:]]*\(' src/magnus.c \
		src/magnus_quic.c src/magnus_static.h
	test "$$(grep -cE 'struct sockaddr_storage[[:space:]]+peer_address' src/magnus.c)" = 2
	test "$$(grep -cE 'struct sockaddr_in[[:space:]]+peer_address' src/magnus.c)" = 0
	test "$$(grep -cE '^[^*]*IPV6_V6ONLY' src/magnus.c)" = 1
	test "$$(grep -c 'magnus_client_ip_from_sockaddr(&peer_address' src/magnus.c)" = 2
# Cycle0031 item 1: in a cached-response builder the malloc()ed header
# `copy` must outlive the submit call that reads every headers[].value
# straight out of it. A source check rather than a wire test because
# the branch that got it wrong in 2.31.0 is unreachable from the
# network (the cache is GET-only) -- see the script's own header.
	./tests/test-cached-response-lifetime.sh
	./tests/test-sanitize-target.sh
# cycle1631 RT-112: a static ceiling on every diagnostic's length.
# magnus_diag_v() formats into char[MAGNUS_DIAG_MAX] (PIPE_BUF, 4096) and
# falls back to a BLOCKING vfprintf() for anything longer -- one
# over-long message therefore reopens the whole stall hole cycle1431
# RT-111 closed, and on the log cell that means magnusd's 15s watchdog
# SIGKILLs it. A source check rather than a wire test because the
# failure is invisible until a stalled consumer happens to coincide with
# the one message that is too long; tests/test-pentest.sh RT-112 D runs
# the same script plus the mutations that must make it fail.
	./tests/check-diag-format.sh
# SPDX header audit tool unit tests.  This runs the tool's own tests
# only; the --strict tree-wide gate stays off until headers are added
# (see docs/spdx-license-audit.md).
	python3 tests/test-spdx-audit.py
	python3 -I tests/test-rt156.py
	python3 -I tests/test-rt161.py
	./build/test-epoll
	./build/test-dispatch
	./build/test-cell
	./build/test-diag
	./build/test-fdguard
	./build/test-http
	./build/test-rt211
	./build/test-phase
	./build/test-auth-profile
	./build/test-policy
	python3 -I tests/test-rt199.py
	./build/test-proxy
	python3 tests/test-request-id.py
	@echo "RT-164 / RT-204 cache encoding and ETag regression"
	python3 -I tests/test-cache-encoding.py
	python3 -I tests/test-cache-rt206.py
	python3 -I tests/test-cache-flight.py
	./build/test-config
	./build/test-tls-pem
ifeq ($(HTTP3),off)
	@if ./build/magnus --quic-port 9093 >build/quic-cli.log 2>&1; then exit 1; fi
	grep -F -- '--quic-port unsupported in this build (HTTP3=off)' build/quic-cli.log
endif
	./build/test-route
	./build/test-dns
	./build/test-ws
	./build/test-h2
	./build/test-base64
# cycle0631 RT-154: the length-based copy/format helpers every former
# strcpy()/strncpy()/unchecked-snprintf() call site in src/ now goes
# through. Bounds and terminator, with a canary byte past each
# destination -- the one failure mode that would make the whole sweep
# worse than what it replaced.
	./build/test-strcopy
# RT-177: keep all five secure-coding classes clear in the CLI.
	test "$$(sh tools/secure-coding-count.sh src/magnusctl.c | awk '/^TOTAL/ { print $$2, $$3, $$4, $$5, $$6 }')" = "0 0 0 0 0"
# RT-162: src/magnusd.c stays at A=0 B=0 C=0 D=0 E=0 in the secure-coding
# counter, and its checked close/fclose/unlink helpers preserve errno and
# report failures without silencing them via (void).
	test "$$(sh tools/secure-coding-count.sh src/magnusd.c | awk '/^TOTAL/ { print $$2, $$3, $$4, $$5, $$6 }')" = "0 0 0 0 0"
	./build/test-rt162
	./build/test-rt217
	./build/test-rt180
	./build/test-compression
	./build/test-realip
	./build/test-rt205
	./build/test-ipv6-identity
	./build/test-ipv6-cidr
	./build/test-ipv6-listener
	./build/test-cache
	./build/test-sni
	./build/test-fastcgi
	./build/test-scgi
	./build/test-uwsgi
	./build/fuzz-http
	./build/fuzz-route
	./build/fuzz-ws
	./build/fuzz-h2
	./build/fuzz-base64
	./build/fuzz-compression
	./build/fuzz-realip
	./build/fuzz-sni
	./build/fuzz-fastcgi
	./build/fuzz-scgi
	./build/fuzz-uwsgi
	./build/fuzz-cache
	./build/fuzz-config
	./build/fuzz-cell-proto
	./tests/test-phase-wiring.sh
	./tests/test-auth-phase.sh
	./tests/test-auth-view.sh
	./tests/test-auth-profile.sh
	./tests/test-auth-credential-reject.sh
	./tests/test-auth-route-name.sh
	./tests/test-gateway-phase.sh
	python3 -B tests/test-rt201.py
	./tests/test-gateway-observability.sh
	./tests/test-head-body.sh
	python3 -I tests/test-rt130.py
	python3 -I tests/test-rt153.py
# cycle0631 RT-150: the AUTH phase gate audited from the FRAMING layer,
# not just from the call site. tests/test-auth-phase.sh already pins
# "the hook exists and blocks on all four entry points" with one plain
# GET each; this one pins "no framing manipulation gets content past it"
# -- trailers that rewrite :path or arrive carrying a late
# `authorization`, HEADERS(FIN) plus a same-packet RST_STREAM,
# CONTINUATION-split header blocks, authority-form and extended CONNECT,
# `Upgrade: h2c` (whose 101 really does precede AUTH) and
# `Upgrade: websocket`, CL+TE smuggling, H3 trailers, same-UDP-packet
# sibling streams, mid-body cancellation with a follow-up request, and
# path migration. 47 vectors per target over H1, h2c, TLS+ALPN h2 and
# HTTP/3.
#
# Every vector runs against BOTH build/magnus-phase-block +
# MAGNUS_PHASE_AUTH_DENY_ALL (negative control: nothing may answer 200,
# carry the secret body, or reach the upstream) and the ordinary
# build/magnus with zero AUTH hooks (positive control: the vectors that
# reach dispatch must actually serve the secret). The positive half is
# what stops this from being a tautology -- a probe that never reaches
# dispatch looks exactly like a gated one, so the test fails outright if
# no vector on some protocol reaches dispatch on the open build. See
# docs/auth-phase.md section 7 for the measured 2.78.0 baseline (26 of
# 47 vectors reach dispatch; zero bypass) and the structural reason each
# framing vector cannot get past the gate.
	python3 -I tests/test-rt150.py
	python3 -I tests/test-rt155.py
	./tests/test-rt145.sh
	python3 -I tests/test-rt208.py
	python3 -I tools/soak.py --self-test
	./tests/test-early-reject.sh
	./tests/test-metrics-exemption.sh
	python3 tests/test-metrics-alias.py
	python3 tests/test-active-requests.py
	./tests/test-h2c-upgrade-tokens.sh
	python3 -I tests/test-h2-window.py
	./tests/test-ws-upgrade-tokens.sh
ifeq ($(HTTP3),on)
	./tests/test-h3-connection-close.sh
else
	@echo "SKIP test-h3-connection-close.sh (requires HTTP/3)"
endif
	./tests/test-ipv6-realip.sh
	./tests/test-forwarded-xff-fallback.sh
	./tests/test-forwarded-unresolved.sh
	./tests/test-forwarded-ipv6-hop.sh
ifeq ($(HTTP3),on)
	./build/test-rt215
	./tests/test-h3-shadow-qpack.sh
else
	@echo "SKIP test-h3-shadow-qpack.sh (requires HTTP/3)"
endif
# cycle0031 RT-147: HTTP/3 body streaming -- a multi-MiB body is never
# buffered, a client that stops acknowledging does not make the reactor
# spin (measured at 99.9% of one core on the 2.77.0 baseline, 0.0% after
# magnus_quic_proxy_pause_for_ack()), the streaming-compression path is
# measured alongside as the negative control, an upload is still refused
# at its first DATA byte, and a mid-body cancellation leaks neither the
# upstream socket nor the static mapping. See the script's own docstring.
ifeq ($(HTTP3),on)
	python3 -I tests/test-rt147.py
else
	@echo "SKIP test-rt147.py (requires HTTP/3)"
endif
	./tests/test-wallclock-jitter-preload.sh
	./tests/test-ipv6-cidr.sh
	./tests/test-ipv6-listener.sh
# Only the compatibility subset runs without the QUIC fixture.
	./tests/test-pentest.sh
	python3 -B tests/rt158.py
	node tests/test-rt182.mjs
	python3 -B tests/test-rt200.py
	python3 -B tests/test-rt190.py
# RT-192 covers HTTP/2 timeout whitespace, units and digit limits.
	node tests/test-grpc-deadline.mjs --media
	node tests/test-rt184.mjs
	node tests/test-rt189.mjs
	python3 tests/test-rt209.py
	./tests/test-core.sh
	./tests/test-control-plane.sh
	./tests/test-workers-lifecycle.sh
# cycle0631 RT-121: inherited descriptors. Standalone magnus and the whole
# supervised tree (supervisor included) must drop every fd they were
# handed by accident, keep the three the CLI defines as deliberate
# (--gate-fd, --ready-fd, a cell's heartbeat fd), and release the
# starting shell's flock the moment that shell exits -- the round-49
# incident, reproduced end to end.
	./tests/test-fd-inherit.sh
# cycle1631: SIGINT/SIGTERM delivered *during* magnusd startup -- before,
# between and after the cell forks, and during the startup health wait --
# must leave no orphaned cell, magnus child or worker tree behind. The
# handlers are installed before the first fork() for exactly this; the
# script sweeps the whole startup window 60 times and asserts 0 orphans.
	./tests/test-shutdown-race.sh

build/test-epoll build/test-dispatch: build/test-%: tests/test-%.c src/magnus_epoll.c src/magnus_epoll.h \
		src/magnus_diag.c src/magnus_diag.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -DMAGNUS_EP_TEST -Isrc $< src/magnus_epoll.c \
		src/magnus_diag.c $(LDFLAGS) -o $@

# cycle1231 RT-122: white-box coverage of the inherited-descriptor sweep's
# two FALLBACK paths and of its keep-set normalization. Compiles the module
# by #include from the test (both fallbacks and the normalizer are static,
# and widening them to extern just for a test buys nothing), so there is no
# src/magnus_fdguard.c on the command line here.
build/test-fdguard: tests/test-fdguard.c src/magnus_fdguard.c \
		src/magnus_diag.c src/magnus_diag.h src/magnus_fdguard.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-fdguard.c src/magnus_diag.c $(LDFLAGS) -o $@

build/test-diag: tests/test-diag.c src/magnus_diag.c src/magnus_diag.h \
		src/magnus_format.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-diag.c src/magnus_diag.c \
		$(LDFLAGS) -lutil -o $@

build/test-cell: tests/test-cell.c src/magnus_cell.c src/magnus_cell_proto.c \
		src/magnus_epoll.c src/magnus_diag.c src/magnus_diag.h \
		src/magnus_cell.h src/magnus_cell_proto.h \
		src/magnus_epoll.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-cell.c src/magnus_cell.c \
		src/magnus_cell_proto.c src/magnus_epoll.c src/magnus_diag.c \
		$(LDFLAGS) -o $@

build/fuzz-cell-proto: tests/fuzz-cell-proto.c src/magnus_cell_proto.c \
		src/magnus_cell_proto.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-cell-proto.c \
		src/magnus_cell_proto.c $(LDFLAGS) -o $@

build/test-phase: tests/test-phase.c src/magnus_phase.c src/magnus_phase.h \
		src/magnus_diag.c src/magnus_diag.h src/magnus_ipaddr.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-phase.c src/magnus_phase.c src/magnus_diag.c \
		$(LDFLAGS) -o $@

# Build-profile policy, server-free (roadmap R4/R5). Deliberately
# compiled with NO -DMAGNUS_AUTH_PROFILE at all: magnus_phase_profile_
# check() takes the profile as an argument precisely so both profiles
# can be exercised in one process, and this binary also pins that the
# *default* (undefined macro) resolves to OFF.
build/test-auth-profile: tests/test-auth-profile.c src/magnus_phase.c \
		src/magnus_diag.c src/magnus_diag.h src/magnus_phase.h src/magnus_ipaddr.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-auth-profile.c \
		src/magnus_phase.c src/magnus_diag.c $(LDFLAGS) -o $@

build/test-rt215: tests/test-rt215.c src/magnus_quic.c $(wildcard src/*.h)
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -ffunction-sections -fdata-sections $< \
		$(LDFLAGS) -Wl,--gc-sections -o $@

build/test-rt211: tests/test-rt211.c src/magnus_http.c src/magnus_http.h
	@mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-rt211.c src/magnus_http.c $(LDFLAGS) -o $@

build/test-http: tests/test-http.c src/magnus_http.c src/magnus_http.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-http.c src/magnus_http.c $(LDFLAGS) -o $@

build/test-policy: tests/test-policy.c src/magnus_policy.c src/magnus_policy.h \
		src/magnus_ipaddr.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-policy.c src/magnus_policy.c $(LDFLAGS) -o $@

build/test-proxy: src/magnus_compression.h tests/test-proxy.c src/magnus_proxy.c src/magnus_proxy.h \
		src/magnus_http.c src/magnus_http.h src/magnus_static.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-proxy.c src/magnus_proxy.c \
		src/magnus_http.c $(LDFLAGS) -o $@

build/test-config: tests/test-config.c src/magnus_config.c src/magnus_config.h \
		src/magnus_route.c src/magnus_http.c src/magnus_diag.c src/magnus_diag.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-config.c src/magnus_config.c \
		src/magnus_route.c src/magnus_http.c src/magnus_diag.c $(LDFLAGS) -o $@

# cycle2231 RT-117: the memory-BIO replacements for OpenSSL's *_file()
# loaders. Links src/magnus_config.c for the one finite reader they all
# sit on (and magnus_route.c/magnus_http.c, which magnus_config.c itself
# needs), and -lssl -lcrypto because this is the one test that compares
# the replacements against the OpenSSL loaders they stand in for -- the
# `test` target's RT-117 grep forbids those loaders under src/ only.
build/test-tls-pem: tests/test-tls-pem.c src/magnus_tls_pem.c \
		src/magnus_tls_pem.h src/magnus_config.c src/magnus_config.h \
		src/magnus_route.c src/magnus_http.c src/magnus_diag.c src/magnus_diag.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-tls-pem.c \
		src/magnus_tls_pem.c src/magnus_config.c src/magnus_route.c \
		src/magnus_http.c src/magnus_diag.c -lssl -lcrypto $(LDFLAGS) -o $@

build/test-route: tests/test-route.c src/magnus_route.c src/magnus_route.h \
		src/magnus_http.c src/magnus_http.h src/magnus_ipaddr.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-route.c src/magnus_route.c \
		src/magnus_http.c $(LDFLAGS) -o $@

build/test-cache: tests/test-cache.c src/magnus_cache.c src/magnus_cache.h \
		src/magnus_http.c src/magnus_http.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-cache.c src/magnus_cache.c \
		src/magnus_http.c $(LDFLAGS) -o $@

build/test-fastcgi: tests/test-fastcgi.c src/magnus_fastcgi.c src/magnus_fastcgi.h \
		src/magnus_http.c src/magnus_http.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-fastcgi.c src/magnus_fastcgi.c \
		src/magnus_http.c $(LDFLAGS) -o $@

build/test-scgi: tests/test-scgi.c src/magnus_scgi.c src/magnus_scgi.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-scgi.c src/magnus_scgi.c $(LDFLAGS) -o $@

build/test-uwsgi: tests/test-uwsgi.c src/magnus_uwsgi.c src/magnus_uwsgi.h src/magnus_proxy.c src/magnus_proxy.h \
		src/magnus_http.c src/magnus_http.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-uwsgi.c src/magnus_uwsgi.c src/magnus_proxy.c \
		src/magnus_http.c $(LDFLAGS) -o $@

build/test-dns: tests/test-dns.c src/magnus_dns.c src/magnus_dns.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-dns.c src/magnus_dns.c \
		-lpthread $(LDFLAGS) -o $@

build/fuzz-http: tests/fuzz-http.c src/magnus_http.c src/magnus_http.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-http.c src/magnus_http.c $(LDFLAGS) -o $@

build/fuzz-route: tests/fuzz-route.c src/magnus_route.c src/magnus_route.h \
		src/magnus_http.c src/magnus_http.h src/magnus_ipaddr.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-route.c src/magnus_route.c \
		src/magnus_http.c $(LDFLAGS) -o $@

build/test-ws: tests/test-ws.c src/magnus_ws.c src/magnus_ws.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-ws.c src/magnus_ws.c $(LDFLAGS) -o $@

build/fuzz-ws: tests/fuzz-ws.c src/magnus_ws.c src/magnus_ws.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-ws.c src/magnus_ws.c $(LDFLAGS) -o $@

build/test-h2: tests/test-h2.c src/magnus_h2.c src/magnus_h2.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-h2.c src/magnus_h2.c \
		-lssl -lcrypto $(LDFLAGS) -o $@

build/fuzz-h2: tests/fuzz-h2.c src/magnus_h2.c src/magnus_h2.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-h2.c src/magnus_h2.c \
		-lssl -lcrypto $(LDFLAGS) -o $@

build/test-strcopy: tests/test-strcopy.c src/magnus_strcopy.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-strcopy.c $(LDFLAGS) -o $@

build/test-base64: tests/test-base64.c src/magnus_base64.c src/magnus_base64.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-base64.c src/magnus_base64.c $(LDFLAGS) -o $@

build/fuzz-base64: tests/fuzz-base64.c src/magnus_base64.c src/magnus_base64.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-base64.c src/magnus_base64.c $(LDFLAGS) -o $@

build/test-compression: tests/test-compression.c src/magnus_compression.c \
		src/magnus_compression.h src/magnus_encoding_weights.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-compression.c \
		src/magnus_compression.c -lz -lzstd -lbrotlienc -lbrotlicommon \
		-lbrotlidec $(LDFLAGS) -o $@

build/fuzz-compression: tests/fuzz-compression.c src/magnus_compression.c \
		src/magnus_compression.h src/magnus_encoding_weights.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-compression.c \
		src/magnus_compression.c -lz -lzstd -lbrotlienc -lbrotlicommon $(LDFLAGS) -o $@

build/test-realip: tests/test-realip.c src/magnus_realip.c src/magnus_realip.h \
		src/magnus_route.c src/magnus_http.c src/magnus_config.h \
		src/magnus_ipaddr.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-realip.c src/magnus_realip.c \
		src/magnus_route.c src/magnus_http.c $(LDFLAGS) -o $@

build/test-rt205: tests/test-rt205.c src/magnus_realip.c src/magnus_realip.h \
		src/magnus_route.c src/magnus_http.c src/magnus_config.h \
		src/magnus_ipaddr.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-rt205.c src/magnus_realip.c \
		src/magnus_route.c src/magnus_http.c $(LDFLAGS) -o $@

# cycle2231: the IPv6 client-identity contract -- PROXY TCP6/AF_INET6
# intake, forwarded IPv6 hops, source_cidr, the ip_hash key and the AUTH
# view's rendering. Links the four modules those four judgements live in
# (realip/route/policy/phase) plus the request parser they all read.
build/test-ipv6-identity: tests/test-ipv6-identity.c src/magnus_realip.c \
		src/magnus_realip.h src/magnus_ipaddr.h src/magnus_route.c \
		src/magnus_diag.c src/magnus_diag.h src/magnus_policy.c src/magnus_phase.c src/magnus_http.c \
		src/magnus_config.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-ipv6-identity.c \
		src/magnus_realip.c src/magnus_route.c src/magnus_policy.c \
		src/magnus_phase.c src/magnus_http.c src/magnus_diag.c $(LDFLAGS) -o $@

# cycle0031: IPv6 `source_cidr` / `trusted_proxies` -- the family-tagged
# magnus_cidr_t, its parser, and the one containment test both
# configuration surfaces share. Links realip (the trusted-proxy
# consumer), route (the parser and the source_cidr consumer) and the
# request parser magnus_route_matches() reads.
build/test-ipv6-cidr: tests/test-ipv6-cidr.c src/magnus_realip.c \
		src/magnus_realip.h src/magnus_ipaddr.h src/magnus_route.c \
		src/magnus_route.h src/magnus_http.c src/magnus_config.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-ipv6-cidr.c \
		src/magnus_realip.c src/magnus_route.c src/magnus_http.c \
		$(LDFLAGS) -o $@

# cycle0831: the direct IPv6 listener's bind-address grammar, the
# mapped-bind normalization and the accept-time peer conversion. Header-
# only (magnus_ipaddr.h), so it links nothing: that is the point -- the
# three functions a listener's family decision rests on are checkable
# without a listener, and group 6 then drives them against a real
# bind()/accept4() round trip on loopback.
build/test-ipv6-listener: tests/test-ipv6-listener.c src/magnus_ipaddr.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-ipv6-listener.c \
		$(LDFLAGS) -o $@

build/fuzz-realip: tests/fuzz-realip.c src/magnus_realip.c src/magnus_realip.h \
		src/magnus_route.c src/magnus_http.c src/magnus_config.h \
		src/magnus_ipaddr.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-realip.c src/magnus_realip.c \
		src/magnus_route.c src/magnus_http.c $(LDFLAGS) -o $@

build/test-sni: tests/test-sni.c src/magnus_sni.c src/magnus_sni.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-sni.c src/magnus_sni.c $(LDFLAGS) -o $@

build/fuzz-sni: tests/fuzz-sni.c src/magnus_sni.c src/magnus_sni.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-sni.c src/magnus_sni.c $(LDFLAGS) -o $@

build/fuzz-fastcgi: tests/fuzz-fastcgi.c src/magnus_fastcgi.c src/magnus_fastcgi.h \
		src/magnus_http.c src/magnus_http.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-fastcgi.c src/magnus_fastcgi.c \
		src/magnus_http.c $(LDFLAGS) -o $@

build/fuzz-scgi: tests/fuzz-scgi.c src/magnus_scgi.c src/magnus_scgi.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-scgi.c src/magnus_scgi.c $(LDFLAGS) -o $@

build/fuzz-uwsgi: tests/fuzz-uwsgi.c src/magnus_uwsgi.c src/magnus_uwsgi.h src/magnus_proxy.c src/magnus_proxy.h \
		src/magnus_http.c src/magnus_http.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-uwsgi.c src/magnus_uwsgi.c src/magnus_proxy.c \
		src/magnus_http.c $(LDFLAGS) -o $@

build/fuzz-cache: tests/fuzz-cache.c src/magnus_cache.c src/magnus_cache.h \
		src/magnus_http.c src/magnus_http.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-cache.c src/magnus_cache.c \
		src/magnus_http.c $(LDFLAGS) -o $@

build/fuzz-config: tests/fuzz-config.c src/magnus_config.c src/magnus_config.h \
		src/magnus_route.c src/magnus_http.c src/magnus_diag.c src/magnus_diag.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-config.c src/magnus_config.c \
		src/magnus_route.c src/magnus_http.c src/magnus_diag.c $(LDFLAGS) -o $@

# Standalone QUIC/HTTP-3 client (Phase 4 regression coverage,
# tests/test-core.sh drives it against a running magnus) -- not a unit
# test binary invoked directly by the `test` target above, same reason
# the Python slowloris/malformed-request helpers inside test-core.sh
# aren't either.
build/quic-handshake-check: tests/quic-handshake-check.c
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/quic-handshake-check.c $(LDFLAGS) \
		-lssl -lcrypto -lngtcp2 -lngtcp2_crypto_ossl -lnghttp3 $(LDFLAGS) -o $@

clean:
	rm -rf build

build/test-rt144: tests/test-rt144.c src/magnus.c $(filter-out build/magnus.o,$(OBJECTS))
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc $< $(filter %.o,$^) $(LDFLAGS) $(LDLIBS) -o $@

build/test-rt217: tests/test-rt217.c src/magnus.c $(filter-out build/magnus.o,$(OBJECTS))
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc $< $(filter %.o,$^) $(LDFLAGS) $(LDLIBS) -o $@

build/test-rt162: tests/test-rt162.c src/magnusd.c src/magnus_cell.c \
		src/magnus_cell_proto.c src/magnus_epoll.c src/magnus_diag.c \
		src/magnus_config.c src/magnus_fdguard.c src/magnus_route.c \
		src/magnus_http.c src/magnus_cell.h src/magnus_cell_proto.h \
		src/magnus_epoll.h src/magnus_diag.h src/magnus_config.h \
		src/magnus_tls_pem.h src/magnus_fdguard.h src/magnusd_protocol.h \
		src/magnus_strcopy.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-rt162.c src/magnus_cell.c \
		src/magnus_cell_proto.c src/magnus_epoll.c src/magnus_diag.c \
		src/magnus_config.c src/magnus_fdguard.c src/magnus_route.c \
		src/magnus_http.c $(LDFLAGS) -lssl -lcrypto -o $@

build/test-rt180: tests/test-rt180.c src/magnus_http.c src/magnus_proxy.c src/magnus_compression.c $(wildcard src/*.h)
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc $(filter %.c,$^) $(LDFLAGS) -lz -lzstd -lbrotlienc -lbrotlicommon -o $@
