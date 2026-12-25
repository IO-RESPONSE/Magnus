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
          -lbrotlicommon -lngtcp2 -lngtcp2_crypto_ossl -lnghttp3

SOURCES := src/magnus.c src/magnus_base64.c src/magnus_cache.c \
           src/magnus_cell.c src/magnus_cell_proto.c src/magnus_epoll.c \
           src/magnus_compression.c \
           src/magnus_config.c src/magnus_dns.c src/magnus_fastcgi.c \
           src/magnus_h2.c \
           src/magnus_http.c src/magnus_phase.c src/magnus_policy.c \
           src/magnus_proxy.c src/magnus_quic.c src/magnus_realip.c \
           src/magnus_route.c src/magnus_scgi.c src/magnus_sni.c \
           src/magnus_uwsgi.c src/magnus_ws.c
OBJECTS := $(SOURCES:src/%.c=build/%.o)

.PHONY: all clean test sanitize tsan
all: build/magnus build/magnusd build/magnusctl

# Full test suite built with ASan+UBSan instead of the normal optimized
# build. Enforce -O1 -g and -fno-sanitize-recover=all with halt_on_error
# so any ASan/LSan/UBSan finding immediately aborts the run (non-zero rc)
# while avoiding -O0 timing distortion and keeping _FORTIFY_SOURCE active.
SANITIZE_ASAN_OPTIONS ?= detect_leaks=1:detect_stack_use_after_return=1:check_initialization_order=1:strict_init_order=1:abort_on_error=1:halt_on_error=1
SANITIZE_UBSAN_OPTIONS ?= print_stacktrace=1:halt_on_error=1:report_error_type=1
TSAN_OPTIONS ?= halt_on_error=1:second_deadlock_stack=1:history_size=7

sanitize:
	$(MAKE) clean
	ASAN_OPTIONS="$(SANITIZE_ASAN_OPTIONS)" \
	UBSAN_OPTIONS="$(SANITIZE_UBSAN_OPTIONS)" \
	$(MAKE) test \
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
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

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
		src/magnus_config.c src/magnus_config.h \
		src/magnus_route.c src/magnus_http.c src/magnusd_protocol.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc src/magnusd.c src/magnus_cell.c \
		src/magnus_cell_proto.c src/magnus_epoll.c \
		src/magnus_config.c \
		src/magnus_route.c src/magnus_http.c $(LDFLAGS) -lssl -lcrypto -o $@

build/magnusctl: src/magnusctl.c src/magnus_config.c src/magnus_config.h \
		src/magnus_route.c src/magnus_http.c src/magnusd_protocol.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc src/magnusctl.c src/magnus_config.c \
		src/magnus_route.c src/magnus_http.c $(LDFLAGS) -o $@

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
test: all build/magnus-phase-block \
		build/test-epoll build/test-dispatch build/test-cell build/test-http \
		build/test-phase build/test-policy build/test-proxy build/test-config \
		build/test-route build/test-dns build/test-ws build/test-h2 \
		build/test-base64 build/test-compression build/test-realip \
		build/test-cache build/test-sni build/test-fastcgi build/test-scgi \
		build/test-uwsgi \
		build/quic-handshake-check \
		build/fuzz-http build/fuzz-route build/fuzz-ws build/fuzz-h2 \
		build/fuzz-base64 build/fuzz-compression build/fuzz-realip \
		build/fuzz-sni build/fuzz-fastcgi build/fuzz-scgi build/fuzz-uwsgi \
		build/fuzz-cache build/fuzz-config build/fuzz-cell-proto
	! grep -En 'epoll_ctl[[:space:]]*[(]|data[.](fd|ptr)' $(filter-out src/magnus_epoll.c,$(wildcard src/*.[ch]))
# Cycle0631 item 1: the cell transport reads exactly one clock. A
# time(NULL)/gettimeofday()/CLOCK_REALTIME anywhere in magnus_cell.c is
# a cell-IPC interval measured on a clock an NTP step moves -- the bug
# this cycle removed, which the negative control reproduced as a 10s DNS
# timeout firing after 1.7s. Enforced as a source check because the
# failure is invisible on a host whose clock never steps, i.e. in every
# test run.
	! grep -En 'time[[:space:]]*\([[:space:]]*NULL|gettimeofday|CLOCK_REALTIME' src/magnus_cell.c
# ...and the cell-IPC schedules in magnus.c read the shared monotonic
# helper, never the sweep's wall-clock `now`. 8 call sites plus the 2
# comments that name it; the second check is the one that matters, since
# `now` in the sweep is still the wall clock on purpose (the sweep only
# has to fire about once a second) and feeding it to either tick is
# exactly the regression.
	test "$$(grep -c 'magnus_cell_now_seconds()' src/magnus.c)" = 12
	! grep -En 'magnus_(dns|health)_tick\((epoll_fd, )?now\)' src/magnus.c
# Cycle0831: the *data plane* reads exactly one clock too. src/magnus.c
# is allowed precisely two time(NULL) calls -- main()'s `last_sweep`
# initializer and the `now = time(NULL)` that feeds the 1 Hz sweep gate
# and magnus_quic_tick() (the only sweep still on the wall clock on
# purpose; src/magnus_quic.c's own bookkeeping is time(NULL)-based and
# out of scope this cycle). The `^[^*]*` prefix excludes the prose that
# names time(NULL) in the comment blocks explaining all of this. A third
# one is an HTTP/proxy/FastCGI/SCGI/uwsgi/stream/UDP duration measured
# on a clock an NTP step moves: a +1 h step cuts every live connection
# at once, a -1 h step parks every idle connection, pooled socket and
# UDP session an hour past its budget. The second check names the fields
# directly, so a new timeout field assigned from the wall clock is
# caught even if the two allowed calls above are ever restructured.
# Enforced as a source check because the failure is invisible on a host
# whose clock never steps, i.e. in every test run -- tests/test-policy.c
# carries the behavioural half (the rate-limit bucket's own backwards
# step).
	test "$$(grep -cE '^[^*]*\btime[[:space:]]*\([[:space:]]*NULL' src/magnus.c)" = 2
	! grep -En '(_deadline|last_active|last_activity|idle_since|connect_started|peek_started|last_seen|window_start)[[:space:]]*=[[:space:]]*time[[:space:]]*\(' src/magnus.c
# ...and no elapsed-time test may be computed through an unsigned cast:
# `(unsigned) (now - since)` turns a single backwards reading into a
# huge positive elapsed time and so into an instant expiry. This was
# magnus_udp_expire_idle()'s own shape until cycle0831; the signed
# magnus_steady_elapsed() helper replaced it.
	! grep -En '^[^*]*\((unsigned|size_t|uint32_t|uint64_t)\)[[:space:]]*\([[:space:]]*now' src/magnus.c
	test "$$(grep -c 'magnus_phase_admit(MAGNUS_PHASE_INGRESS' src/magnus.c)" = 3
	test "$$(grep -c 'magnus_phase_admit(MAGNUS_PHASE_ROUTE' src/magnus.c)" = 2
	test "$$(grep -c 'magnus_phase_admit(MAGNUS_PHASE_INGRESS' src/magnus_quic.c)" = 1
	test "$$(grep -c 'magnus_phase_admit(MAGNUS_PHASE_ROUTE' src/magnus_quic.c)" = 1
	test "$$(grep -c 'magnus_phase_admit_once(MAGNUS_PHASE_RESPONSE' src/magnus.c)" = 2
	test "$$(grep -c 'magnus_phase_admit_once(MAGNUS_PHASE_RESPONSE' src/magnus_quic.c)" = 1
	test "$$(grep -c 'magnus_h1_response_admit(connection' src/magnus.c)" = 5
	test "$$(grep -c 'magnus_gateway_submit_response(epoll_fd, connection' src/magnus.c)" = 3
	test "$$(grep -cE 'connection->(fastcgi|scgi|uwsgi)_response_headers[[:space:]]*=' src/magnus.c)" = 3
	test "$$(grep -cE 'connection->(fastcgi|scgi|uwsgi)_response_headers[[:space:]]*=[[:space:]]*NULL;' src/magnus.c)" = 3
	test "$$(grep -c 'magnus_responses_4xx++' src/magnus.c)" = 4
	test "$$(grep -c 'magnus_responses_5xx++' src/magnus.c)" = 4
	test "$$(grep -c 'nghttp2_submit_response2(connection->h2_session' src/magnus.c)" = 2
	test "$$(grep -c 'nghttp3_conn_submit_response(connection->http3_conn' src/magnus_quic.c)" = 2
	! grep -n 'magnus_phase_run[[:space:]]*(' src/magnus.c src/magnus_quic.c
# Cycle0031 item 1: in a cached-response builder the malloc()ed header
# `copy` must outlive the submit call that reads every headers[].value
# straight out of it. A source check rather than a wire test because
# the branch that got it wrong in 2.31.0 is unreachable from the
# network (the cache is GET-only) -- see the script's own header.
	./tests/test-cached-response-lifetime.sh
	./build/test-epoll
	./build/test-dispatch
	./build/test-cell
	./build/test-http
	./build/test-phase
	./build/test-policy
	./build/test-proxy
	./build/test-config
	./build/test-route
	./build/test-dns
	./build/test-ws
	./build/test-h2
	./build/test-base64
	./build/test-compression
	./build/test-realip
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
	./tests/test-gateway-phase.sh
	./tests/test-gateway-observability.sh
	./tests/test-head-body.sh
	./tests/test-early-reject.sh
	./tests/test-pentest.sh
	./tests/test-core.sh
	./tests/test-control-plane.sh
	./tests/test-workers-lifecycle.sh

build/test-epoll build/test-dispatch: build/test-%: tests/test-%.c src/magnus_epoll.c src/magnus_epoll.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -DMAGNUS_EP_TEST -Isrc $< src/magnus_epoll.c $(LDFLAGS) -o $@

build/test-cell: tests/test-cell.c src/magnus_cell.c src/magnus_cell_proto.c \
		src/magnus_epoll.c src/magnus_cell.h src/magnus_cell_proto.h \
		src/magnus_epoll.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-cell.c src/magnus_cell.c \
		src/magnus_cell_proto.c src/magnus_epoll.c $(LDFLAGS) -o $@

build/fuzz-cell-proto: tests/fuzz-cell-proto.c src/magnus_cell_proto.c \
		src/magnus_cell_proto.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-cell-proto.c \
		src/magnus_cell_proto.c $(LDFLAGS) -o $@

build/test-phase: tests/test-phase.c src/magnus_phase.c src/magnus_phase.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-phase.c src/magnus_phase.c \
		$(LDFLAGS) -o $@

build/test-http: tests/test-http.c src/magnus_http.c src/magnus_http.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-http.c src/magnus_http.c $(LDFLAGS) -o $@

build/test-policy: tests/test-policy.c src/magnus_policy.c src/magnus_policy.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-policy.c src/magnus_policy.c $(LDFLAGS) -o $@

build/test-proxy: tests/test-proxy.c src/magnus_proxy.c src/magnus_proxy.h \
		src/magnus_http.c src/magnus_http.h src/magnus_static.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-proxy.c src/magnus_proxy.c \
		src/magnus_http.c $(LDFLAGS) -o $@

build/test-config: tests/test-config.c src/magnus_config.c src/magnus_config.h \
		src/magnus_route.c src/magnus_http.c
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-config.c src/magnus_config.c \
		src/magnus_route.c src/magnus_http.c $(LDFLAGS) -o $@

build/test-route: tests/test-route.c src/magnus_route.c src/magnus_route.h \
		src/magnus_http.c src/magnus_http.h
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

build/test-uwsgi: tests/test-uwsgi.c src/magnus_uwsgi.c src/magnus_uwsgi.h \
		src/magnus_http.c src/magnus_http.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-uwsgi.c src/magnus_uwsgi.c \
		src/magnus_http.c $(LDFLAGS) -o $@

build/test-dns: tests/test-dns.c src/magnus_dns.c src/magnus_dns.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-dns.c src/magnus_dns.c \
		-lpthread $(LDFLAGS) -o $@

build/fuzz-http: tests/fuzz-http.c src/magnus_http.c src/magnus_http.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-http.c src/magnus_http.c $(LDFLAGS) -o $@

build/fuzz-route: tests/fuzz-route.c src/magnus_route.c src/magnus_route.h \
		src/magnus_http.c src/magnus_http.h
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

build/test-base64: tests/test-base64.c src/magnus_base64.c src/magnus_base64.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-base64.c src/magnus_base64.c $(LDFLAGS) -o $@

build/fuzz-base64: tests/fuzz-base64.c src/magnus_base64.c src/magnus_base64.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-base64.c src/magnus_base64.c $(LDFLAGS) -o $@

build/test-compression: tests/test-compression.c src/magnus_compression.c \
		src/magnus_compression.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-compression.c \
		src/magnus_compression.c -lz -lzstd -lbrotlienc -lbrotlicommon \
		-lbrotlidec $(LDFLAGS) -o $@

build/fuzz-compression: tests/fuzz-compression.c src/magnus_compression.c \
		src/magnus_compression.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-compression.c \
		src/magnus_compression.c -lz -lzstd -lbrotlienc -lbrotlicommon $(LDFLAGS) -o $@

build/test-realip: tests/test-realip.c src/magnus_realip.c src/magnus_realip.h \
		src/magnus_route.c src/magnus_http.c src/magnus_config.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/test-realip.c src/magnus_realip.c \
		src/magnus_route.c src/magnus_http.c $(LDFLAGS) -o $@

build/fuzz-realip: tests/fuzz-realip.c src/magnus_realip.c src/magnus_realip.h \
		src/magnus_route.c src/magnus_http.c src/magnus_config.h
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

build/fuzz-uwsgi: tests/fuzz-uwsgi.c src/magnus_uwsgi.c src/magnus_uwsgi.h \
		src/magnus_http.c src/magnus_http.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-uwsgi.c src/magnus_uwsgi.c \
		src/magnus_http.c $(LDFLAGS) -o $@

build/fuzz-cache: tests/fuzz-cache.c src/magnus_cache.c src/magnus_cache.h \
		src/magnus_http.c src/magnus_http.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-cache.c src/magnus_cache.c \
		src/magnus_http.c $(LDFLAGS) -o $@

build/fuzz-config: tests/fuzz-config.c src/magnus_config.c src/magnus_config.h \
		src/magnus_route.c src/magnus_http.c
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc tests/fuzz-config.c src/magnus_config.c \
		src/magnus_route.c src/magnus_http.c $(LDFLAGS) -o $@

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
