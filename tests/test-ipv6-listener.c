/* cycle0831: the direct IPv6 listener, pinned at the unit level.
 *
 * Why a file of its own. cycle2231/cycle0031/cycle0631 made the client
 * *identity* and the configured *range* family-tagged, but every
 * network listener in the engine was still `socket(AF_INET, ...)`: an
 * IPv6 client could only ever reach Magnus through a dual-stack
 * balancer's PROXY preamble. cycle0831 gives the HTTP listener a bind
 * address (`listen_address`), which introduces exactly three new
 * questions no existing test file owns, and this file owns them:
 *
 *   1. The bind-address grammar. What `listen_address` accepts and --
 *      far more important -- what it refuses, since a silently-ignored
 *      value would start the server on INADDR_ANY, i.e. on a wider
 *      surface than the operator asked for. Hostnames, zone indices,
 *      "address:port" composites, half-bracketed forms and empty
 *      strings are all refusals.
 *   2. Mapped normalization on the *bind* side. `::ffff:a.b.c.d` is the
 *      IPv4 address it denotes on both sides of the connection: as a
 *      client identity (cycle2231, covered by test-ipv6-identity.c) and
 *      as a listen address, which must open an AF_INET socket rather
 *      than a second spelling of the IPv4 listener with different peer
 *      plumbing.
 *   3. The accept-time peer conversion. magnus_client_ip_from_sockaddr()
 *      is what makes a dual-stack listener's IPv4 peer judge identically
 *      to the old AF_INET listener's, and what makes a direct IPv6 peer
 *      an IPv6 identity rather than 0.0.0.0 -- the difference between
 *      `0.0.0.0/0` in `trusted_proxies` meaning "every IPv4 client" and
 *      it meaning "every client on the box, IPv6 included".
 *
 * Group 4 closes the loop by driving the parse -> sockaddr -> real
 * bind() -> real accept4() -> identity round trip against the kernel,
 * on loopback, so the three groups above are checked against what a
 * socket actually does rather than only against each other.
 * tests/test-ipv6-listener.sh is the end-to-end sibling (a live magnus,
 * every protocol, the negative controls).
 */
#include "magnus_ipaddr.h"

#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int cleanup_failed = 0;

static void
check_cleanup(int result, const char *operation)
{
    if (result != 0) {
        perror(operation);
        cleanup_failed = 1;
    }
}

/* inet_pton(), not the deprecated legacy parser: the latter cannot
 * distinguish 255.255.255.255 from an error and accepts spellings
 * (octal, bare integers) this file exists to refuse. */
static in_addr_t
ipv4_addr(const char *text)
{
    struct in_addr address = {0};
    assert(inet_pton(AF_INET, text, &address) == 1);
    return address.s_addr;
}

static magnus_bind_addr_t
parsed(const char *text, bool v6only)
{
    magnus_bind_addr_t out;
    assert(magnus_bind_addr_parse(text, v6only, &out));
    return out;
}

static bool
refused(const char *text)
{
    magnus_bind_addr_t out;
    return !magnus_bind_addr_parse(text, false, &out);
}

static const char *
rendered(const magnus_bind_addr_t *bind_address, char *buffer, size_t capacity)
{
    magnus_bind_addr_text(bind_address, buffer, capacity);
    return buffer;
}

int
main(void)
{
    char text[INET6_ADDRSTRLEN + 2];

    /* ---- 1. the accepted grammar ------------------------------------ */
    {
        magnus_bind_addr_t any4 = parsed("0.0.0.0", false);
        magnus_bind_addr_t loop4 = parsed("127.0.0.1", false);
        magnus_bind_addr_t any6 = parsed("::", false);
        magnus_bind_addr_t loop6 = parsed("::1", false);
        magnus_bind_addr_t doc6 = parsed("2001:db8::1", false);
        magnus_bind_addr_t bracketed = parsed("[::1]", false);
        magnus_bind_addr_t upper = parsed("2001:0DB8:0000::0001", false);

        assert(!any4.is_ipv6);
        assert(any4.v4.s_addr == htonl(INADDR_ANY));
        assert(!loop4.is_ipv6);
        assert(loop4.v4.s_addr == htonl(INADDR_LOOPBACK));

        assert(any6.is_ipv6);
        assert(IN6_IS_ADDR_UNSPECIFIED(&any6.v6));
        assert(loop6.is_ipv6);
        assert(IN6_IS_ADDR_LOOPBACK(&loop6.v6));
        assert(doc6.is_ipv6);

        /* The bracketed form is the same address as the bare one -- it
         * exists so an operator can paste a URL authority. */
        assert(memcmp(&bracketed.v6, &loop6.v6, sizeof(loop6.v6)) == 0);
        /* ...and a respelling is the same address, so "the config
         * changed" never means "a different socket". */
        assert(memcmp(&upper.v6, &doc6.v6, sizeof(doc6.v6)) == 0);

        /* v6only is carried only for an IPv6 address, and carried
         * verbatim: the whole point is that the host's own
         * net.ipv6.bindv6only never decides it. */
        assert(parsed("::", true).v6only);
        assert(!parsed("::", false).v6only);
        assert(!parsed("0.0.0.0", true).v6only);
        assert(!parsed("0.0.0.0", true).is_ipv6);

        assert(printf("test-ipv6-listener: 1. accepted spellings parse\n") >= 0);
    }

    /* ---- 2. the refusals -------------------------------------------- */
    {
        /* Empty and whitespace: a key written with no value must not
         * become INADDR_ANY. */
        assert(refused(""));
        assert(refused(" "));
        assert(refused("::1 "));
        /* Hostnames: resolution is not wired up for a bind address, and
         * accepting one would make the bound surface depend on DNS. */
        assert(refused("localhost"));
        assert(refused("example.com"));
        /* Zone indices: nothing in this engine carries a scope id, and
         * dropping the "%eth0" would bind a link-local address on
         * whichever interface the kernel happened to pick. The same
         * refusal magnus_route_parse_cidr() gives a zoned prefix. */
        assert(refused("fe80::1%eth0"));
        assert(refused("fe80::1%1"));
        assert(refused("[fe80::1%eth0]"));
        /* The composite "address:port" form this design deliberately
         * does not take (the port is the `port` key). A bare IPv4:port
         * is not an IPv4 literal; a bracketed one is not an IPv6
         * literal either. */
        assert(refused("127.0.0.1:8080"));
        assert(refused("[::1]:8080"));
        /* "::1:8080" is not the composite form at all -- it is a
         * perfectly valid IPv6 literal whose last group happens to be
         * 0x8080 -- which is exactly why the composite form has to be
         * refused rather than "parsed off": there is no unambiguous
         * place to split a bare IPv6 address from a port. */
        assert(parsed("::1:8080", false).is_ipv6);
        /* Half-bracketed and mis-bracketed forms. */
        assert(refused("[::1"));
        assert(refused("::1]"));
        assert(refused("[]"));
        assert(refused("[ ]"));
        /* Brackets select the IPv6 parse only, so the bracketed IPv4
         * form is a typo rather than a second spelling of an IPv4
         * listener. */
        assert(refused("[127.0.0.1]"));
        /* Malformed literals. */
        assert(refused("2001:db8:::1"));
        assert(refused("256.0.0.1"));
        assert(refused("1.2.3"));
        assert(refused("::/0"));
        assert(refused("2001:db8::/32"));
        /* Longer than the config field can hold. */
        {
            char oversized[128];
            memset(oversized, 'a', sizeof(oversized) - 1);
            oversized[sizeof(oversized) - 1] = '\0';
            assert(refused(oversized));
        }
        assert(!magnus_bind_addr_parse(NULL, false,
                                       &(magnus_bind_addr_t) {0}));

        assert(printf("test-ipv6-listener: 2. malformed spellings refused\n") >= 0);
    }

    /* ---- 3. mapped bind addresses normalize to IPv4 ------------------ */
    {
        magnus_bind_addr_t mapped = parsed("::ffff:127.0.0.1", false);
        magnus_bind_addr_t mapped_any = parsed("::ffff:0.0.0.0", false);
        magnus_bind_addr_t mapped_hex = parsed("::ffff:7f00:1", false);
        magnus_bind_addr_t bracket_mapped = parsed("[::ffff:10.1.2.3]", true);

        assert(!mapped.is_ipv6);
        assert(mapped.v4.s_addr == htonl(INADDR_LOOPBACK));
        assert(!mapped_any.is_ipv6);
        assert(mapped_any.v4.s_addr == htonl(INADDR_ANY));
        /* The hex spelling of the same mapped address is the same
         * address: inet_pton() canonicalizes, so there is no second
         * spelling to disagree about. */
        assert(!mapped_hex.is_ipv6);
        assert(mapped_hex.v4.s_addr == mapped.v4.s_addr);
        /* ...and a mapped address is IPv4, so v6only is meaningless and
         * must not be carried: it would otherwise be set on a socket
         * that has no IPPROTO_IPV6 level at all. */
        assert(!bracket_mapped.is_ipv6);
        assert(!bracket_mapped.v6only);
        assert(bracket_mapped.v4.s_addr == ipv4_addr("10.1.2.3"));

        /* The deprecated IPv4-compatible form (RFC 4291 4.2.1) is NOT
         * normalized -- the same asymmetry magnus_client_ip_from_v6()
         * has, and for the same reason: nothing emits it, and treating
         * it as IPv4 would hand a second spelling to every IPv4 rule. */
        assert(parsed("::1.2.3.4", false).is_ipv6);

        assert(printf("test-ipv6-listener: 3. mapped bind addresses are IPv4\n") >= 0);
    }

    /* ---- 4. sockaddr construction and rendering ---------------------- */
    {
        struct sockaddr_storage storage;
        socklen_t length;
        magnus_bind_addr_t v4 = parsed("127.0.0.1", false);
        magnus_bind_addr_t v6 = parsed("2001:db8::1", true);

        length = magnus_bind_addr_sockaddr(&v4, 8080, &storage);
        assert(length == (socklen_t) sizeof(struct sockaddr_in));
        assert(storage.ss_family == AF_INET);
        assert(((struct sockaddr_in *) &storage)->sin_port == htons(8080));
        assert(((struct sockaddr_in *) &storage)->sin_addr.s_addr
               == htonl(INADDR_LOOPBACK));

        length = magnus_bind_addr_sockaddr(&v6, 443, &storage);
        assert(length == (socklen_t) sizeof(struct sockaddr_in6));
        assert(storage.ss_family == AF_INET6);
        assert(((struct sockaddr_in6 *) &storage)->sin6_port == htons(443));
        assert(memcmp(&((struct sockaddr_in6 *) &storage)->sin6_addr,
                      &v6.v6, sizeof(v6.v6)) == 0);
        /* Port 0 is the plain-CLI default and must round-trip as 0
         * rather than being treated as "unset". */
        length = magnus_bind_addr_sockaddr(&v4, 0, &storage);
        assert(length > 0);
        assert(((struct sockaddr_in *) &storage)->sin_port == 0);
        assert(magnus_bind_addr_sockaddr(NULL, 80, &storage) == 0);

        /* Rendering: IPv6 bracketed (pasteable, and accepted back by
         * the parser), IPv4 bare. */
        assert(strcmp(rendered(&v4, text, sizeof(text)), "127.0.0.1") == 0);
        assert(strcmp(rendered(&v6, text, sizeof(text)), "[2001:db8::1]") == 0);
        assert(magnus_bind_addr_parse(text, false,
                                      &(magnus_bind_addr_t) {0}));
        /* A buffer too small leaves an empty string rather than a
         * truncated address an operator would read as a real bind. */
        {
            char tiny[4];
            magnus_bind_addr_text(&v6, tiny, sizeof(tiny));
            assert(tiny[0] == '\0');
        }

        assert(printf("test-ipv6-listener: 4. sockaddr/text conversions agree\n") >= 0);
    }

    /* ---- 5. accept-time peer identities ------------------------------ */
    {
        struct sockaddr_storage peer;
        struct sockaddr_in *v4 = (struct sockaddr_in *) &peer;
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *) &peer;
        magnus_client_ip_t identity;

        /* AF_INET peer -> IPv4 identity, exactly as before. */
        memset(&peer, 0, sizeof(peer));
        v4->sin_family = AF_INET;
        v4->sin_addr.s_addr = ipv4_addr("198.51.100.7");
        identity = magnus_client_ip_from_sockaddr(&peer, sizeof(*v4));
        assert(!identity.is_ipv6);
        assert(identity.v4.s_addr == ipv4_addr("198.51.100.7"));

        /* AF_INET6 peer -> IPv6 identity. This is the one that matters
         * for trust: before cycle0831 this address had nowhere to go
         * and the peer was judged as 0.0.0.0. */
        memset(&peer, 0, sizeof(peer));
        v6->sin6_family = AF_INET6;
        assert(inet_pton(AF_INET6, "2001:db8::9", &v6->sin6_addr) == 1);
        identity = magnus_client_ip_from_sockaddr(&peer, sizeof(*v6));
        assert(identity.is_ipv6);
        {
            struct in6_addr expected;
            assert(inet_pton(AF_INET6, "2001:db8::9", &expected) == 1);
            assert(memcmp(&identity.v6, &expected, sizeof(expected)) == 0);
        }
        /* ...and an IPv4 `trusted_proxies`/`source_cidr` prefix must
         * not match it, `0.0.0.0/0` included. That is the failure the
         * zeroed-v4 shape would have produced. */
        {
            magnus_cidr_t all_v4;
            memset(&all_v4, 0, sizeof(all_v4));
            all_v4.prefix_length = 0;
            assert(!magnus_cidr_contains(&all_v4, identity));
        }

        /* A dual-stack listener's IPv4 peer arrives mapped and must
         * normalize back, or every IPv4 rule on the box silently stops
         * matching the moment `listen_address = ::` is set. */
        memset(&peer, 0, sizeof(peer));
        v6->sin6_family = AF_INET6;
        assert(inet_pton(AF_INET6, "::ffff:127.0.0.1", &v6->sin6_addr) == 1);
        identity = magnus_client_ip_from_sockaddr(&peer, sizeof(*v6));
        assert(!identity.is_ipv6);
        assert(identity.v4.s_addr == htonl(INADDR_LOOPBACK));
        {
            magnus_cidr_t loopback_v4;
            memset(&loopback_v4, 0, sizeof(loopback_v4));
            loopback_v4.network.s_addr = ipv4_addr("127.0.0.0");
            loopback_v4.prefix_length = 8;
            assert(magnus_cidr_contains(&loopback_v4, identity));
        }

        /* Anything else -- a NULL sockaddr, an AF_UNIX one (the
         * admin/gate listeners), a truncated length -- is the
         * unspecified IPv4 identity, matching the zeroed sin_addr those
         * listeners carried before this function existed. */
        identity = magnus_client_ip_from_sockaddr(NULL, 0);
        assert(!identity.is_ipv6 && identity.v4.s_addr == 0);
        memset(&peer, 0, sizeof(peer));
        peer.ss_family = AF_UNIX;
        identity = magnus_client_ip_from_sockaddr(&peer, sizeof(peer));
        assert(!identity.is_ipv6 && identity.v4.s_addr == 0);
        memset(&peer, 0, sizeof(peer));
        v6->sin6_family = AF_INET6;
        assert(inet_pton(AF_INET6, "2001:db8::9", &v6->sin6_addr) == 1);
        identity = magnus_client_ip_from_sockaddr(&peer, 4);
        assert(!identity.is_ipv6 && identity.v4.s_addr == 0);

        assert(printf("test-ipv6-listener: 5. accept-time peer identities\n") >= 0);
    }

    /* ---- 6. the round trip against a real socket --------------------- */
    /* Parse -> sockaddr -> bind -> listen -> connect -> accept4 ->
     * identity, for all three listener shapes, so groups 1-5 are checked
     * against the kernel rather than only against each other. Skipped
     * (not failed) where the host has no IPv6 at all: a build box
     * without ::1 is a real thing, and this file's other 80-odd
     * assertions still run there. */
    {
        struct {
            const char *listen_text;
            bool v6only;
            const char *connect_text;
            bool connect_v6;
            const char *expect_identity;
            bool expect_v6;
        } cases[] = {
            { "127.0.0.1", false, "127.0.0.1", false, "127.0.0.1", false },
            /* dual-stack: the IPv6 peer stays IPv6... */
            { "::", false, "::1", true, "::1", true },
            /* ...and the IPv4 peer on that same listener normalizes. */
            { "::", false, "127.0.0.1", false, "127.0.0.1", false },
            { "::1", true, "::1", true, "::1", true },
        };

        for (size_t index = 0; index < 4;
             index++) {
            magnus_bind_addr_t bind_address
                = parsed(cases[index].listen_text, cases[index].v6only);
            struct sockaddr_storage address;
            struct sockaddr_storage peer;
            socklen_t peer_length = sizeof(peer);
            socklen_t length
                = magnus_bind_addr_sockaddr(&bind_address, 0, &address);
            int listener;
            int client;
            int accepted;
            unsigned short port;
            magnus_client_ip_t identity;
            char rendered_identity[INET6_ADDRSTRLEN];

            assert(length > 0);
            listener = socket(bind_address.is_ipv6 ? AF_INET6 : AF_INET,
                              SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (listener < 0) {
                assert(printf("test-ipv6-listener: 6. skipped '%s' (socket: %s)\n",
                       cases[index].listen_text, strerror(errno)) >= 0);
                continue;
            }
            if (bind_address.is_ipv6) {
                int flag = bind_address.v6only ? 1 : 0;
                assert(setsockopt(listener, IPPROTO_IPV6, IPV6_V6ONLY, &flag,
                                  sizeof(flag)) == 0);
            }
            if (bind(listener, (struct sockaddr *) &address, length) < 0) {
                assert(printf("test-ipv6-listener: 6. skipped '%s' (bind: %s)\n",
                       cases[index].listen_text, strerror(errno)) >= 0);
                check_cleanup(close(listener), "close(listener)");
                continue;
            }
            assert(listen(listener, 4) == 0);
            length = sizeof(address);
            assert(getsockname(listener, (struct sockaddr *) &address,
                               &length) == 0);
            port = bind_address.is_ipv6
                ? ntohs(((struct sockaddr_in6 *) &address)->sin6_port)
                : ntohs(((struct sockaddr_in *) &address)->sin_port);

            {
                magnus_bind_addr_t target
                    = parsed(cases[index].connect_text, false);
                struct sockaddr_storage destination;
                socklen_t destination_length
                    = magnus_bind_addr_sockaddr(&target, port, &destination);
                client = socket(cases[index].connect_v6 ? AF_INET6 : AF_INET,
                                SOCK_STREAM | SOCK_CLOEXEC, 0);
                assert(client >= 0);
                if (connect(client, (struct sockaddr *) &destination,
                            destination_length) < 0) {
                    assert(printf("test-ipv6-listener: 6. skipped '%s' from '%s' "
                           "(connect: %s)\n", cases[index].listen_text,
                           cases[index].connect_text, strerror(errno)) >= 0);
                    check_cleanup(close(client), "close(client)");
                    check_cleanup(close(listener), "close(listener)");
                    continue;
                }
            }
            accepted = accept4(listener, (struct sockaddr *) &peer,
                               &peer_length, SOCK_CLOEXEC);
            assert(accepted >= 0);
            identity = magnus_client_ip_from_sockaddr(&peer, peer_length);
            assert(identity.is_ipv6 == cases[index].expect_v6);
            magnus_client_ip_text(&identity, rendered_identity,
                                  sizeof(rendered_identity));
            assert(strcmp(rendered_identity, cases[index].expect_identity)
                   == 0);
            check_cleanup(close(accepted), "close(accepted)");
            check_cleanup(close(client), "close(client)");
            check_cleanup(close(listener), "close(listener)");
            assert(printf("test-ipv6-listener: 6. %s listener <- %s peer -> %s\n",
                   cases[index].listen_text, cases[index].connect_text,
                   rendered_identity) >= 0);
        }
    }

    if (cleanup_failed) return 1;
    assert(printf("test-ipv6-listener: ok\n") >= 0);
    return 0;
}
