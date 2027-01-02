/* Mutation-based fuzz driver for magnus_config_load(),
 * magnus_config_looks_like_hostname(), magnus_config_cgi_root_acceptable(),
 * and magnus_config_hash(). Feeds mutated config files through an in-memory
 * memfd (or a single TMPDIR file fallback) so no files are leaked and disk
 * I/O stays zero on Linux.
 *
 * Seeded and deterministic (fixed seed unless MAGNUS_FUZZ_SEED is set);
 * default iteration count is sized to keep `make test` fast while still
 * exercising every directive, range check, route spec, CIDR, SNI pattern,
 * and cross-field constraint. */

#include "magnus_config.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define MAGNUS_FUZZ_ITERATIONS 10000
#define MAGNUS_FUZZ_MAX_CONFIG 1536

static const char *const magnus_fuzz_configs[] = {
    "port = 8080\n",
    "# comment\nport = 9090\nupstream = 127.0.0.1:8001:2\n"
    "upstream = https://backend.example.com:8443\n"
    "upstream_tls_verify = off\nlb_policy = least_conn\n"
    "rate_limit_rps = 50\nrate_limit_burst = 100\n"
    "access_log = off\naccess_log_sample = 10\n",
    "port = 8080\nupstream = 10.0.0.1:80\n"
    "route = host=api.example.com; path_prefix=/v1; action=proxy; cache=on\n"
    "route = cookie:session=abc; query:debug=1; action=deny\n"
    "trusted_proxies = 10.0.0.0/8, 172.16.0.0/12\n",
    /* Route `name=` (cycle2031 auth follow-up), including the two
     * rejections the loader itself owns: a duplicate name across routes
     * and a syntactically invalid one. Mutation turns these into every
     * nearby shape -- truncated name=, a name= with the value cut at the
     * field boundary, a third colliding route, names that differ only in
     * case -- which is exactly the surface the duplicate scan walks. */
    "port = 8080\nupstream = 10.0.0.1:80\n"
    "route = path_prefix=/a; action=proxy; name=edge-api.v2\n"
    "route = path_prefix=/b; action=static; name=b_1\n"
    "route = path_prefix=/c; action=deny\n",
    "port = 8080\n"
    "route = path_prefix=/a; action=static; name=dup\n"
    "route = path_prefix=/b; action=static; name=dup\n"
    "route = path_prefix=/c; action=static; name=-bad\n"
    "route = path_prefix=/d; action=static; name=\n",
    "port = 8080\nroute = action=static; name="
    "0123456789012345678901234567890123456789012345678901234567890123\n",
    "port = 8080\nstream_listen = 8443\nstream_upstream = 10.0.1.1:6000:2\n"
    "stream_lb_policy = ip_hash\nstream_proxy_protocol = v2\n"
    "stream_sni_route = *.a.example.com 10.0.2.1:7000:3\n"
    "udp_listen = 8080\nudp_upstream = 10.0.3.1:9000\n"
    "udp_session_idle_seconds = 60\nudp_max_sessions = 256\n",
    "port = 8080\n"
    "health_check_path = /healthz\nhealth_check_expected_status = 204\n"
    "health_check_interval_seconds = 10\nhealth_check_timeout_seconds = 3\n"
    "health_check_failure_threshold = 5\nhealth_check_cooldown_seconds = 30\n"
    "cache_max_entries = 1024\ncache_max_bytes = 134217728\n"
    "cache_max_entry_bytes = 16777216\nmax_body_bytes = 2097152\n"
    "quic_max_connections = 512\npool_max_idle_per_endpoint = 16\n"
    "grpc_pool_max_conns_per_endpoint = 8\ndrain_timeout_seconds = 15\n",
    "port = 8080\ngrpc_upstream = 127.0.0.1:50051\n"
    "fastcgi_upstream = 127.0.0.1:9000\nfastcgi_root = /tmp\n"
    "scgi_upstream = 127.0.0.1:9001\nscgi_root = /tmp\n"
    "uwsgi_upstream = 127.0.0.1:9002\nuwsgi_root = /tmp\n",
    /* cycle0831: the listener bind address. Seeded in every family and
     * spelling the parser accepts, plus the bracketed and zoned shapes
     * it must refuse -- mutation then walks the whole neighbourhood of
     * those (a bracket cut off, a zone index cut off, a colon turned
     * into the composite "address:port" form the grammar deliberately
     * does not take) against the one parser the listener itself uses. */
    "port = 8080\nlisten_address = ::\nlisten_v6only = on\n",
    "port = 8080\nlisten_address = [2001:db8::1]\nlisten_v6only = off\n",
    "port = 8080\nlisten_address = ::ffff:127.0.0.1\n"
    "trusted_proxies = ::1/128\n",
    "port = 8080\nlisten_address = fe80::1%eth0\n",
    "port = 8080\nlisten_address = [::1]:8080\nlisten_v6only = maybe\n",
    "port = -18446744073709551536\nrate_limit_rps = inf\n",
    "port = 8080\nrate_limit_rps = 0x1p4\ntrusted_proxies = 10.0.0.0/-18446744073709551608\n",
    "===bad===\n\n# only comment\n",
    "",
};

static const char *const magnus_fuzz_strings[] = {
    "example.com",
    "*.sub.example.com",
    "-bad.example.com",
    "a..b",
    "/",
    "///",
    "/srv/app",
    "./relative",
    "",
};

static uint32_t magnus_fuzz_state;

static uint32_t
magnus_fuzz_rand(void)
{
    magnus_fuzz_state ^= magnus_fuzz_state << 13;
    magnus_fuzz_state ^= magnus_fuzz_state >> 17;
    magnus_fuzz_state ^= magnus_fuzz_state << 5;
    return magnus_fuzz_state;
}

static void
magnus_fuzz_mutate(char *buffer, size_t *length, size_t capacity)
{
    if (buffer == NULL || length == NULL || capacity == 0) return;
    if (*length > capacity) *length = capacity;
    unsigned operation = magnus_fuzz_rand() % 6;
    switch (operation) {
    case 0: /* flip bit */
        if (*length > 0) {
            size_t index = magnus_fuzz_rand() % *length;
            buffer[index] ^= (char) (1u << (magnus_fuzz_rand() % 8));
        }
        break;
    case 1: /* insert config-syntax byte */
        if (*length + 1 < capacity) {
            static const char interesting[] = " =:#;\n\r\t/.,*-+019aZ";
            size_t index = magnus_fuzz_rand() % (*length + 1);
            memmove(buffer + index + 1, buffer + index, *length - index);
            buffer[index] = interesting[magnus_fuzz_rand()
                                        % (sizeof(interesting) - 1)];
            (*length)++;
        }
        break;
    case 2: /* insert random byte (including NUL) */
        if (*length + 1 < capacity) {
            size_t index = magnus_fuzz_rand() % (*length + 1);
            memmove(buffer + index + 1, buffer + index, *length - index);
            buffer[index] = (char) (magnus_fuzz_rand() % 256);
            (*length)++;
        }
        break;
    case 3: /* delete byte */
        if (*length > 0) {
            size_t index = magnus_fuzz_rand() % *length;
            memmove(buffer + index, buffer + index + 1, *length - index - 1);
            (*length)--;
        }
        break;
    case 4: /* truncate */
        if (*length > 0) *length = magnus_fuzz_rand() % *length;
        break;
    case 5: /* duplicate slice */
        if (*length > 0 && *length * 2 < capacity) {
            memcpy(buffer + *length, buffer, *length);
            *length *= 2;
        }
        break;
    default:
        abort();
    }
}

static bool
write_all_fd(int fd, const char *data, size_t length)
{
    size_t offset = 0;
    if (ftruncate(fd, 0) != 0) return false;
    while (offset < length) {
        ssize_t written = pwrite(fd, data + offset, length - offset,
                                 (off_t) offset);
        if (written < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        offset += (size_t) written;
    }
    return true;
}

int
main(void)
{
    unsigned long cgi_root_acceptable = 0;
    unsigned long looks_like_hostname = 0;
    const char *seed_env = secure_getenv("MAGNUS_FUZZ_SEED");
    const char *iterations_env = secure_getenv("MAGNUS_FUZZ_ITERATIONS");
    unsigned long iterations;
    int fd = -1;
    char path[256] = {0};
    bool unlink_path = false;

    magnus_fuzz_state = seed_env != NULL ? (uint32_t) strtoul(seed_env, NULL, 10)
                                         : 0x3c6ef372u;
    if (magnus_fuzz_state == 0) magnus_fuzz_state = 1;
    iterations = iterations_env != NULL
        ? strtoul(iterations_env, NULL, 10) : MAGNUS_FUZZ_ITERATIONS;

    fd = memfd_create("magnus-fuzz-config", MFD_CLOEXEC);
    if (fd >= 0) {
        int n = snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
        if (n < 0 || (size_t) n >= sizeof(path)) {
            if (close(fd) != 0) perror("close");
            return 1;
        }
    } else {
        const char *tmpdir = secure_getenv("TMPDIR");
        if (tmpdir == NULL || tmpdir[0] == '\0') tmpdir = "/tmp";
        int n = snprintf(path, sizeof(path), "%s/magnus-fuzz-config-XXXXXX",
                         tmpdir);
        if (n < 0 || (size_t) n >= sizeof(path)) return 1;
        fd = mkostemp(path, O_CLOEXEC);
        if (fd < 0) {
            perror("fuzz-config: mkostemp");
            return 1;
        }
        unlink_path = true;
    }

    for (unsigned long iteration = 0; iteration < iterations; iteration++) {
        char buffer[MAGNUS_FUZZ_MAX_CONFIG];
        char text[280];
        char error[192];
        magnus_config_t config;
        size_t seed_index = magnus_fuzz_rand()
            % (18);
        size_t length = strlen(magnus_fuzz_configs[seed_index]);
        unsigned mutations = 1 + (magnus_fuzz_rand() % 6);

        if (length >= sizeof(buffer)) length = sizeof(buffer) - 1;
        memcpy(buffer, magnus_fuzz_configs[seed_index], length);
        for (unsigned m = 0; m < mutations; m++)
            magnus_fuzz_mutate(buffer, &length, sizeof(buffer));

        if (!write_all_fd(fd, buffer, length)) {
            perror("fuzz-config: write");
            if (unlink_path && unlink(path) != 0) perror("unlink");
            if (close(fd) != 0) perror("close");
            return 1;
        }
        if (magnus_config_load(path, &config, error, sizeof(error))
            == MAGNUS_CONFIG_OK) {
            uint64_t hash = magnus_config_hash(&config);
            if (hash != magnus_config_hash(&config)) abort();
        }

        /* Also directly fuzz the public helper predicates. */
        {
            size_t sidx = magnus_fuzz_rand()
                % (9);
            size_t slen = strlen(magnus_fuzz_strings[sidx]);
            unsigned smuts = magnus_fuzz_rand() % 4;
            memcpy(text, magnus_fuzz_strings[sidx], slen);
            for (unsigned m = 0; m < smuts; m++)
                magnus_fuzz_mutate(text, &slen, sizeof(text) - 1);
            text[slen] = '\0';
            if (magnus_config_looks_like_hostname(text)) looks_like_hostname++;
            if (magnus_config_cgi_root_acceptable(text)) cgi_root_acceptable++;
        }
    }

    int cleanup_failed = unlink_path && unlink(path) != 0;
    if (cleanup_failed) perror("unlink");
    if (close(fd) != 0 || cleanup_failed) return 1;

    if (printf("cgi_root_acceptable=%lu looks_like_hostname=%lu\n",
               cgi_root_acceptable, looks_like_hostname) < 0) abort();
    if (printf("fuzz-config: %lu iterations, no crash\n", iterations) < 0) abort();
    return 0;
}
