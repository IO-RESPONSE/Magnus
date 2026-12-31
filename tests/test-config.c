#include "magnus_config.h"

#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static char scratch_dir[31] = "/tmp/magnus-config-test-XXXXXX";

/* fopen(3) with the glibc "e" flag: O_CLOEXEC from birth, and no
 * separate fd whose ownership fdopen() would take over -- so there is
 * exactly one owner (the FILE) and exactly one close (fclose). */

/* Checked formatting for test fixtures: snprintf() must fit whole,
 * never truncate silently, and must not live inside assert() where
 * NDEBUG would remove the formatting itself. Returns the new offset
 * (== strlen of the result when off was the previous length). */
static size_t
append_format(char *buffer, size_t capacity, size_t offset,
              const char *format, ...)
{
    va_list args = {0};
    int written = 0;
    assert(buffer != NULL && format != NULL && offset < capacity);
    if (buffer == NULL || format == NULL || offset >= capacity)
        return offset;
    va_start(args, format);
    written = vsnprintf(buffer + offset, capacity - offset, format, args);
    va_end(args);
    assert(written >= 0 && offset + (size_t) written < capacity);
    if (written < 0 || offset + (size_t) written >= capacity)
        return offset;
    return offset + (size_t) written;
}

static void
format_into(char *buffer, size_t capacity, const char *format, ...)
{
    va_list args = {0};
    int written = 0;
    assert(buffer != NULL && format != NULL && capacity > 0);
    if (buffer == NULL || format == NULL || capacity == 0) return;
    va_start(args, format);
    written = vsnprintf(buffer, capacity, format, args);
    va_end(args);
    assert(written >= 0 && (size_t) written < capacity);
}

static FILE *
open_write_file(const char *path)
{
    if (path == NULL) return NULL;
    return fopen(path, "wbe");
}

static void
write_file(const char *path, const char *content)
{
    FILE *file = NULL;
    assert(path != NULL && content != NULL);
    if (path == NULL || content == NULL) return;
    file = open_write_file(path);
    assert(file != NULL);
    if (file == NULL) return;
    {
        /* fputs/fclose outside assert(): NDEBUG must not remove the
         * write or the one close this FILE gets (double-close /
         * leak class). The pointer is cleared after closing. */
        int written = fputs(content, file);
        int close_result = fclose(file);
        file = NULL;
        assert(written >= 0);
        assert(close_result == 0);
        assert(file == NULL);
    }
}

/* Caller-owned buffer, deliberately: the old single static buffer
 * meant config_path, cert_path and key_path all aliased the same
 * storage, so every later call rewrote the earlier paths and the
 * final unlink()s named one file three times. Each path now has
 * its own buffer and its own lifetime. */
static char *
path_in_scratch(char *buffer, size_t capacity, const char *name)
{
    int length = 0;
    assert(buffer != NULL && capacity > 0 && name != NULL);
    if (buffer == NULL || capacity == 0) return buffer;
    if (name == NULL) name = "";
    buffer[0] = '\0';
    length = snprintf(buffer, capacity, "%s/%s", scratch_dir, name);
    assert(length >= 0 && (size_t) length < capacity);
    if (length < 0 || (size_t) length >= capacity) buffer[0] = '\0';
    return buffer;
}

int
main(void)
{
    magnus_config_t config = {0};
    char error[192] = {0};
    char config_path_buffer[256] = {0};
    char cert_path_buffer[256] = {0};
    char key_path_buffer[256] = {0};
    char *config_path = NULL;
    char *cert_path = NULL;
    char *key_path = NULL;
    char placeholder[64] = {0};
    char *scratch = NULL;

    scratch = mkdtemp(scratch_dir);
    assert(scratch != NULL);
    if (scratch == NULL) return 1;
    config_path = path_in_scratch(config_path_buffer,
                                  sizeof(config_path_buffer), "magnus.conf");
    cert_path = path_in_scratch(cert_path_buffer,
                                sizeof(cert_path_buffer), "server.crt");
    key_path = path_in_scratch(key_path_buffer,
                               sizeof(key_path_buffer), "server.key");
    assert(config_path != cert_path && cert_path != key_path
           && config_path != key_path);
    /* Placeholder file content is generated at runtime, never a
     * literal: these files only have to EXIST for the loader's
     * existence checks (their bytes are graded by the TLS/affinity
     * loaders, not here), so nothing credential-shaped belongs in
     * the source. The pid keeps two concurrent test runs from
     * minting identical placeholder bytes. */
    {
        int written = snprintf(placeholder, sizeof(placeholder),
                               "placeholder-%ld\n", (long) getpid());
        assert(written >= 0 && (size_t) written < sizeof(placeholder));
    }
    write_file(cert_path, placeholder);
    {
        int written = snprintf(placeholder, sizeof(placeholder),
                               "placeholder-%ld-%ld\n", (long) getpid(),
                               (long) getppid());
        assert(written >= 0 && (size_t) written < sizeof(placeholder));
    }
    write_file(key_path, placeholder);

    /* minimal valid config: just a port */
    write_file(config_path, "port = 8080\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_OK);
    assert(config.port == 8080);
    assert(!config.has_root);
    assert(!config.has_tls);
    assert(config.upstream_count == 0);
    /* upstream_tls_verify (roadmap 1a-2) defaults true -- the "safe
     * choice" precedent magnus_config.h's own comment on this field
     * describes, same as every other config default in this block. */
    assert(config.upstream_tls_verify);
    assert(!config.has_upstream_tls_ca_file);
    /* Session affinity cookie integrity (cycle1231 RT-138): absent by
     * default, which means "draw a random per-process secret" -- see
     * magnus_config_t::affinity_secret_file. */
    assert(!config.has_affinity_secret_file);
    assert(!config.has_rate_limit);
    assert(config.access_log_enabled);
    assert(config.access_log_sample == 1);
    assert(!config.has_admin_socket);
    assert(config.lb_policy == MAGNUS_LB_ROUND_ROBIN);
    assert(strcmp(config.health_check_path, "/") == 0);
    assert(config.health_check_expected_status == 200);
    assert(config.health_check_interval_seconds == 5);
    assert(config.health_check_timeout_seconds == 2);
    assert(config.health_check_failure_threshold == 3);
    assert(config.health_check_cooldown_seconds == 5);
    assert(!config.has_stream_listen);
    assert(config.stream_upstream_count == 0);
    assert(config.stream_lb_policy == MAGNUS_LB_ROUND_ROBIN);
    assert(config.sni_route_count == 0);
    assert(!config.has_udp_listen);
    assert(config.udp_upstream_count == 0);
    assert(config.udp_lb_policy == MAGNUS_LB_ROUND_ROBIN);
    assert(config.udp_session_idle_seconds == 30);
    assert(config.udp_max_sessions == 1024);
    assert(config.cache_max_entries == 512);
    assert(config.cache_max_bytes == 64u * 1024 * 1024);
    assert(config.cache_max_entry_bytes == 8u * 1024 * 1024);
    assert(config.max_body_bytes == 1 * 1024 * 1024);
    /* FD/pool-ceiling relaxation (roadmap 5) defaults -- this codebase's
     * own pre-relaxation fixed values, unchanged when omitted. */
    assert(config.quic_max_connections == 256);
    assert(config.pool_max_idle_per_endpoint == 8);
    assert(config.grpc_pool_max_conns_per_endpoint == 4);

    /* full config: comments, blank lines, all fields */
    {
        char content[1536] = {0};
        if (snprintf(content, sizeof(content),
            "# a comment\n"
            "\n"
            "port = 9090\n"
            "root = %s\n"
            "tls_cert = %s\n"
            "tls_key = %s\n"
            "upstream = 10.0.0.1:8001:2\n"
            "upstream = 10.0.0.2:8002\n"
            "upstream = https://10.0.0.3:8443\n"
            "upstream_tls_verify = off\n"
            "upstream_tls_ca_file = %s\n"
            "affinity_secret_file = %s\n"
            "rate_limit_rps = 50\n"
            "rate_limit_burst = 100\n"
            "access_log = off\n"
            "access_log_sample = 20\n"
            "lb_policy = least_conn\n"
            "health_check_path = /healthz\n"
            "health_check_expected_status = 204\n"
            "health_check_interval_seconds = 10\n"
            "health_check_timeout_seconds = 3\n"
            "health_check_failure_threshold = 5\n"
            "health_check_cooldown_seconds = 30\n"
            "stream_listen = 9091\n"
            "stream_upstream = 10.0.1.1:6000:2\n"
            "stream_upstream = 10.0.1.2:6000\n"
            "stream_lb_policy = ip_hash\n"
            "stream_sni_route = a.example.com 10.0.2.1:7000\n"
            "stream_sni_route = a.example.com 10.0.2.2:7000\n"
            "stream_sni_route = *.b.example.com 10.0.2.3:7000:3\n"
            "udp_listen = 9092\n"
            "udp_upstream = 10.0.3.1:9000:2\n"
            "udp_upstream = 10.0.3.2:9000\n"
            "udp_lb_policy = least_conn\n"
            "udp_session_idle_seconds = 60\n"
            "udp_max_sessions = 256\n"
            "cache_max_entries = 1024\n"
            "cache_max_bytes = 134217728\n"
            "cache_max_entry_bytes = 16777216\n"
            "max_body_bytes = 2097152\n"
#ifndef MAGNUS_NO_HTTP3
            "quic_max_connections = 1024\n"
#endif
            "pool_max_idle_per_endpoint = 32\n"
            "grpc_pool_max_conns_per_endpoint = 16\n"
#ifndef MAGNUS_NO_HTTP3
            "quic_listen = 9093\n"
#endif
            "admin_socket = %s/admin.sock\n",
            scratch_dir, cert_path, key_path, cert_path, cert_path,
            scratch_dir) < 0) abort();
        write_file(config_path, content);
    }
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_OK);
    assert(config.port == 9090);
    assert(config.has_root && strcmp(config.root, scratch_dir) == 0);
    assert(!config.access_log_enabled);
    assert(config.access_log_sample == 20);
    assert(config.has_admin_socket);
    assert(config.has_tls);
    assert(strcmp(config.tls_cert, cert_path) == 0);
    assert(strcmp(config.tls_key, key_path) == 0);
#ifndef MAGNUS_NO_HTTP3
    assert(config.has_quic_listen);
    assert(config.quic_listen_port == 9093);
#endif
    assert(config.upstream_count == 3);
    assert(strcmp(config.upstreams[0].address, "10.0.0.1") == 0);
    assert(!config.upstreams[0].is_hostname);
    assert(config.upstreams[0].port == 8001);
    assert(config.upstreams[0].weight == 2);
    assert(!config.upstreams[0].tls);
    assert(config.upstreams[1].weight == 1);
    assert(!config.upstreams[1].tls);
    /* TLS-upstream connection support (roadmap 1a-2): an "https://"
     * scheme prefix on the plain `upstream` directive sets .tls, and is
     * stripped back out of .address same as a bare entry. */
    assert(strcmp(config.upstreams[2].address, "10.0.0.3") == 0);
    assert(config.upstreams[2].port == 8443);
    assert(config.upstreams[2].tls);
    assert(!config.upstream_tls_verify);
    assert(config.has_upstream_tls_ca_file);
    assert(strcmp(config.upstream_tls_ca_file, cert_path) == 0);
    assert(config.has_affinity_secret_file);
    assert(strcmp(config.affinity_secret_file, cert_path) == 0);
    assert(config.has_rate_limit);
    assert(config.rate_limit_rps == 50.0);
    assert(config.rate_limit_burst == 100.0);
    assert(config.lb_policy == MAGNUS_LB_LEAST_CONN);
    assert(strcmp(config.health_check_path, "/healthz") == 0);
    assert(config.health_check_expected_status == 204);
    assert(config.health_check_interval_seconds == 10);
    assert(config.health_check_timeout_seconds == 3);
    assert(config.health_check_failure_threshold == 5);
    assert(config.health_check_cooldown_seconds == 30);
    assert(config.has_stream_listen);
    assert(config.stream_listen_port == 9091);
    assert(config.stream_upstream_count == 2);
    assert(strcmp(config.stream_upstreams[0].address, "10.0.1.1") == 0);
    assert(config.stream_upstreams[0].port == 6000);
    assert(config.stream_upstreams[0].weight == 2);
    assert(config.stream_upstreams[1].weight == 1);
    assert(config.stream_lb_policy == MAGNUS_LB_IP_HASH);
    assert(config.sni_route_count == 2);
    assert(strcmp(config.sni_routes[0].pattern, "a.example.com") == 0);
    assert(config.sni_routes[0].upstream_count == 2);
    assert(strcmp(config.sni_routes[0].upstreams[0].address, "10.0.2.1") == 0);
    assert(config.sni_routes[0].upstreams[0].port == 7000);
    assert(strcmp(config.sni_routes[0].upstreams[1].address, "10.0.2.2") == 0);
    assert(strcmp(config.sni_routes[1].pattern, "*.b.example.com") == 0);
    assert(config.sni_routes[1].upstream_count == 1);
    assert(config.sni_routes[1].upstreams[0].weight == 3);
    assert(config.has_udp_listen);
    assert(config.udp_listen_port == 9092);
    assert(config.udp_upstream_count == 2);
    assert(strcmp(config.udp_upstreams[0].address, "10.0.3.1") == 0);
    assert(config.udp_upstreams[0].port == 9000);
    assert(config.udp_upstreams[0].weight == 2);
    assert(config.udp_upstreams[1].weight == 1);
    assert(config.udp_lb_policy == MAGNUS_LB_LEAST_CONN);
    assert(config.udp_session_idle_seconds == 60);
    assert(config.udp_max_sessions == 256);
    assert(config.cache_max_entries == 1024);
    assert(config.cache_max_bytes == 134217728);
    assert(config.cache_max_entry_bytes == 16777216);
    assert(config.max_body_bytes == 2097152);
#ifndef MAGNUS_NO_HTTP3
    assert(config.quic_max_connections == 1024);
#endif
    assert(config.pool_max_idle_per_endpoint == 32);
    assert(config.grpc_pool_max_conns_per_endpoint == 16);

    /* TLS-upstream connection support (roadmap 1a-2): the "https://" (and
     * "http://", as a no-op courtesy) scheme prefix is only accepted on
     * the plain `upstream` directive -- every other upstream kind
     * (grpc_upstream/fastcgi_upstream/scgi_upstream/uwsgi_upstream/
     * stream_upstream/stream_sni_route/udp_upstream) rejects it outright,
     * since none of those proxy paths originate a TLS handshake of their
     * own. */
    write_file(config_path,
        "port = 8080\ngrpc_upstream = https://10.0.0.1:9000\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "grpc_upstream") != NULL);
    write_file(config_path,
        "port = 8080\nstream_listen = 9091\n"
        "stream_upstream = https://10.0.0.1:6000\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "stream_upstream") != NULL);

    /* Cycle0031 item 3: an upstream endpoint is EXACTLY "address:port"
     * or "address:port:weight" -- never anything with a fourth field, a
     * repeated ':' or an empty field. magnus_config_parse_upstream()
     * used to tokenize with strtok_r(), which silently dropped every
     * token past the third and collapsed runs of ':' into one
     * separator, so a typo'd line loaded clean and the operator's
     * intended value simply never took effect:
     *   upstream = 10.0.0.1:8080:5:garbage  -> accepted, "garbage" ignored
     *   upstream = 10.0.0.1:8080::5         -> accepted, weight silently 5
     *   upstream = 10.0.0.1:8080:           -> accepted, weight silently 1
     *   upstream = 10.0.0.1::8080           -> accepted, port silently 8080
     * All four must now be a hard config error. This is the same
     * "extra tokens are an error, not noise" standard
     * `stream_sni_route` has always applied to its own whitespace
     * fields. */
    write_file(config_path, "port = 8080\nupstream = 10.0.0.1:8080:5\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_OK);
    assert(config.upstream_count == 1);
    assert(config.upstreams[0].port == 8080);
    assert(config.upstreams[0].weight == 5);
    write_file(config_path, "port = 8080\nupstream = 10.0.0.1:8080:5:garbage\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "upstream") != NULL);
    write_file(config_path, "port = 8080\nupstream = 10.0.0.1:8080:5:9999\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path, "port = 8080\nupstream = 10.0.0.1:8080::5\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path, "port = 8080\nupstream = 10.0.0.1:8080:\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path, "port = 8080\nupstream = 10.0.0.1::8080\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path, "port = 8080\nupstream = 10.0.0.1:8080:5:::::x\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    /* "https://" still parses, and still only on the plain `upstream`
     * directive -- the strict split runs on the post-scheme remainder,
     * not instead of the scheme handling. */
    write_file(config_path, "port = 8080\nupstream = https://10.0.0.1:8443:2\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_OK);
    assert(config.upstreams[0].tls);
    assert(config.upstreams[0].weight == 2);
    write_file(config_path,
        "port = 8080\nupstream = https://10.0.0.1:8443:2:junk\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    /* Every directive that shares magnus_config_parse_upstream() gets
     * the same refusal -- the parser is one function, and this pins
     * that no caller re-opens the hole with its own tokenizer. Each
     * line below carries whatever prerequisite directive that kind
     * needs, so the load really does reach the endpoint parse rather
     * than failing earlier on a missing fastcgi_root/stream_listen. */
    write_file(config_path, "port = 8080\ngrpc_upstream = 10.0.0.1:9000:1:junk\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "grpc_upstream") != NULL);
    write_file(config_path,
        "port = 8080\nfastcgi_root = /tmp\n"
        "fastcgi_upstream = 10.0.0.1:9000:1:junk\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "fastcgi_upstream") != NULL);
    write_file(config_path,
        "port = 8080\nscgi_root = /tmp\n"
        "scgi_upstream = 10.0.0.1:4000:1:junk\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "scgi_upstream") != NULL);
    write_file(config_path,
        "port = 8080\nuwsgi_root = /tmp\n"
        "uwsgi_upstream = 10.0.0.1:3031:1:junk\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "uwsgi_upstream") != NULL);
    write_file(config_path,
        "port = 8080\nstream_listen = 9091\n"
        "stream_upstream = 10.0.0.1:6000:2:junk\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "stream_upstream") != NULL);
    write_file(config_path,
        "port = 8080\nudp_listen = 9092\n"
        "udp_upstream = 10.0.3.1:9000:2:junk\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "udp_upstream") != NULL);
    write_file(config_path,
        "port = 8080\nstream_listen = 9091\n"
        "stream_upstream = 10.0.1.1:6000\n"
        "stream_sni_route = a.example 10.0.2.1:7000:2:junk\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "stream_sni_route") != NULL);

    /* upstream_tls_verify only accepts on/off (same as access_log), and
     * upstream_tls_ca_file must name a file that actually exists (same
     * validation tls_cert/tls_key already get). */
    write_file(config_path,
        "port = 8080\nupstream_tls_verify = maybe\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "upstream_tls_verify") != NULL);
    write_file(config_path,
        "port = 8080\nupstream_tls_ca_file = /no/such/file-ca.pem\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "upstream_tls_ca_file") != NULL);

    /* affinity_secret_file (cycle1231 RT-138) gets the identical
     * existence check: a typo must be a load-time error rather than a
     * gateway that silently falls back to a per-process random key and
     * loses session affinity across workers and restarts. Its CONTENT is
     * not this loader's business -- magnus.c's own
     * magnus_affinity_secret_load() reads and grades that, so that
     * rotating the secret only has to replace the file. */
    write_file(config_path,
        "port = 8080\naffinity_secret_file = /no/such/affinity.key\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "affinity_secret_file") != NULL);
    write_file(config_path, "port = 8080\naffinity_secret_file =\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "affinity_secret_file") != NULL);

    /* stream_listen/stream_upstream: each requires the other, the port
     * must differ from the main listener, a hostname is rejected (same
     * restriction as grpc_upstream), and stream_lb_policy takes the same
     * values lb_policy does. */
    write_file(config_path, "port = 8080\nstream_listen = 9091\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "stream_listen") != NULL);
    write_file(config_path, "port = 8080\nstream_upstream = 10.0.0.1:6000\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "stream_upstream") != NULL);
    write_file(config_path,
        "port = 8080\nstream_listen = 8080\nstream_upstream = 10.0.0.1:6000\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "stream_listen") != NULL);
    write_file(config_path,
        "port = 8080\nstream_listen = 9091\n"
        "stream_upstream = backend.internal:6000\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path,
        "port = 8080\nstream_listen = 9091\n"
        "stream_upstream = 10.0.0.1:6000\nstream_lb_policy = least_conn\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_OK);
    assert(config.stream_lb_policy == MAGNUS_LB_LEAST_CONN);
    write_file(config_path,
        "port = 8080\nstream_listen = 9091\n"
        "stream_upstream = 10.0.0.1:6000\nstream_lb_policy = fastest\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "stream_lb_policy") != NULL);

    /* stream_sni_route: requires stream_listen, "<pattern> <endpoint>"
     * shape, a hostname-shaped pattern (with or without a leading `*.`),
     * a literal IPv4 endpoint (same restriction as stream_upstream), and
     * two lines sharing a pattern accumulate into that pattern's own
     * cluster rather than being rejected as a duplicate. */
    write_file(config_path,
        "port = 8080\nstream_sni_route = example.com 10.0.0.1:6000\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "stream_sni_route") != NULL);
    write_file(config_path,
        "port = 8080\nstream_listen = 9091\n"
        "stream_upstream = 10.0.0.1:6000\n"
        "stream_sni_route = example.com\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path,
        "port = 8080\nstream_listen = 9091\n"
        "stream_upstream = 10.0.0.1:6000\n"
        "stream_sni_route = -bad..pattern 10.0.0.2:6000\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path,
        "port = 8080\nstream_listen = 9091\n"
        "stream_upstream = 10.0.0.1:6000\n"
        "stream_sni_route = example.com backend.internal:6000\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path,
        "port = 8080\nstream_listen = 9091\n"
        "stream_upstream = 10.0.0.1:6000\n"
        "stream_sni_route = example.com 10.0.0.2:6000 extra-token\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path,
        "port = 8080\nstream_listen = 9091\n"
        "stream_upstream = 10.0.0.1:6000\n"
        "stream_sni_route = example.com 10.0.0.2:6000\n"
        "stream_sni_route = example.com 10.0.0.3:6000\n"
        "stream_sni_route = *.example.com 10.0.0.4:6000\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_OK);
    assert(config.sni_route_count == 2);
    assert(strcmp(config.sni_routes[0].pattern, "example.com") == 0);
    assert(config.sni_routes[0].upstream_count == 2);
    assert(strcmp(config.sni_routes[1].pattern, "*.example.com") == 0);
    assert(config.sni_routes[1].upstream_count == 1);

    /* udp_listen/udp_upstream: each requires the other (no "must differ
     * from port" restriction, unlike stream_listen -- UDP and TCP share
     * no port namespace), a hostname endpoint is rejected, and
     * udp_lb_policy/udp_session_idle_seconds/udp_max_sessions each
     * validate their own range. */
    write_file(config_path, "port = 8080\nudp_listen = 9092\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "udp_listen") != NULL);
    write_file(config_path, "port = 8080\nudp_upstream = 10.0.0.1:9000\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "udp_upstream") != NULL);
    write_file(config_path,
        "port = 8080\nudp_listen = 8080\nudp_upstream = 10.0.0.1:9000\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_OK);
    assert(config.udp_listen_port == 8080);
    write_file(config_path,
        "port = 8080\nudp_listen = 9092\n"
        "udp_upstream = backend.internal:9000\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path,
        "port = 8080\nudp_listen = 9092\n"
        "udp_upstream = 10.0.0.1:9000\nudp_lb_policy = ip_hash\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_OK);
    assert(config.udp_lb_policy == MAGNUS_LB_IP_HASH);
    write_file(config_path,
        "port = 8080\nudp_listen = 9092\n"
        "udp_upstream = 10.0.0.1:9000\nudp_lb_policy = fastest\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "udp_lb_policy") != NULL);
    write_file(config_path,
        "port = 8080\nudp_listen = 9092\n"
        "udp_upstream = 10.0.0.1:9000\nudp_session_idle_seconds = 0\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "udp_session_idle_seconds") != NULL);
    write_file(config_path,
        "port = 8080\nudp_listen = 9092\n"
        "udp_upstream = 10.0.0.1:9000\nudp_max_sessions = 0\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "udp_max_sessions") != NULL);
    write_file(config_path,
        "port = 8080\nudp_listen = 9092\n"
        /* FD/pool-ceiling relaxation (roadmap 5) raised
         * MAGNUS_UDP_MAX_SESSIONS_CEILING from 4096 to 65536 -- 65537 is
         * the new past-ceiling boundary. */
        "udp_upstream = 10.0.0.1:9000\nudp_max_sessions = 65537\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);

    /* Memory-cap relaxation (roadmap 2.1.0): cache_max_entries/
     * cache_max_bytes/cache_max_entry_bytes/max_body_bytes each reject 0
     * and anything past their own *_CEILING (magnus_cache.h's cache
     * trio; MAGNUS_MAX_BODY_CEILING in magnus.c for the last one),
     * mirroring udp_max_sessions's own two-sided range check above. */
    write_file(config_path, "port = 8080\ncache_max_entries = 0\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "cache_max_entries") != NULL);
    write_file(config_path, "port = 8080\ncache_max_entries = 65537\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path, "port = 8080\ncache_max_bytes = 0\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "cache_max_bytes") != NULL);
    write_file(config_path, "port = 8080\ncache_max_bytes = 4294967297\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path, "port = 8080\ncache_max_entry_bytes = 0\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "cache_max_entry_bytes") != NULL);
    write_file(config_path, "port = 8080\ncache_max_entry_bytes = 536870913\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path, "port = 8080\nmax_body_bytes = 0\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "max_body_bytes") != NULL);
    write_file(config_path, "port = 8080\nmax_body_bytes = 1073741825\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);

    /* FD/pool-ceiling relaxation (roadmap 5): quic_max_connections/
     * pool_max_idle_per_endpoint/grpc_pool_max_conns_per_endpoint each
     * reject 0 and anything past their own *_CEILING, same two-sided
     * range check as every directive above. */
    write_file(config_path, "port = 8080\nquic_max_connections = 0\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "quic_max_connections") != NULL);
    write_file(config_path, "port = 8080\nquic_max_connections = 4097\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path, "port = 8080\npool_max_idle_per_endpoint = 0\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "pool_max_idle_per_endpoint") != NULL);
    write_file(config_path, "port = 8080\npool_max_idle_per_endpoint = 129\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path,
        "port = 8080\ngrpc_pool_max_conns_per_endpoint = 0\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "grpc_pool_max_conns_per_endpoint") != NULL);
    write_file(config_path,
        "port = 8080\ngrpc_pool_max_conns_per_endpoint = 65\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);

    /* quic_listen (roadmap Phase 4a): requires tls_cert/tls_key -- unlike
     * udp_listen, this listener terminates a real TLS 1.3 handshake using
     * the same certificate/key the HTTPS listener does, so there is no
     * "runs without TLS" case to test the opposite way. */
    write_file(config_path, "port = 8080\nquic_listen = 9093\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "quic_listen") != NULL);
    {
        char content[512] = {0};
        format_into(content, sizeof(content), "port = 8080\ntls_cert = %s\ntls_key = %s\nquic_listen = 9093\n", cert_path, key_path);
        write_file(config_path, content);
#ifndef MAGNUS_NO_HTTP3
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        assert(config.has_quic_listen);
        assert(config.quic_listen_port == 9093);
#else
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        assert(strstr(error, "quic_listen") && strstr(error, "HTTP3=off"));
        write_file(config_path, "port = 8080\nquic_max_connections = 256\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        assert(strstr(error, "quic_max_connections") && strstr(error, "HTTP3=off"));
#endif
        format_into(content, sizeof(content), "port = 8080\ntls_cert = %s\ntls_key = %s\nquic_listen = 0\n", cert_path, key_path);
        write_file(config_path, content);
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        assert(strstr(error, "quic_listen") != NULL);
        format_into(content, sizeof(content), "port = 8080\ntls_cert = %s\ntls_key = %s\nquic_listen = 70000\n", cert_path, key_path);
        write_file(config_path, content);
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
    }

    /* health_check_*: malformed/out-of-range values rejected. */
    write_file(config_path, "port = 8080\nhealth_check_path = no-leading-slash\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "health_check_path") != NULL);
    write_file(config_path, "port = 8080\nhealth_check_path = /has space\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path, "port = 8080\nhealth_check_expected_status = 99\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "health_check_expected_status") != NULL);
    write_file(config_path, "port = 8080\nhealth_check_expected_status = 600\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path, "port = 8080\nhealth_check_interval_seconds = 0\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "health_check_interval_seconds") != NULL);
    write_file(config_path, "port = 8080\nhealth_check_timeout_seconds = 0\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path, "port = 8080\nhealth_check_failure_threshold = 0\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path, "port = 8080\nhealth_check_cooldown_seconds = 0\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);

    /* lb_policy: every recognized value, and an invalid one rejected. */
    write_file(config_path, "port = 8080\nlb_policy = round_robin\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_OK);
    assert(config.lb_policy == MAGNUS_LB_ROUND_ROBIN);
    write_file(config_path, "port = 8080\nlb_policy = ip_hash\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_OK);
    assert(config.lb_policy == MAGNUS_LB_IP_HASH);
    write_file(config_path, "port = 8080\nlb_policy = fastest\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "lb_policy") != NULL);

    /* missing port */
    write_file(config_path, "root = /tmp\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "port") != NULL);

    /* unknown key, reported with a line number */
    write_file(config_path, "port = 8080\nfooo = bar\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "line 2") != NULL);
    assert(strstr(error, "fooo") != NULL);

    /* malformed line */
    write_file(config_path, "port 8080\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);

    /* root pointing at a nonexistent directory */
    write_file(config_path, "port = 8080\nroot = /no/such/dir/at/all\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "root") != NULL);

    /* tls_cert without tls_key */
    {
        char content[512] = {0};
        format_into(content, sizeof(content), "port = 8080\ntls_cert = %s\n", cert_path);
        write_file(config_path, content);
    }
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "tls_cert") != NULL);

    /* malformed upstream */
    write_file(config_path, "port = 8080\nupstream = not-an-endpoint\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);

    /* upstream hostname (1c): accepted, flagged as such, resolved
     * asynchronously at runtime -- see magnus_dns.h -- not here. */
    write_file(config_path, "port = 8080\nupstream = backend.internal:8001\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_OK);
    assert(config.upstream_count == 1);
    assert(strcmp(config.upstreams[0].address, "backend.internal") == 0);
    assert(config.upstreams[0].is_hostname);
    assert(config.upstreams[0].port == 8001);

    /* obviously-invalid hostname syntax is still rejected up front --
     * "does this actually resolve" is deferred to runtime, but "is this
     * even hostname-shaped" is not. */
    write_file(config_path, "port = 8080\nupstream = -bad..host:8001\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    write_file(config_path, "port = 8080\nupstream = has space:8001\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);

    /* rate_limit_burst without rate_limit_rps */
    write_file(config_path, "port = 8080\nrate_limit_burst = 10\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "rate_limit") != NULL);

    /* access_log must be exactly on/off */
    write_file(config_path, "port = 8080\naccess_log = sometimes\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);
    assert(strstr(error, "access_log") != NULL);

    /* access_log_sample must be a positive integer */
    write_file(config_path, "port = 8080\naccess_log_sample = 0\n");
    assert(magnus_config_load(config_path, &config, error, sizeof(error))
           == MAGNUS_CONFIG_ERROR);

    /* file that does not exist at all */
    {
        char missing_path[256] = {0};
        assert(magnus_config_load(
                   path_in_scratch(missing_path, sizeof(missing_path),
                                   "missing.conf"),
                   &config, error, sizeof(error)) == MAGNUS_CONFIG_ERROR);
    }

    /* hashing: identical content hashes identically, different content
     * (even just the port) hashes differently */
    {
        magnus_config_t a = {0};
        magnus_config_t b = {0};
        magnus_config_t c = {0};
        write_file(config_path, "port = 8080\n");
        assert(magnus_config_load(config_path, &a, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        assert(magnus_config_load(config_path, &b, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        write_file(config_path, "port = 8081\n");
        assert(magnus_config_load(config_path, &c, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        assert(magnus_config_hash(&a) == magnus_config_hash(&b));
        assert(magnus_config_hash(&a) != magnus_config_hash(&c));
    }

    /* route's root= (roadmap 1b): magnus_route_parse() itself stays
     * filesystem-free (see tests/test-route.c), so the directory-
     * existence check -- same stat()+S_ISDIR test every other root-like
     * key (root/fastcgi_root/scgi_root/uwsgi_root) already gets -- is
     * magnus_config.c's own responsibility instead. A route naming a
     * real directory loads fine; one naming a path that does not exist
     * is rejected at config-load time, not deferred to a 404 the first
     * time a request actually matches it. */
    {
        char content[512] = {0};
        format_into(content, sizeof(content), "port = 8080\nroute = action=static; root=%s\n", scratch_dir);
        write_file(config_path, content);
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        assert(config.route_count == 1);
        assert(config.routes[0].root_set);
        assert(strcmp(config.routes[0].root, scratch_dir) == 0);

        {
            char missing_root[256] = {0};
            int written = snprintf(
                content, sizeof(content),
                "port = 8080\nroute = action=static; root=%s\n",
                path_in_scratch(missing_root, sizeof(missing_root),
                                "no-such-route-root"));
            assert(written >= 0 && (size_t) written < sizeof(content));
        }
        write_file(config_path, content);
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        assert(strstr(error, "route") != NULL);

        /* Relative paths, filesystem root '/', lexical escapes to '/', and
         * symlinks (with or without trailing '/') must all be rejected. */
        write_file(config_path,
                   "port = 8080\nroute = action=static; root=.\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path,
                   "port = 8080\nroute = action=static; root=/\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path,
                   "port = 8080\nroute = action=static; root=/tmp/..\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        {
            char link_path[256] = {0};
            char sub_dir[256] = {0};
            char mid_path[300] = {0};
            {
                int written = snprintf(link_path, sizeof(link_path),
                                       "%s/route-root-symlink", scratch_dir);
                assert(written >= 0
                       && (size_t) written < sizeof(link_path));
                written = snprintf(sub_dir, sizeof(sub_dir), "%s/sub-dir",
                                   scratch_dir);
                assert(written >= 0 && (size_t) written < sizeof(sub_dir));
            }
            {
                int mkdir_result = mkdir(sub_dir, 0755);
                assert(mkdir_result == 0 || errno == EEXIST);
            }
            if (unlink(link_path) != 0) assert(errno == ENOENT);
            {
                int symlink_result = symlink(scratch_dir, link_path);
                assert(symlink_result == 0);
            }
            format_into(content, sizeof(content), "port = 8080\nroute = action=static; root=%s\n", link_path);
            write_file(config_path, content);
            assert(magnus_config_load(config_path, &config, error,
                                      sizeof(error)) == MAGNUS_CONFIG_ERROR);
            format_into(content, sizeof(content), "port = 8080\nroute = action=static; root=%s/\n", link_path);
            write_file(config_path, content);
            assert(magnus_config_load(config_path, &config, error,
                                      sizeof(error)) == MAGNUS_CONFIG_ERROR);
            /* Intermediate-path symlink in both route root= and global root=. */
            format_into(mid_path, sizeof(mid_path), "%s/sub-dir", link_path);
            format_into(content, sizeof(content), "port = 8080\nroute = action=static; root=%s\n", mid_path);
            write_file(config_path, content);
            assert(magnus_config_load(config_path, &config, error,
                                      sizeof(error)) == MAGNUS_CONFIG_ERROR);
            format_into(content, sizeof(content), "port = 8080\nroot = %s\n", link_path);
            write_file(config_path, content);
            assert(magnus_config_load(config_path, &config, error,
                                      sizeof(error)) == MAGNUS_CONFIG_ERROR);
            format_into(content, sizeof(content), "port = 8080\nroot = %s/\n", link_path);
            write_file(config_path, content);
            assert(magnus_config_load(config_path, &config, error,
                                      sizeof(error)) == MAGNUS_CONFIG_ERROR);
            format_into(content, sizeof(content), "port = 8080\nroot = %s\n", mid_path);
            write_file(config_path, content);
            assert(magnus_config_load(config_path, &config, error,
                                      sizeof(error)) == MAGNUS_CONFIG_ERROR);
            write_file(config_path, "port = 8080\nroot = /\n");
            assert(magnus_config_load(config_path, &config, error,
                                      sizeof(error)) == MAGNUS_CONFIG_ERROR);
            write_file(config_path, "port = 8080\nroot = .\n");
            assert(magnus_config_load(config_path, &config, error,
                                      sizeof(error)) == MAGNUS_CONFIG_ERROR);
            {
                int unlink_result = unlink(link_path);
                int rmdir_result = rmdir(sub_dir);
                assert(unlink_result == 0);
                assert(rmdir_result == 0);
            }
        }

        /* A route with no root= at all is unaffected -- no directory to
         * validate, action=static alone is enough (roadmap 1b's own
         * pre-existing "gate an otherwise-ordinary static request"
         * behavior, unchanged). */
        write_file(config_path,
                   "port = 8080\nroute = path_prefix=/x; action=static\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        assert(!config.routes[0].root_set);
    }

    /* Route `name=` (cycle2031 auth follow-up). The modifier itself is
     * validated by magnus_route_parse() (tests/test-route.c covers the
     * syntax exhaustively); what belongs *here* is the one rule a
     * single-route parser cannot see -- two routes may not share a name,
     * because the whole point of a name is to be an unambiguous
     * identifier for a policy decision -- plus the compatibility
     * guarantee that a configuration which never mentions `name=` is
     * loaded exactly as before. */
    {
        write_file(config_path,
                   "port = 8080\n"
                   "route = path_prefix=/a; action=static; name=alpha\n"
                   "route = path_prefix=/b; action=static; name=beta\n"
                   "route = path_prefix=/c; action=static\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        assert(config.route_count == 3);
        assert(config.routes[0].name_set);
        assert(strcmp(config.routes[0].name, "alpha") == 0);
        assert(config.routes[1].name_set);
        assert(strcmp(config.routes[1].name, "beta") == 0);
        /* The un-named route keeps the pre-modifier shape exactly:
         * name_set false, name an empty string -- which is what the
         * shared AUTH view reads as "identify me by my index". */
        assert(!config.routes[2].name_set);
        assert(config.routes[2].name[0] == '\0');

        /* Duplicate names are a config error, in either order and
         * regardless of what else the two routes have in common. */
        write_file(config_path,
                   "port = 8080\n"
                   "route = path_prefix=/a; action=static; name=dup\n"
                   "route = path_prefix=/b; action=static; name=dup\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        assert(strstr(error, "duplicate") != NULL);
        assert(strstr(error, "dup") != NULL);

        /* ...and case matters: names are compared byte-exactly, so
         * `api` and `API` are two different routes, not a duplicate. */
        write_file(config_path,
                   "port = 8080\n"
                   "route = path_prefix=/a; action=static; name=api\n"
                   "route = path_prefix=/b; action=static; name=API\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);

        /* Three routes where the collision is with the *first*, not the
         * immediately preceding one. */
        write_file(config_path,
                   "port = 8080\n"
                   "route = path_prefix=/a; action=static; name=same\n"
                   "route = path_prefix=/b; action=static; name=other\n"
                   "route = path_prefix=/c; action=static; name=same\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        assert(strstr(error, "duplicate") != NULL);

        /* A syntactically invalid name is refused by the route parser
         * itself, surfaced through the same "'route': ..." error. */
        {
            static const char *const bad_names[10] = {
                "port = 8080\nroute = action=static; name=\n",
                "port = 8080\nroute = action=static; name=-leading\n",
                "port = 8080\nroute = action=static; name=.leading\n",
                "port = 8080\nroute = action=static; name=_leading\n",
                "port = 8080\nroute = action=static; name=has space\n",
                "port = 8080\nroute = action=static; name=has/slash\n",
                "port = 8080\nroute = action=static; name=has:colon\n",
                "port = 8080\nroute = action=static; name=a; name=b\n",
                "port = 8080\nroute = action=static; "
                "name=0123456789012345678901234567890123456789"
                "0123456789012345678901234\n",
                NULL
            };
            for (size_t index = 0; index < 9 && bad_names[index] != NULL; index++) {
                write_file(config_path, bad_names[index]);
                assert(magnus_config_load(config_path, &config, error,
                                          sizeof(error))
                       == MAGNUS_CONFIG_ERROR);
                assert(strstr(error, "route") != NULL);
            }
        }

        /* A name is valid with every action, not just static -- it names
         * the route, it does not describe what the route does. */
        write_file(config_path,
                   "port = 8080\nupstream = 127.0.0.1:9000\n"
                   "route = path_prefix=/p; action=proxy; name=edge-api\n"
                   "route = path_prefix=/d; action=deny; name=blocked.v2\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        assert(strcmp(config.routes[0].name, "edge-api") == 0);
        assert(strcmp(config.routes[1].name, "blocked.v2") == 0);
    }

    /* cycle2031 F-3/F-7: fastcgi_root/scgi_root/uwsgi_root must be
     * absolute *and* name at least one segment. Before this, config mode
     * asked only "non-empty, and a directory on disk", so both a
     * relative root (F-7 -- accepted at load, then 502 on every CGI
     * request because magnus_path_within_root() cannot anchor a relative
     * prefix) and "/" (F-3 -- the arbitrary-file-execution
     * configuration, since SCRIPT_FILENAME becomes "/" + request path)
     * loaded cleanly. Both are now refused by the same predicate the
     * --fastcgi-root/--scgi-root/--uwsgi-root CLI gate uses, which is
     * also what `magnusctl check` runs. */
    {
        static const char *const kinds[3] = { "fastcgi", "scgi", "uwsgi" };
        char content[512] = {0};

        /* The predicate itself, directly. */
        assert(!magnus_config_cgi_root_acceptable(NULL));
        assert(!magnus_config_cgi_root_acceptable(""));
        assert(!magnus_config_cgi_root_acceptable("/"));
        assert(!magnus_config_cgi_root_acceptable("//"));
        assert(!magnus_config_cgi_root_acceptable("///"));
        assert(!magnus_config_cgi_root_acceptable("srv"));
        assert(!magnus_config_cgi_root_acceptable("./srv"));
        assert(!magnus_config_cgi_root_acceptable("../srv"));
        /* Cycle 0631 cross red-team: dot-segments that collapse to '/' or
         * escape above '/' must also be rejected. */
        assert(!magnus_config_cgi_root_acceptable("/."));
        assert(!magnus_config_cgi_root_acceptable("/./"));
        assert(!magnus_config_cgi_root_acceptable("/.."));
        assert(!magnus_config_cgi_root_acceptable("/../srv"));
        assert(!magnus_config_cgi_root_acceptable("/tmp/.."));
        assert(!magnus_config_cgi_root_acceptable("/a/b/../.."));
        assert(magnus_config_cgi_root_acceptable("/srv"));
        assert(magnus_config_cgi_root_acceptable("/srv/"));
        assert(magnus_config_cgi_root_acceptable("/var/www/app"));
        /* "//srv" is an odd but genuine absolute path with a segment;
         * the gate's job is to refuse rootlessness, not to normalize. */
        assert(magnus_config_cgi_root_acceptable("//srv"));

        for (size_t k = 0; k < 3; k++) {
            /* "/" is a real directory, so the pre-existing stat()+
             * S_ISDIR check cannot be what rejects it -- this is the new
             * rule doing the work. */
            format_into(content, sizeof(content), "port = 8080\n%s_upstream = 127.0.0.1:9000\n"
                     "%s_root = /\n", kinds[k], kinds[k]);
            write_file(config_path, content);
            assert(magnus_config_load(config_path, &config, error,
                                      sizeof(error)) == MAGNUS_CONFIG_ERROR);
            assert(strstr(error, "absolute path") != NULL);

            /* A relative root, likewise naming a directory that really
             * exists relative to this process's CWD ("." always does). */
            format_into(content, sizeof(content), "port = 8080\n%s_upstream = 127.0.0.1:9000\n"
                     "%s_root = .\n", kinds[k], kinds[k]);
            write_file(config_path, content);
            assert(magnus_config_load(config_path, &config, error,
                                      sizeof(error)) == MAGNUS_CONFIG_ERROR);
            assert(strstr(error, "absolute path") != NULL);

            /* An absolute sub-root still loads: the gate is not a ban. */
            format_into(content, sizeof(content), "port = 8080\n%s_upstream = 127.0.0.1:9000\n"
                     "%s_root = %s\n", kinds[k], kinds[k], scratch_dir);
            write_file(config_path, content);
            assert(magnus_config_load(config_path, &config, error,
                                      sizeof(error)) == MAGNUS_CONFIG_OK);
        }
        assert(strcmp(config.uwsgi_root, scratch_dir) == 0);
    }

    /* Regression: magnus_config_parse_upstream() must zero its output
     * struct so magnus_config_hash() never hashes uninitialized tail/
     * padding bytes from earlier stack frames or prior upstream entries. */
    {
        magnus_config_t c1 = {0};
        magnus_config_t c2 = {0};
        uint64_t h1 = 0;
        uint64_t h2 = 0;

        write_file(config_path,
                   "port = 8080\n"
                   "upstream = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com:9000\n"
                   "upstream = 127.0.0.1:9000\n");
        assert(magnus_config_load(config_path, &c1, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        for (size_t i = strlen(c1.upstreams[1].address);
             i < sizeof(c1.upstreams[1].address); i++) {
            assert(c1.upstreams[1].address[i] == '\0');
        }

        write_file(config_path, "port = 8080\nupstream = 127.0.0.1:9000\n");
        assert(magnus_config_load(config_path, &c1, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        h1 = magnus_config_hash(&c1);

        write_file(config_path,
                   "port = 8080\n"
                   "upstream = bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.example.com:9001\n");
        assert(magnus_config_load(config_path, &c2, error, sizeof(error))
               == MAGNUS_CONFIG_OK);

        write_file(config_path, "port = 8080\nupstream = 127.0.0.1:9000\n");
        assert(magnus_config_load(config_path, &c2, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        h2 = magnus_config_hash(&c2);
        assert(h1 == h2);
    }

    /* Regression: reject negative-wrap integers in unsigned directives
     * and non-finite (inf/nan) rate-limit doubles. */
    {
        write_file(config_path, "port = -18446744073709551536\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);

        write_file(config_path, "port = +8080\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);

        write_file(config_path, "port = 8080\nrate_limit_rps = inf\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);

        write_file(config_path, "port = 8080\nrate_limit_rps = 10\n"
                                "rate_limit_burst = infinity\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);

        /* Cycle 2310 cross-review hardening: numeric parsing boundaries for
         * hex, leading +, whitespace, unit suffixes, and CIDR negative-wrap. */
        write_file(config_path, "port = 0x50\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path, "port = 8080\ncache_max_bytes = 64M\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path, "port = 8080\ndrain_timeout_seconds = 10s\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        /* RT-141: write_timeout_seconds default (15), valid bounds (1..3600),
         * and malformed/out-of-range rejections. */
        write_file(config_path, "port = 8080\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        assert(config.write_timeout_seconds == 15);
        write_file(config_path, "port = 8080\nwrite_timeout_seconds = 1\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        assert(config.write_timeout_seconds == 1);
        write_file(config_path, "port = 8080\nwrite_timeout_seconds = 3600\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        assert(config.write_timeout_seconds == 3600);
        write_file(config_path, "port = 8080\nwrite_timeout_seconds = 0\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path, "port = 8080\nwrite_timeout_seconds = 3601\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path, "port = 8080\nwrite_timeout_seconds = 15s\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path, "port = 8080\nrate_limit_rps = 0x1p4\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path, "port = 8080\nrate_limit_rps = 0x10\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path, "port = 8080\nrate_limit_rps = +50\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path, "port = 8080\nrate_limit_rps = \x0b" "50\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path, "port = 8080\nrate_limit_rps = 50rps\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path, "port = 8080\nrate_limit_rps = 1.5e2\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        assert(config.rate_limit_rps == 150.0);

        write_file(config_path,
                   "port = 8080\ntrusted_proxies = 10.0.0.0/-18446744073709551608\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path,
                   "port = 8080\ntrusted_proxies = 10.0.0.0/+8\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path,
                   "port = 8080\ntrusted_proxies = 10.0.0.0/ 8\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        write_file(config_path,
                   "port = 8080\nroute = source_cidr=10.0.0.0/-18446744073709551608; action=deny\n");
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
    }

    /* Cycle 2320 red-team: upstream directive surplus tokens with spaces,
     * tabs, and inline '#' comments across all 8 upstream directives, plus
     * direct magnus_config_parse_upstream() parity checks for CLI flags. */
    {
        const char *bad_upstreams[15] = {
            "port = 8080\nupstream = 127.0.0.1:8080 extra\n",
            "port = 8080\nupstream = 127.0.0.1:8080\textra\n",
            "port = 8080\nupstream = 127.0.0.1:8080 # inline comment\n",
            "port = 8080\nupstream = 127.0.0.1:8080:5 extra\n",
            "port = 8080\nupstream = 127.0.0.1:8080:5\t# comment\n",
            "port = 8080\ngrpc_upstream = 127.0.0.1:50051 extra\n",
            "port = 8080\nfastcgi_upstream = 127.0.0.1:9000\t# c\n"
            "fastcgi_root = /tmp\n",
            "port = 8080\nscgi_upstream = 127.0.0.1:4000 extra\n"
            "scgi_root = /tmp\n",
            "port = 8080\nuwsgi_upstream = 127.0.0.1:3031\textra\n"
            "uwsgi_root = /tmp\n",
            "port = 8080\nstream_listen = 9000\n"
            "stream_upstream = 127.0.0.1:9001 # c\n",
            "port = 8080\nstream_listen = 9000\n"
            "stream_upstream = 127.0.0.1:9001\n"
            "stream_sni_route = a.example.com 127.0.0.1:9002 # c\n",
            "port = 8080\nstream_listen = 9000\n"
            "stream_upstream = 127.0.0.1:9001\n"
            "stream_sni_route = a.example.com 127.0.0.1:9002\t127.0.0.3:9003\n",
            "port = 8080\nudp_listen = 9100\n"
            "udp_upstream = 127.0.0.1:9101\t# c\n",
            NULL
        };
        for (size_t i = 0; i < 14 && bad_upstreams[i] != NULL; i++) {
            write_file(config_path, bad_upstreams[i]);
            assert(magnus_config_load(config_path, &config, error,
                                      sizeof(error)) == MAGNUS_CONFIG_ERROR);
        }
        {
            magnus_config_upstream_t u;
            assert(!magnus_config_parse_upstream("127.0.0.1:8080:5:junk", &u,
                                                 true));
            assert(!magnus_config_parse_upstream("127.0.0.1:8080::5", &u,
                                                 true));
            assert(!magnus_config_parse_upstream("127.0.0.1:8080:", &u, true));
            assert(!magnus_config_parse_upstream(
                "127.0.0.1:-18446744073709551536", &u, true));
            assert(!magnus_config_parse_upstream("127.0.0.1:8080 # c", &u,
                                                 true));
            assert(magnus_config_parse_upstream("127.0.0.1:8080:5", &u, true));
            assert(u.port == 8080 && u.weight == 5 && !u.is_hostname);
        }
    }

    /* 2.45 cross red-team: single-line 16-slot full-length IPv6 and mapped
     * IPv6 trusted_proxies parity with CLI --trusted-proxies (1024B spec),
     * plus 17th-slot, >=1024B list-too-long, and CIDR prefix-notation rejects. */
    {
        char buf[1600] = {0};
        size_t off = 0;
        /* 16 full-length 43-byte IPv6 CIDRs on a single config line (~738B). */
        off = append_format(buf, sizeof(buf), 0, "port = 8080\ntrusted_proxies = 127.0.0.1/32");
        for (int i = 1; i < 16; i++) {
            assert(off < sizeof(buf));
            off = append_format(buf, sizeof(buf), off, ", 2001:0db8:%04x:0000:0000:0000:0000:0000/64", i);
        }
        off = append_format(buf, sizeof(buf), off, "\n");
        assert(off < sizeof(buf));
        write_file(config_path, buf);
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        assert(config.trusted_proxy_count == 16);
        assert(!config.trusted_proxies[0].is_ipv6);
        assert(config.trusted_proxies[15].is_ipv6
               && config.trusted_proxies[15].prefix_length == 64);

        /* 16 full-length 48-byte IPv4-mapped IPv6 CIDRs on a single line (~800B). */
        off = append_format(buf, sizeof(buf), 0, "port = 8080\ntrusted_proxies = 127.0.0.1/32");
        for (int i = 1; i < 16; i++) {
            assert(off < sizeof(buf));
            off = append_format(buf, sizeof(buf), off, ", 0000:0000:0000:0000:0000:ffff:198.51.100.%d/128", 100 + i);
        }
        off = append_format(buf, sizeof(buf), off, "\n");
        assert(off < sizeof(buf));
        write_file(config_path, buf);
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        assert(config.trusted_proxy_count == 16);
        assert(!config.trusted_proxies[15].is_ipv6
               && config.trusted_proxies[15].prefix_length == 32);

        /* 17th entry on single line -> error. */
        off = append_format(buf, sizeof(buf), 0, "port = 8080\ntrusted_proxies = 127.0.0.1/32");
        for (int i = 1; i <= 16; i++) {
            assert(off < sizeof(buf));
            off = append_format(buf, sizeof(buf), off, ", 10.0.0.%d/32", i);
        }
        off = append_format(buf, sizeof(buf), off, "\n");
        assert(off < sizeof(buf));
        write_file(config_path, buf);
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);

        /* >= 1024B trusted_proxies value on single line -> list too long. */
        off = append_format(buf, sizeof(buf), 0, "port = 8080\ntrusted_proxies = 127.0.0.1/32");
        assert(off + 1020 < sizeof(buf));
        if (off + 1020 >= sizeof(buf)) return 1;
        memset(buf + off, ',', 1020);
        off += 1020;
        off = append_format(buf, sizeof(buf), off, "10.0.0.1/32\n");
        assert(off < sizeof(buf));
        write_file(config_path, buf);
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
    }

    /* 2.46.0 cross red-team: single-line parity for sibling `route` /
     * `source_cidr` (1023B ok / 1024B reject, 8x mapped-IPv6 source_cidr on
     * one line) and rejection of embedded NUL bytes on any config line. */
    {
        char buf[1600] = {0};
        size_t off = 0;
        FILE *raw_file = NULL;

        off = append_format(buf, sizeof(buf), 0, "port = 8080\nroute = ");
        for (int i = 0; i < 8; i++) {
            off = append_format(buf, sizeof(buf), off, "source_cidr=0000:0000:0000:0000:0000:ffff:198.51.100.%d/128; ", 100 + i);
        }
        off = append_format(buf, sizeof(buf), off, "name=long_ipv6_route_name; action=deny\n");
        assert(off < sizeof(buf));
        write_file(config_path, buf);
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);
        assert(config.route_count == 1
               && config.routes[0].condition_count == 8);

        /* Exact 1023B route value accepted; 1024B rejected as route spec too long. */
        off = append_format(buf, sizeof(buf), 0, "port = 8080\nroute = ");
        assert(off + 1023 + 1 < sizeof(buf));
        if (off + 1023 + 1 >= sizeof(buf)) return 1;
        memset(buf + off, ' ', 1023);
        memcpy(buf + off, "path_prefix=/a;", 15);
        memcpy(buf + off + 1023 - 11, "action=deny", 11);
        buf[off + 1023] = '\n';
        buf[off + 1024] = '\0';
        write_file(config_path, buf);
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);

        off = append_format(buf, sizeof(buf), 0, "port = 8080\nroute = ");
        assert(off + 1024 + 1 < sizeof(buf));
        if (off + 1024 + 1 >= sizeof(buf)) return 1;
        memset(buf + off, ' ', 1024);
        memcpy(buf + off, "path_prefix=/a;", 15);
        memcpy(buf + off + 1024 - 11, "action=deny", 11);
        buf[off + 1024] = '\n';
        buf[off + 1025] = '\0';
        write_file(config_path, buf);
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        assert(strstr(error, "route spec too long") != NULL);

        /* Embedded NUL byte must be rejected rather than truncating trailing
         * tokens or bypassing the 1280B line-length check. */
        raw_file = open_write_file(config_path);
        assert(raw_file != NULL);
        if (raw_file == NULL) return 1;
        {
            static const char nul_tp[55] =
                "port = 8080\ntrusted_proxies = 127.0.0.1/32\0, BAD_CIDR\n";
            size_t written = fwrite(nul_tp, 1, 54, raw_file);
            assert(written == 54);
        }
        {
            int close_result = fclose(raw_file);
            raw_file = NULL;
            assert(close_result == 0);
            assert(raw_file == NULL);
        }
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        assert(strstr(error, "NUL") != NULL);

        raw_file = open_write_file(config_path);
        assert(raw_file != NULL);
        if (raw_file == NULL) return 1;
        {
            static const char nul_rt[57] =
                "port = 8080\nroute = path_prefix=/a; action=deny\0; bogus\n";
            size_t written = fwrite(nul_rt, 1, 56, raw_file);
            assert(written == 56);
        }
        {
            int close_result = fclose(raw_file);
            raw_file = NULL;
            assert(close_result == 0);
            assert(raw_file == NULL);
        }
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        assert(strstr(error, "NUL") != NULL);

        /* Exact 1278B + '\n' (1279B) comment line ok; 1279B + '\n' (1280B) rejected. */
        buf[0] = '#';
        assert(sizeof(buf) > 1292);
        memset(buf + 1, 'x', 1277);
        buf[1278] = '\n';
        memcpy(buf + 1279, "port = 8080\n", sizeof("port = 8080\n"));
        write_file(config_path, buf);
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_OK);

        buf[0] = '#';
        assert(sizeof(buf) > 1292);
        memset(buf + 1, 'x', 1278);
        buf[1279] = '\n';
        memcpy(buf + 1280, "port = 8080\n", sizeof("port = 8080\n"));
        write_file(config_path, buf);
        assert(magnus_config_load(config_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        assert(strstr(error, "line too long") != NULL);
    }

    /* cycle2031 RT-116: the finite reader every config and certificate
     * read now goes through. Four properties, all of which the
     * fopen()+fread() it replaced lacked:
     *   - a FIFO is REFUSED rather than opened (open(2) of a FIFO for
     *     reading waits for a writer, forever if none comes -- on the
     *     supervisor, that was the whole process);
     *   - so is a character device, including one that never ends;
     *   - a regular file over MAGNUS_CONFIG_FILE_MAX is refused by
     *     name rather than malloc()ed whole;
     *   - a regular file is read byte-exactly, NULs included, which is
     *     what lets magnus_config_load() keep rejecting a NUL line and
     *     magnusd keep rejecting a NUL snapshot.
     *
     * Paths are built into local buffers, each with its own
     * lifetime, like every other path in this file. */
    {
        char fifo_path[256] = {0};
        char absent_path[256] = {0};
        char probe_path[256] = {0};
        char reason[128] = {0};
        size_t length = 12345;
        char *buffer = NULL;

        format_into(fifo_path, sizeof(fifo_path), "%s/reader.fifo", scratch_dir);
        format_into(absent_path, sizeof(absent_path), "%s/absent", scratch_dir);
        format_into(probe_path, sizeof(probe_path), "%s/probe.conf", scratch_dir);

        if (unlink(fifo_path) != 0) assert(errno == ENOENT);
        {
            int fifo_result = mkfifo(fifo_path, 0600);
            assert(fifo_result == 0);
        }
        reason[0] = '\0';
        assert(magnus_config_read_file(fifo_path, &length, reason,
                                       sizeof(reason)) == NULL);
        assert(strcmp(reason, "not a regular file") == 0);
        assert(length == 0);
        /* And the loader on top reports it the way it reports any other
         * unopenable path, so `magnusctl check` and the audit detail=
         * it feeds keep one shape. */
        assert(magnus_config_load(fifo_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        assert(strstr(error, "cannot open") != NULL);
        assert(strstr(error, "not a regular file") != NULL);
        {
            int unlink_result = unlink(fifo_path);
            assert(unlink_result == 0);
        }

        reason[0] = '\0';
        assert(magnus_config_read_file("/dev/zero", &length, reason,
                                       sizeof(reason)) == NULL);
        assert(strcmp(reason, "not a regular file") == 0);
        reason[0] = '\0';
        assert(magnus_config_read_file(scratch_dir, &length, reason,
                                       sizeof(reason)) == NULL);
        assert(strcmp(reason, "not a regular file") == 0);

        /* A missing path still reports strerror(), byte-identically to
         * the pre-RT-116 fopen() rendering. */
        reason[0] = '\0';
        assert(magnus_config_read_file(absent_path, &length, reason,
                                       sizeof(reason)) == NULL);
        assert(strcmp(reason, strerror(ENOENT)) == 0);
        assert(magnus_config_read_file(NULL, &length, reason,
                                       sizeof(reason)) == NULL);
        assert(magnus_config_read_file("", &length, reason,
                                       sizeof(reason)) == NULL);
        /* NULL length/reason is the shape magnusd calls it with. */
        assert(magnus_config_read_file(absent_path, NULL, NULL, 0) == NULL);

        /* Byte-exact, embedded NUL included. */
        {
            FILE *raw = open_write_file(probe_path);
            assert(raw != NULL);
        if (raw == NULL) return 1;
            size_t written = fwrite("ab\0cd", 1, 5, raw);
            int close_result = 0;
            assert(written == 5);
            close_result = fclose(raw);
            raw = NULL;
            assert(close_result == 0);
            assert(raw == NULL);
        }
        buffer = magnus_config_read_file(probe_path, &length, reason,
                                         sizeof(reason));
        assert(buffer != NULL);
        if (buffer == NULL) return 1;
        assert(length == 5);
        assert(memcmp(buffer, "ab\0cd", 5) == 0);
        assert(buffer[5] == '\0');
        free(buffer);
        buffer = NULL;
        assert(buffer == NULL);

        /* An empty regular file is a zero-length success, not an error:
         * magnus_config_load() has always turned it into "'port' is
         * required" rather than "cannot open". */
        write_file(probe_path, "");
        buffer = magnus_config_read_file(probe_path, &length, reason,
                                         sizeof(reason));
        assert(buffer != NULL);
        if (buffer == NULL) return 1;
        assert(length == 0 && buffer[0] == '\0');
        free(buffer);
        buffer = NULL;
        assert(buffer == NULL);
        assert(magnus_config_load(probe_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        assert(strstr(error, "'port' is required") != NULL);

        /* The ceiling, from both sides of the boundary. */
        {
            FILE *raw = open_write_file(probe_path);
            char filler[4096] = {0};
            size_t written = 0;
            assert(raw != NULL);
        if (raw == NULL) return 1;
            memset(filler, 'x', sizeof(filler));
            while (written < (size_t) MAGNUS_CONFIG_FILE_MAX + 4096) {
                size_t chunk = fwrite(filler, 1, sizeof(filler), raw);
                assert(chunk == sizeof(filler));
                written += sizeof(filler);
            }
            {
                int close_result = fclose(raw);
                raw = NULL;
                assert(close_result == 0);
                assert(raw == NULL);
            }
        }
        reason[0] = '\0';
        assert(magnus_config_read_file(probe_path, &length, reason,
                                       sizeof(reason)) == NULL);
        assert(strstr(reason, "larger than") != NULL);
        assert(strstr(reason, "1048576") != NULL);
        assert(magnus_config_load(probe_path, &config, error, sizeof(error))
               == MAGNUS_CONFIG_ERROR);
        assert(strstr(error, "larger than 1048576 bytes") != NULL);
        {
            FILE *raw = open_write_file(probe_path);
            char filler[4096] = {0};
            size_t written = 0;
            assert(raw != NULL);
        if (raw == NULL) return 1;
            memset(filler, 'x', sizeof(filler));
            while (written + sizeof(filler) <= (size_t) MAGNUS_CONFIG_FILE_MAX) {
                size_t chunk = fwrite(filler, 1, sizeof(filler), raw);
                assert(chunk == sizeof(filler));
                written += sizeof(filler);
            }
            {
                int close_result = fclose(raw);
                raw = NULL;
                assert(close_result == 0);
                assert(raw == NULL);
            }
            assert(written == (size_t) MAGNUS_CONFIG_FILE_MAX);
        }
        buffer = magnus_config_read_file(probe_path, &length, reason,
                                         sizeof(reason));
        assert(buffer != NULL);
        if (buffer == NULL) return 1;
        assert(length == (size_t) MAGNUS_CONFIG_FILE_MAX);
        free(buffer);
        buffer = NULL;
        assert(buffer == NULL);

        /* cycle2231 RT-117 retired magnus_config_readable_regular_file():
         * the OpenSSL *_file() loaders it pre-flighted are gone, and the
         * same guarantees are now a property of this reader itself (the
         * FIFO/character-device/directory refusals above) because the
         * TLS material goes through it too. tests/test-tls-pem.c covers
         * the loaders built on top. */
        {
            int unlink_result = unlink(probe_path);
            assert(unlink_result == 0);
        }
    }

    /* Three distinct paths in three distinct buffers (see
     * path_in_scratch): each unlink names its own file exactly
     * once, and every result is checked. */
    {
        int config_unlink = unlink(config_path);
        int cert_unlink = unlink(cert_path);
        int key_unlink = unlink(key_path);
        int scratch_rmdir = rmdir(scratch_dir);
        assert(config_unlink == 0);
        assert(cert_unlink == 0);
        assert(key_unlink == 0);
        assert(scratch_rmdir == 0);
    }
    return 0;
}
