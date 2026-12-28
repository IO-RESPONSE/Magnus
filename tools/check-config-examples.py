#!/usr/bin/env python3
"""Statically check Magnus config examples against the real parser's schema.

Why this exists: the shipped example (packaging/magnus.conf) is mostly
commented-out directives. `magnusctl check` never sees those lines, so a
renamed/removed key or a malformed value in a commented example rots
silently until an operator uncomments it in production. This tool checks
active *and* commented-out `key = value` lines, without building Magnus
(no nghttp2/OpenSSL headers needed) and without touching the filesystem
state the real parser checks (root/tls paths need not exist here).

What it checks, mirroring src/magnus_config.c (magnus_config_parse_stream):
  * syntax: blank lines and '#' comment lines, otherwise `key = value`;
    empty key, missing '=', NUL bytes and lines over the parser's 1280-byte
    buffer are errors. Inline comments are NOT stripped by the parser, so
    a ' #' inside a value is flagged.
  * unknown keys: the known-key set is extracted from the parser source
    itself (`strcmp(key, "...")`), never hard-coded here, so adding or
    removing a directive in C automatically updates this check.
  * required keys / pairings (active lines only): `port` is required;
    tls_cert/tls_key together; rate_limit_burst needs rate_limit_rps;
    fastcgi/scgi/uwsgi upstream needs its *_root; stream/udp listen and
    upstream need each other; stream_sni_route needs stream_listen;
    quic_listen needs tls_cert/tls_key; stream_listen must differ from port.
  * value shapes for the keys whose grammar is simple and stable: integer
    ranges, on/off switches, lb enums, positive rate limits, non-empty
    values, absolute paths for path keys. Complex specs (route,
    stream_sni_route, trusted_proxies, upstream endpoints) are checked
    only for non-emptiness -- `magnusctl check` remains authoritative.
  * duplicate scalar keys are an error here even though the parser takes
    the last one: in an example a duplicate is always a mistake.
    Repeatable keys (upstream, route, ...) may repeat.
  * quic_listen/quic_max_connections are accepted only by HTTP3=on
    builds; an active one is an error with --http3=off, a note otherwise.

Deliberately NOT checked (use `magnusctl check` for these): existence or
permissions of root/tls_cert/tls_key/upstream_tls_ca_file paths, route
spec grammar, CIDR/endpoint parsing, and every cross-field rule not
listed above.

Discovery (no file arguments): packaging/magnus.conf, any
*.conf.example / magnus.conf.example / examples/**/*.conf in the tree,
and the config baked into the Dockerfile (`printf '...' > .../magnus.conf`).
packaging/sysusers.d/magnus.conf, packaging/tmpfiles.d/magnus.conf and
packaging/systemd/*.conf are systemd/sysusers/tmpfiles formats, not Magnus
config, and are excluded on purpose.

Usage:
    python3 tools/check-config-examples.py [--root DIR] [--http3 on|off|any]
                                           [FILE ...]
Exit status: 0 = clean, 1 = findings, 2 = usage/discovery error.
"""

import argparse
import re
import sys
from pathlib import Path

# Parser line buffer is char line[1280]; a line that fills it without a
# newline is "line too long" in magnus_config_read_line().
PARSER_LINE_MAX = 1279

REPEATABLE = {
    "upstream", "grpc_upstream", "fastcgi_upstream", "scgi_upstream",
    "uwsgi_upstream", "stream_upstream", "stream_sni_route",
    "udp_upstream", "route", "trusted_proxies",
}

HTTP3_ONLY = {"quic_listen", "quic_max_connections"}

# Value shapes, transcribed from the range/enum checks in
# src/magnus_config.c. Keys absent here get the non-empty check only.
UINT_RANGES = {
    "port": (1, 65535),
    "stream_listen": (1, 65535),
    "udp_listen": (1, 65535),
    "quic_listen": (1, 65535),
    "udp_session_idle_seconds": (1, 3600),
    "drain_timeout_seconds": (1, 3600),
    "udp_max_sessions": (1, 65536),
    "cache_max_entries": (1, 65536),
    "cache_max_bytes": (1, 4294967296),
    "cache_max_entry_bytes": (1, 536870912),
    "max_body_bytes": (1, 1073741824),
    "quic_max_connections": (1, 4096),
    "pool_max_idle_per_endpoint": (1, 128),
    "grpc_pool_max_conns_per_endpoint": (1, 64),
    "health_check_expected_status": (100, 599),
    "health_check_interval_seconds": (1, 3600),
    "health_check_timeout_seconds": (1, 3600),
    "health_check_failure_threshold": (1, 1000),
    "health_check_cooldown_seconds": (1, 86400),
    "access_log_sample": (1, 1000000),
}
ON_OFF = {"listen_v6only", "upstream_tls_verify", "access_log"}
ENUMS = {
    "lb_policy": {"round_robin", "least_conn", "ip_hash"},
    "stream_lb_policy": {"round_robin", "least_conn", "ip_hash"},
    "udp_lb_policy": {"round_robin", "least_conn", "ip_hash"},
    "stream_proxy_protocol": {"off", "v1", "v2"},
}
POSITIVE_DOUBLE = {"rate_limit_rps", "rate_limit_burst"}
ABSOLUTE_PATH = {
    "root", "tls_cert", "tls_key", "upstream_tls_ca_file",
    "fastcgi_root", "scgi_root", "uwsgi_root", "admin_socket",
}

# A commented-out directive: '#key = value' / '# key = value' where the key
# is a bare snake_case word. Prose comments ("# Both keys are required...")
# do not match because the second token is not '='.
COMMENTED_DIRECTIVE = re.compile(r"^#\s*([a-z][a-z0-9_]*)\s*=\s*(\S.*?)\s*$")
KEY_RE = re.compile(r"^[a-z][a-z0-9_]*$")
PARSER_KEY_RE = re.compile(r'strcmp\(\s*key\s*,\s*"([a-z][a-z0-9_]*)"\s*\)')


class Finding:
    def __init__(self, where, line_no, severity, message):
        self.where = where
        self.line_no = line_no
        self.severity = severity  # "error" | "note"
        self.message = message

    def __str__(self):
        loc = f"{self.where}:{self.line_no}" if self.line_no else str(self.where)
        return f"{loc}: {self.severity}: {self.message}"


def known_keys(parser_source: Path):
    """Extract the accepted key set from src/magnus_config.c."""
    text = parser_source.read_text(encoding="utf-8", errors="replace")
    keys = set(PARSER_KEY_RE.findall(text))
    return keys


def check_value(key, value):
    """Return an error string for a malformed value, or None."""
    if value == "":
        return f"'{key}' has an empty value"
    if " #" in value or value.startswith("#"):
        return (f"'{key}' value contains '#': the parser does not strip "
                f"inline comments, so this would be part of the value")
    if key in UINT_RANGES:
        lo, hi = UINT_RANGES[key]
        # magnus_config_parse_uint: decimal digits only, whole string.
        if not re.fullmatch(r"[0-9]+", value):
            return f"'{key}' must be an integer {lo}-{hi}, got '{value}'"
        if not lo <= int(value) <= hi:
            return f"'{key}' must be {lo}-{hi}, got '{value}'"
    elif key in ON_OFF:
        if value not in ("on", "off"):
            return f"'{key}' must be 'on' or 'off', got '{value}'"
    elif key in ENUMS:
        if value not in ENUMS[key]:
            allowed = ", ".join(sorted(ENUMS[key]))
            return f"'{key}' must be one of {allowed}, got '{value}'"
    elif key in POSITIVE_DOUBLE:
        try:
            number = float(value)
        except ValueError:
            return f"'{key}' must be a positive number, got '{value}'"
        if not number > 0:
            return f"'{key}' must be a positive number, got '{value}'"
    elif key in ABSOLUTE_PATH:
        if not value.startswith("/"):
            return f"'{key}' must be an absolute path, got '{value}'"
        if any(ch.isspace() for ch in value):
            return f"'{key}' path contains whitespace: '{value}'"
    return None


def check_text(where, text, keys, http3="any"):
    """Check one config text. Returns (findings, stats dict)."""
    findings = []
    active = {}      # key -> [(line_no, value)]
    commented = {}   # key -> [(line_no, value)]

    if "\x00" in text:
        findings.append(Finding(where, None, "error",
                                "contains a NUL byte (parser: invalid NUL byte)"))

    for line_no, raw in enumerate(text.splitlines(), 1):
        if len(raw.encode("utf-8", "replace")) > PARSER_LINE_MAX:
            findings.append(Finding(where, line_no, "error",
                                    f"line longer than the parser's "
                                    f"{PARSER_LINE_MAX}-byte limit"))
            continue
        stripped = raw.strip()
        if stripped == "":
            continue
        if stripped.startswith("#"):
            match = COMMENTED_DIRECTIVE.match(stripped)
            if match:
                key, value = match.group(1), match.group(2)
                commented.setdefault(key, []).append((line_no, value))
                if key not in keys:
                    findings.append(Finding(
                        where, line_no, "error",
                        f"commented-out example uses unknown key '{key}' "
                        f"(uncommenting it would fail magnusctl check)"))
                else:
                    problem = check_value(key, value)
                    if problem:
                        findings.append(Finding(
                            where, line_no, "error",
                            f"commented-out example: {problem}"))
                    if key in HTTP3_ONLY:
                        findings.append(Finding(
                            where, line_no, "note",
                            f"'{key}' is accepted only by HTTP3=on builds"))
            continue

        if "=" not in stripped:
            findings.append(Finding(where, line_no, "error",
                                    "expected 'key = value'"))
            continue
        key, _, value = stripped.partition("=")
        key, value = key.strip(), value.strip()
        if key == "":
            findings.append(Finding(where, line_no, "error", "empty key"))
            continue
        if not KEY_RE.match(key):
            findings.append(Finding(where, line_no, "error",
                                    f"malformed key '{key}'"))
            continue
        active.setdefault(key, []).append((line_no, value))
        if key not in keys:
            findings.append(Finding(where, line_no, "error",
                                    f"unknown key '{key}'"))
            continue
        problem = check_value(key, value)
        if problem:
            findings.append(Finding(where, line_no, "error", problem))
        if key in HTTP3_ONLY:
            if http3 == "off":
                findings.append(Finding(
                    where, line_no, "error",
                    f"'{key}' unsupported in this build (HTTP3=off)"))
            else:
                findings.append(Finding(
                    where, line_no, "note",
                    f"'{key}' is accepted only by HTTP3=on builds"))

    for key, occurrences in active.items():
        if key in keys and key not in REPEATABLE and len(occurrences) > 1:
            lines = ", ".join(str(n) for n, _ in occurrences)
            findings.append(Finding(
                where, occurrences[1][0], "error",
                f"duplicate '{key}' (lines {lines}); the parser silently "
                f"takes the last one, an example must not rely on that"))

    # Required / pairing rules over active lines (parser: end of
    # magnus_config_parse_stream).
    def has(key):
        return key in active

    def pair(a, b, message):
        if has(a) and not has(b):
            findings.append(Finding(where, active[a][0][0], "error", message))

    if not has("port"):
        findings.append(Finding(where, None, "error", "'port' is required"))
    if has("tls_cert") != has("tls_key"):
        present = "tls_cert" if has("tls_cert") else "tls_key"
        findings.append(Finding(
            where, active[present][0][0], "error",
            "'tls_cert' and 'tls_key' must be given together"))
    pair("rate_limit_burst", "rate_limit_rps",
         "'rate_limit_burst' requires 'rate_limit_rps'")
    for upstream, root_key in (("fastcgi_upstream", "fastcgi_root"),
                               ("scgi_upstream", "scgi_root"),
                               ("uwsgi_upstream", "uwsgi_root")):
        pair(upstream, root_key, f"'{upstream}' requires '{root_key}'")
    pair("stream_listen", "stream_upstream",
         "'stream_listen' needs at least one 'stream_upstream'")
    pair("stream_upstream", "stream_listen",
         "'stream_upstream' needs 'stream_listen'")
    pair("stream_sni_route", "stream_listen",
         "'stream_sni_route' needs 'stream_listen'")
    pair("udp_listen", "udp_upstream",
         "'udp_listen' needs at least one 'udp_upstream'")
    pair("udp_upstream", "udp_listen", "'udp_upstream' needs 'udp_listen'")
    if has("quic_listen") and not (has("tls_cert") and has("tls_key")):
        findings.append(Finding(
            where, active["quic_listen"][0][0], "error",
            "'quic_listen' needs 'tls_cert'/'tls_key'"))
    if has("stream_listen") and has("port"):
        stream_port = active["stream_listen"][0][1]
        port = active["port"][0][1]
        if stream_port.isdigit() and port.isdigit() \
                and int(stream_port) == int(port):
            findings.append(Finding(
                where, active["stream_listen"][0][0], "error",
                "'stream_listen' must differ from 'port'"))

    stats = {
        "active_keys": sum(len(v) for v in active.values()),
        "commented_keys": sum(len(v) for v in commented.values()),
    }
    return findings, stats


def dockerfile_config(root: Path):
    """Extract the config baked into the Dockerfile, if present.

    Matches: printf 'port = 8080\\nroot = /var/www\\n' > /out/.../magnus.conf
    Returns (where, text) or None.
    """
    dockerfile = root / "Dockerfile"
    if not dockerfile.is_file():
        return None
    text = dockerfile.read_text(encoding="utf-8", errors="replace")
    match = re.search(
        r"printf\s+'([^']*)'\s*>\s*\S*magnus\.conf", text)
    if not match:
        return None
    body = match.group(1).replace("\\n", "\n").replace("\\t", "\t")
    line_no = text[:match.start()].count("\n") + 1
    return (f"Dockerfile:{line_no} (baked-in magnus.conf)", body)


def discover(root: Path):
    """Default example set. Returns [(where, text), ...]."""
    found = []
    seen = set()

    def add(path):
        resolved = path.resolve()
        if resolved in seen or not path.is_file():
            return
        seen.add(resolved)
        found.append((str(path.relative_to(root)),
                      path.read_text(encoding="utf-8", errors="replace")))

    add(root / "packaging" / "magnus.conf")
    for pattern in ("**/*.conf.example", "**/magnus.conf.example",
                    "**/examples/**/*.conf", "**/example/**/*.conf"):
        for path in sorted(root.glob(pattern)):
            if ".git" not in path.parts:
                add(path)
    baked = dockerfile_config(root)
    if baked:
        found.append(baked)
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Statically check Magnus config examples "
                    "(active and commented-out directives).")
    parser.add_argument("--root", default=None,
                        help="repository root (default: parent of tools/)")
    parser.add_argument("--http3", choices=("on", "off", "any"),
                        default="any",
                        help="treat active quic_* keys as an error when "
                             "'off' (default: any = note only)")
    parser.add_argument("files", nargs="*",
                        help="config files to check (default: discover "
                             "the shipped examples under --root)")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve() if args.root else \
        Path(__file__).resolve().parent.parent
    parser_source = root / "src" / "magnus_config.c"
    if not parser_source.is_file():
        print(f"error: {parser_source} not found; pass --root", file=sys.stderr)
        return 2
    keys = known_keys(parser_source)
    if len(keys) < 10:
        print(f"error: only {len(keys)} keys extracted from "
              f"{parser_source}; parser shape changed?", file=sys.stderr)
        return 2

    if args.files:
        targets = []
        for name in args.files:
            path = Path(name)
            if not path.is_file():
                print(f"error: {name}: no such file", file=sys.stderr)
                return 2
            targets.append((name, path.read_text(
                encoding="utf-8", errors="replace")))
    else:
        targets = discover(root)
        if not targets:
            print(f"error: no config examples discovered under {root}",
                  file=sys.stderr)
            return 2

    errors = 0
    for where, text in targets:
        findings, stats = check_text(where, text, keys, http3=args.http3)
        for finding in findings:
            print(finding)
            if finding.severity == "error":
                errors += 1
        status = "FAIL" if any(f.severity == "error" for f in findings) \
            else "ok"
        print(f"{where}: {status} "
              f"({stats['active_keys']} active, "
              f"{stats['commented_keys']} commented-out directives)")
    print(f"known keys: {len(keys)} (from src/magnus_config.c); "
          f"files checked: {len(targets)}; errors: {errors}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
