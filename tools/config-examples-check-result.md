# Config example check — result on the shipped examples

Run against base `34e873e` (r45) on branch `parallel/config-examples-check`:

```sh
python3 tools/check-config-examples.py
python3 tools/test-check-config-examples.py
```

Output:

```text
packaging/magnus.conf:58: note: 'quic_listen' is accepted only by HTTP3=on builds
packaging/magnus.conf:59: note: 'quic_max_connections' is accepted only by HTTP3=on builds
packaging/magnus.conf: ok (3 active, 11 commented-out directives)
Dockerfile:59 (baked-in magnus.conf): ok (2 active, 0 commented-out directives)
known keys: 49 (from src/magnus_config.c); files checked: 2; errors: 0
```

Tool tests: 27 tests, OK. `make test` was not run: this host has no
`/usr/include/nghttp2/nghttp2.h`, and the tool needs no Magnus build by
design (pure Python 3 stdlib, key set extracted from
`src/magnus_config.c`).

## Scope found in this tree

Magnus-format config examples are exactly two:

- `packaging/magnus.conf` — the shipped default (3 active directives,
  11 commented-out ones, all known keys with well-formed values; the two
  `quic_*` lines are correctly commented and carry the HTTP3=on caveat
  in the file itself, hence notes, not errors).
- The config baked into the `Dockerfile` image
  (`printf 'port = 8080\nroot = /var/www\n' > .../magnus.conf`).

Not Magnus config, deliberately excluded from discovery:
`packaging/sysusers.d/magnus.conf`, `packaging/tmpfiles.d/magnus.conf`,
`packaging/systemd/10-http3.conf` (systemd/sysusers/tmpfiles formats),
and `compose.yaml`. Test scripts generate their own configs in temp
dirs; those are fixtures, not shipped examples, and are not scanned.

## What this does not replace

`magnusctl check` stays authoritative for path existence/permissions,
route-spec grammar, CIDR/endpoint parsing and the remaining cross-field
rules. This tool's added value is the commented-out directives that
`magnusctl check` never sees, plus running anywhere without a build.
