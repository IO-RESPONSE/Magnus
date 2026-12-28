# SPDX license header audit

- Date: 2026-12-27
- Base: `34e873e` (r45, Release 2.61.0), branch `parallel/spdx-audit`
- Tool: `tools/spdx-audit.py` (tests: `tests/test-spdx-audit.py`)

## Conclusion

No pre-existing source file carries an `SPDX-License-Identifier`
header. Of 139 in-scope files, the only 2 with a valid header are the
audit tool and its test, added by this branch; the other 137 are
missing one. There are no misplaced, mismatched, or malformed tags --
the tree is uniformly headerless, so remediation is a mechanical
header insertion, not a cleanup of conflicting claims.

This branch deliberately does **not** mass-edit existing sources. It
adds the audit tool, its tests, and this report so the header rollout
can land as its own reviewable commit.

## Which identifier

`LICENSE` is custom terms (use permitted, no modification), which has
no standard SPDX identifier, so headers must not claim `Apache-2.0`
or any other standard license. `packaging/magnus.spec` already names
the license `LicenseRef-Magnus-Proprietary` in its `License:` field;
the tool uses that as the default expected expression, and the two
new files carry it. If the project later moves to an open-core
license, change `LICENSE` first, then re-run with
`--expect <new-id>` -- the mismatch report is exactly the list of
files whose headers must change.

## Scope

In scope: `.c`, `.h`, `.py`, `.sh`, `.js`, `.spec`, `Makefile`,
`Dockerfile` (code and build/packaging sources). Exempt: documentation
and configuration/data files (`.md`, `.conf`, `.yaml`, `.service`,
`.html`, `LICENSE`, `.gitignore`, ...), counted but not audited;
`--include GLOB` widens the scope if that policy changes. A tag counts
only within the first 30 lines (`--header-lines`), so a buried tag is
reported as misplaced. File discovery uses `git ls-files` (tracked +
untracked, `.gitignore` respected).

Reproduce:

```sh
python3 tools/spdx-audit.py                 # text report, exit 0
python3 tools/spdx-audit.py --format json   # machine-readable
python3 tools/spdx-audit.py --strict        # exit 1 while findings exist
python3 tests/test-spdx-audit.py            # tool unit tests
```

## Audit summary

- Files scanned: 163 (139 in scope, 24 exempt; this report counts
  as one exempt file)
- Expected expression: `LicenseRef-Magnus-Proprietary`
- Header window: first 30 lines
- OK: 2 / missing: 137 / misplaced: 0 / mismatch: 0 / invalid: 0 / warning: 0
- `SPDX-FileCopyrightText` present: 2 in-scope files

| Directory | In scope | OK | Missing | Other findings |
|---|---:|---:|---:|---:|
| `(root)` | 2 | 0 | 2 | 0 |
| `packaging` | 3 | 0 | 3 | 0 |
| `scripts` | 3 | 0 | 3 | 0 |
| `src` | 51 | 0 | 51 | 0 |
| `tests` | 74 | 1 | 73 | 0 |
| `tools` | 6 | 1 | 5 | 0 |

Expressions found:

- `LicenseRef-Magnus-Proprietary` x2

### Missing (137)

- `Dockerfile`
- `Makefile`
- `packaging/check-assets.sh`
- `packaging/magnus.spec`
- `packaging/prepare-sources.sh`
- `scripts/build-image.sh`
- `scripts/check.sh`
- `scripts/test-image.sh`
- `src/magnus.c`
- `src/magnus_base64.c`
- `src/magnus_base64.h`
- `src/magnus_cache.c`
- `src/magnus_cache.h`
- `src/magnus_cell.c`
- `src/magnus_cell.h`
- `src/magnus_cell_proto.c`
- `src/magnus_cell_proto.h`
- `src/magnus_compression.c`
- `src/magnus_compression.h`
- `src/magnus_config.c`
- `src/magnus_config.h`
- `src/magnus_diag.c`
- `src/magnus_diag.h`
- `src/magnus_dns.c`
- `src/magnus_dns.h`
- `src/magnus_epoll.c`
- `src/magnus_epoll.h`
- `src/magnus_fastcgi.c`
- `src/magnus_fastcgi.h`
- `src/magnus_h2.c`
- `src/magnus_h2.h`
- `src/magnus_http.c`
- `src/magnus_http.h`
- `src/magnus_ipaddr.h`
- `src/magnus_phase.c`
- `src/magnus_phase.h`
- `src/magnus_policy.c`
- `src/magnus_policy.h`
- `src/magnus_proxy.c`
- `src/magnus_proxy.h`
- `src/magnus_quic.c`
- `src/magnus_quic.h`
- `src/magnus_quic_stub.c`
- `src/magnus_realip.c`
- `src/magnus_realip.h`
- `src/magnus_route.c`
- `src/magnus_route.h`
- `src/magnus_scgi.c`
- `src/magnus_scgi.h`
- `src/magnus_sni.c`
- `src/magnus_sni.h`
- `src/magnus_static.h`
- `src/magnus_uwsgi.c`
- `src/magnus_uwsgi.h`
- `src/magnus_ws.c`
- `src/magnus_ws.h`
- `src/magnusctl.c`
- `src/magnusd.c`
- `src/magnusd_protocol.h`
- `tests/check-diag-format.sh`
- `tests/fuzz-base64.c`
- `tests/fuzz-cache.c`
- `tests/fuzz-cell-proto.c`
- `tests/fuzz-compression.c`
- `tests/fuzz-config.c`
- `tests/fuzz-fastcgi.c`
- `tests/fuzz-h2.c`
- `tests/fuzz-http.c`
- `tests/fuzz-realip.c`
- `tests/fuzz-route.c`
- `tests/fuzz-scgi.c`
- `tests/fuzz-sni.c`
- `tests/fuzz-uwsgi.c`
- `tests/fuzz-ws.c`
- `tests/http3-mode.sh`
- `tests/quic-handshake-check.c`
- `tests/test-auth-credential-reject.sh`
- `tests/test-auth-phase.sh`
- `tests/test-auth-profile.c`
- `tests/test-auth-profile.sh`
- `tests/test-auth-route-name.sh`
- `tests/test-auth-view.sh`
- `tests/test-base64.c`
- `tests/test-cache.c`
- `tests/test-cached-response-lifetime.sh`
- `tests/test-cell.c`
- `tests/test-compression.c`
- `tests/test-config.c`
- `tests/test-control-plane.sh`
- `tests/test-core.sh`
- `tests/test-diag.c`
- `tests/test-dispatch.c`
- `tests/test-dns.c`
- `tests/test-early-reject.sh`
- `tests/test-epoll.c`
- `tests/test-fastcgi.c`
- `tests/test-forwarded-ipv6-hop.sh`
- `tests/test-forwarded-unresolved.sh`
- `tests/test-forwarded-xff-fallback.sh`
- `tests/test-gateway-observability.sh`
- `tests/test-gateway-phase.sh`
- `tests/test-h2.c`
- `tests/test-h2c-upgrade-tokens.sh`
- `tests/test-h3-budget.py`
- `tests/test-h3-connection-close.sh`
- `tests/test-h3-shadow-qpack.sh`
- `tests/test-head-body.sh`
- `tests/test-http.c`
- `tests/test-http3-off.sh`
- `tests/test-ipv6-cidr.c`
- `tests/test-ipv6-cidr.sh`
- `tests/test-ipv6-identity.c`
- `tests/test-ipv6-listener.c`
- `tests/test-ipv6-listener.sh`
- `tests/test-ipv6-realip.sh`
- `tests/test-metrics-exemption.sh`
- `tests/test-pentest.sh`
- `tests/test-phase-wiring.sh`
- `tests/test-phase.c`
- `tests/test-policy.c`
- `tests/test-proxy.c`
- `tests/test-realip.c`
- `tests/test-route.c`
- `tests/test-sanitize-target.sh`
- `tests/test-scgi.c`
- `tests/test-shutdown-race.sh`
- `tests/test-sni.c`
- `tests/test-uwsgi.c`
- `tests/test-wallclock-jitter-preload.sh`
- `tests/test-workers-lifecycle.sh`
- `tests/test-ws-upgrade-tokens.sh`
- `tests/test-ws.c`
- `tools/bench-summary.py`
- `tools/bench.js`
- `tools/bench.py`
- `tools/pair.sh`
- `tools/rt92-drain.py`

## Remediation plan (separate commit, not this branch)

Insert one header line per missing file, using each file type's
comment syntax, keeping any shebang or parser directive first:

```c
// SPDX-License-Identifier: LicenseRef-Magnus-Proprietary
// SPDX-FileCopyrightText: 2026 IORESPONSE
```

```sh
#!/bin/sh
# SPDX-License-Identifier: LicenseRef-Magnus-Proprietary
# SPDX-FileCopyrightText: 2026 IORESPONSE
```

- `Dockerfile`: the `# syntax=docker/dockerfile:1` parser directive
  must stay on line 1; put the SPDX comment on line 2.
- `Makefile`, `packaging/magnus.spec`, `.py`, `.js`: `#`/`//` comment
  at the top (after the shebang where one exists).
- The copyright line is optional for the audit (counted separately);
  include it for consistency with the `LICENSE` notice.

Then enable the gate so headers cannot regress:

1. `python3 tools/spdx-audit.py --strict` must exit 0.
2. Add that command to the `Makefile` test target (this branch wires
   in only the tool's unit tests, since the tree-wide gate would fail
   until the headers land) and to CI if present.
3. Re-run this audit and update the counts above, or delete this
   snapshot once the gate is live -- the tool output is the source of
   truth, this file is a dated record.
