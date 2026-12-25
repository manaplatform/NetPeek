# NPE empty-output investigation — root cause (found before fixes)

Scope: all `scripts/**/*.npe` except `banner-grab` and `dns-info`, which work.
Investigated on branch `fix/npe-script-zero-results` against the current tree.

## Why banner-grab and dns-info work

- `banner-grab` calls the raw `net.*` C functions (`net.connect/recv/send` in
  `src/npe/npe_socket.c`), which are synchronous blocking I/O with explicit
  timeouts (fixed earlier in commit `a8a04d4`).
- `dns-info` calls `npe.dns.*` (`src/npe_lib/npe_lib_dns.c`), which is also
  synchronous and always returns a string (fixed in `9675206`).

Neither uses the two broken layers below.

## Root cause 1 — async wrappers yield into a scheduler that restarts the action

`vm_load_libraries()` (`src/npe/npe_runtime.c`) installed Lua wrappers
`npe.socket_connect/npe.send/npe.recv/npe.sleep` that called
`coroutine.yield('connect'|'write'|'read'|'sleep', ...)`.

The scheduler cannot resume a yielded action in place:

- On yield, the worker hands the context to `io_event_add`/re-queue
  (`src/npe/npe_scheduler.c`, ACTION case, `npe_vm_is_yielded` branch).
- When the context is popped again, the worker unconditionally acquires a
  *fresh* VM from the pool (`npe_vm_pool_acquire` — pool release resets the VM,
  `npe_vm_reset` creates a brand-new `lua_State`), overwrites `ctx->vm`
  (leaking the yielded VM), reloads the script and calls `action` from scratch
  (`src/npe/npe_scheduler.c` worker loop, ~lines 824-870 and 964+).

Result: the yielded coroutine is never resumed with the I/O result; the action
restarts and yields again until the engine wait times out — scripts using
`npe.socket_connect/npe.recv/npe.send` produce no result at all:
`smb-os-discovery`, `ssh-hostkey`, `ssl-enum-ciphers`, `telnet-ntlm-info`,
`vnc-info`, `whois-ip`, `http-enum`.

Fix (already staged in the working tree): make the wrappers synchronous
delegates to `npe.socket` (which does bounded blocking I/O), so the action
finishes in one scheduler pass. `npe.sleep` becomes a no-op returning true.

## Root cause 2 — npe.http double-reads the status line

`npe_http__perform_single()` (`src/npe/npe_http.c`) reads and parses the status
line itself, then called `npe_http__read_headers()`, which read *another* line
as the status line. That swallowed the first header and then failed parsing
the next header line → every `npe.http.*` call returned `nil`.

Affected: `http-title` (only script using `npe.http` directly).

Fix (already staged in the working tree): split out
`npe_http__read_header_block()` (headers only) and call it after the status
line has been consumed; keep `npe_http__read_headers()` for other callers.

## Root cause 3 — missing globals / wrong API usage in individual scripts

These fail even with roots 1-2 fixed; each is repaired individually:

| Script | Defect |
|---|---|
| `ssl-cert` | Global `ssl` is never registered (`vm_load_libraries` only sets `npe.tls`, `net`, `ftp`, `smtp`, `mysql`, `redis`, `ssh`, `smb`, `snmp`, `brute`) → nil-index runtime error → context destroyed with no result. Also `ssl.get_cert` requires a connection userdata (`src/npe_lib/npe_lib_ssl.c` `npe_lua_ssl_get_cert` uses `luaL_checkudata`), not `(ip, port)`, and returns `subject`/`issuer` as strings, not `.CN` tables. |
| `http-headers`, `http-methods`, `http-sitemap` | `require "http"` returns the **npe_lib** HTTP client whose response uses `status` and original-case header names; scripts must handle failures explicitly instead of returning bare `nil` (empty output). `http-methods` reads `headers["Allow"]` (lib case) — ok — but returns `nil` on any request failure. |
| `http-robots` | Uses `host.name` (nil; runtime only exposes `host.ip`/`host.hostname`, `push_host_table` in `src/npe/npe_runtime.c`) → `target:match` on nil → runtime error → no result. |
| `subenum` | Calls `npe.dns.resolve(fqdn, "A")`; binding signature is `resolve(hostname [, nameserver [, timeout_ms]])` (`src/npe_lib/npe_lib_dns.c`), so `"A"` is used as a nameserver → every lookup fails → always "No subdomains found" even for valid names. |
| `dns-zone-transfer` | Calls `npe.dns.query(host.ip, domain, "AXFR")`; signature is `query(hostname, type_str [, nameserver])` → `luaL_checkstring` on the domain arg as type, and "AXFR" as nameserver → Lua error → no result. Correct API: `npe.dns.axfr(nameserver, domain)`. Also `tostring(result)` on a table prints an address, not records. |
| `ssl-enum-ciphers` | `npe.tls.enum_ciphers` returns an array of `{name,bits,version}` tables; `table.concat(res, "\n")` errors on table elements → no result. |

## Root cause 4 — protocol helpers block forever / fabricate data

The `npe_proto` helpers used by the remaining scripts perform blocking socket
I/O with **no timeouts and no error checks**, so against any target that does
not speak the protocol they hang the worker until the engine wait expires and
the run ends with no result (and on DNS failure they dereference an
uninitialized `getaddrinfo` result):

- `redis_connect` (`npe_proto_redis.c`): ignores `getaddrinfo`/`connect`
  errors, `read()` has no `SO_RCVTIMEO` → `redis-info` hangs.
- `mysql_connect` / `mysql_read_packet` (`npe_proto_mysql.c`): same; on failure
  `npe_lua_mysql_banner` dereferences an uninitialized `pkt` → `mysql-info`
  hangs or crashes.
- `smb_connect` + blocking `read` (`npe_proto_smb.c`): `smb-enum-shares` hangs;
  `login_anonymous` returns a session userdata even when connect failed.
- `npe_smtp_connect` (`npe_proto_smtp.c`): unchecked `getaddrinfo`, blocking
  byte-at-a-time `smtp_read` with no timeout → `smtp-commands` hangs.
- `snmp_send_recv` (`npe_proto_snmp.c`): blocking `recvfrom` with no timeout,
  return value ignored; `npe_snmp_get` always fabricates `"SNMP response"` →
  `snmp-info` hangs on silence and reports fake data.
- `ftp` (`npe_proto_ftp.c`): `tcp_connect` checks errors, but `ftp_readline`
  has no socket timeout → `ftp-anon` can hang on a silent port.

Fix approach per helper: bounded connect + `SO_RCVTIMEO`/`SO_SNDTIMEO`,
checked I/O, and `nil, err` on failure so each script prints a real,
non-empty diagnostic instead of hanging or returning nothing.

## Verification plan

- `make` (CMake Debug, ASan/UBSan) and `ctest --test-dir build`.
- Local authorized targets only (loopback listeners started by the test
  harness) for banner/ssh/http/mysql/redis/ftp/smtp/whois-style probes;
  DNS-based scripts against `localhost` and the local resolver.
- `banner-grab` and `dns-info` re-run unchanged to prove no regression.
