# McpBridge

> The I/O core is fully event-driven (kqueue on FreeBSD, epoll on Linux,
> IOCP on Windows): one dispatch loop, no blocking I/O on the data path.


<img src="assets/icon.svg" align="right" width="128" alt="MCP Bridge icon">

MCP stdio bridge for **Windows, FreeBSD, and Linux**: connects MCP clients
that only speak stdio (IDEs like Windsurf/Devin/Claude) to remote MCP
servers over HTTP(S) — **Streamable HTTP** (2025-03-26) and the legacy
**HTTP+SSE** transport (2024-11-05) — without Node.js.

TLS uses **SChannel** (Windows) or **OpenSSL** (POSIX) with **DANE TLSA**
verification (DANE-TA and DANE-EE, usages 0–3, selectors CERT/SPKI,
matching FULL/SHA-256/SHA-512) — **no DNSSEC required**. When the host
publishes no TLSA records, verification falls back to normal PKI against
the system trust store (Windows root store / certctl / distro bundle).

Servers that require authorization (HTTP 401) are handled with built-in
**OAuth 2.1** — no `mcp-remote` shim needed.

## Installation

Pre-built binaries and packages are on the
[releases page](https://pacyworld.dev/buenapp/mcp-bridge/releases)
([GitHub mirror](https://github.com/buenapp/mcp-bridge/releases)).
`<ver>` below is the release version without the `v` prefix (e.g. `0.2.2`).

### Windows

Download and run the installer:

- `mcp-bridge-<ver>-setup.exe` — Authenticode-signed installer. The
  install-mode choice defaults to **system-wide** (`%PROGRAMFILES%\MCP
  Bridge`, machine `PATH`) when run with administrator rights; without
  admin rights it installs for the **current user**
  (`%LOCALAPPDATA%\Programs\MCP Bridge`, user `PATH`). Upgrading from a
  pre-0.1.3 build removes the old per-user install. **Restart your MCP
  client** after installing so it picks up the new `PATH`.
- `mcp-bridge-<ver>.exe` — standalone binary (also signed) if you prefer
  to place it somewhere yourself.

### FreeBSD

System-wide, via pkg:

```sh
pkg install mcp-bridge                              # PortsPlus repo
# or, from a downloaded release asset. Each package links the base OpenSSL
# of its own major release, so pick the one matching your system:
doas pkg add mcp-bridge-<ver>-freebsd14.pkg         # FreeBSD 14.x
doas pkg add mcp-bridge-<ver>-freebsd15.pkg         # FreeBSD 15.x
# mcp-bridge-<ver>-x86_64-freebsd.pkg is the FreeBSD 15 package under its
# original name, kept for existing links and scripts.
```

Both install `/usr/local/bin/mcp-bridge`.

User-local install (no root): download `mcp-bridge-<ver>-x86_64-freebsd`
and drop it in `$HOME/bin` — on FreeBSD that directory is in the default
login `PATH`:

```sh
mkdir -p ~/bin
fetch -o ~/bin/mcp-bridge \
  https://pacyworld.dev/buenapp/mcp-bridge/releases/download/v<ver>/mcp-bridge-<ver>-x86_64-freebsd
chmod +x ~/bin/mcp-bridge
```

### Linux

System-wide, via the package manager:

```sh
# Debian / Ubuntu
sudo dpkg -i mcp-bridge_<ver>_amd64.deb        # or: sudo apt install ./mcp-bridge_<ver>_amd64.deb

# Fedora / RHEL
sudo dnf install ./mcp-bridge-<ver>-1.*.rpm
```

Both install `/usr/bin/mcp-bridge` and pull in the distro OpenSSL 3
dependency automatically.

User-local install: download `mcp-bridge-<ver>-x86_64-linux` and place it
in `$HOME/.local/bin` (Fedora/Ubuntu default) or `$HOME/bin`:

```sh
mkdir -p ~/.local/bin
curl -L -o ~/.local/bin/mcp-bridge \
  https://pacyworld.dev/buenapp/mcp-bridge/releases/download/v<ver>/mcp-bridge-<ver>-x86_64-linux
chmod +x ~/.local/bin/mcp-bridge
```

Note: on Linux these directories are only added to `PATH` at login time
**if they already exist**, so if the directory is new you must log out and
back in once before `mcp-bridge` resolves by name. You can verify with
`command -v mcp-bridge`.

## Usage

```
mcp-bridge <url> [--header "Name: Value"]... [--transport T] [--verbose]
```

Example `mcp_config.json` entry:

```json
{
  "mcpServers": {
    "example": {
      "command": "mcp-bridge",
      "args": ["https://mcp.example.com/mcp"]
    }
  }
}
```

Auth headers can be passed with `--header "Authorization: Bearer <token>"`.

### Claude Desktop / Claude Code

This bridge targets stdio-only clients like Claude Desktop
(`claude_desktop_config.json`) and Claude Code:

```json
{
  "mcpServers": {
    "example": {
      "command": "mcp-bridge.exe",
      "args": ["https://mcp.example.com/mcp"]
    }
  }
}
```

Diagnostics go to stderr (`--verbose`), stdout carries only JSON-RPC.

## Transports

`--transport` accepts the same four strategies as `mcp-remote`:

| Value | Behavior |
| --- | --- |
| `http-first` (default) | POST with Streamable HTTP; on **404/405** fall back to the legacy HTTP+SSE transport on the same URL |
| `http-only` | Streamable HTTP only, never fall back |
| `sse-first` | Probe the legacy event stream first (`GET`, `Accept: text/event-stream`); on 404/405 use Streamable HTTP |
| `sse-only` | Legacy HTTP+SSE only |

Legacy HTTP+SSE (the deprecated 2024-11-05 transport, still common in
deployed servers): the bridge opens a long-lived `GET` event stream, takes
the per-session POST URL from the stream's `endpoint` event, POSTs
client→server messages there (the server answers `202`), and reads
responses and server-pushed messages off the stream as they arrive. A
background pump thread keeps the stream flowing while the client is idle,
so server-initiated messages (e.g. `tools/list_changed`, sampling
requests) are never missed; if the stream drops, the next message
reconnects with `Last-Event-ID` resumability.

In Streamable HTTP mode the bridge additionally opens the **standalone
GET event stream** after `initialize` (when the server supports it), so
server-initiated messages arrive even between requests. Servers without
it (HTTP 405) are tolerated silently.

OAuth and DANE apply to both transports and to every connection they
open.

## Remote stdio targets (no HTTP)

The target can also be a stdio MCP server on another machine (issue #15
— for servers that exist only as stdio on a remote host, e.g. a
platform-specific tool):

```sh
# Raw socket: a socat/nc listener execs the server per connection.
# On the server host (POSIX):
#   socat TCP-LISTEN:6600,reuseaddr,fork EXEC:/opt/bin/vnc-mcp-server
mcp-bridge stdio+tcp://192.0.2.10:6600

# SSH: the system ssh client runs the server remotely.
mcp-bridge stdio+ssh://admin@freebsd-dev1/opt/bin/vnc-mcp-server
# trailing positionals become remote arguments:
mcp-bridge stdio+ssh://admin@host:2222/opt/bin/vnc-mcp-server --verbose
```

- `stdio+tcp://` — plain TCP, line-framed JSON-RPC both ways; POSIX
  clients only in this build.
- `stdio+ssh://` — spawns `ssh -T -o BatchMode=yes -o ConnectTimeout=10`
  (POSIX and Windows; OpenSSH ships with Windows 10+). Auth comes from
  your own `~/.ssh` config/keys/agent. The remote path must be absolute;
  everything is shell-quoted.
- **SSH stderr and `--silent`.** Without `--silent` and without `--debug`,
  the ssh child inherits stderr as before. With `--silent`, stderr is
  captured instead of relayed; when ssh exits on its own with a non-zero
  status or a signal, the captured text is written to stderr (last 64 KiB;
  a notice says when earlier output was dropped). Exit status 0, or ssh
  stopped by the bridge during a normal shutdown, writes nothing. With
  `--debug`, ssh's stderr is appended to the debug log whether or not
  `--silent` is set. Without `--silent`, `--debug` also queues live stderr
  to preserve order while the client reads; if the client stops reading,
  the live queue is bounded at 1 MiB, drops its oldest bytes so the final
  text survives, and writes one notice that live output was dropped. The
  debug log still receives every byte, stdout is never blocked, and an
  unread stderr pipe never stalls the loop. If the 2 second deadline expires
  with live stderr still queued, later bridge diagnostics stay in the debug
  log and are not written to stderr. After ssh closes stdout, the bridge
  waits at most 2 seconds for its exit, remaining stderr and live queue
  drain, then kills and reaps it.
- `--ignore-tool` still filters `tools/list` both ways. HTTP-only flags
  (`--header`, `--oauth*`, `--transport`, ...) are rejected in this mode —
  there is no HTTP leg for them to act on.
- Shutdown is a half-close: when the IDE closes stdin the bridge closes
  only its write side to the remote (the ssh child's stdin, or `SHUT_WR`
  on the tcp socket), so the remote server sees its own stdin EOF and
  exits cleanly. Replies still in flight are relayed until the remote
  closes its end, then the bridge exits.
- Exit status is 0 when the IDE closed stdin (normal) and 1 when the
  remote endpoint died mid-session (connect refused, server crash, ssh
  failure).
- `ssh` runs the remote command through the **remote account's login
  shell**, and the command string the bridge builds is POSIX-sh quoted.
  Non-POSIX login shells (`fish`, `csh`) handle the common cases the same
  way, but a remote account whose login shell is POSIX-compatible (`sh`,
  `bash`, `zsh`, `ksh`) is the supported configuration — set one with
  `chsh`, or point `stdio+ssh://` at a wrapper script.

### SSH options, keepalive, and connection reuse

The bridge runs your system `ssh` and does **not** pass `-F`, so your
`~/.ssh/config` applies in full — host aliases, `User`, `IdentityFile`,
`ProxyJump`, and everything below. That is the place to configure the
ssh hop. Forward mode otherwise accepts only `--ignore-tool`,
`--verbose`/`-v`, `--silent`, `--debug` and the `--ssh-*` options below.

The bridge sets three options on the command line, which therefore
**override** anything you put in the config file for them: `-T` (no pty —
a pty would echo and mangle the line protocol), `BatchMode=yes` (never
hang an IDE waiting on a prompt) and `ConnectTimeout=10`. Everything else
is yours.

### Using PuTTY's plink instead of OpenSSH

`--ssh-client plink` drives PuTTY's `plink` rather than `ssh`. OpenSSH is
the default and is the better choice unless you already run a PuTTY
setup, because plink comes with three hard prerequisites:

- **It ignores `~/.ssh/config` completely.** Host aliases, `ProxyJump`,
  `IdentityFile`, per-host ports — none of it applies. Everything must be
  on the command line.
- **It cannot read OpenSSH keys.** `plink -i` accepts only PuTTY's `.ppk`
  format. Converting means opening `puttygen` and using *Load* then *Save
  private key*: the Windows build of `puttygen` rejects the Unix
  command-line conversion options, so there is no scripted path.
- **`-batch` aborts on a host key it has not cached**, and PuTTY has no
  `accept-new`. Either connect once interactively with `plink` to cache
  the key, or pass the fingerprint with `--ssh-hostkey`.

```console
mcp-bridge --ssh-client plink \
           --ssh-identity C:\keys\dev.ppk \
           --ssh-hostkey SHA256:<the fingerprint plink prints on a first connection> \
           stdio+ssh://admin@freebsd-dev1/opt/bin/vnc-mcp-server
```

`--ssh-identity` works for OpenSSH too, where it is passed as `-i` and
takes any key format OpenSSH supports. `--ssh-hostkey` is plink-only;
OpenSSH uses `known_hosts`.

Both clients are driven identically by the bridge — only the command line
differs.

**Keepalive.** OpenSSH ships with `ServerAliveInterval 0`, i.e. off, and
`TCPKeepAlive yes` does not probe until roughly two hours of idle on
Linux. An MCP session idles for long stretches, so a firewall or NAT can
drop the connection with neither end noticing. Without keepalive the
bridge then blocks on the next request until the client gives up; with it,
ssh notices, exits, and the bridge reports `remote endpoint closed` and
exits 1 — a clean failure the client can act on:

```sshconfig
Host freebsd-dev1
    ServerAliveInterval 15
    ServerAliveCountMax 3
```

**Connection reuse.** Every spawn pays a full ssh handshake — about 0.9 s
on a LAN. Agents that terminate an idle stdio server and respawn it later
pay that on each restart. Multiplexing amortises it to about 0.15 s, since
the TCP connection and authentication are reused (the remote command still
starts fresh each time):

```sshconfig
Host freebsd-dev1
    ControlMaster auto
    ControlPath ~/.ssh/cm-%C
    ControlPersist 10m
```

Keep `ControlPath` short — the socket path has a hard limit near 108
bytes and ssh fails outright when it is exceeded.

## OAuth 2.1

When a server answers **401 Unauthorized** (or `--oauth` / a config entry
enables it), the bridge runs OAuth automatically:

1. **Discovery** — RFC 9728 protected-resource metadata (starting from the
   401's `WWW-Authenticate: resource_metadata=` URL when present), then
   RFC 8414 / OIDC authorization-server metadata.
2. **Interactive** (default) — Authorization Code + PKCE (S256). The
   browser opens at the authorization URL; the redirect lands on a
   one-shot loopback listener (`http://localhost:<ephemeral>/callback`).
   With no pre-registered `client_id`, the bridge registers itself via
   RFC 7591 dynamic client registration.
3. **Headless** — `--oauth-client-id` + `--oauth-client-secret` uses the
   Client Credentials grant instead (no browser).
4. Tokens are cached per server in the per-user data dir
   (`~/.local/share/mcp-bridge/tokens/`, `%LOCALAPPDATA%\mcp-bridge\tokens\`,
   mode 0600) and refreshed automatically; you authorize once per server.

**Concurrent instances (POSIX).** Two IDE windows spawning the bridge for
the same server at the same time coordinate through a lock file in the
token cache dir: the second instance waits on the first one's loopback
listener and adopts its freshly cached tokens instead of opening a
duplicate browser tab. Stale locks (dead process) are taken over
automatically. Windows skips this, matching mcp-remote.

### Remote SSH sessions

Over VS Code / Windsurf Remote SSH the flow behaves as if local: the IDE
injects `$BROWSER` into remotely-spawned processes, its helper opens the
URL in your **local** browser and auto-forwards the ephemeral loopback
port back to the remote host. Nothing to configure.

If the browser does not open (bare ssh, no IDE helper), the authorize URL
is printed on stderr; forward the callback port shown in it:

```sh
ssh -L <port>:localhost:<port> user@remote-host
```

then open the URL manually.

### CLI flags and config file

```
--oauth                     enable OAuth for this server
--oauth-client-id ID        pre-registered client id (else DCR)
--oauth-client-secret SEC   client secret (enables headless client-credentials)
--oauth-scope SCOPES        scopes to request (else the server's 401 scope)
--oauth-grant GRANT         authorization_code | client_credentials (default: auto)
--resource URI              RFC 8707 resource indicator (default: the server URL)
--host NAME                 OAuth callback host (default localhost; some
                            authorization servers reject "localhost" redirects)
--static-oauth-client-metadata JSON   DCR metadata overlay (or @file.json)
--auth-timeout SECS         OAuth browser-flow callback timeout (default 180)
--transport T               http-first (default) | http-only | sse-first | sse-only
--config PATH               JSON config file
--oauth-logout              delete cached tokens for <url> and exit
--ignore-tool PATTERN       hide tool from tools/list, reject tools/call
                            (repeatable; glob with '*', case-insensitive)
--enable-proxy              honor http_proxy/https_proxy/no_proxy env vars
--verbose                   diagnostics on stderr
--silent                    suppress stderr; abnormal ssh exits still flush the
                            captured stderr tail (last 64 KiB)
--debug                     append full diagnostics to <tokens-dir>/<hash>_debug.log
```

**Scope step-up.** A 403 with `WWW-Authenticate: Bearer
error="insufficient_scope", scope="..."` (RFC 6750 §3.1) re-runs the auth
flow once, requesting the challenge's scope (it wins over `--oauth-scope`),
then resends the request.

**Proxies.** With `--enable-proxy`, https targets tunnel through the proxy
with CONNECT (TLS and DANE/PKI verification still run end-to-end against
the origin); plain-http targets use absolute-form requests. Proxy URLs are
`http://[user[:pass]@]host[:port]`; `no_proxy` bypasses by exact host,
domain suffix, optional `:port`, or `*`.

**Tool filtering.** `--ignore-tool` hides matching tools from tools/list
results and answers calls to them locally with mcp-remote's
`-32603 Tool "X" is not available` — the server never sees either.

**Diagnostics.** `--debug` records the full diagnostic stream (both
message classes, regardless of `--verbose`/`--silent`) to
`<tokens-dir>/<hash>_debug.log`, timestamped — the mcp-remote
`~/.mcp-auth/<hash>_debug.log` analog.

**Grant selection.** With `--oauth-grant authorization_code`, a configured
client id + secret runs the interactive authorization-code flow as a
**confidential client** (the secret is sent at the token endpoint) instead
of the headless client-credentials grant. `auto` (the default) keeps the
historic behavior: id + secret → client-credentials, anything else →
authorization code + PKCE.

**Resource indicator.** The bridge sends an RFC 8707 `resource` parameter
on the authorization and token requests; it defaults to the server URL.
Set `--resource` when a multi-tenant server needs a distinct resource URI
per tenant — each explicit resource also gets its own entry in the token
cache, so the same server URL can serve multiple tenants without their
sessions overwriting each other.

Optional config file (`~/.config/mcp-bridge/config.json` on POSIX,
`%APPDATA%\mcp-bridge\config.json` on Windows), keyed by server URL;
flags override file values:

```json
{
  "servers": {
    "https://mcp.example.com/mcp": {
      "oauth": true,
      "client_id": "my-client",
      "scope": "openid profile",
      "resource": "https://tenant1.example.net/",
      "grant": "authorization_code",
      "transport": "sse-only",
      "headers": {
        "Authorization": "Bearer <token>",
        "X-Custom": "value"
      }
    }
  }
}
```

**Static headers.** The `headers` object accepts `"Name": "Value"` pairs
sent on every request to that server — the config-file equivalent of
`--header`, merged with it (a `--header` entry for the same header name
wins, case-insensitively). Prefer the config file for long-lived tokens:
`--header` values appear in the bridge's command line and are visible in
the process list, while this file can be locked down with normal file
permissions. Malformed entries (non-object `headers`, non-string values,
names that are not valid HTTP field names, or values containing CR/LF)
fail config loading with a logged error rather than silently dropping
the header.

## Protocol behavior

- stdin: newline-delimited JSON-RPC (one message per line)
- Streamable HTTP: each message is POSTed to the URL with
  `Content-Type: application/json`,
  `Accept: application/json, text/event-stream` (plain JSON and SSE-framed
  responses both supported); `MCP-Session-Id` from the initialize response
  is sent on later requests; after initialize, a standalone GET event
  stream is opened for server-initiated messages when the server offers one
- Legacy HTTP+SSE: a background pump thread owns the `GET` event stream;
  messages are POSTed to the per-session endpoint from the stream's
  `endpoint` event; responses are correlated by JSON-RPC id and may arrive
  in any order; dropped streams reconnect with `Last-Event-ID`
- Response bodies are written to stdout, one line each; notifications
  (HTTP 202, empty body) produce no output
- Transport errors produce a synthesized JSON-RPC error on stdout

## Building

Zig 0.15.2. Windows is the default target:

```
zig build                                        # zig-out/bin/mcp-bridge.exe (x86_64-windows-gnu)
zig build test                                   # host-side unit tests
zig build -Dtarget=x86_64-freebsd                # FreeBSD (base OpenSSL, certctl trust)
zig build -Dtarget=x86_64-linux-gnu              # Linux (needs OpenSSL dev files;
                                                 #  cross: -Dlinux-sysroot=.sysroot/ubuntu-24.04)
```

Runtime dependencies: none on Windows; base-system OpenSSL on FreeBSD;
distro OpenSSL 3 (`libssl.so.3`) + glibc on Linux.

## Using as a Zig module

Downstream Zig packages can import the event-driven HTTP/TLS/DANE/SSE
client layer directly — same engine this bridge uses, without the stdio
front-end (issue #28). One `httpc.Conn` is one upstream connection on the
born event port: a POST whose response is plain JSON **or** an SSE frame
stream, or a long-lived GET event stream. Nothing blocks, nothing polls,
no threads.

In `build.zig.zon` (URL + hash from `zig fetch`):

```zig
.dependencies = .{
    .mcp_bridge = .{
        .url = "https://pacyworld.dev/buenapp/mcp-bridge/archive/<ref>.tar.gz",
        .hash = "...",
    },
},
```

In `build.zig`:

```zig
const mb = b.dependency("mcp_bridge", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("mcp-bridge-client", mb.module("mcp-bridge-client"));
```

The module carries its own platform link wiring (Windows
`ws2_32`/`secur32`/`crypt32`/`dnsapi`, FreeBSD base OpenSSL, native-Linux
distro OpenSSL) — nothing further is needed for native builds. For
**Linux-gnu cross builds** the consumer must additionally pin glibc on
its own root module (zig does not retarget it for you) and provide a
`.sysroot/ubuntu-24.04` directory in the consumer checkout:

```zig
if (!target.query.isNative() and target.result.os.tag == .linux and
    target.result.abi == .gnu and target.query.glibc_version == null)
{
    var q = target.query;
    q.glibc_version = .{ .major = 2, .minor = 39, .patch = 0 };
    target = b.resolveTargetQuery(q);
}
```

`linkPlatform()` in `build.zig` is the reference for the exact link
setup if a consumer needs more control.

Entry points (all re-exported from `src/client.zig`):

```zig
const client = @import("mcp-bridge-client");
const target = try client.parseUrl("https://example.com/api");
var verifier = try client.Verifier.init(alloc, target.host, target.port); // https only
const conn = try client.Conn.startPost(alloc, evp, handler, target, request, null, null, &verifier);
```

`request` comes from `client.buildRequest(...)`; the `Handler` callbacks
(`onResponse`, `onStreamHead`, `onEvent`, `onEnd`) drive the connection
from the event loop.

For a **token stream** (OpenAI-style streaming completions — a POST
whose response is `text/event-stream`) start the conn with
`client.Conn.startPostStream(...)` instead: `onStreamHead` is consulted
(call `proceedStream()` or `close()`), every event is delivered to
`onEvent` with nothing claimed as a response, and stream end is a clean
`onEnd(null)`. (`PostCtx.expect_id` on a plain `.post` instead means
"the first SSE message event is the response" — MCP notification
semantics, which is not what a token stream wants.)

## DANE policy

1. TLSA lookup for `_<port>._tcp.<host>` (Windows DnsQuery / POSIX
   res_query).
2. Records exist → cert chain MUST match (DANE-EE: leaf; DANE-TA: any chain
   cert). A match is accepted even if PKI chain validation would fail
   (self-signed DANE-EE works). No match → connection refused.
3. No TLSA records → standard PKI against the system trust store,
   including hostname check.
4. DNS lookup error (vs. empty answer) → connection refused.

## License

BSD 2-Clause — see LICENSE.
