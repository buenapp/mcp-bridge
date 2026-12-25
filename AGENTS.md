# mcp-bridge agent notes

## Toolchain (PINNED)
- Build with Zig 0.15.2. On freebsd-dev1 it is the `zig015-0.15.2` pkg,
  installed as `/usr/local/bin/zig` (verify: `zig version` → 0.15.2). The
  `zig0152`/`zig016` symlinks into `/opt/zig-x86_64-freebsd-*` dangle —
  that /opt layout does not exist on this host.
- Zig 0.16.0 std APIs are incompatible with these sources (std.fs →
  std.Io with Io instances, std.posix socket fns removed,
  std.heap.DebugAllocator rename, etc.). Do NOT "fix" the sources for 0.16
  — the deliberate 0.16 port is a separate tracked effort.
  - Tests: `zig build test`
  - Release builds: `zig build -Dtarget=x86_64-{freebsd,windows-gnu,linux-gnu} -Doptimize=ReleaseSafe`
- Linux test binary cross-build (for the VMs): see git log / Heliofane
  McpBridge notes.
- Multi-process live test for the OAuth lockfile coordination (issue #3):
  build the native binary first (`zig build -Dtarget=x86_64-freebsd`),
  then `python3 tests/live_oauth_lock.py` (needs openssl + curl; spins a
  local HTTPS mock AS with a throwaway CA via SSL_CERT_FILE and races two
  bridge processes on a shared token cache).
- Local born integration regression: after the native build run
  `python3 tests/live_born.py --timeout 60` (optional first argument: binary).
  It uses only standard Python, ephemeral local sockets and subprocess pipes:
  60 assertions covering single-line server payloads, JSON,
  fragmented/chunked SSE, UTF-8 and typed IDs, concurrent responses,
  4 MiB backpressure, refusal/truncated peers, bounded retries, GET resume
  and session deletion.
- Local stdio+ssh forward regression: after the native build run
  `python3 tests/live_ssh.py --timeout 60` (optional binary argument). POSIX
  only; puts a fake ssh first in PATH: 69 assertions covering --silent
  capture/limits, exit statuses/signals, the stdout EOF deadline, stalled
  stderr with inherit and --debug/--verbose, live queue bounds/drops,
  regular-file and 2>&1 stderr, and debug logging.

## FreeBSD packages (supported releases change every 6–9 months)
- `.forgejo/workflows/freebsd-packages.yml` builds one .pkg per FreeBSD major
  in a jail keyed by major (`mcp-bridge-pkg-14`, `mcp-bridge-pkg-15`), with
  `osrelease`/`osreldate` pinned so pkg resolves that userland's ABI.
- Whenever that workflow is touched, check https://endoflife.date/freebsd
  (`curl -s https://endoflife.date/api/freebsd.json`) and confirm every built
  version is still supported.
- Build the OLDEST still-supported point release of each major, never the
  newest. A package built on a newer point release is refused by pkg on an
  older one (`is_valid_os_version`: "Newer FreeBSD version for package ...",
  and the prompt defaults to no when pkg is not interactive); the other
  direction installs cleanly. So 14.4 stays the build base until it is EOL,
  and only then does 14.5 take over.
- Our manifest sets `abi:` explicitly, so pkg records no `FreeBSD_version`
  annotation and that guard never fires for these packages. The version list
  is the only thing keeping a wrong-direction build out.
- Per version the workflow pins `OSRELDATE`, the base OpenSSL `SONAME` and the
  `base.txz` SHA-256 from the release `MANIFEST` on download.freebsd.org.
  Never guess a checksum — the build fails closed on a mismatch.
- A point-release bump keeps the existing jail, which is only re-extracted when
  zig is missing. Delete `/usr/local/jails/mcp-bridge-pkg-<major>` after a bump
  so the next run builds against the new base.
- Ports OpenSSL (`libssl.so.12`) must never be linked; the workflow asserts it.

## Release process and GitHub mirror
- Forgejo is canonical. Its push mirror copies git branches and tags to GitHub, but it does not copy release objects or release assets.
- A release is not complete until the GitHub mirror release has been created or updated and its assets verified. Do this after the Forgejo tag workflow is green and the tag is visible on GitHub.
- Never delete and recreate an existing GitHub release; that discards download counts and metadata. Upload replacement assets with `gh release upload --clobber` instead. Investigate unexpected GitHub-only assets rather than deleting them automatically.

Run from the repository checkout on freebsd-dev1:

```sh
set -e
TAG=vX.Y.Z
API=https://pacyworld.dev/api/v1/repos/buenapp/mcp-bridge
WORK=$(mktemp -d /home/admin/tmp/mcp-bridge-release.XXXXXX)
mkdir "$WORK/dl"

curl -fS -sS "$API/releases/tags/$TAG" > "$WORK/release.json"
jq -r '.assets[] | [.browser_download_url, .name] | @tsv' "$WORK/release.json" |
while IFS="$(printf '\t')" read -r url name; do
  curl -fS -sSL -o "$WORK/dl/$name" "$url"
done

if gh release view "$TAG" --repo buenapp/mcp-bridge > /dev/null; then
  echo "GitHub release $TAG already exists; preserving metadata"
  gh release upload "$TAG" --repo buenapp/mcp-bridge --clobber "$WORK"/dl/*
else
  gh release create "$TAG" --repo buenapp/mcp-bridge --verify-tag \
    --title "$TAG" --notes-file "docs/release-notes/$TAG.md" "$WORK"/dl/*
fi
```

Verification is mandatory before closing the release task:

```sh
jq -r '.assets | length' "$WORK/release.json"
gh api "repos/buenapp/mcp-bridge/releases/tags/$TAG" --jq '.assets | length'
ls -l "$WORK"/dl
gh api "repos/buenapp/mcp-bridge/releases/tags/$TAG" \
  --jq '.assets[] | [.name, .size, (.digest // "")] | @tsv' | sort
for f in "$WORK"/dl/*; do
  printf '%s  %s\n' "$(sha256 -q "$f")" "${f##*/}"
done | sort -k2
```

The GitHub asset count, names, and sizes must match the Forgejo release. When a `SHA256SUMS` asset is present, verify each GitHub `sha256:` digest against the canonical manifest. Clean up `$WORK` after verification.

## Architecture (post issue #7 rework; event port lives in born since PR #9)
- Streaming POST responses (issue #30): `PostCtx.stream` (set via
  `Conn.startPostStream`) consults the handler via onStreamHead, delivers
  the whole SSE body to onEvent (nothing claimed as a response), and
  ends with a clean onEnd(null). `.post` matching semantics
  (expect_id; null = first event wins) are unchanged for the bridge.
- Importable module (issue #28): `src/client.zig` is registered in
  build.zig as "mcp-bridge-client" for downstream packages (UnAgent et
  al.). `linkPlatform()` is the single source of platform link wiring —
  used by the exe, the host tests, and the module. `b.option` CANNOT be
  re-declared: `linux-sysroot` is resolved once in build() and passed
  down. The module carries its wiring transitively, but a downstream
  Linux-gnu cross build must still pin glibc 2.39 itself and provide
  .sysroot/ubuntu-24.04 in its own checkout (see README).
- Single event loop over born (`@import("born")`, pinned in
  build.zig.zon; kqueue FreeBSD / epoll Linux / IOCP Windows). No socket
  I/O threads, no timers/select/poll; inherited Windows stdio uses the
  relay threads described below.
- Plain TCP/overlapped socket ownership lives in `born.socket.PlainNb`.
  src/posix.zig and src/nb_win.zig alias its types; TLS, DANE, and logging
  remain in mcp-bridge.
- src/httpc.zig = event-driven HTTP conn state machine; src/nb_posix.zig
  (+ nb_win.zig) = non-blocking stream union; src/syncreq.zig = OAuth
  one-shots on a private event port.
- Remote stdio forward (issue #15, src/stdiofwd.zig + fwd* in main.zig):
  stdio+tcp (POSIX only) and stdio+ssh (also Windows via child-pipe relay
  threads). Gotchas learned live: never double-close the shared tcp fd
  (rd_fd == wr_fd); disown child pipe Files (c.stdin/c.stdout = null)
  before Child.kill() or cleanupStreams BADF-panics.
- Conn lifecycle: close() marks; end-of-batch reap purges staged
  changelist entries then close(2) (kqueue) — never stage registrations
  for fds about to close.
- FreeBSD kqueue: struct kevent is 64 BYTES (ext[4]) — a 32-byte extern
  declaration corrupts multi-entry changelists.

## Windows notes
- Inherited anonymous-pipe stdin CANNOT do overlapped I/O (empirically
  verified on win11-dev: CreateIoCompletionPort EINVAL, ReOpenFile
  PIPE_BUSY all variants). Stdio uses libuv-style relay threads; sockets
  are true overlapped IOCP.
- win11-dev (192.168.1.195) via vnc MCP: vnc_run_command works; serve
  files over HTTP from 192.168.1.233 (the MCP server's fs view differs).
- Born associates Windows sockets during `startConnectInto`; do not repeat
  IOCP association in the HTTP layer. POSIX still registers read interest.
- Schannel must retain its native context across incomplete TLS records,
  flush final handshake tokens, and acknowledge plaintext only after the
  entire encrypted record completes. Partial writes must post the remainder,
  not wait without an outstanding operation.
- Focused Windows regressions (with sibling Born checkout):
  `zig test -target x86_64-windows-gnu -O ReleaseSafe --dep born -Mroot=src/schannel.zig -target x86_64-windows-gnu -O ReleaseSafe -Mborn=../Born/src/root.zig -lws2_32 -lsecur32 -lcrypt32 -ldnsapi -lkernel32 -lshell32 --test-no-exec -femit-bin=/tmp/mcp-schannel-tests.exe`
  Run the resulting executable on Windows; cross-compilation alone does not
  verify the native Schannel context-fragmentation test.

## kTLS on FreeBSD (mandatory rules)

This repository uses FreeBSD kernel TLS. Before changing any TLS, OpenSSL or socket I/O code, read
the `freebsd-ktls` skill (`SKILL.md`, then `reference/`), and obey these rules. Each one comes from a
real failure or a measurement on FreeBSD 15.1:

- `SSL_OP_ENABLE_KTLS` is correct on FreeBSD. Never remove it to fix `bad record mac`; run
  `~/.agents/skills/freebsd-ktls/tools/ktls-selftest.sh` on the same network path first.
- kTLS on both ends over `127.0.0.1`, between VNET jails, or host to jail fails on affected kernels
  (FreeBSD PR 296498). That is a kernel bug, not a code bug. Test with one userland-TLS end or two hosts.
- After the handshake, check `BIO_get_ktls_send` and `BIO_get_ktls_recv` and log both. Fallback is silent.
- Never `read()`/`recv()` a kTLS-RX socket; use `SSL_read`. Raw `send()` is fine when TX is kTLS.
- Socket BIO only (`SSL_set_fd`), never memory-BIO pairs, on the kTLS path.
- After `WANT_WRITE`, retry `SSL_write` with an identical pointer and length. Do not rely on
  `SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER` (silent corruption below OpenSSL 3.5.7).
- Never call `SSL_key_update()`; a KeyUpdate in either direction kills the connection.
- Kernel TLS code is event-driven (kqueue). No `select`, `poll` or timers on the data path.
- Prove any claim about kTLS behavior with a command and its output. If you cannot run one, say so.
