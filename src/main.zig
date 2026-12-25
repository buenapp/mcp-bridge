// mcp-bridge: MCP stdio <-> HTTP(S) bridge (Windows, FreeBSD, Linux).
//
// EVENT-DRIVEN CORE (issue #7): a single dispatch loop over the platform
// event port (kqueue/epoll/IOCP). No blocking I/O on the data path, no
// I/O threads. stdin lines, upstream POSTs, SSE streams (both transports)
// and the standalone GET push stream are all connections on one loop;
// JSON-RPC correlation lives in the pending-id registry / per-conn
// expect_id. OAuth one-shot calls run on private event ports (syncreq) —
// synchronous from the loop's perspective, but never a blocking socket.
//
// Transports: Streamable HTTP (2025-03-26, POST to a single endpoint,
// plus the standalone GET stream for server-initiated messages) and the
// legacy HTTP+SSE transport (2024-11-05: GET event stream + per-session
// POST endpoint). TLS with DANE TLSA verification (DANE-TA/DANE-EE, no
// DNSSEC) and root-store PKI fallback when no TLSA is published. Platform
// backends: SChannel/crypt32 on Windows, OpenSSL on POSIX (platform.zig).
//
// Usage:
//   mcp-bridge.exe <url> [--header "Name: Value"]... [--verbose]
//                        [--transport http-first|http-only|sse-first|sse-only]
//                        [--oauth [--oauth-scope S]] [--config PATH]
//                        [--oauth-client-id ID] [--oauth-client-secret SECRET]
//                        [--oauth-logout]
//
// Example (mcp_config.json):
//   "memory": { "command": "C:\\tools\\mcp-bridge.exe",
//               "args": ["https://mcp.example.com/mcp"] }

const std = @import("std");
const builtin = @import("builtin");
const platform = @import("platform.zig");
const http = @import("http.zig");
const mcp = @import("mcp.zig");
const sse = @import("sse.zig");
const oauth = @import("oauth.zig");
const pkce = @import("pkce.zig");
const loopback = @import("oauth_loopback.zig");
const oauth_lock = @import("oauth_lock.zig");
const ulog = @import("ulog.zig");
const proxy = @import("proxy.zig");
const config_file = @import("config.zig");
const evport = @import("born");
const httpc = @import("httpc.zig");
const AddressCursor = @import("addrs.zig").AddressCursor;
const build_options = @import("build_options");
const stdiofwd = @import("stdiofwd.zig");

const log = std.log.scoped(.bridge);

/// Route std.log through the ulog channel so --silent/--debug apply.
pub const std_options: std.Options = .{ .logFn = ulog.stdLogFn };

const Target = http.Target;

/// CLI/config transport strategy (mcp-remote parity). The resolved
/// per-session transport is TransportMode.
pub const TransportStrategy = enum {
    http_first, // default: Streamable HTTP, fall back to legacy SSE on 404/405
    http_only,
    sse_first, // probe GET SSE first, fall back to Streamable HTTP on 404/405
    sse_only,

    pub fn parse(s: []const u8) ?TransportStrategy {
        if (std.mem.eql(u8, s, "http-first")) return .http_first;
        if (std.mem.eql(u8, s, "http-only")) return .http_only;
        if (std.mem.eql(u8, s, "sse-first")) return .sse_first;
        if (std.mem.eql(u8, s, "sse-only")) return .sse_only;
        return null;
    }
};

/// The transport actually in use for the session.
const TransportMode = enum { streamable, legacy };

/// The bridge's message sink (stdout in production via the write queue;
/// captured in tests). Single-threaded now — no mutex.
pub const Out = struct {
    ctx: *anyopaque,
    writeFn: *const fn (ctx: *anyopaque, bytes: []const u8) void,

    pub fn write(self: *const Out, bytes: []const u8) void {
        self.writeFn(self.ctx, bytes);
    }

    /// One JSON-RPC message per line. Empty or whitespace-only payloads
    /// write nothing. Raw CR/LF bytes are JSON whitespace outside strings,
    /// so line-break runs collapse to one space; escaped "\n" is untouched.
    pub fn writeLine(self: *const Out, bytes: []const u8) void {
        const trimmed = std.mem.trim(u8, bytes, " \t\r\n");
        if (trimmed.len == 0) return;
        if (std.mem.indexOfAny(u8, trimmed, "\r\n") == null) {
            self.writeFn(self.ctx, trimmed);
            self.writeFn(self.ctx, "\n");
            return;
        }
        var start: usize = 0;
        var i: usize = 0;
        while (i < trimmed.len) : (i += 1) {
            if (trimmed[i] != '\r' and trimmed[i] != '\n') continue;
            if (i > start) self.writeFn(self.ctx, trimmed[start..i]);
            var j = i + 1;
            while (j < trimmed.len and (trimmed[j] == '\r' or trimmed[j] == '\n')) j += 1;
            self.writeFn(self.ctx, " ");
            start = j;
            i = j - 1;
        }
        if (start < trimmed.len) self.writeFn(self.ctx, trimmed[start..]);
        self.writeFn(self.ctx, "\n");
    }
};

/// Append live stderr bytes to a bounded queue, dropping the oldest data
/// when full so the final text survives. The first drop schedules one notice.
fn queueLiveBytes(
    alloc: std.mem.Allocator,
    queue: *std.ArrayList(u8),
    bytes: []const u8,
    dropped: *usize,
    noticed: *bool,
    notice_pending: *bool,
    notice_off: *usize,
) void {
    if (bytes.len == 0) return;
    var lost: usize = 0;
    if (bytes.len >= ssh_stderr_live_max) {
        lost += queue.items.len + (bytes.len - ssh_stderr_live_max);
        queue.clearRetainingCapacity();
        const tail = bytes[bytes.len - ssh_stderr_live_max ..];
        queue.appendSlice(alloc, tail) catch {
            lost += tail.len;
            queue.clearRetainingCapacity();
        };
    } else {
        queue.appendSlice(alloc, bytes) catch {
            lost += bytes.len;
        };
        if (queue.items.len > ssh_stderr_live_max) {
            const excess = queue.items.len - ssh_stderr_live_max;
            std.mem.copyForwards(
                u8,
                queue.items[0..ssh_stderr_live_max],
                queue.items[excess..],
            );
            queue.items.len = ssh_stderr_live_max;
            lost += excess;
        }
    }
    if (lost > 0) {
        dropped.* += lost;
        if (!noticed.*) {
            noticed.* = true;
            notice_pending.* = true;
            notice_off.* = 0;
        }
    }
}

const SpawnedSsh = struct {
    child: evport.process.Child,
    wr_fd: i32,
    rd_fd: i32,
    err_fd: i32,
};

fn closePipePair(p: [2]std.posix.fd_t) void {
    std.posix.close(p[0]);
    std.posix.close(p[1]);
}

/// Resolve argv[0] through PATH for born.process.spawn (which calls execve).
fn resolveExecutable(alloc: std.mem.Allocator, program: []const u8, env: *const std.process.EnvMap) ![:0]const u8 {
    if (std.mem.indexOfScalar(u8, program, '/') != null) return try alloc.dupeZ(u8, program);
    const path_env = env.get("PATH") orelse "/usr/local/bin:/usr/bin:/bin";
    var it = std.mem.splitScalar(u8, path_env, ':');
    while (it.next()) |dir| {
        const base = if (dir.len == 0) "." else dir;
        const candidate = try std.fs.path.join(alloc, &.{ base, program });
        const candidate_z = try alloc.dupeZ(u8, candidate);
        std.posix.accessZ(candidate_z.ptr, std.posix.X_OK) catch continue;
        return candidate_z;
    }
    return error.FileNotFound;
}

fn spawnSshProcess(alloc: std.mem.Allocator, argv: []const []const u8, pipe_stderr: bool) !SpawnedSsh {
    var arena_state = std.heap.ArenaAllocator.init(alloc);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const argv_z = try arena.allocSentinel(?[*:0]const u8, argv.len, null);
    for (argv, 0..) |arg, idx| argv_z[idx] = (try arena.dupeZ(u8, arg)).ptr;
    var env_map = try std.process.getEnvMap(arena);
    const envp_slice = try std.process.createEnvironFromMap(arena, &env_map, .{});
    const envp: [*:null]const ?[*:0]const u8 = @ptrCast(envp_slice.ptr);
    const path_z = try resolveExecutable(arena, argv[0], &env_map);

    const in_pipe = try std.posix.pipe2(.{ .CLOEXEC = true });
    errdefer closePipePair(in_pipe);
    const out_pipe = try std.posix.pipe2(.{ .CLOEXEC = true });
    errdefer closePipePair(out_pipe);
    const err_pipe: ?[2]std.posix.fd_t = if (pipe_stderr) try std.posix.pipe2(.{ .CLOEXEC = true }) else null;
    errdefer if (err_pipe) |p| closePipePair(p);

    var opts: evport.process.SpawnOptions = .{
        .path = path_z.ptr,
        .stdin = .{ .handle = in_pipe[0] },
        .stdout = .{ .handle = out_pipe[1] },
    };
    if (err_pipe) |p| opts.stderr = .{ .handle = p[1] };

    const child = try evport.process.spawn(@ptrCast(argv_z.ptr), envp, opts);
    // The child holds its duplicated ends from here on.
    std.posix.close(in_pipe[0]);
    std.posix.close(out_pipe[1]);
    var err_fd: i32 = -1;
    if (err_pipe) |p| {
        std.posix.close(p[1]);
        err_fd = p[0];
    }
    return .{
        .child = child,
        .wr_fd = in_pipe[1],
        .rd_fd = out_pipe[0],
        .err_fd = err_fd,
    };
}

pub const OAuthCfg = struct {
    client_id: ?[]const u8 = null,
    client_secret: ?[]const u8 = null,
    scope: ?[]const u8 = null,
    /// Explicit RFC 8707 resource indicator (--resource). When null the
    /// server URL is sent as the resource but the token cache stays keyed
    /// by URL alone (preserving pre-resource cache files).
    resource: ?[]const u8 = null,
    grant: Grant = .auto,
};

pub const Grant = enum { auto, authorization_code, client_credentials };

pub const Config = struct {
    target: Target,
    url: []const u8 = "",
    headers: std.ArrayList([]const u8) = .empty,
    verbose: bool = false,
    /// --silent: nothing on stderr (the debug file still records all).
    silent: bool = false,
    /// --debug: append all diagnostics to <tokens_dir>/<hash>_debug.log.
    debug: bool = false,
    /// --auth-timeout: interactive flow callback wait (default 180s —
    /// deliberately longer than mcp-remote's 30s: a human is in the loop).
    auth_timeout_ms: u32 = 180_000,
    /// --host: OAuth callback hostname for the redirect URI (default
    /// "localhost"); the listener binds its first IPv4 resolution.
    callback_host: ?[]const u8 = null,
    /// --ssh-client: which local SSH client drives stdio+ssh:// targets.
    /// Default OpenSSH; plink is opt-in because it ignores ~/.ssh/config
    /// and needs PuTTY-format keys.
    ssh_client: @import("stdiofwd.zig").Client = .openssh,
    /// --ssh-identity: private key file passed to the client.
    ssh_identity: ?[]const u8 = null,
    /// --ssh-hostkey: expected host key fingerprint (plink only).
    ssh_hostkey: ?[]const u8 = null,
    /// --enable-proxy: honor http_proxy/https_proxy/no_proxy env vars
    /// (CONNECT tunnels for https, absolute-form for http).
    enable_proxy: bool = false,
    /// --static-oauth-client-metadata: JSON object overlaid on the DCR
    /// request body (redirect_uris stays ours).
    static_metadata: ?[]const u8 = null,
    /// --ignore-tool patterns (repeatable, glob with '*'): hidden from
    /// tools/list results and rejected on tools/call (mcp-remote parity).
    ignore_tools: std.ArrayList([]const u8) = .empty,
    oauth: ?OAuthCfg = null, // non-null: OAuth enabled for this server
    transport: TransportStrategy = .http_first,
};

fn usage() noreturn {
    std.debug.print(
        \\usage: mcp-bridge <url> [options]
        \\
        \\  url                     http(s)://host[:port]/path of the MCP server
        \\  --header "Name: Value"  extra request header (repeatable)
        \\  --ignore-tool PATTERN   hide tool from tools/list and reject tools/call
        \\                          (repeatable; glob with '*', case-insensitive)
        \\  --transport T           http-first (default) | http-only | sse-first | sse-only
        \\  --verbose               diagnostics on stderr
        \\  --silent                suppress stderr; an abnormal ssh exit still flushes
        \\                          its captured stderr tail (last 64 KiB)
        \\  --debug                 append full diagnostics to <tokens-dir>/<hash>_debug.log
        \\  --auth-timeout SECS     OAuth browser-flow callback timeout (default 180)
        \\  --enable-proxy          honor http_proxy/https_proxy/no_proxy env vars
        \\                          (CONNECT tunnel for https, absolute-form for http)
        \\  --version               print version and exit
        \\
        \\OAuth 2.1 (auto-activates on a 401 even without flags):
        \\  --oauth                 enable OAuth for this server
        \\  --oauth-client-id ID    pre-registered client id (else DCR)
        \\  --oauth-client-secret S client secret (enables headless client-credentials)
        \\  --oauth-scope S         scopes to request
        \\  --oauth-grant G         authorization_code | client_credentials (default: auto)
        \\  --resource URI          RFC 8707 resource indicator (default: the server URL)
        \\  --host NAME             OAuth callback host (default localhost; some
        \\                          authorization servers reject "localhost" redirects)
        \\  --static-oauth-client-metadata JSON   DCR metadata overlay (or @file.json)
        \\  --config PATH           JSON config file (default: ~/.config/mcp-bridge/config.json)
        \\  --oauth-logout          delete cached tokens for <url> and exit
        \\
        \\Remote stdio targets (no HTTP involved):
        \\  stdio+tcp://HOST:PORT   forward to a raw-socket stdio server
        \\                          (e.g. socat tcp-listen:PORT,fork exec:<server>; POSIX only)
        \\  stdio+ssh://[USER@]HOST[:PORT]/abs/path [remote args...]
        \\                          spawn <path> on HOST via the system ssh client;
        \\                          ssh stderr is live on our stderr, or captured
        \\                          and shown only on abnormal exit with --silent;
        \\                          remote args are appended to the remote command
        \\  forward mode accepts only --ignore-tool / --verbose / --silent / --debug
        \\                          and the --ssh-* options below
        \\  --ssh-client C          openssh (default) | plink. plink is PuTTY's client:
        \\                          it ignores ~/.ssh/config and needs a PuTTY .ppk key
        \\  --ssh-identity PATH     private key file (-i); plink requires .ppk format
        \\  --ssh-hostkey FP        expected host key fingerprint (plink only; plink
        \\                          -batch aborts on an uncached host key)
        \\
    , .{});
    std.process.exit(2);
}

fn parseUrl(url: []const u8) !Target {
    return http.parseUrl(url);
}

/// Event udata sentinels for the stdio fds (conns carry *httpc.Conn).
var stdin_sentinel: u8 = 0;
var stdout_sentinel: u8 = 0;
/// stdio+tcp / stdio+ssh forward target event tag (issue #15).
var remote_sentinel: u8 = 0;
/// ssh child stderr pipe readable (POSIX) / relay wake (Windows).
var fwd_stderr_sentinel: u8 = 0;
/// ssh child process exit watch (POSIX) / wait-thread wake (Windows).
var fwd_child_sentinel: u8 = 0;

/// ssh post-stdout-EOF grace deadline timer.
var fwd_deadline_sentinel: u8 = 0;
/// POSIX ssh live stderr write interest (also Windows live writer idle wake).
var fwd_stderr_live_sentinel: u8 = 0;

/// ssh stderr kept for the --silent abnormal-exit flush.
const ssh_stderr_capture_max = 64 * 1024;
/// Live stderr queue bound under --debug: 1 MiB, four times the 256 KiB
/// burst target and well above a typical 64 KiB pipe buffer.
const ssh_stderr_live_max: usize = 1024 * 1024;
const ssh_stderr_live_notice = "mcp-bridge: ssh stderr live output was dropped\n";
/// After stdout EOF, how long ssh may still deliver its exit/stderr.
const ssh_exit_grace_ns: u64 = 2 * std.time.ns_per_s;
const fwd_deadline_timer_id: u32 = 1;

/// Owns the event port, all upstream connections, the session id, the
/// pending-id registry, the stdio sources/sinks, and OAuth state.
pub const Bridge = struct {
    alloc: std.mem.Allocator,
    cfg: *const Config,
    verifier: ?*platform.Verifier,
    out: Out,
    evp: evport.EvPort,

    /// All live conns (including closing-marked ones until the reap).
    conns: std.ArrayList(*httpc.Conn) = .empty,
    /// Reusable keep-alive streamable POST conn (at most one).
    idle_conn: ?*httpc.Conn = null,

    // ---- stdin ----
    stdin_carry: std.ArrayList(u8) = .empty,
    stdin_active: bool = false, // fd 0 registered on the port
    stdin_eof: bool = false,

    // ---- stdout write queue (production; tests use a memory sink) ----
    stdout_q: std.ArrayList(u8) = .empty,
    stdout_is_fd: bool = false,
    /// Windows only: stdout is a disk file or console (not an IDE pipe) —
    /// queueStdout writes it directly with blocking WriteFile instead of
    /// silently discarding output like a bare `> log.txt` would hit.
    stdout_direct: bool = false,
    stdout_dead: bool = false, // EPIPE: the IDE is gone; drop queued output
    stdout_orig_flags: usize = 0,
    stdout_nonblock_changed: bool = false,

    // ---- Windows stdio relay (libuv pattern for non-overlappable IDE
    // pipes — see win_stdio comment on attachStdio) ----
    stdin_relay: StdinRelay = .{},
    stdout_relay: StdoutRelay = .{},

    // ---- transport ----
    mode: TransportMode = .streamable,
    probed: bool = false,
    /// sse_first: a GET probe is resolving the transport; stdin lines queue.
    probe_via_get: bool = false,
    session_id: ?[]u8 = null,

    // ---- legacy HTTP+SSE transport ----
    leg_conn: ?*httpc.Conn = null, // the GET event stream conn
    leg_endpoint: ?Target = null, // slices point into leg_endpoint_url
    leg_endpoint_url: ?[]u8 = null,
    leg_last_event_id: ?[]u8 = null,
    leg_ready: bool = false, // endpoint event received
    leg_dead: bool = false, // stream dropped; reconnect on next send
    leg_ready_ever: bool = false,
    leg_reconnecting: bool = false, // one immediate reconnect under queue pressure
    leg_auth_retried: bool = false, // per-attempt 401 budget
    leg_step_up_done: bool = false, // per-attempt insufficient_scope step-up budget
    leg_pending: std.StringHashMapUnmanaged(void) = .empty, // request ids awaiting stream responses
    leg_queue: std.ArrayList([]u8) = .empty, // lines waiting for endpoint readiness (owned)

    // ---- Streamable standalone GET push stream ----
    push_conn: ?*httpc.Conn = null,
    push_dead: bool = false,
    push_unsupported: bool = false, // 404/405: never retry
    push_retried: bool = false, // one post-death restart allowed
    push_last_event_id: ?[]u8 = null,
    push_auth_retried: bool = false, // per-attempt 401 budget

    // ---- remote stdio forward mode (issue #15: stdio+tcp/stdio+ssh) ----
    fwd: ?FwdState = null,

    // ---- shutdown ----
    shutting_down: bool = false,
    delete_started: bool = false,
    delete_conn: ?*httpc.Conn = null,

    // ---- OAuth ----
    tokens: ?oauth.TokenSet = null,
    tokens_loaded: bool = false,
    discovered: ?oauth.Discovery = null,

    /// Fatal startup/probe error: shuts the loop down; main returns it.
    fatal: ?anyerror = null,

    pub fn init(alloc: std.mem.Allocator, cfg: *const Config, out: Out, verifier: ?*platform.Verifier) !Bridge {
        return .{
            .alloc = alloc,
            .cfg = cfg,
            .out = out,
            .verifier = verifier,
            .evp = try evport.EvPort.init(alloc),
        };
    }

    pub fn deinit(self: *Bridge) void {
        if (self.fwd) |*f| {
            if (f.grace_expired and !self.fwdStderrLiveDrained(f)) {
                ulog.suppressStderr();
            }
        }
        self.fwdClearStderrSink();
        // Reap anything left (production exits with conns drained; tests
        // may leave streams open).
        for (self.conns.items) |conn| {
            conn.reapClose();
            conn.deinitMem();
        }
        self.conns.deinit(self.alloc);
        if (platform.is_windows) {
            // Relay buffers are shared with the (unjoined, blocked) stdin
            // reader thread; the process is exiting — leave them.
        } else {
            self.stdin_carry.deinit(self.alloc);
            self.stdout_q.deinit(self.alloc);
        }
        if (!platform.is_windows) self.restoreStdoutFlags();
        if (self.fwd) |*f| {
            f.addrs.deinit();
            // Same rule as the stdio relays above: on Windows these buffers
            // are shared with threads that are still blocked, so only the
            // POSIX ones can be released here.
            if (!platform.is_windows) {
                f.write_q.deinit(self.alloc);
                f.carry.deinit(self.alloc);
                f.stderr_buf.deinit(self.alloc);
                f.stderr_live_q.deinit(self.alloc);
                self.fwdRestoreStderrFlags(f);
                self.fwdClearStderrSink();
            }
        }
        if (self.session_id) |sid| self.alloc.free(sid);
        if (self.leg_endpoint_url) |u| self.alloc.free(u);
        if (self.leg_last_event_id) |i| self.alloc.free(i);
        var it = self.leg_pending.keyIterator();
        while (it.next()) |k| self.alloc.free(k.*);
        self.leg_pending.deinit(self.alloc);
        for (self.leg_queue.items) |l| self.alloc.free(l);
        self.leg_queue.deinit(self.alloc);
        if (self.push_last_event_id) |i| self.alloc.free(i);
        self.evp.deinit();
    }

    // ---------------------------------------------------------- stdio ----

    /// Windows stdio relay state (unused on POSIX). IDE-spawned anonymous
    /// pipes can't do overlapped I/O, so a reader thread posts stdin chunks
    /// into the loop's IOCP and a writer thread drains the stdout queue —
    /// the libuv pattern; the loop itself is always completion-driven.
    pub const StdinRelay = struct {
        mutex: std.Thread.Mutex = .{},
        buf: std.ArrayList(u8) = .empty,
        eof: bool = false,
        thread: ?std.Thread = null,
        /// Windows: the real STD_INPUT_HANDLE, resolved on the loop thread
        /// BEFORE the reader thread starts. Resolving it inside the thread
        /// races fwdStartSsh's temporary SetStdHandle swap, and the reader
        /// would then consume the ssh child's stdin pipe instead of ours
        /// (issue #23).
        handle: ?@import("win.zig").HANDLE = null,
    };

    pub const StdoutRelay = struct {
        mutex: std.Thread.Mutex = .{},
        queue: std.ArrayList(u8) = .empty,
        event: ?@import("win.zig").HANDLE = null, // auto-reset wakeup
        quit: bool = false,
        dead: bool = false, // EPIPE: the IDE is gone
        thread: ?std.Thread = null,
        /// Windows: the real STD_OUTPUT_HANDLE, resolved on the loop thread
        /// before the writer starts — same reasoning as StdinRelay.handle.
        handle: ?@import("win.zig").HANDLE = null,
    };

    pub const StderrRelay = struct {
        mutex: std.Thread.Mutex = .{},
        buf: std.ArrayList(u8) = .empty,
        eof: bool = false,
        thread: ?std.Thread = null,
    };

    pub const WinLiveStderr = struct {
        mutex: std.Thread.Mutex = .{},
        queue: std.ArrayList(u8) = .empty,
        dropped: usize = 0,
        notice_pending: bool = false,
        notice_off: usize = 0,
        noticed: bool = false,
        event: ?@import("win.zig").HANDLE = null,
        handle: ?@import("win.zig").HANDLE = null,
        thread: ?std.Thread = null,
        quit: bool = false,
        busy: bool = false,
        done: bool = false,
        dead: bool = false,
    };

    pub const ChildWaitRelay = struct {
        mutex: std.Thread.Mutex = .{},
        done: bool = false,
        err: ?anyerror = null,
        term: ?std.process.Child.Term = null,
        thread: ?std.Thread = null,
    };

    pub const ChildExit = union(enum) {
        exited: u8,
        signal: u8,
        unknown: u32,
    };

    /// Everything about a stdio+tcp / stdio+ssh upstream. Owns the remote
    /// endpoint's fds/handles, its write queue, and the ssh child. The data
    /// plane is plain lines: IDE stdin → remote, remote → stdout.
    pub const FwdState = struct {
        target: stdiofwd.Target,
        // POSIX: same fd for both directions on tcp; child pipe pair on ssh.
        rd_fd: i32 = -1,
        wr_fd: i32 = -1,
        /// POSIX ssh: stderr pipe read end.
        err_fd: i32 = -1,
        connected: bool = false, // tcp: pending EINPROGRESS confirm
        addrs: AddressCursor = .{}, // tcp: addresses not tried yet
        write_q: std.ArrayList(u8) = .empty,
        carry: std.ArrayList(u8) = .empty, // remote→client line assembly
        child: ?*std.process.Child = null, // Windows ssh
        /// POSIX ssh child process descriptor (born process watch).
        proc: ?evport.process.Child = null,
        /// Last 64 KiB of ssh stderr when --silent captures it.
        stderr_buf: std.ArrayList(u8) = .empty,
        stderr_dropped: usize = 0,
        stderr_done: bool = true,
        stderr_orig_flags: usize = 0,
        stderr_nonblock_changed: bool = false,
        stderr_live_q: std.ArrayList(u8) = .empty,
        stderr_live_dropped: usize = 0,
        stderr_live_notice_pending: bool = false,
        stderr_live_notice_off: usize = 0,
        stderr_live_noticed: bool = false,
        stderr_live_fallback: bool = false,
        deadline_armed: bool = false,
        grace_expired: bool = false,
        child_exit: ?ChildExit = null,
        child_killed: bool = false,
        ssh_finished: bool = false,
        remote_eof: bool = false,
        /// stdin EOF seen: close the write half toward the remote as soon
        /// as `write_q` drains, so the remote server sees its own stdin
        /// EOF and can exit on its own (issue #18).
        wr_shutdown_pending: bool = false,
        /// The write half is closed (ssh: child stdin pipe; tcp: SHUT_WR).
        /// The read half stays armed until the remote closes it.
        wr_eof: bool = false,
        /// Set when the remote end died while the IDE session was live:
        /// surfaced as the bridge's exit status.
        exit_status: u8 = 0,
        // Windows: relay threads bridge the ssh child's pipes to the loop,
        // the same pattern as the IDE stdio relays.
        relay_in: StdinRelay = .{}, // child stdout → loop mailbox
        relay_out: StdoutRelay = .{}, // loop → child stdin queue
        relay_err: StderrRelay = .{}, // child stderr → loop mailbox
        stderr_live_win: WinLiveStderr = .{}, // --debug live stderr writer
        wait_relay: ChildWaitRelay = .{}, // child wait → loop wake
        /// Windows: write end of the OVERLAPPED pipe serving as the ssh
        /// child's stdin. Owned here because std.process.Child cannot be
        /// handed a pre-made handle, and its own synchronous stdin pipe is
        /// one Win32-OpenSSH never reads (issue #23).
        win_stdin_wr: ?@import("win.zig").HANDLE = null,
        /// Windows: read end of the child's stdout pipe, which Child builds
        /// with FILE_FLAG_OVERLAPPED. fwdReaderMain must therefore read it
        /// with a real OVERLAPPED; a blocking ReadFile with a null OVERLAPPED
        /// on such a handle is undefined (issue #23).
        win_stdout_rd: ?@import("win.zig").HANDLE = null,
        /// Windows: read end of the child's stderr pipe (also OVERLAPPED).
        win_stderr_rd: ?@import("win.zig").HANDLE = null,
    };

    /// Production: wire up stdin + stdout for the loop.
    /// POSIX: non-blocking fds registered on the event port.
    /// Windows: relay threads (above) — nothing here blocks the loop.
    pub fn attachStdio(self: *Bridge) void {
        if (platform.is_windows) {
            self.attachStdioWin();
            return;
        }
        setNonBlocking(std.posix.STDIN_FILENO);
        if (std.posix.fcntl(std.posix.STDOUT_FILENO, std.posix.F.GETFL, 0)) |flags| {
            self.stdout_orig_flags = flags;
            var o: std.posix.O = @bitCast(@as(u32, @truncate(flags)));
            if (!o.NONBLOCK) {
                o.NONBLOCK = true;
                if (std.posix.fcntl(
                    std.posix.STDOUT_FILENO,
                    std.posix.F.SETFL,
                    @as(usize, @as(u32, @bitCast(o))),
                )) |_| {
                    self.stdout_nonblock_changed = true;
                } else |_| {}
            }
        } else |_| {
            setNonBlocking(std.posix.STDOUT_FILENO);
        }
        self.evp.monitorRead(std.posix.STDIN_FILENO, @as(?*anyopaque, &stdin_sentinel));
        self.stdin_active = true;
        self.stdout_is_fd = true;
    }

    fn restoreStdoutFlags(self: *Bridge) void {
        if (platform.is_windows or !self.stdout_nonblock_changed) return;
        _ = std.posix.fcntl(
            std.posix.STDOUT_FILENO,
            std.posix.F.SETFL,
            self.stdout_orig_flags,
        ) catch {};
        self.stdout_nonblock_changed = false;
    }

    fn attachStdioWin(self: *Bridge) void {
        const win = @import("win.zig");
        const stdout_h = win.GetStdHandle(win.STD_OUTPUT_HANDLE);
        if (stdout_h != null) {
            if (win.GetFileType(stdout_h.?) == win.FILE_TYPE_PIPE) {
                // Stdout writer relay: event-signaled queue drained by blocking
                // WriteFile off the loop thread.
                self.stdout_relay.handle = stdout_h.?;
                self.stdout_relay.event = win.CreateEventExW(null, null, 0, 0x1F0003); // EVENT_ALL_ACCESS
                if (self.stdout_relay.event != null) {
                    self.stdout_relay.thread = std.Thread.spawn(.{}, stdoutWriterMain, .{self}) catch null;
                    self.stdout_is_fd = self.stdout_relay.thread != null;
                }
            } else {
                // Not an IDE pipe (console window / `> file`): direct blocking
                // writes — these sinks complete synchronously, no queue needed.
                self.stdout_direct = true;
                self.stdout_is_fd = true;
            }
        }
        const stdin_h = win.GetStdHandle(win.STD_INPUT_HANDLE);
        if (stdin_h == null) return;
        // Skip only a real CONSOLE: manual OAuth runs have no loop stdin,
        // and reading the console would swallow the user's keystrokes.
        // Every other shape must be read, or stdin never reaches EOF and
        // the bridge hangs at 0 bytes (issue #23). Gating on FILE_TYPE is
        // not enough in either direction: `< input.jsonl` is FILE_TYPE_DISK
        // and `< NUL` is FILE_TYPE_CHAR just like a console, so ask whether
        // the handle is a console directly.
        var console_mode: @import("win.zig").DWORD = undefined;
        if (win.GetConsoleMode(stdin_h.?, &console_mode) != 0) return;
        self.stdin_relay.handle = stdin_h.?;
        self.stdin_relay.thread = std.Thread.spawn(.{}, stdinReaderMain, .{self}) catch null;
        self.stdin_active = self.stdin_relay.thread != null;
    }

    /// stdin relay thread: blocking ReadFile on the sync pipe → mailbox +
    /// completion post into the loop's IOCP. Exits on EOF/read error.
    fn stdinReaderMain(self: *Bridge) void {
        const win = @import("win.zig");
        // Never GetStdHandle here: see StdinRelay.handle.
        const h = self.stdin_relay.handle orelse return;
        var tmp: [4096]u8 = undefined;
        while (true) {
            var n: u32 = 0;
            const ok = win.ReadFile(h, &tmp, tmp.len, &n, null);
            self.stdin_relay.mutex.lock();
            if (ok == 0 or n == 0) {
                self.stdin_relay.eof = true;
                self.stdin_relay.mutex.unlock();
                self.evp.post(@as(*anyopaque, @constCast(&stdin_sentinel)), null, 0);
                return;
            }
            self.stdin_relay.buf.appendSlice(self.alloc, tmp[0..n]) catch {};
            self.stdin_relay.mutex.unlock();
            self.evp.post(@as(*anyopaque, @constCast(&stdin_sentinel)), null, n);
        }
    }

    /// stdout relay thread: wait on the event, drain the queue via blocking
    /// WriteFile. EPIPE/closed stdout ends the thread.
    fn stdoutWriterMain(self: *Bridge) void {
        const win = @import("win.zig");
        // Never GetStdHandle here: see StdoutRelay.handle.
        const h = self.stdout_relay.handle orelse return;
        const r = &self.stdout_relay;
        while (true) {
            _ = std.os.windows.WaitForSingleObject(r.event.?, win.INFINITE) catch {};
            r.mutex.lock();
            if (r.quit and r.queue.items.len == 0) {
                r.mutex.unlock();
                return;
            }
            const chunk = r.queue.toOwnedSlice(self.alloc) catch {
                r.mutex.unlock();
                continue;
            };
            r.mutex.unlock();
            var off: usize = 0;
            var failed = false;
            while (off < chunk.len) {
                var n: u32 = 0;
                if (win.WriteFile(h, chunk.ptr + off, @intCast(chunk.len - off), &n, null) == 0) {
                    ulog.vprint("DIAG out-wr: WriteFile failed gle={d} at off={d}/{d}\n", .{ win.GetLastError(), off, chunk.len });
                    failed = true;
                    break;
                }
                off += n;
            }
            ulog.vprint("DIAG out-wr: wrote {d}/{d} to IDE stdout\n", .{ off, chunk.len });
            self.alloc.free(chunk);
            if (failed) {
                r.mutex.lock();
                r.dead = true;
                r.mutex.unlock();
                return;
            }
        }
    }

    /// Process exit teardown for the relays: the stdin reader may sit in a
    /// blocking ReadFile — it dies with the process. The writer is signaled
    /// and joined (its queue is already drained: isDone waited for it).
    pub fn shutdownStdio(self: *Bridge) void {
        self.restoreStdoutFlags();
        if (!platform.is_windows) return;
        if (self.stdout_relay.thread) |th| {
            self.stdout_relay.mutex.lock();
            self.stdout_relay.quit = true;
            self.stdout_relay.mutex.unlock();
            _ = @import("win.zig").SetEvent(self.stdout_relay.event.?);
            th.join();
        }
        // stdin reader: left blocked in ReadFile; ExitProcess reaps it.
    }

    // ------------------------------------------------- forward mode ----
    // stdio+tcp / stdio+ssh (issue #15): the upstream is a line-framed
    // stdio MCP server behind a raw socket or an ssh child. The HTTP
    // machinery (conns, sessions, OAuth) is entirely bypassed.

    /// Start the remote side: tcp connect or ssh child spawn, then
    /// register with the event port. Call after attachStdio().
    fn fwdStart(self: *Bridge) !void {
        const f = &self.fwd.?;
        switch (f.target) {
            .tcp => |t| try self.fwdStartTcp(t),
            .ssh => |*s| try self.fwdStartSsh(s),
        }
    }

    fn fwdStartTcp(self: *Bridge, t: anytype) !void {
        if (platform.is_windows) unreachable; // v1: rejected at parse
        const f = &self.fwd.?;
        ulog.vprint("mcp-bridge: forward stdio+tcp://{s}:{d}\n", .{ t.host, t.port });
        f.addrs = try AddressCursor.resolve(self.alloc, t.host, t.port);
        try self.fwdConnectNext();
    }

    /// Start connecting to the remote's next resolved address, skipping
    /// those that fail at once. Returns the last error when none is left.
    fn fwdConnectNext(self: *Bridge) !void {
        const f = &self.fwd.?;
        var last_err: anyerror = error.ConnectFailed;
        while (f.addrs.next()) |addr| {
            const s = std.posix.socket(addr.any.family, std.posix.SOCK.STREAM | std.posix.SOCK.CLOEXEC | std.posix.SOCK.NONBLOCK, 0) catch continue;
            std.posix.connect(s, &addr.any, addr.getOsSockLen()) catch |err| switch (err) {
                error.WouldBlock => { // EINPROGRESS: confirm on first writable event
                    f.rd_fd = s;
                    f.wr_fd = s;
                    f.connected = false;
                    self.evp.wantWrite(s, @as(?*anyopaque, &remote_sentinel));
                    return;
                },
                else => |e| {
                    std.posix.close(s);
                    last_err = e;
                    continue;
                },
            };
            // Connected immediately (loopback): arm read interest at once.
            f.rd_fd = s;
            f.wr_fd = s;
            f.connected = true;
            f.addrs.deinit();
            self.evp.monitorRead(s, @as(?*anyopaque, &remote_sentinel));
            return;
        }
        return last_err;
    }

    /// The pending connect failed: close its socket and try the next
    /// address, or report the remote as closed when none is left.
    fn fwdConnectFailed(self: *Bridge) void {
        const f = &self.fwd.?;
        self.evp.purgeFd(f.rd_fd);
        std.posix.close(f.rd_fd);
        f.rd_fd = -1;
        f.wr_fd = -1;
        self.fwdConnectNext() catch {
            self.fwdRemoteClosed("connect failed");
            return;
        };
        // An immediate connect produces no completion event.
        if (f.connected) self.fwdDrainWrites();
    }

    /// Windows: build the pipe that becomes the ssh child's stdin.
    ///
    /// std.process.Child's `.Pipe` stdin is a synchronous anonymous pipe
    /// (windowsMakePipeIn -> CreatePipe), and Win32-OpenSSH never reports
    /// such a handle readable, so writes land in the buffer and are never
    /// consumed — WriteFile succeeds and the remote sees nothing. Its
    /// stdout/stderr work only because Child builds *those* with
    /// FILE_FLAG_OVERLAPPED. So build stdin the same way: an overlapped
    /// named pipe whose read end is inheritable (issue #23).
    ///
    /// Returns .{ rd, wr } — rd is the child's end, wr is ours.
    fn winMakeStdinPipe() !struct { rd: std.os.windows.HANDLE, wr: std.os.windows.HANDLE } {
        const w = std.os.windows;
        var name8: [128]u8 = undefined;
        var name16: [128]u16 = undefined;
        const path = std.fmt.bufPrintZ(&name8, "\\\\.\\pipe\\mcp-bridge-fwdin-{d}-{d}", .{
            w.GetCurrentProcessId(), std.time.milliTimestamp(),
        }) catch return error.SpawnFailed;
        const n = std.unicode.wtf8ToWtf16Le(&name16, path) catch return error.SpawnFailed;
        name16[n] = 0;
        const name: [:0]const u16 = name16[0..n :0];

        // The child inherits the read end; our write end must not leak.
        var sa_inherit = w.SECURITY_ATTRIBUTES{
            .nLength = @sizeOf(w.SECURITY_ATTRIBUTES),
            .lpSecurityDescriptor = null,
            .bInheritHandle = w.TRUE,
        };
        var sa_private = w.SECURITY_ATTRIBUTES{
            .nLength = @sizeOf(w.SECURITY_ATTRIBUTES),
            .lpSecurityDescriptor = null,
            .bInheritHandle = w.FALSE,
        };

        const rd = w.kernel32.CreateNamedPipeW(
            name.ptr,
            w.PIPE_ACCESS_INBOUND | w.FILE_FLAG_OVERLAPPED,
            w.PIPE_TYPE_BYTE | w.PIPE_WAIT,
            1,
            4096,
            4096,
            0,
            &sa_inherit,
        );
        if (rd == w.INVALID_HANDLE_VALUE) return error.SpawnFailed;
        errdefer w.CloseHandle(rd);

        const wr = w.kernel32.CreateFileW(
            name.ptr,
            w.GENERIC_WRITE,
            0,
            &sa_private,
            w.OPEN_EXISTING,
            w.FILE_ATTRIBUTE_NORMAL,
            null,
        );
        if (wr == w.INVALID_HANDLE_VALUE) return error.SpawnFailed;
        return .{ .rd = rd, .wr = wr };
    }

    fn fwdStartSsh(self: *Bridge, s: *const stdiofwd.Ssh) !void {
        if (platform.is_windows) return self.fwdStartSshWindows(s);
        return self.fwdStartSshPosix(s);
    }

    fn fwdStartSshPosix(self: *Bridge, s: *const stdiofwd.Ssh) !void {
        const f = &self.fwd.?;
        const argv = try s.sshArgv(self.alloc);
        ulog.vprint("mcp-bridge: forward ssh spawn: {s} ... {s}\n", .{ argv[0], argv[argv.len - 1] });
        const pipe_stderr = self.cfg.silent or self.cfg.debug;
        const sp = try spawnSshProcess(self.alloc, argv, pipe_stderr);
        f.proc = sp.child;
        f.wr_fd = sp.wr_fd;
        f.rd_fd = sp.rd_fd;
        f.err_fd = sp.err_fd;
        f.connected = true;
        f.stderr_done = !pipe_stderr;
        errdefer self.fwdTeardown(f);
        setNonBlocking(f.rd_fd);
        setNonBlocking(f.wr_fd);
        if (pipe_stderr) {
            setNonBlocking(f.err_fd);
            if (self.cfg.debug and !self.cfg.silent) {
                self.fwdSetStderrNonBlocking(f);
                self.fwdSetStderrSink();
            }
        }
        try self.evp.watchProcess(f.proc.?.handle, @as(?*anyopaque, &fwd_child_sentinel));
        self.evp.monitorRead(f.rd_fd, @as(?*anyopaque, &remote_sentinel));
        if (pipe_stderr) self.evp.monitorRead(f.err_fd, @as(?*anyopaque, &fwd_stderr_sentinel));
    }

    fn fwdStartSshWindows(self: *Bridge, s: *const stdiofwd.Ssh) !void {
        const f = &self.fwd.?;
        const argv = try s.sshArgv(self.alloc);
        ulog.vprint("mcp-bridge: forward ssh spawn: {s} ... {s}\n", .{ argv[0], argv[argv.len - 1] });
        const pipe_stderr = self.cfg.silent or self.cfg.debug;
        const child = try self.alloc.create(std.process.Child);
        child.* = std.process.Child.init(argv, self.alloc);
        child.stdout_behavior = .Pipe;
        child.stderr_behavior = if (pipe_stderr) .Pipe else .Inherit;
        var env: ?std.process.EnvMap = null; // read by spawn()
        defer if (env) |*e| e.deinit();
        // An fd-state variable inherited from an sshd session describes
        // handles other than the ones we pass (stdiofwd.win32_openssh_fd_state).
        env = try std.process.getEnvMap(self.alloc);
        if (stdiofwd.scrubSshEnv(&env.?))
            ulog.vprint("mcp-bridge: forward: dropped inherited {s} from the ssh environment\n", .{stdiofwd.win32_openssh_fd_state});
        child.env_map = &env.?;

        // Child cannot be handed a stdin handle, and its own synchronous
        // stdin pipe is one Win32-OpenSSH never reads. `.Inherit` makes
        // Child pass STD_INPUT_HANDLE, so swap our overlapped pipe in
        // across the spawn and restore it. Safe: attachStdio() already
        // captured the real handle by value. stdout/stderr stay Child's .Pipe.
        const w = std.os.windows;
        const win_mod = @import("win.zig");
        const in_pipe = try winMakeStdinPipe();
        const saved_in = win_mod.GetStdHandle(w.STD_INPUT_HANDLE);
        child.stdin_behavior = .Inherit;
        _ = win_mod.SetStdHandle(w.STD_INPUT_HANDLE, in_pipe.rd);
        const restore = struct {
            fn call(m: anytype, ww: anytype, si: ?std.os.windows.HANDLE) void {
                if (si) |h| _ = m.SetStdHandle(ww.STD_INPUT_HANDLE, h);
            }
        }.call;
        child.spawn() catch |err| {
            restore(win_mod, w, saved_in);
            w.CloseHandle(in_pipe.rd);
            w.CloseHandle(in_pipe.wr);
            return err;
        };
        restore(win_mod, w, saved_in);
        // The child holds its own inherited copy now.
        w.CloseHandle(in_pipe.rd);
        f.win_stdin_wr = in_pipe.wr;
        f.win_stdout_rd = child.stdout.?.handle;
        if (pipe_stderr) f.win_stderr_rd = child.stderr.?.handle;
        // The handles are owned by the relays and teardown; the wait thread
        // must not close them a second time.
        child.stdout = null;
        child.stderr = null;
        f.child = child;
        f.stderr_done = !pipe_stderr;

        // Relay threads carry the child's pipes into the loop's IOCP.
        f.relay_in.thread = std.Thread.spawn(.{}, fwdReaderMain, .{self}) catch return error.SpawnFailed;
        if (pipe_stderr) {
            f.relay_err.thread = std.Thread.spawn(.{}, fwdStderrReaderMain, .{self}) catch return error.SpawnFailed;
            if (self.cfg.debug and !self.cfg.silent) {
                f.stderr_live_win.handle = win_mod.GetStdHandle(w.STD_ERROR_HANDLE);
                if (f.stderr_live_win.handle != null) {
                    f.stderr_live_win.event = win_mod.CreateEventExW(null, null, 0, 0x1F0003);
                    if (f.stderr_live_win.event != null) {
                        f.stderr_live_win.thread = std.Thread.spawn(.{}, fwdStderrLiveWriterMain, .{self}) catch null;
                        if (f.stderr_live_win.thread != null) self.fwdSetStderrSink();
                    }
                }
            }
        }
        f.relay_out.event = win_mod.CreateEventExW(null, null, 0, 0x1F0003) orelse return error.SpawnFailed;
        f.relay_out.thread = std.Thread.spawn(.{}, fwdWriterMain, .{self}) catch return error.SpawnFailed;
        f.wait_relay.thread = std.Thread.spawn(.{}, fwdChildWaitMain, .{self}) catch return error.SpawnFailed;
    }

    /// Event-port wake for the remote endpoint (POSIX read/write events;
    /// Windows: relay mailbox arrival).
    fn onFwdEvent(self: *Bridge, ev: evport.Event) void {
        if (platform.is_windows) {
            self.onFwdEventWin();
            return;
        }
        const f = &self.fwd.?;
        if (!f.connected) {
            if (!ev.writable) return;
            // EINPROGRESS connect resolution.
            var so_error: c_int = 0;
            std.posix.getsockopt(f.rd_fd, std.posix.SOL.SOCKET, std.posix.SO.ERROR, std.mem.asBytes(&so_error)) catch {
                self.fwdConnectFailed();
                return;
            };
            if (so_error != 0) {
                self.fwdConnectFailed();
                return;
            }
            f.connected = true;
            f.addrs.deinit();
            self.evp.monitorRead(f.rd_fd, @as(?*anyopaque, &remote_sentinel));
            self.fwdDrainWrites();
        }
        if (ev.readable or ev.eof) self.fwdReadRemote();
        if (f.remote_eof) return;
        if (ev.writable) self.fwdDrainWrites();
    }

    /// One IDE line → remote endpoint. Ignore-tool rejection already ran.
    fn fwdClientLine(self: *Bridge, line: []const u8) void {
        const f = &self.fwd.?;
        if (f.remote_eof or self.shutting_down) return;
        if (platform.is_windows) {
            const r = &f.relay_out;
            r.mutex.lock();
            if (!r.dead) {
                r.queue.appendSlice(self.alloc, line) catch {};
                r.queue.append(self.alloc, '\n') catch {};
            }
            r.mutex.unlock();
            if (r.event) |e| _ = @import("win.zig").SetEvent(e);
            return;
        }
        f.write_q.appendSlice(self.alloc, line) catch {};
        f.write_q.append(self.alloc, '\n') catch {};
        if (f.connected) self.fwdDrainWrites();
    }

    /// POSIX: push the pending queue down the remote write fd.
    fn fwdDrainWrites(self: *Bridge) void {
        if (platform.is_windows) unreachable;
        const f = &self.fwd.?;
        if (f.wr_eof or f.wr_fd < 0) return;
        const MSG_NOSIGNAL: u32 = switch (@import("builtin").os.tag) {
            .freebsd => 0x00020000,
            .linux => 0x00004000,
            else => 0,
        };
        while (f.write_q.items.len > 0) {
            const n = if (f.rd_fd == f.wr_fd) // tcp socket vs. ssh pipe?
                std.posix.send(f.wr_fd, f.write_q.items, MSG_NOSIGNAL) catch |err| switch (err) {
                    error.WouldBlock => {
                        self.evp.wantWrite(f.wr_fd, @as(?*anyopaque, &remote_sentinel));
                        return;
                    },
                    else => {
                        self.fwdRemoteClosed("remote write failed");
                        return;
                    },
                }
            else
                std.posix.write(f.wr_fd, f.write_q.items) catch |err| switch (err) {
                    error.WouldBlock => {
                        self.evp.wantWrite(f.wr_fd, @as(?*anyopaque, &remote_sentinel));
                        return;
                    },
                    else => {
                        self.fwdRemoteClosed("remote write failed");
                        return;
                    },
                };
            const rest = f.write_q.items.len - n;
            std.mem.copyForwards(u8, f.write_q.items[0..rest], f.write_q.items[n..]);
            f.write_q.items.len = rest;
        }
        self.evp.cancelWrite(f.wr_fd);
        // Everything queued is on the wire: if stdin already ended, the
        // remote's stdin can now be closed (issue #18).
        if (f.wr_shutdown_pending) self.fwdShutdownWrite();
    }

    /// Close the read side toward the remote exactly once.
    fn fwdCloseReadSide(self: *Bridge, f: *FwdState) void {
        if (platform.is_windows) {
            if (f.win_stdout_rd) |rh| {
                _ = @import("win.zig").CloseHandle(rh);
                f.win_stdout_rd = null;
            }
            return;
        }
        if (f.rd_fd >= 0) {
            self.evp.unmonitorRead(f.rd_fd);
            if (f.rd_fd == f.wr_fd) self.evp.cancelWrite(f.rd_fd);
            self.evp.purgeFd(f.rd_fd);
            std.posix.close(f.rd_fd);
            if (f.rd_fd == f.wr_fd) f.wr_fd = -1; // tcp: one fd, one close
            f.rd_fd = -1;
        }
    }

    /// Close the write half immediately, dropping anything still queued.
    fn fwdCloseWriteNow(self: *Bridge, f: *FwdState) void {
        if (f.wr_eof) return;
        if (platform.is_windows) {
            const r = &f.relay_out;
            r.mutex.lock();
            r.quit = true;
            r.mutex.unlock();
            if (r.event) |e| _ = @import("win.zig").SetEvent(e);
            f.wr_eof = true;
            return;
        }
        f.write_q.clearRetainingCapacity();
        if (f.wr_fd >= 0) {
            if (f.rd_fd == f.wr_fd) {
                std.posix.shutdown(f.wr_fd, .send) catch {};
            } else {
                self.evp.cancelWrite(f.wr_fd);
                self.evp.purgeFd(f.wr_fd);
                std.posix.close(f.wr_fd);
                f.wr_fd = -1;
            }
        }
        f.wr_eof = true;
    }

    /// Half-close toward the remote after stdin EOF: the remote server
    /// gets its own stdin EOF (and so exits and flushes), while our read
    /// half stays armed so its final replies still reach the IDE. Deferred
    /// until `write_q` is empty and, for tcp, until the connect resolved.
    fn fwdShutdownWrite(self: *Bridge) void {
        const f = &self.fwd.?;
        if (f.wr_eof or !f.wr_shutdown_pending) return;
        if (platform.is_windows) {
            // The writer relay owns the handle: it closes it once the
            // queue it holds has drained.
            const r = &f.relay_out;
            r.mutex.lock();
            r.quit = true;
            r.mutex.unlock();
            if (r.event) |e| _ = @import("win.zig").SetEvent(e);
            f.wr_eof = true;
            ulog.vprint("mcp-bridge: forward: stdin EOF -> closing remote stdin\n", .{});
            return;
        }
        if (!f.connected) return; // tcp EINPROGRESS: retried once connected
        if (f.write_q.items.len > 0) return; // retried from fwdDrainWrites
        if (f.wr_fd < 0) return;
        if (f.rd_fd == f.wr_fd) {
            // tcp: one socket for both directions — half-close it.
            std.posix.shutdown(f.wr_fd, .send) catch {};
        } else {
            // ssh: a separate pipe — closing it IS the child's stdin EOF.
            self.evp.cancelWrite(f.wr_fd);
            self.evp.purgeFd(f.wr_fd);
            std.posix.close(f.wr_fd);
            f.wr_fd = -1;
        }
        f.wr_eof = true;
        ulog.vprint("mcp-bridge: forward: stdin EOF -> closing remote stdin\n", .{});
    }

    /// POSIX: remote readable — drain, split lines, deliver via the
    /// --ignore-tool filter (writeServerPayload).
    fn fwdReadRemote(self: *Bridge) void {
        if (platform.is_windows) unreachable;
        const f = &self.fwd.?;
        if (f.remote_eof or f.rd_fd < 0) return;
        var tmp: [16384]u8 = undefined;
        while (true) {
            const n = std.posix.read(f.rd_fd, &tmp) catch |err| switch (err) {
                error.WouldBlock => {
                    // The ssh child is gone; do not wait on a grandchild
                    // that still holds the stdout pipe open.
                    if (f.child_exit != null and std.meta.activeTag(f.target) == .ssh) {
                        self.fwdRemoteClosed(null);
                    }
                    return;
                },
                else => {
                    self.fwdRemoteClosed("remote read failed");
                    return;
                },
            };
            if (n == 0) {
                self.fwdRemoteClosed(null);
                return;
            }
            f.carry.appendSlice(self.alloc, tmp[0..n]) catch {};
            self.fwdSplitServerLines();
            if (f.remote_eof) return; // a delivered line may have begun shutdown
        }
    }

    fn fwdSplitServerLines(self: *Bridge) void {
        const f = &self.fwd.?;
        while (std.mem.indexOfScalar(u8, f.carry.items, '\n')) |nl| {
            var line = f.carry.items[0..nl];
            if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
            const owned = self.alloc.dupe(u8, line) catch null;
            const rest = f.carry.items.len - (nl + 1);
            std.mem.copyForwards(u8, f.carry.items[0..rest], f.carry.items[nl + 1 ..]);
            f.carry.items.len = rest;
            if (owned) |l| {
                defer self.alloc.free(l);
                if (l.len > 0) {
                    ulog.vprint("mcp-bridge: << {s}\n", .{l});
                    self.writeServerPayload(l);
                }
            }
        }
    }

    /// Remote endpoint closed (server exit / ssh death / socket EOF),
    /// expected or not. Flush any partial line, then shut the bridge down.
    fn fwdRemoteClosed(self: *Bridge, why: ?[]const u8) void {
        const f = &self.fwd.?;
        if (f.remote_eof) return;
        ulog.vprint("DIAG fwdRemoteClosed: why={s} carry={d} stdin_eof={}\n", .{ why orelse "(eof)", f.carry.items.len, self.stdin_eof });
        f.remote_eof = true;
        if (f.carry.items.len > 0) {
            var line = f.carry.items;
            if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
            if (line.len > 0) self.writeServerPayload(line);
            f.carry.clearRetainingCapacity();
        }
        if (!self.stdin_eof) {
            f.exit_status = 1;
            if (why) |w|
                ulog.print("mcp-bridge: remote endpoint closed: {s}\n", .{w})
            else
                ulog.print("mcp-bridge: remote endpoint closed\n", .{});
        }
        if (std.meta.activeTag(f.target) == .ssh) {
            self.fwdCloseReadSide(f);
            f.wr_shutdown_pending = true;
            self.fwdCloseWriteNow(f);
            self.beginShutdown();
            self.fwdArmDeadline(f);
            self.fwdSshMaybeFinish(f);
            return;
        }
        self.fwdTeardown(f);
        self.beginShutdown();
    }

    /// Close the remote fds/handles; never stage anything for them again.
    fn fwdTeardown(self: *Bridge, f: *FwdState) void {
        self.fwdCancelDeadline(f);
        if (f.grace_expired and !self.fwdStderrLiveDrained(f)) {
            ulog.suppressStderr();
        }
        self.fwdClearStderrSink();
        if (platform.is_windows) {
            // Reader threads die on handle close; tell the writers to quit
            // after draining (the writer closes child stdin itself).
            f.relay_out.mutex.lock();
            f.relay_out.quit = true;
            f.relay_out.mutex.unlock();
            if (f.relay_out.event) |e| _ = @import("win.zig").SetEvent(e);
            const live = &f.stderr_live_win;
            var join_live = false;
            live.mutex.lock();
            const live_safe = live.thread == null or live.done or live.dead or
                (live.queue.items.len == 0 and !live.notice_pending and !live.busy);
            if (live.thread != null) {
                live.quit = true;
                if (!f.grace_expired or live_safe) join_live = true;
            }
            live.mutex.unlock();
            if (live.event) |e| _ = @import("win.zig").SetEvent(e);
            if (join_live) {
                if (live.thread) |th| {
                    th.join();
                    live.thread = null;
                }
            }
            if (f.relay_out.thread == null) {
                if (f.win_stdin_wr) |wh| {
                    _ = @import("win.zig").CloseHandle(wh);
                    f.win_stdin_wr = null;
                }
            }
            if (f.win_stdout_rd) |rh| {
                _ = @import("win.zig").CloseHandle(rh);
                f.win_stdout_rd = null;
            }
            if (f.win_stderr_rd) |rh| {
                _ = @import("win.zig").CloseHandle(rh);
                f.win_stderr_rd = null;
            }
            if (f.wait_relay.thread) |th| {
                const w = &f.wait_relay;
                w.mutex.lock();
                const done = w.done;
                w.mutex.unlock();
                if (!done) {
                    if (f.child) |c| {
                        f.child_killed = true;
                        std.os.windows.TerminateProcess(c.id, 1) catch {};
                    }
                }
                th.join();
                f.wait_relay.thread = null;
            }
        } else {
            self.fwdCloseReadSide(f);
            self.evp.cancelWrite(std.posix.STDERR_FILENO);
            if (f.wr_fd >= 0) {
                self.evp.cancelWrite(f.wr_fd);
                self.evp.purgeFd(f.wr_fd);
                std.posix.close(f.wr_fd);
                f.wr_fd = -1;
            }
            if (f.err_fd >= 0) {
                self.evp.unmonitorRead(f.err_fd);
                self.evp.purgeFd(f.err_fd);
                std.posix.close(f.err_fd);
                f.err_fd = -1;
            }
            f.stderr_live_q.clearRetainingCapacity();
            f.stderr_live_notice_pending = false;
            f.stderr_live_notice_off = 0;
        }
        if (!platform.is_windows) {
            if (f.proc) |*p| {
                if (f.child_exit == null) {
                    p.kill(@intCast(std.posix.SIG.KILL)) catch {};
                    f.child_killed = true;
                }
                self.evp.purgeFd(p.handle);
                p.close();
                f.proc = null;
            }
        }
        if (platform.is_windows) {
            if (f.child) |c| {
                if (f.child_exit == null and f.wait_relay.thread == null) {
                    f.child_killed = true;
                    std.os.windows.TerminateProcess(c.id, 1) catch {};
                }
                _ = @import("win.zig").CloseHandle(c.id);
                _ = @import("win.zig").CloseHandle(c.thread_handle);
                self.alloc.destroy(c);
                f.child = null;
            }
        } else if (f.child) |c| {
            self.alloc.destroy(c);
            f.child = null;
        }
        self.fwdRestoreStderrFlags(f);
    }

    /// POSIX --debug without --silent writes live stderr with O_NONBLOCK so
    /// an unread stderr pipe cannot stall the loop.
    fn fwdSetStderrNonBlocking(self: *Bridge, f: *FwdState) void {
        _ = self;
        if (platform.is_windows) return;
        const flags = std.posix.fcntl(std.posix.STDERR_FILENO, std.posix.F.GETFL, 0) catch return;
        f.stderr_orig_flags = flags;
        var o: std.posix.O = @bitCast(@as(u32, @truncate(flags)));
        if (o.NONBLOCK) return;
        o.NONBLOCK = true;
        _ = std.posix.fcntl(
            std.posix.STDERR_FILENO,
            std.posix.F.SETFL,
            @as(usize, @as(u32, @bitCast(o))),
        ) catch return;
        f.stderr_nonblock_changed = true;
    }

    fn fwdRestoreStderrFlags(self: *Bridge, f: *FwdState) void {
        _ = self;
        if (platform.is_windows or !f.stderr_nonblock_changed) return;
        _ = std.posix.fcntl(std.posix.STDERR_FILENO, std.posix.F.SETFL, f.stderr_orig_flags) catch {};
        f.stderr_nonblock_changed = false;
    }

    /// Arm the 2 second post-stdout-EOF ssh deadline (one-shot).
    fn fwdArmDeadline(self: *Bridge, f: *FwdState) void {
        if (f.deadline_armed or f.ssh_finished or f.grace_expired) return;
        self.evp.addTimer(
            fwd_deadline_timer_id,
            @as(?*anyopaque, &fwd_deadline_sentinel),
            ssh_exit_grace_ns,
            .once,
        ) catch |err| {
            ulog.vprint("mcp-bridge: forward ssh deadline timer failed: {s}\n", .{@errorName(err)});
            return;
        };
        f.deadline_armed = true;
    }

    fn fwdCancelDeadline(self: *Bridge, f: *FwdState) void {
        if (!f.deadline_armed) return;
        self.evp.cancelTimer(fwd_deadline_timer_id);
        f.deadline_armed = false;
    }

    fn onFwdDeadline(self: *Bridge) void {
        const f = &self.fwd.?;
        if (f.ssh_finished) return;
        f.deadline_armed = false;
        f.grace_expired = true;
        if (f.child_exit == null) {
            // The child outlived stdout EOF past the grace period: kill it,
            // mark it bridge-ended, and let its exit event reap it.
            f.child_killed = true;
            if (platform.is_windows) {
                if (f.child) |c| std.os.windows.TerminateProcess(c.id, 1) catch {};
            } else if (f.proc) |*p| {
                p.kill(@intCast(std.posix.SIG.KILL)) catch {};
            }
            return;
        }
        self.fwdForceSshDone(f);
    }

    fn fwdForceSshDone(self: *Bridge, f: *FwdState) void {
        if (platform.is_windows) {
            if (!f.remote_eof) {
                const eof = self.fwdDrainStdoutWin(f);
                if (eof) {
                    self.fwdRemoteClosed(null);
                } else {
                    if (f.win_stdout_rd) |rh| {
                        _ = @import("win.zig").CloseHandle(rh);
                        f.win_stdout_rd = null;
                    }
                    self.fwdRemoteClosed(null);
                }
            }
            if (!f.stderr_done) {
                _ = self.fwdDrainStderrWin(f);
                self.fwdStderrDone(f);
            }
        } else {
            if (!f.remote_eof) {
                self.fwdReadRemote();
                if (!f.remote_eof) self.fwdRemoteClosed(null);
            }
            if (!f.stderr_done) {
                self.fwdReadStderrPosix(true);
                if (!f.stderr_done) self.fwdStderrDone(f);
            }
        }
        self.fwdSshMaybeFinish(f);
    }

    fn fwdSetStderrSink(self: *Bridge) void {
        ulog.stderr_sink = .{ .ctx = @ptrCast(self), .writeFn = fwdStderrSinkWriteFn };
    }

    fn fwdClearStderrSink(self: *Bridge) void {
        if (ulog.stderr_sink) |sink| {
            if (sink.ctx == @as(*anyopaque, @ptrCast(self))) ulog.stderr_sink = null;
        }
    }

    fn fwdStderrSinkWriteFn(ctx: *anyopaque, bytes: []const u8) void {
        const self: *Bridge = @ptrCast(@alignCast(ctx));
        if (self.fwd) |*f| {
            if (f.ssh_finished) return;
            if (platform.is_windows) {
                self.fwdQueueStderrLiveWin(f, bytes);
            } else {
                self.fwdQueueStderrLivePosix(f, bytes);
            }
        }
    }

    fn fwdQueueStderrLivePosix(self: *Bridge, f: *FwdState, bytes: []const u8) void {
        if (platform.is_windows) return;
        queueLiveBytes(
            self.alloc,
            &f.stderr_live_q,
            bytes,
            &f.stderr_live_dropped,
            &f.stderr_live_noticed,
            &f.stderr_live_notice_pending,
            &f.stderr_live_notice_off,
        );
        self.fwdFlushStderrLivePosix(f);
    }

    fn fwdFlushStderrLivePosix(self: *Bridge, f: *FwdState) void {
        if (platform.is_windows) return;
        if (f.stderr_live_fallback) {
            self.fwdFlushStderrLiveBlocking(f);
            return;
        }
        while (true) {
            if (f.stderr_live_notice_pending) {
                const rest = ssh_stderr_live_notice[f.stderr_live_notice_off..];
                const n = std.posix.write(std.posix.STDERR_FILENO, rest) catch |err| switch (err) {
                    error.WouldBlock => {
                        self.evp.wantWrite(std.posix.STDERR_FILENO, @as(?*anyopaque, &fwd_stderr_live_sentinel));
                        return;
                    },
                    else => {
                        self.fwdDropStderrLiveUnwritable(f);
                        return;
                    },
                };
                if (n == 0) {
                    self.fwdDropStderrLiveUnwritable(f);
                    return;
                }
                f.stderr_live_notice_off += n;
                if (f.stderr_live_notice_off >= ssh_stderr_live_notice.len) {
                    f.stderr_live_notice_pending = false;
                    f.stderr_live_notice_off = 0;
                }
                if (f.stderr_live_notice_pending) continue;
            }
            if (f.stderr_live_q.items.len == 0) {
                self.evp.cancelWrite(std.posix.STDERR_FILENO);
                self.fwdSshMaybeFinish(f);
                return;
            }
            const n = std.posix.write(std.posix.STDERR_FILENO, f.stderr_live_q.items) catch |err| switch (err) {
                error.WouldBlock => {
                    self.evp.wantWrite(std.posix.STDERR_FILENO, @as(?*anyopaque, &fwd_stderr_live_sentinel));
                    return;
                },
                else => {
                    self.fwdDropStderrLiveUnwritable(f);
                    return;
                },
            };
            if (n == 0) {
                self.fwdDropStderrLiveUnwritable(f);
                return;
            }
            const rest = f.stderr_live_q.items.len - n;
            std.mem.copyForwards(u8, f.stderr_live_q.items[0..rest], f.stderr_live_q.items[n..]);
            f.stderr_live_q.items.len = rest;
        }
    }

    fn fwdDropStderrLiveUnwritable(self: *Bridge, f: *FwdState) void {
        f.stderr_live_q.clearRetainingCapacity();
        f.stderr_live_notice_pending = false;
        f.stderr_live_notice_off = 0;
        if (!platform.is_windows) self.evp.cancelWrite(std.posix.STDERR_FILENO);
        self.fwdSshMaybeFinish(f);
    }

    fn fwdFlushStderrLiveBlocking(self: *Bridge, f: *FwdState) void {
        if (platform.is_windows) return;
        if (f.stderr_live_notice_pending) {
            const rest = ssh_stderr_live_notice[f.stderr_live_notice_off..];
            var off: usize = 0;
            while (off < rest.len) {
                const n = std.posix.write(std.posix.STDERR_FILENO, rest[off..]) catch break;
                if (n == 0) break;
                off += n;
            }
            f.stderr_live_notice_off += off;
            if (f.stderr_live_notice_off >= ssh_stderr_live_notice.len) {
                f.stderr_live_notice_pending = false;
                f.stderr_live_notice_off = 0;
            }
        }
        var off: usize = 0;
        while (off < f.stderr_live_q.items.len) {
            const n = std.posix.write(std.posix.STDERR_FILENO, f.stderr_live_q.items[off..]) catch break;
            if (n == 0) break;
            off += n;
        }
        if (off > 0) {
            const rest = f.stderr_live_q.items.len - off;
            std.mem.copyForwards(u8, f.stderr_live_q.items[0..rest], f.stderr_live_q.items[off..]);
            f.stderr_live_q.items.len = rest;
        }
        self.fwdSshMaybeFinish(f);
    }

    fn fwdFallbackStderrLive(self: *Bridge, f: *FwdState) void {
        if (platform.is_windows) return;
        f.stderr_live_fallback = true;
        self.evp.cancelWrite(std.posix.STDERR_FILENO);
        self.fwdRestoreStderrFlags(f);
        self.fwdFlushStderrLiveBlocking(f);
    }

    fn onFwdStderrLiveEvent(self: *Bridge, ev: evport.Event) void {
        if (platform.is_windows) {
            if (self.fwd) |*f| self.fwdSshMaybeFinish(f);
            return;
        }
        if (self.fwd) |*f| {
            if (f.ssh_finished) return;
            if (ev.err) {
                self.fwdFallbackStderrLive(f);
            } else if (ev.writable) {
                self.fwdFlushStderrLivePosix(f);
            }
        }
    }

    fn fwdStderrLiveDrained(self: *Bridge, f: *FwdState) bool {
        _ = self;
        if (platform.is_windows) {
            const r = &f.stderr_live_win;
            r.mutex.lock();
            defer r.mutex.unlock();
            return r.thread == null or r.done or r.dead or
                (r.queue.items.len == 0 and !r.notice_pending and !r.busy);
        }
        return f.stderr_live_q.items.len == 0 and !f.stderr_live_notice_pending;
    }

    /// Record ssh stderr: relay live (when enabled), capture last 64 KiB for
    /// --silent, and copy every chunk to the --debug log even on OOM.
    fn fwdHandleStderrChunk(self: *Bridge, f: *FwdState, bytes: []const u8) void {
        if (bytes.len == 0) return;
        if (self.cfg.silent) {
            if (f.stderr_buf.appendSlice(self.alloc, bytes)) |_| {
                if (f.stderr_buf.items.len > ssh_stderr_capture_max) {
                    const drop = f.stderr_buf.items.len - ssh_stderr_capture_max;
                    std.mem.copyForwards(
                        u8,
                        f.stderr_buf.items[0..ssh_stderr_capture_max],
                        f.stderr_buf.items[drop..],
                    );
                    f.stderr_buf.items.len = ssh_stderr_capture_max;
                    f.stderr_dropped += drop;
                }
            } else |_| {
                f.stderr_dropped += bytes.len;
            }
        } else if (platform.is_windows) {
            self.fwdQueueStderrLiveWin(f, bytes);
        } else {
            self.fwdQueueStderrLivePosix(f, bytes);
        }
        if (self.cfg.debug) ulog.debugRaw(bytes);
    }

    fn fwdFlushSshStderr(f: *FwdState) void {
        if (f.stderr_dropped > 0) {
            var note: [192]u8 = undefined;
            const msg = std.fmt.bufPrint(
                &note,
                "mcp-bridge: ssh stderr: {d} earlier bytes dropped (showing last {d})\n",
                .{ f.stderr_dropped, ssh_stderr_capture_max },
            ) catch "mcp-bridge: ssh stderr: earlier output was dropped\n";
            ulog.stderrRaw(msg);
        }
        if (f.stderr_buf.items.len > 0) ulog.stderrRaw(f.stderr_buf.items);
    }

    fn fwdStderrDone(self: *Bridge, f: *FwdState) void {
        if (f.stderr_done) return;
        f.stderr_done = true;
        if (platform.is_windows) {
            if (f.win_stderr_rd) |rh| {
                _ = @import("win.zig").CloseHandle(rh);
                f.win_stderr_rd = null;
            }
        } else if (f.err_fd >= 0) {
            self.evp.unmonitorRead(f.err_fd);
            self.evp.purgeFd(f.err_fd);
            std.posix.close(f.err_fd);
            f.err_fd = -1;
        }
        self.fwdSshMaybeFinish(f);
    }

    /// POSIX: drain ssh stderr. After the child exits, stop at EAGAIN
    /// instead of waiting for EOF a grandchild may never deliver.
    fn fwdReadStderrPosix(self: *Bridge, final_drain: bool) void {
        if (platform.is_windows) unreachable;
        const f = &self.fwd.?;
        if (f.stderr_done or f.err_fd < 0) return;
        var tmp: [4096]u8 = undefined;
        while (true) {
            const n = std.posix.read(f.err_fd, &tmp) catch |err| switch (err) {
                error.WouldBlock => break,
                else => {
                    self.fwdStderrDone(f);
                    return;
                },
            };
            if (n == 0) {
                self.fwdStderrDone(f);
                return;
            }
            self.fwdHandleStderrChunk(f, tmp[0..n]);
        }
        if (final_drain or f.child_exit != null) self.fwdStderrDone(f);
    }

    fn fwdDrainStderrWin(self: *Bridge, f: *FwdState) bool {
        const r = &f.relay_err;
        r.mutex.lock();
        const eof = r.eof;
        var chunk: std.ArrayList(u8) = .empty;
        if (r.buf.items.len > 0) {
            chunk = r.buf;
            r.buf = .empty;
        }
        r.mutex.unlock();
        if (chunk.items.len > 0) {
            self.fwdHandleStderrChunk(f, chunk.items);
            chunk.deinit(self.alloc);
        }
        return eof;
    }

    fn onFwdStderrEvent(self: *Bridge, ev: evport.Event) void {
        _ = ev;
        const f = &self.fwd.?;
        if (f.stderr_done) return;
        if (platform.is_windows) {
            if (self.fwdDrainStderrWin(f)) self.fwdStderrDone(f);
            return;
        }
        self.fwdReadStderrPosix(false);
    }

    fn onFwdChildExit(self: *Bridge, ev: evport.Event) void {
        if (platform.is_windows) {
            self.fwdChildExitWin();
            return;
        }
        const f = &self.fwd.?;
        if (f.child_exit != null) return;
        if (ev.err or ev.exit == null) {
            f.child_exit = .{ .unknown = 0 };
            ulog.vprint("mcp-bridge: forward ssh exit status unavailable (err_no={d})\n", .{ev.err_no});
        } else {
            f.child_exit = switch (ev.exit.?) {
                .code => |code| .{ .exited = code },
                .signal => |sig| .{ .signal = sig },
            };
        }
        if (f.proc) |*p| {
            self.evp.purgeFd(p.handle);
            p.close();
            f.proc = null;
        }
        self.fwdReadRemote();
        self.fwdReadStderrPosix(true);
        self.fwdSshMaybeFinish(f);
    }

    fn fwdChildExitWin(self: *Bridge) void {
        const f = &self.fwd.?;
        const w = &f.wait_relay;
        w.mutex.lock();
        const done = w.done;
        const term = w.term;
        const err = w.err;
        w.mutex.unlock();
        if (!done or f.child_exit != null) return;
        if (w.thread) |th| {
            th.join();
            w.thread = null;
        }
        if (err != null or term == null) {
            f.child_exit = .{ .unknown = 0 };
        } else {
            f.child_exit = switch (term.?) {
                .Exited => |code| .{ .exited = code },
                .Signal => |sig| .{ .signal = @intCast(@min(sig, 255)) },
                .Stopped => |sig| .{ .unknown = sig },
                .Unknown => |code| .{ .unknown = code },
            };
        }
        // Keep waiting for the relay readers' EOF so their final bytes are
        // not lost; the deadline caps a grandchild-held stdout or stderr.
        if (f.grace_expired) {
            self.fwdForceSshDone(f);
            return;
        }
        if (self.fwdDrainStderrWin(f)) self.fwdStderrDone(f);
        if (self.fwdDrainStdoutWin(f) and !f.remote_eof) self.fwdRemoteClosed(null);
        self.fwdSshMaybeFinish(f);
        if (!f.ssh_finished) self.fwdArmDeadline(f);
    }

    /// Decide and finish once ssh stdout, stderr and exit status are known.
    fn fwdSshMaybeFinish(self: *Bridge, f: *FwdState) void {
        if (f.ssh_finished) return;
        if (std.meta.activeTag(f.target) != .ssh) return;
        if (!f.remote_eof or f.child_exit == null or !f.stderr_done) return;
        if (!f.grace_expired and !self.fwdStderrLiveDrained(f)) return;
        self.fwdCancelDeadline(f);
        if (self.cfg.silent and !f.child_killed) {
            const failed = switch (f.child_exit.?) {
                .exited => |code| code != 0,
                .signal => true,
                .unknown => true,
            };
            if (failed) fwdFlushSshStderr(f);
        }
        f.stderr_buf.clearRetainingCapacity();
        f.ssh_finished = true;
        self.fwdTeardown(f);
        self.beginShutdown();
    }

    /// Windows: child stdout reader relay — overlapped ReadFile → mailbox +
    /// completion post into the loop's IOCP. Dies with the process on exit.
    fn fwdReaderMain(self: *Bridge) void {
        const win = @import("win.zig");
        const f = &self.fwd.?;
        const h: win.HANDLE = f.win_stdout_rd orelse return;
        // The handle is FILE_FLAG_OVERLAPPED: every read needs a real
        // OVERLAPPED plus an event to wait on (issue #23).
        const ev = win.CreateEventExW(null, null, win.CREATE_EVENT_MANUAL_RESET, 0x1F0003) orelse return;
        defer _ = win.CloseHandle(ev);
        var tmp: [4096]u8 = undefined;
        var calls: usize = 0;
        var total: usize = 0;
        while (true) {
            var n: u32 = 0;
            calls += 1;
            var ov = std.mem.zeroes(std.os.windows.OVERLAPPED);
            ov.hEvent = ev;
            var ok = win.ReadFile(h, &tmp, tmp.len, &n, &ov);
            if (ok == 0 and win.GetLastError() == win.ERROR_IO_PENDING)
                ok = win.GetOverlappedResult(h, &ov, &n, 1);
            const gle: u32 = if (ok == 0) win.GetLastError() else 0;
            total += n;
            ulog.vprint("DIAG fwd-rd: call={d} ok={d} n={d} gle={d} total={d}\n", .{ calls, ok, n, gle, total });
            f.relay_in.mutex.lock();
            if (ok == 0 or n == 0) {
                f.relay_in.eof = true;
                const pend = f.relay_in.buf.items.len;
                f.relay_in.mutex.unlock();
                ulog.vprint("DIAG fwd-rd: EOF after {d} calls, {d} bytes; mailbox pending={d}\n", .{ calls, total, pend });
                self.evp.post(@as(*anyopaque, @constCast(&remote_sentinel)), null, 0);
                return;
            }
            f.relay_in.buf.appendSlice(self.alloc, tmp[0..n]) catch {};
            f.relay_in.mutex.unlock();
            self.evp.post(@as(*anyopaque, @constCast(&remote_sentinel)), null, n);
        }
    }

    /// Windows: child stderr reader relay — overlapped ReadFile → mailbox +
    /// completion post into the loop's IOCP.
    fn fwdStderrReaderMain(self: *Bridge) void {
        const win = @import("win.zig");
        const f = &self.fwd.?;
        const h: win.HANDLE = f.win_stderr_rd orelse return;
        const ev = win.CreateEventExW(null, null, win.CREATE_EVENT_MANUAL_RESET, 0x1F0003) orelse return;
        defer _ = win.CloseHandle(ev);
        var tmp: [4096]u8 = undefined;
        while (true) {
            var n: u32 = 0;
            var ov = std.mem.zeroes(std.os.windows.OVERLAPPED);
            ov.hEvent = ev;
            var ok = win.ReadFile(h, &tmp, tmp.len, &n, &ov);
            if (ok == 0 and win.GetLastError() == win.ERROR_IO_PENDING)
                ok = win.GetOverlappedResult(h, &ov, &n, 1);
            f.relay_err.mutex.lock();
            if (ok == 0 or n == 0) {
                f.relay_err.eof = true;
                f.relay_err.mutex.unlock();
                self.evp.post(@as(*anyopaque, @constCast(&fwd_stderr_sentinel)), null, 0);
                return;
            }
            f.relay_err.buf.appendSlice(self.alloc, tmp[0..n]) catch {};
            f.relay_err.mutex.unlock();
            self.evp.post(@as(*anyopaque, @constCast(&fwd_stderr_sentinel)), null, n);
        }
    }

    /// Windows: bounded live stderr queue for --debug without --silent.
    /// The loop thread appends; the writer thread drains off the loop.
    fn fwdQueueStderrLiveWin(self: *Bridge, f: *FwdState, bytes: []const u8) void {
        const r = &f.stderr_live_win;
        if (r.event == null or r.thread == null) return;
        r.mutex.lock();
        if (!r.dead) {
            queueLiveBytes(
                self.alloc,
                &r.queue,
                bytes,
                &r.dropped,
                &r.noticed,
                &r.notice_pending,
                &r.notice_off,
            );
        }
        r.mutex.unlock();
        _ = @import("win.zig").SetEvent(r.event.?);
    }

    fn fwdStderrLiveWriterMain(self: *Bridge) void {
        const win = @import("win.zig");
        const f = &self.fwd.?;
        const r = &f.stderr_live_win;
        const h: win.HANDLE = r.handle orelse return;
        while (true) {
            var buf: [4096]u8 = undefined;
            var len: usize = 0;
            r.mutex.lock();
            if (r.notice_pending) {
                const rest = ssh_stderr_live_notice[r.notice_off..];
                len = @min(rest.len, buf.len);
                @memcpy(buf[0..len], rest[0..len]);
                r.notice_off += len;
                if (r.notice_off >= ssh_stderr_live_notice.len) {
                    r.notice_pending = false;
                    r.notice_off = 0;
                }
                r.busy = true;
            } else if (r.queue.items.len > 0) {
                len = @min(r.queue.items.len, buf.len);
                @memcpy(buf[0..len], r.queue.items[0..len]);
                const rest = r.queue.items.len - len;
                std.mem.copyForwards(u8, r.queue.items[0..rest], r.queue.items[len..]);
                r.queue.items.len = rest;
                r.busy = true;
            } else if (r.quit) {
                r.done = true;
                r.busy = false;
                r.mutex.unlock();
                return;
            } else {
                r.mutex.unlock();
                _ = std.os.windows.WaitForSingleObject(r.event.?, win.INFINITE) catch {};
                continue;
            }
            r.mutex.unlock();

            var off: usize = 0;
            var failed = false;
            while (off < len) {
                var n: u32 = 0;
                if (win.WriteFile(h, buf[off..].ptr, @intCast(len - off), &n, null) == 0) {
                    failed = true;
                    break;
                }
                off += n;
            }
            r.mutex.lock();
            r.busy = false;
            if (failed) {
                r.dead = true;
                r.queue.clearRetainingCapacity();
                r.notice_pending = false;
                r.notice_off = 0;
                r.done = true;
                r.mutex.unlock();
                self.evp.post(@as(*anyopaque, @constCast(&fwd_stderr_live_sentinel)), null, 0);
                return;
            }
            const empty_now = r.queue.items.len == 0 and !r.notice_pending;
            const done_now = r.quit and empty_now;
            if (done_now) r.done = true;
            r.mutex.unlock();
            if (empty_now) self.evp.post(@as(*anyopaque, @constCast(&fwd_stderr_live_sentinel)), null, 0);
            if (done_now) return;
        }
    }

    /// Windows: child wait relay. Keeps the process handle open until
    /// teardown joins this thread, so TerminateProcess cannot race Child.wait.
    fn fwdChildWaitMain(self: *Bridge) void {
        const w = std.os.windows;
        const f = &self.fwd.?;
        const c = f.child orelse return;
        var term: ?std.process.Child.Term = null;
        var err: ?anyerror = null;
        if (w.WaitForSingleObjectEx(c.id, w.INFINITE, false)) |_| {
            var code: w.DWORD = 0;
            if (w.kernel32.GetExitCodeProcess(c.id, &code) != 0) {
                term = .{ .Exited = @as(u8, @truncate(code)) };
            } else {
                err = error.WaitFailed;
            }
        } else |e| {
            err = e;
        }
        const relay = &f.wait_relay;
        relay.mutex.lock();
        relay.term = term;
        relay.err = err;
        relay.done = true;
        relay.mutex.unlock();
        self.evp.post(@as(*anyopaque, @constCast(&fwd_child_sentinel)), null, 0);
    }

    /// Windows: child stdin writer relay — event-signaled queue drained by
    /// blocking WriteFile; on quit it closes the handle so the remote
    /// server sees stdin EOF and can exit.
    fn fwdWriterMain(self: *Bridge) void {
        const win = @import("win.zig");
        const f = &self.fwd.?;
        const h: win.HANDLE = f.win_stdin_wr orelse return;
        const r = &f.relay_out;
        while (true) {
            _ = std.os.windows.WaitForSingleObject(r.event.?, win.INFINITE) catch {};
            // Drain to empty before waiting again: the event is auto-reset,
            // so a queue append and a quit set back-to-back collapse into a
            // single wake.
            while (true) {
                r.mutex.lock();
                if (r.queue.items.len == 0) {
                    const done = r.quit;
                    r.mutex.unlock();
                    if (done) {
                        // A named pipe discards unread bytes when its write
                        // handle closes, so flush until the child has taken
                        // everything before signalling EOF.
                        ulog.vprint("DIAG fwd-wr: quit, flushing child stdin\n", .{});
                        _ = win.FlushFileBuffers(h);
                        _ = win.CloseHandle(h);
                        ulog.vprint("DIAG fwd-wr: child stdin closed\n", .{});
                        return;
                    }
                    break; // nothing staged: wait for the next signal
                }
                const chunk = r.queue.toOwnedSlice(self.alloc) catch {
                    r.mutex.unlock();
                    break;
                };
                r.mutex.unlock();
                var off: usize = 0;
                while (off < chunk.len) {
                    var n: u32 = 0;
                    const wok = win.WriteFile(h, chunk.ptr + off, @intCast(chunk.len - off), &n, null);
                    if (wok == 0) {
                        ulog.vprint("DIAG fwd-wr: WriteFile failed gle={d} at off={d}/{d}\n", .{ win.GetLastError(), off, chunk.len });
                        break;
                    }
                    off += n;
                }
                ulog.vprint("DIAG fwd-wr: wrote {d}/{d} to child stdin\n", .{ off, chunk.len });
                self.alloc.free(chunk);
            }
        }
    }

    /// Windows: drain the child stdout relay mailbox and report EOF.
    fn fwdDrainStdoutWin(self: *Bridge, f: *FwdState) bool {
        const r = &f.relay_in;
        r.mutex.lock();
        const eof = r.eof;
        if (r.buf.items.len > 0) {
            f.carry.appendSlice(self.alloc, r.buf.items) catch {};
            r.buf.clearRetainingCapacity();
        }
        r.mutex.unlock();
        self.fwdSplitServerLines();
        return eof;
    }

    /// Windows relay wake for the remote side from fwdReaderMain's posts.
    fn onFwdEventWin(self: *Bridge) void {
        const f = &self.fwd.?;
        if (f.remote_eof) return;
        const eof = self.fwdDrainStdoutWin(f);
        ulog.vprint("DIAG fwd-ev: eof={} carry={d} remote_eof={}\n", .{ eof, f.carry.items.len, f.remote_eof });
        if (eof and !f.remote_eof) self.fwdRemoteClosed(null);
    }

    fn setNonBlocking(fd: std.posix.fd_t) void {
        const flags = std.posix.fcntl(fd, std.posix.F.GETFL, 0) catch return;
        var o: std.posix.O = @bitCast(@as(u32, @truncate(flags)));
        o.NONBLOCK = true;
        _ = std.posix.fcntl(fd, std.posix.F.SETFL, @as(usize, @as(u32, @bitCast(o)))) catch {};
    }

    fn queueStdout(self: *Bridge, bytes: []const u8) void {
        if (!self.stdout_is_fd) return;
        if (platform.is_windows) {
            const win = @import("win.zig");
            if (self.stdout_direct) {
                // Console/disk stdout: blocking WriteFile completes
                // synchronously for these sink types; no relay thread.
                const h = win.GetStdHandle(win.STD_OUTPUT_HANDLE) orelse return;
                var off: usize = 0;
                while (off < bytes.len) {
                    var n: u32 = 0;
                    if (win.WriteFile(h, bytes.ptr + off, @intCast(bytes.len - off), &n, null) == 0) return;
                    off += n;
                }
                return;
            }
            const r = &self.stdout_relay;
            r.mutex.lock();
            if (!r.dead) r.queue.appendSlice(self.alloc, bytes) catch {};
            const qlen = r.queue.items.len;
            const dead = r.dead;
            r.mutex.unlock();
            ulog.vprint("DIAG out-q: staged {d} bytes, queue={d}, dead={}\n", .{ bytes.len, qlen, dead });
            if (r.event) |ev| _ = @import("win.zig").SetEvent(ev);
            return;
        }
        if (self.stdout_dead) return;
        self.stdout_q.appendSlice(self.alloc, bytes) catch {};
        self.evp.wantWrite(std.posix.STDOUT_FILENO, @as(?*anyopaque, &stdout_sentinel));
    }

    fn stdoutWriteFn(ctx: *anyopaque, bytes: []const u8) void {
        const self: *Bridge = @ptrCast(@alignCast(ctx));
        self.queueStdout(bytes);
    }

    /// The production Out sink: queued non-blocking stdout.
    pub fn queuedOut(self: *Bridge) Out {
        return .{ .ctx = self, .writeFn = stdoutWriteFn };
    }

    fn onStdoutWritable(self: *Bridge) void {
        if (!platform.is_windows) self.onStdoutWritablePosix(); // windows: writer relay
    }

    fn onStdoutWritablePosix(self: *Bridge) void {
        while (self.stdout_q.items.len > 0) {
            const n = std.posix.write(std.posix.STDOUT_FILENO, self.stdout_q.items) catch |err| switch (err) {
                error.WouldBlock => {
                    // Re-arm (kqueue one-shot consumed; epoll no-op).
                    self.evp.wantWrite(std.posix.STDOUT_FILENO, @as(?*anyopaque, &stdout_sentinel));
                    return;
                },
                else => {
                    // EPIPE etc: the client is gone — drop the queue.
                    self.stdout_dead = true;
                    self.stdout_q.clearRetainingCapacity();
                    self.evp.cancelWrite(std.posix.STDOUT_FILENO);
                    return;
                },
            };
            const rest = self.stdout_q.items.len - n;
            std.mem.copyForwards(u8, self.stdout_q.items[0..rest], self.stdout_q.items[n..]);
            self.stdout_q.items.len = rest;
        }
        // Queue empty: drop the interest (level-triggered backends would
        // otherwise keep reporting writability).
        self.evp.cancelWrite(std.posix.STDOUT_FILENO);
    }

    /// Stdin readable: drain to EAGAIN, split complete lines, dispatch.
    fn onStdinReadable(self: *Bridge) void {
        if (platform.is_windows) {
            self.onStdinReadableRelay();
        } else {
            self.onStdinReadablePosix();
        }
    }

    fn onStdinReadablePosix(self: *Bridge) void {
        var tmp: [16384]u8 = undefined;
        while (true) {
            const n = std.posix.read(std.posix.STDIN_FILENO, &tmp) catch |err| switch (err) {
                error.WouldBlock => break,
                else => {
                    self.onStdinEof();
                    return;
                },
            };
            if (n == 0) {
                self.onStdinEof();
                return;
            }
            self.stdin_carry.appendSlice(self.alloc, tmp[0..n]) catch {};
            self.splitLines();
            if (self.stdin_eof) return; // shutdown began mid-batch
        }
    }

    /// Windows: drain the relay mailbox, split complete lines, dispatch.
    fn onStdinReadableRelay(self: *Bridge) void {
        const r = &self.stdin_relay;
        r.mutex.lock();
        const eof = r.eof;
        if (r.buf.items.len > 0) {
            self.stdin_carry.appendSlice(self.alloc, r.buf.items) catch {};
            r.buf.clearRetainingCapacity();
        }
        r.mutex.unlock();
        self.splitLines();
        if (eof and !self.stdin_eof) self.onStdinEof();
    }

    /// Extract complete lines from stdin_carry and dispatch them.
    fn splitLines(self: *Bridge) void {
        while (std.mem.indexOfScalar(u8, self.stdin_carry.items, '\n')) |nl| {
            var line = self.stdin_carry.items[0..nl];
            if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
            const owned = self.alloc.dupe(u8, line) catch null;
            const rest = self.stdin_carry.items.len - (nl + 1);
            std.mem.copyForwards(u8, self.stdin_carry.items[0..rest], self.stdin_carry.items[nl + 1 ..]);
            self.stdin_carry.items.len = rest;
            if (owned) |l| {
                defer self.alloc.free(l);
                if (l.len > 0) self.handleLine(l);
            }
            if (self.stdin_eof) return; // shutdown began mid-batch
        }
    }

    /// stdin EOF: flush any unterminated remainder, then begin shutdown.
    fn onStdinEof(self: *Bridge) void {
        if (self.stdin_eof) return;
        self.stdin_eof = true;
        if (self.stdin_active) {
            if (!platform.is_windows) self.evp.unmonitorRead(std.posix.STDIN_FILENO);
            self.stdin_active = false;
        }
        if (self.stdin_carry.items.len > 0) {
            var line = self.stdin_carry.items;
            if (line.len > 0 and line[line.len - 1] == '\r') line = line[0 .. line.len - 1];
            if (line.len > 0) self.handleLine(line);
            self.stdin_carry.clearRetainingCapacity();
        }
        self.beginShutdown();
    }

    /// Test hook: explicit EOF without a real stdin fd.
    pub fn stdinEof(self: *Bridge) void {
        self.onStdinEof();
    }

    /// Test hook: enter forward mode against `ft` without attachStdio
    /// claiming the process's real stdin/stdout (the Out sink stands in).
    pub fn startForward(self: *Bridge, ft: stdiofwd.Target) !void {
        self.fwd = .{ .target = ft };
        try self.fwdStart();
    }

    /// Test hook: feed one stdin line.
    pub fn injectLine(self: *Bridge, line: []const u8) void {
        self.handleLine(line);
    }

    // ------------------------------------------------------ loop core ----

    /// One loop iteration: flush staged registrations + harvest events in
    /// ONE event-port call, dispatch, then reap closed conns.
    pub fn step(self: *Bridge, timeout_ms: ?i32) !void {
        var events: [32]evport.Event = undefined;
        const n = try self.evp.wait(&events, timeout_ms);
        for (events[0..n]) |ev| {
            if (ev.wake) continue;
            if (ev.udata == @as(?*anyopaque, &stdin_sentinel)) {
                self.onStdinReadable();
                continue;
            }
            if (ev.udata == @as(?*anyopaque, &stdout_sentinel)) {
                self.onStdoutWritable();
                continue;
            }
            if (self.fwd != null and ev.udata == @as(?*anyopaque, &remote_sentinel)) {
                self.onFwdEvent(ev);
                continue;
            }
            if (self.fwd != null and ev.udata == @as(?*anyopaque, &fwd_stderr_sentinel)) {
                self.onFwdStderrEvent(ev);
                continue;
            }
            if (self.fwd != null and ev.udata == @as(?*anyopaque, &fwd_child_sentinel)) {
                self.onFwdChildExit(ev);
                continue;
            }
            if (self.fwd != null and ev.udata == @as(?*anyopaque, &fwd_deadline_sentinel)) {
                self.onFwdDeadline();
                continue;
            }
            if (self.fwd != null and ev.udata == @as(?*anyopaque, &fwd_stderr_live_sentinel)) {
                self.onFwdStderrLiveEvent(ev);
                continue;
            }
            if (ev.udata) |ud| {
                const conn: *httpc.Conn = @ptrCast(@alignCast(ud));
                if (!conn.closing) {
                    conn.onEvent(ev);
                } else if (platform.is_windows) {
                    // IOCP teardown: completions for cancelled ops still
                    // arrive — absorb them quietly so the pendings drain.
                    conn.absorbCompletion(ev);
                }
            }
        }
        self.reap();
    }

    /// Run until shutdown completes (stdin EOF + all conns drained +
    /// stdout queue flushed) or a fatal error.
    pub fn run(self: *Bridge) !void {
        while (!self.isDone()) try self.step(null);
    }

    pub fn isDone(self: *Bridge) bool {
        if (!self.shutting_down) return false;
        if (self.fwd) |*f| {
            // The remote still owes replies to whatever was in flight when
            // stdin ended; we are done only once it closes its own end and
            // everything it sent has reached stdout (issue #18).
            const drained = self.stdoutDrained();
            ulog.vprint("DIAG isDone: remote_eof={} stdoutDrained={} outq={d}\n", .{ f.remote_eof, drained, self.stdoutQueueLen() });
            if (!f.remote_eof) return false;
            if (std.meta.activeTag(f.target) == .ssh and !f.ssh_finished) return false;
            return drained;
        }
        if (self.conns.items.len != 0) return false;
        if (!self.stdoutDrained()) return false;
        return true;
    }

    /// Diagnostics only: bytes still staged for stdout.
    fn stdoutQueueLen(self: *Bridge) usize {
        if (platform.is_windows) {
            const r = &self.stdout_relay;
            r.mutex.lock();
            defer r.mutex.unlock();
            return r.queue.items.len;
        }
        return self.stdout_q.items.len;
    }

    fn stdoutDrained(self: *Bridge) bool {
        if (platform.is_windows) {
            const r = &self.stdout_relay;
            r.mutex.lock();
            defer r.mutex.unlock();
            return r.queue.items.len == 0;
        }
        return self.stdout_q.items.len == 0 or self.stdout_dead;
    }

    /// End-of-batch reap: close + free every closing-marked conn.
    ///
    /// kqueue removes an fd's filters on close(2), so the only aliasing
    /// hazard is STAGED-but-unflushed changelist entries referencing an fd
    /// number that gets recycled — purgeFd drops those before the close.
    /// Event udata for the current batch was fully dispatched above, and
    /// fds recycle only after this reap, so no reference can dangle.
    fn reap(self: *Bridge) void {
        var i: usize = 0;
        while (i < self.conns.items.len) {
            const conn = self.conns.items[i];
            if (!conn.closing) {
                i += 1;
                continue;
            }
            if (!conn.reap_closed) {
                conn.purgeEvents();
                conn.reapClose(); // closeNotify + cancel + close fd/socket
                conn.reap_closed = true;
            }
            // IOCP: OVERLAPPED memory must outlive the ops' completions;
            // they arrive aborted and drain the count within a step or two.
            if (conn.stream.pendingOps() != 0) {
                i += 1;
                continue;
            }
            if (self.idle_conn == conn) self.idle_conn = null;
            if (self.leg_conn == conn) self.leg_conn = null;
            if (self.push_conn == conn) self.push_conn = null;
            if (self.delete_conn == conn) self.delete_conn = null;
            conn.deinitMem();
            _ = self.conns.swapRemove(i);
        }
    }

    fn trackConn(self: *Bridge, conn: *httpc.Conn) void {
        self.conns.append(self.alloc, conn) catch {
            conn.close(); // OOM: mark closing; reaped next step
        };
    }

    /// stdin EOF (or fatal error): end the long-lived streams, fail the
    /// legacy pending set, drop the queue — but let in-flight POSTs run to
    /// completion (their responses still go to stdout; the serial core had
    /// the same between-requests EOF granularity). The session DELETE runs
    /// once the last POST drains.
    fn beginShutdown(self: *Bridge) void {
        if (self.shutting_down) return;
        self.shutting_down = true;
        if (self.fwd) |*f| {
            // Forward mode: stdin EOF means the IDE will send nothing more,
            // NOT that the remote has nothing left to say — in-flight
            // requests still owe us replies. Half-close the write side so
            // the remote sees its own stdin EOF and finishes, then keep
            // draining remote -> stdout until it closes (issue #18).
            if (!f.remote_eof) {
                f.wr_shutdown_pending = true;
                self.fwdShutdownWrite();
            }
            return; // no conns exist in this mode; isDone() handles the rest
        }
        if (self.leg_conn) |c| {
            c.close();
            self.leg_conn = null;
        }
        if (self.push_conn) |c| {
            c.close();
            self.push_conn = null;
        }
        if (self.idle_conn) |c| {
            c.close();
            self.idle_conn = null;
        }
        self.leg_ready = false;
        if (!self.leg_pendingEmpty()) self.failPending(error.ServerClosed);
        for (self.leg_queue.items) |l| self.alloc.free(l);
        self.leg_queue.clearRetainingCapacity();
        self.maybeStartDelete();
    }

    fn leg_pendingEmpty(self: *Bridge) bool {
        return self.leg_pending.count() == 0;
    }

    fn liveConns(self: *Bridge) usize {
        var n: usize = 0;
        for (self.conns.items) |c| {
            if (!c.closing) n += 1;
        }
        return n;
    }

    /// Start the session DELETE once the last in-flight POST drained.
    fn maybeStartDelete(self: *Bridge) void {
        if (!self.shutting_down or self.delete_started or self.fatal != null) return;
        if (self.liveConns() != 0) return;
        self.delete_started = true;
        if (self.session_id != null and self.mode == .streamable) self.startDelete();
    }

    // ------------------------------------------------------ dispatch ----

    /// Entry point for one stdin line. Never fails the client silently:
    /// errors are synthesized as JSON-RPC responses.
    fn handleLine(self: *Bridge, line: []const u8) void {
        if (self.fatal) |err| {
            self.writeTransportError(mcp.getRequestId(line), @errorName(err));
            return;
        }
        ulog.vprint("mcp-bridge: >> {s}\n", .{line});
        // --ignore-tool: reject a tools/call for an ignored tool directly
        // (mcp-remote parity: -32603, never forwarded upstream).
        if (self.cfg.ignore_tools.items.len > 0) {
            var guard: ?std.json.Parsed(std.json.Value) = null;
            defer if (guard) |*g| g.deinit();
            if (mcp.toolCallName(self.alloc, line, &guard)) |name| {
                if (mcp.toolIgnored(self.cfg.ignore_tools.items, name)) {
                    ulog.vprint("mcp-bridge: [tools] blocked call to ignored tool '{s}'\n", .{name});
                    var ebuf: [1024]u8 = undefined;
                    const resp = std.fmt.bufPrint(&ebuf, "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"error\":{{\"code\":-32603,\"message\":\"Tool \\\"{s}\\\" is not available\"}}}}", .{ mcp.getRequestId(line) orelse "null", name }) catch return;
                    self.out.writeLine(resp);
                    return;
                }
            }
        }
        if (self.fwd != null) {
            // Remote stdio forward (issue #15): the line goes straight to
            // the remote endpoint; no probing, no HTTP.
            self.fwdClientLine(line);
            return;
        }
        if (self.probe_via_get and !self.probed) {
            // sse_first probe in flight: queue until the transport resolves.
            const owned = self.alloc.dupe(u8, line) catch return;
            self.leg_queue.append(self.alloc, owned) catch self.alloc.free(owned);
            return;
        }
        switch (self.mode) {
            .legacy => self.legacySendLine(line),
            .streamable => self.streamableSendLine(line, false, false, false),
        }
    }

    fn writeTransportError(self: *Bridge, rid: ?[]const u8, msg: []const u8) void {
        var ebuf: [512]u8 = undefined;
        self.out.writeLine(mcp.formatTransportError(&ebuf, rid, msg));
    }

    /// Deliver a server payload to the client, filtering ignored tools out
    /// of tools/list results when --ignore-tool patterns are configured.
    fn writeServerPayload(self: *Bridge, payload: []const u8) void {
        if (self.cfg.ignore_tools.items.len == 0) {
            self.out.writeLine(payload);
            return;
        }
        if (mcp.filterToolsList(self.alloc, payload, self.cfg.ignore_tools.items) catch null) |filtered| {
            defer self.alloc.free(filtered);
            ulog.vprint("mcp-bridge: [tools] filtered tools/list result\n", .{});
            self.out.writeLine(filtered);
            return;
        }
        self.out.writeLine(payload);
    }

    /// The one httpc.Handler surface for every conn; routing by identity.
    fn handler(self: *Bridge) httpc.Handler {
        return .{
            .ctx = self,
            .onResponse = onResponse,
            .onStreamHead = onStreamHead,
            .onEvent = onEvent,
            .onEnd = onEnd,
        };
    }

    fn onResponse(ctx: *anyopaque, conn: *httpc.Conn, resp: http.Response) void {
        const self: *Bridge = @ptrCast(@alignCast(ctx));
        self.handleResponse(conn, resp);
    }

    fn onStreamHead(ctx: *anyopaque, conn: *httpc.Conn, status: u16, is_sse: bool, session_id: ?[]const u8, www_authenticate: ?[]const u8) void {
        const self: *Bridge = @ptrCast(@alignCast(ctx));
        _ = session_id;
        if (conn == self.leg_conn) {
            self.onLegacyStreamHead(conn, status, is_sse, www_authenticate);
        } else if (conn == self.push_conn) {
            self.onPushStreamHead(conn, status, is_sse, www_authenticate);
        } else {
            conn.close(); // post conns never get here (role guard in httpc)
        }
    }

    fn onEvent(ctx: *anyopaque, conn: *httpc.Conn, ev: *const sse.Event) void {
        const self: *Bridge = @ptrCast(@alignCast(ctx));
        if (conn == self.leg_conn) {
            self.legacyDispatchEvent(conn, ev);
        } else if (conn == self.push_conn) {
            if (ev.id) |id| {
                if (self.push_last_event_id) |old| self.alloc.free(old);
                self.push_last_event_id = self.alloc.dupe(u8, id) catch null;
            }
            ulog.vprint("mcp-bridge: [push] << {s}\n", .{ev.data});
            self.writeServerPayload(ev.data);
        } else {
            // Non-matching event inside a POST's SSE response: a
            // server-pushed message (e.g. sampling request) — forward it.
            ulog.vprint("mcp-bridge: [sse] << {s}\n", .{ev.data});
            self.writeServerPayload(ev.data);
        }
    }

    fn onEnd(ctx: *anyopaque, conn: *httpc.Conn, err: ?anyerror) void {
        const self: *Bridge = @ptrCast(@alignCast(ctx));
        if (conn == self.leg_conn) {
            self.onLegacyStreamEnd(conn, err);
        } else if (conn == self.push_conn) {
            if (!self.stdin_eof) ulog.vprint("mcp-bridge: [push] stream lost\n", .{});
            self.push_dead = true;
            conn.close();
        } else if (conn == self.delete_conn) {
            if (err == null) ulog.vprint("mcp-bridge: session terminated via DELETE\n", .{});
            conn.close();
        } else if (conn == self.idle_conn) {
            // Idle keep-alive conn ended (server closed or protocol junk).
            self.idle_conn = null;
            conn.close();
            self.maybeStartDelete();
        } else {
            self.onPostEnd(conn, err);
        }
    }

    // ---------------------------------------------- streamable HTTP ----

    /// POST one JSON-RPC message in streamable mode. Reuses the idle
    /// keep-alive conn when available; a reused-conn transport failure
    /// retries once on a fresh conn; a 401 re-auths once and resends.
    /// step_up: a 403 insufficient_scope already drove one scope step-up.
    fn streamableSendLine(self: *Bridge, line: []const u8, auth_retried: bool, retried: bool, step_up: bool) void {
        const t = self.cfg.target;

        // Proactive: acquire/refresh a token when OAuth is configured.
        // (Synchronous sub-operation on a private event port.)
        if (self.cfg.oauth != null) {
            self.ensureAuth(null) catch |err| {
                self.writeTransportError(mcp.getRequestId(line), @errorName(err));
                return;
            };
        }

        var headers: std.ArrayList([]const u8) = .empty;
        defer headers.deinit(self.alloc);
        var session_hdr: ?[]const u8 = null;
        defer if (session_hdr) |h| self.alloc.free(h);
        var auth_hdr: ?[]const u8 = null;
        defer if (auth_hdr) |h| self.alloc.free(h);
        self.buildHeaders(&headers, &session_hdr, &auth_hdr) catch {
            self.writeTransportError(mcp.getRequestId(line), "OutOfMemory");
            return;
        };

        const req = httpc.buildRequest(self.alloc, "POST", t.path, t.host, "application/json, text/event-stream", "application/json", headers.items, line) catch {
            self.writeTransportError(mcp.getRequestId(line), "OutOfMemory");
            return;
        };

        if (self.idle_conn) |ic| {
            self.idle_conn = null;
            ic.reuseForPost(req, mcp.getRequestId(line), line) catch {
                ic.close();
                self.writeTransportError(mcp.getRequestId(line), "OutOfMemory");
                return;
            };
            ic.role.post.auth_retried = auth_retried;
            ic.role.post.retried = retried;
            ic.role.post.step_up_retried = step_up;
            return;
        }

        const conn = httpc.Conn.startPost(self.alloc, &self.evp, self.handler(), t, req, mcp.getRequestId(line), line, self.verifier) catch |err| {
            self.writeTransportError(mcp.getRequestId(line), @errorName(err));
            return;
        };
        conn.role.post.auth_retried = auth_retried;
        conn.role.post.retried = retried;
        conn.role.post.step_up_retried = step_up;
        self.trackConn(conn);
    }

    fn handleResponse(self: *Bridge, conn: *httpc.Conn, resp: http.Response) void {
        if (conn == self.delete_conn) {
            // Session DELETE: best-effort; nothing to do with the response.
            var r = resp;
            r.deinit(conn.alloc);
            conn.close();
            return;
        }
        if (conn.role.post.kind == .legacy) {
            self.handleLegacyPostResponse(conn, resp);
            return;
        }
        var r = resp;
        defer r.deinit(conn.alloc);

        // 401: re-auth once, resend on a fresh conn with a new token.
        if (r.status == 401 and !conn.role.post.auth_retried and
            (self.cfg.oauth != null or r.www_authenticate != null))
        {
            const wa = if (r.www_authenticate) |h| self.alloc.dupe(u8, h) catch null else null;
            defer if (wa) |h| self.alloc.free(h);
            const line = if (conn.role.post.line) |l| self.alloc.dupe(u8, l) catch null else null;
            defer if (line) |l| self.alloc.free(l);
            conn.close();
            if (line == null) return;
            ulog.vprint("mcp-bridge: [oauth] 401 received, running OAuth\n", .{});
            if (self.tokens != null)
                self.reauthOn401(wa) catch |err| {
                    self.writeTransportError(mcp.getRequestId(line.?), @errorName(err));
                    return;
                }
            else
                self.ensureAuth(wa) catch |err| {
                    self.writeTransportError(mcp.getRequestId(line.?), @errorName(err));
                    return;
                };
            self.streamableSendLine(line.?, true, false, false);
            return;
        }

        // 403 + Bearer error="insufficient_scope" (RFC 6750 §3.1): the
        // token is valid but lacks scope. Step up ONCE: full flow with the
        // challenge's scope, then resend.
        if (r.status == 403 and !conn.role.post.step_up_retried) {
            if (r.www_authenticate) |wa0| {
                const is_step_up = if (oauth.parseWwwAuthenticateAttr(wa0, "error")) |e|
                    std.mem.eql(u8, e, "insufficient_scope")
                else
                    false;
                if (is_step_up) {
                    const wa = self.alloc.dupe(u8, wa0) catch null;
                    defer if (wa) |h| self.alloc.free(h);
                    const line = if (conn.role.post.line) |l| self.alloc.dupe(u8, l) catch null else null;
                    defer if (line) |l| self.alloc.free(l);
                    conn.close();
                    if (line == null) return;
                    ulog.vprint("mcp-bridge: [oauth] 403 insufficient_scope, stepping up scope\n", .{});
                    const step_scope = if (wa) |h| oauth.parseWwwAuthenticateAttr(h, "scope") else null;
                    self.fullAuthFlow(wa, step_scope) catch |err| {
                        self.writeTransportError(mcp.getRequestId(line.?), @errorName(err));
                        return;
                    };
                    self.streamableSendLine(line.?, true, false, true);
                    return;
                }
            }
        }

        // 404/405 on a streamable POST: the server doesn't speak
        // Streamable HTTP here. http-first probing switches to legacy SSE;
        // and ANY in-flight line caught mid-switch (including the probing
        // line itself) is resent once the endpoint event arrives.
        if (r.status == 404 or r.status == 405) {
            if (!self.probed and self.cfg.transport == .http_first) {
                ulog.vprint("mcp-bridge: POST -> {d}, trying legacy SSE transport\n", .{r.status});
                self.mode = .legacy;
                self.probed = true;
                self.startLegacyTransport(false);
                ulog.vprint("mcp-bridge: switched to legacy SSE transport\n", .{});
            }
            if (self.mode == .legacy) {
                const line = if (conn.role.post.line) |l| self.alloc.dupe(u8, l) catch null else null;
                conn.close();
                if (line) |l| {
                    self.leg_queue.append(self.alloc, l) catch self.alloc.free(l);
                }
                return;
            }
        }
        self.probed = true;

        // Error status without a JSON-RPC body (e.g. a bare 401 page):
        // synthesize a proper JSON-RPC error instead of forwarding junk.
        if (r.status >= 400 and std.mem.indexOf(u8, r.body, "\"jsonrpc\"") == null) {
            var msg_buf: [64]u8 = undefined;
            const msg = std.fmt.bufPrint(&msg_buf, "HTTP {d}", .{r.status}) catch "HTTP error";
            self.writeTransportError(mcp.getRequestId(if (conn.role.post.line) |l| l else ""), msg);
            ulog.vprint("mcp-bridge: << {d} non-JSON-RPC body, synthesized error\n", .{r.status});
            conn.close();
            return;
        }

        // Capture session id from the initialize response.
        if (r.mcp_session_id) |sid| {
            const copy = self.alloc.dupe(u8, sid) catch null;
            if (copy) |c| {
                if (self.session_id) |old| self.alloc.free(old);
                self.session_id = c;
                ulog.vprint("mcp-bridge: session {s}\n", .{sid});
            }
        }

        if (std.mem.trim(u8, r.body, " \t\r\n").len > 0) {
            ulog.vprint("mcp-bridge: << {d} {s}\n", .{ r.status, r.body });
            self.writeServerPayload(r.body);
        } else {
            ulog.vprint("mcp-bridge: << {d} (no body)\n", .{r.status});
            const line = if (conn.role.post.line) |l| l else "";
            // 202 Accepted means the server deferred the answer to the GET
            // stream; only other empty 2xx replies are malformed here.
            if (r.status != 202 and std.mem.indexOf(u8, line, "\"method\"") != null) {
                if (mcp.getRequestId(line)) |rid| {
                    self.writeTransportError(rid, "MalformedResponse");
                }
            }
        }

        // Keep-alive JSON conns return to the idle pool (never mid-
        // shutdown); SSE responses and Connection: close end their conn.
        if (!r.server_closed and self.idle_conn == null and !self.shutting_down) {
            conn.makeIdle();
            self.idle_conn = conn;
        } else {
            conn.close();
        }

        // With a session established, open the standalone GET stream for
        // server-initiated messages (no-op while healthy/unsupported).
        if (!self.shutting_down) self.maybeStartPush();
        self.maybeStartDelete();
    }

    fn onPostEnd(self: *Bridge, conn: *httpc.Conn, err: ?anyerror) void {
        const e = err orelse error.SocketError;
        if (conn.role.post.kind == .legacy) {
            // Legacy POST failed: drain its pending id + synthesize an error.
            if (conn.role.post.line) |line| {
                const rid = mcp.getRequestId(line);
                if (rid) |r| {
                    if (self.leg_pending.fetchRemove(r)) |kv| self.alloc.free(kv.key);
                }
                self.writeTransportError(rid, @errorName(e));
            }
            conn.close();
            self.maybeStartDelete();
            return;
        }
        // Stale keep-alive conn: retry once on a fresh connection.
        if (conn.role.post.reused and !conn.role.post.retried) {
            if (conn.role.post.line) |line| {
                const owned = self.alloc.dupe(u8, line) catch null;
                conn.close();
                if (owned) |l| {
                    defer self.alloc.free(l);
                    ulog.vprint("mcp-bridge: stale connection ({s}), retrying once on fresh connection\n", .{@errorName(e)});
                    self.streamableSendLine(l, conn_auth_retried(conn), true, conn.role.post.step_up_retried);
                }
                return;
            }
        }
        const rid = if (conn.role.post.line) |l| mcp.getRequestId(l) else null;
        conn.close();
        self.writeTransportError(rid, @errorName(e));
        self.maybeStartDelete();
    }

    fn conn_auth_retried(conn: *httpc.Conn) bool {
        return switch (conn.role) {
            .post => |p| p.auth_retried,
            .sse_get => false,
        };
    }

    /// Best-effort session termination (DELETE) during shutdown.
    fn startDelete(self: *Bridge) void {
        const t = self.cfg.target;
        var headers: std.ArrayList([]const u8) = .empty;
        defer headers.deinit(self.alloc);
        var session_hdr: ?[]const u8 = null;
        defer if (session_hdr) |h| self.alloc.free(h);
        var auth_hdr: ?[]const u8 = null;
        defer if (auth_hdr) |h| self.alloc.free(h);
        self.buildHeaders(&headers, &session_hdr, &auth_hdr) catch return;

        const req = httpc.buildRequest(self.alloc, "DELETE", t.path, t.host, "application/json", null, headers.items, null) catch return;
        const conn = httpc.Conn.startPost(self.alloc, &self.evp, self.handler(), t, req, null, null, self.verifier) catch return;
        self.delete_conn = conn;
        self.trackConn(conn);
    }

    // -------------------------------------- streamable GET push stream ----

    /// Open the standalone GET SSE stream once initialize has produced a
    /// session id. Tolerates 404/405 (server has no GET stream). Cheap
    /// no-op while the stream is healthy. One restart after a dropped
    /// stream.
    pub fn maybeStartPush(self: *Bridge) void {
        if (self.mode != .streamable) return;
        if (self.session_id == null) return;
        if (self.push_unsupported) return;
        if (self.push_conn != null) return;
        if (self.push_dead) {
            if (self.push_retried) return;
            self.push_retried = true;
        }
        self.openPush(false);
    }

    fn openPush(self: *Bridge, auth_retried: bool) void {
        if (self.cfg.oauth != null) {
            self.ensureAuth(null) catch {
                self.push_dead = true;
                return;
            };
        }

        var headers: std.ArrayList([]const u8) = .empty;
        defer headers.deinit(self.alloc);
        var owned: std.ArrayList([]const u8) = .empty;
        defer {
            for (owned.items) |h| self.alloc.free(@constCast(h));
            owned.deinit(self.alloc);
        }
        self.streamHeaders(self.push_last_event_id, &headers, &owned) catch {
            self.push_dead = true;
            return;
        };
        const session_hdr = std.fmt.allocPrint(self.alloc, "MCP-Session-Id: {s}", .{self.session_id.?}) catch {
            self.push_dead = true;
            return;
        };
        defer self.alloc.free(session_hdr);
        headers.append(self.alloc, session_hdr) catch {};
        headers.append(self.alloc, "MCP-Protocol-Version: 2025-03-26") catch {};

        const req = httpc.buildRequest(self.alloc, "GET", self.cfg.target.path, self.cfg.target.host, "text/event-stream", null, headers.items, null) catch {
            self.push_dead = true;
            return;
        };
        const conn = httpc.Conn.startStreamGet(self.alloc, &self.evp, self.handler(), self.cfg.target, req, self.verifier) catch {
            self.push_dead = true;
            return;
        };
        self.push_conn = conn;
        self.push_dead = false;
        self.push_auth_retried = auth_retried;
        self.trackConn(conn);
        ulog.vprint("mcp-bridge: [push] GET stream opening\n", .{});
    }

    fn onPushStreamHead(self: *Bridge, conn: *httpc.Conn, status: u16, is_sse: bool, www_authenticate: ?[]const u8) void {
        if (status == 404 or status == 405) {
            ulog.vprint("mcp-bridge: [push] server has no GET stream ({d})\n", .{status});
            self.push_unsupported = true;
            conn.close();
            return;
        }
        if (status == 401 and !self.push_auth_retried and
            (self.cfg.oauth != null or self.tokens != null))
        {
            // Push is optional: only chase auth when OAuth is already in
            // play — never pop a surprise browser flow for it.
            const wa = if (www_authenticate) |h| self.alloc.dupe(u8, h) catch null else null;
            defer if (wa) |h| self.alloc.free(h);
            conn.close();
            if (self.tokens != null)
                self.reauthOn401(wa) catch {
                    self.push_dead = true;
                    return;
                }
            else
                self.ensureAuth(wa) catch {
                    self.push_dead = true;
                    return;
                };
            self.openPush(true);
            return;
        }
        if (status != 200 or !is_sse) {
            ulog.vprint("mcp-bridge: [push] HTTP {d} (sse={})\n", .{ status, is_sse });
            self.push_dead = true;
            conn.close();
            return;
        }
        conn.proceedStream();
        ulog.vprint("mcp-bridge: [push] GET stream open\n", .{});
    }

    // ------------------------------------------------- legacy SSE ----

    /// Open (or re-open) the legacy event stream. Asynchronous: the
    /// endpoint event resolves readiness; stdin lines queue meanwhile.
    /// (pub for the resume integration test, which must start the stream
    /// without an accompanying POST.)
    pub fn startLegacyTransport(self: *Bridge, auth_retried: bool) void {
        if (self.leg_conn != null and !self.leg_dead) return; // already connecting/open

        if (self.cfg.oauth != null) {
            self.ensureAuth(null) catch |err| {
                self.legacyFailed(err);
                return;
            };
        }

        var headers: std.ArrayList([]const u8) = .empty;
        defer headers.deinit(self.alloc);
        var owned: std.ArrayList([]const u8) = .empty;
        defer {
            for (owned.items) |h| self.alloc.free(@constCast(h));
            owned.deinit(self.alloc);
        }
        self.streamHeaders(self.leg_last_event_id, &headers, &owned) catch {
            self.leg_dead = true;
            return;
        };

        const req = httpc.buildRequest(self.alloc, "GET", self.cfg.target.path, self.cfg.target.host, "text/event-stream", null, headers.items, null) catch {
            self.leg_dead = true;
            return;
        };
        const conn = httpc.Conn.startStreamGet(self.alloc, &self.evp, self.handler(), self.cfg.target, req, self.verifier) catch {
            self.leg_dead = true;
            return;
        };
        self.leg_conn = conn;
        self.leg_dead = false;
        self.leg_ready = false;
        self.leg_auth_retried = auth_retried;
        self.trackConn(conn);
        ulog.vprint("mcp-bridge: [sse] event stream connecting\n", .{});
    }

    fn onLegacyStreamHead(self: *Bridge, conn: *httpc.Conn, status: u16, is_sse: bool, www_authenticate: ?[]const u8) void {
        if (status == 404 or status == 405) {
            ulog.vprint("mcp-bridge: [sse] GET {s} -> {d} (no event stream)\n", .{ self.cfg.target.path, status });
            conn.close();
            if (self.probe_via_get and !self.probed) {
                // sse_first: no event stream here — commit to Streamable HTTP.
                ulog.vprint("mcp-bridge: [sse] no event stream, using Streamable HTTP\n", .{});
                self.probe_via_get = false;
                self.mode = .streamable;
                self.probed = true;
                self.flushQueueAsStreamable();
                return;
            }
            self.legacyFailed(error.NoSseEndpoint);
            return;
        }
        if (status == 401 and !self.leg_auth_retried) {
            const wa = if (www_authenticate) |h| self.alloc.dupe(u8, h) catch null else null;
            defer if (wa) |h| self.alloc.free(h);
            conn.close();
            self.leg_conn = null;
            ulog.vprint("mcp-bridge: [sse] 401 on GET stream, running OAuth\n", .{});
            if (self.tokens != null)
                self.reauthOn401(wa) catch |err| {
                    self.legacyFailed(err);
                    return;
                }
            else
                self.ensureAuth(wa) catch |err| {
                    self.legacyFailed(err);
                    return;
                };
            self.leg_dead = true; // force a fresh conn
            self.startLegacyTransport(true);
            return;
        }
        if (status != 200 or !is_sse) {
            ulog.vprint("mcp-bridge: [sse] GET stream -> HTTP {d} (sse={})\n", .{ status, is_sse });
            log.err("event stream endpoint returned HTTP {d}", .{status});
            conn.close();
            self.legacyFailed(error.SseEndpointUnavailable);
            return;
        }
        conn.proceedStream();
    }

    fn legacyDispatchEvent(self: *Bridge, conn: *httpc.Conn, ev: *const sse.Event) void {
        _ = conn;
        if (std.mem.eql(u8, ev.event, "endpoint")) {
            // POST endpoint URL for client->server messages.
            self.setLegacyEndpoint(ev.data);
            return;
        }
        if (ev.id) |id| {
            if (self.leg_last_event_id) |old| self.alloc.free(old);
            self.leg_last_event_id = self.alloc.dupe(u8, id) catch null;
        }
        // A response drains its pending id; everything (responses AND
        // server-pushed messages) goes to the client.
        if (mcp.getRequestId(ev.data)) |rid| {
            if (self.leg_pending.fetchRemove(rid)) |kv| self.alloc.free(kv.key);
        }
        ulog.vprint("mcp-bridge: [sse] << {s}\n", .{ev.data});
        self.writeServerPayload(ev.data);
        self.maybeCloseLegacyAtShutdown();
    }

    /// During shutdown the legacy stream is the response channel for
    /// queued/pending work; once both drain, the stream's job is done.
    /// (Created mid-shutdown by an in-flight 404/405 fallback.)
    fn maybeCloseLegacyAtShutdown(self: *Bridge) void {
        if (!self.shutting_down) return;
        if (self.leg_pending.count() != 0 or self.leg_queue.items.len != 0) return;
        if (self.leg_conn) |c| {
            c.close();
            self.leg_conn = null;
        }
    }

    fn setLegacyEndpoint(self: *Bridge, url_data: []const u8) void {
        // Resolve the endpoint event payload to an absolute URL. Per the
        // 2024-11-05 spec it's usually a relative reference against the
        // SSE endpoint's origin; absolute URLs are accepted as-is.
        var abs: []u8 = undefined;
        if (std.mem.startsWith(u8, url_data, "http://") or std.mem.startsWith(u8, url_data, "https://")) {
            abs = self.alloc.dupe(u8, url_data) catch {
                self.legacyFailed(error.OutOfMemory);
                return;
            };
        } else {
            const origin = self.cfg.target.origin(self.alloc) catch {
                self.legacyFailed(error.OutOfMemory);
                return;
            };
            defer self.alloc.free(origin);
            abs = (if (url_data.len > 0 and url_data[0] == '/')
                std.fmt.allocPrint(self.alloc, "{s}{s}", .{ origin, url_data })
            else
                std.fmt.allocPrint(self.alloc, "{s}/{s}", .{ origin, url_data })) catch {
                self.legacyFailed(error.OutOfMemory);
                return;
            };
        }
        const target = http.parseUrl(abs) catch {
            self.alloc.free(abs);
            ulog.vprint("mcp-bridge: [sse] bad endpoint URL '{s}'\n", .{url_data});
            // Without an endpoint the transport is unusable.
            self.legacyFailed(error.SseEndpointUnavailable);
            return;
        };
        if (self.leg_endpoint_url) |old| self.alloc.free(old);
        self.leg_endpoint_url = abs;
        self.leg_endpoint = target;
        self.leg_ready = true;
        self.leg_ready_ever = true;
        self.leg_reconnecting = false;
        self.leg_auth_retried = false;
        self.leg_step_up_done = false;
        if (self.probe_via_get and !self.probed) {
            self.probe_via_get = false;
            self.mode = .legacy;
            self.probed = true;
        }
        ulog.vprint("mcp-bridge: [sse] endpoint: {s}\n", .{abs});
        self.flushQueueAsLegacy();
    }

    /// The legacy transport cannot serve (start failure, bad head, bad
    /// endpoint): fail queued lines + pending requests.
    fn legacyFailed(self: *Bridge, err: anyerror) void {
        const was_probe = self.probe_via_get and !self.probed;
        self.probe_via_get = false;
        self.leg_dead = true;
        self.leg_ready = false;
        if (self.leg_conn) |conn| {
            conn.close();
            self.leg_conn = null;
        }
        self.failPending(err);
        self.failQueue(err);
        if (was_probe and self.cfg.transport == .sse_first and !self.leg_ready_ever) {
            // Startup probe failure is fatal (matches the serial core).
            self.fatal = err;
            self.beginShutdown();
        }
    }

    /// Stream dropped: fail every pending request so the client never
    /// hangs; queued lines survive for the reconnect.
    fn onLegacyStreamEnd(self: *Bridge, conn: *httpc.Conn, err: ?anyerror) void {
        conn.close();
        const e = err orelse error.SseEndpointUnavailable;
        ulog.vprint("mcp-bridge: [sse] event stream lost\n", .{});
        self.leg_dead = true;
        self.leg_ready = false;
        self.failPending(e);
        // Queued lines need the stream: one immediate reconnect attempt;
        // if it dies too, the queue fails on the next onEnd.
        if (self.leg_queue.items.len > 0 and !self.leg_reconnecting) {
            self.leg_reconnecting = true;
            self.leg_dead = true;
            self.startLegacyTransport(false);
        } else if (self.leg_queue.items.len > 0) {
            self.leg_reconnecting = false;
            self.failQueue(e);
        }
    }

    fn failPending(self: *Bridge, err: anyerror) void {
        var it = self.leg_pending.iterator();
        while (it.next()) |entry| {
            self.writeTransportError(entry.key_ptr.*, @errorName(err));
            self.alloc.free(entry.key_ptr.*);
        }
        self.leg_pending.clearRetainingCapacity();
    }

    fn failQueue(self: *Bridge, err: anyerror) void {
        for (self.leg_queue.items) |line| {
            const is_request = std.mem.indexOf(u8, line, "\"method\"") != null;
            if (is_request) self.writeTransportError(mcp.getRequestId(line), @errorName(err));
            self.alloc.free(line);
        }
        self.leg_queue.clearRetainingCapacity();
    }

    fn flushQueueAsLegacy(self: *Bridge) void {
        const queued = self.leg_queue.toOwnedSlice(self.alloc) catch return;
        defer self.alloc.free(queued);
        for (queued) |line| {
            defer self.alloc.free(line);
            self.legacySendLine(line);
        }
    }

    fn flushQueueAsStreamable(self: *Bridge) void {
        const queued = self.leg_queue.toOwnedSlice(self.alloc) catch return;
        defer self.alloc.free(queued);
        for (queued) |line| {
            defer self.alloc.free(line);
            self.streamableSendLine(line, false, false, false);
        }
    }

    /// Entry point for one stdin line in legacy mode: send now when the
    /// endpoint is ready, else (re)start the stream and queue.
    fn legacySendLine(self: *Bridge, line: []const u8) void {
        if (self.leg_conn == null or self.leg_dead) {
            self.leg_reconnecting = false;
            self.startLegacyTransport(false);
        }
        if (!self.leg_ready) {
            const owned = self.alloc.dupe(u8, line) catch return;
            self.leg_queue.append(self.alloc, owned) catch self.alloc.free(owned);
            return;
        }
        self.legacyPostNow(line);
    }

    /// POST one JSON-RPC message to the legacy session endpoint. The
    /// server answers 2xx (202 Accepted, no body); the JSON-RPC response
    /// arrives on the event stream.
    fn legacyPostNow(self: *Bridge, line: []const u8) void {
        const rid: ?[]const u8 = mcp.getRequestId(line);
        const is_request = std.mem.indexOf(u8, line, "\"method\"") != null;

        const ep = self.leg_endpoint orelse {
            if (rid != null and is_request) self.writeTransportError(rid, "SseEndpointUnavailable");
            return;
        };

        // Register the id before POSTing so a fast response can't race
        // ahead of the pending insert.
        if (rid != null and is_request) {
            const key = self.alloc.dupe(u8, rid.?) catch return;
            self.leg_pending.put(self.alloc, key, {}) catch {
                self.alloc.free(key);
                return;
            };
        }

        var headers: std.ArrayList([]const u8) = .empty;
        defer headers.deinit(self.alloc);
        var auth_hdr: ?[]const u8 = null;
        defer if (auth_hdr) |h| self.alloc.free(h);
        self.commonHeaders(&headers, &auth_hdr) catch {
            if (rid != null and is_request) {
                if (self.leg_pending.fetchRemove(rid.?)) |kv| self.alloc.free(kv.key);
                self.writeTransportError(rid, "OutOfMemory");
            }
            return;
        };

        const req = httpc.buildRequest(self.alloc, "POST", ep.path, ep.host, "application/json, text/event-stream", "application/json", headers.items, line) catch {
            if (rid != null and is_request) {
                if (self.leg_pending.fetchRemove(rid.?)) |kv| self.alloc.free(kv.key);
                self.writeTransportError(rid, "OutOfMemory");
            }
            return;
        };

        const conn = httpc.Conn.startPost(self.alloc, &self.evp, self.handler(), ep, req, null, line, null) catch |err| {
            if (rid != null and is_request) {
                if (self.leg_pending.fetchRemove(rid.?)) |kv| self.alloc.free(kv.key);
                self.writeTransportError(rid, @errorName(err));
            }
            return;
        };
        conn.role.post.kind = .legacy;
        // Cross-origin endpoints get their own verifier.
        if (ep.secure) {
            self.setupConnVerifier(conn, ep) catch |err| {
                ulog.vprint("mcp-bridge: [sse] verifier init failed: {s}\n", .{@errorName(err)});
                conn.close();
                if (rid != null and is_request) {
                    if (self.leg_pending.fetchRemove(rid.?)) |kv| self.alloc.free(kv.key);
                    self.writeTransportError(rid, "VerifierFailed");
                }
                return;
            };
        }
        self.trackConn(conn);
    }

    /// Assign the verifier for a conn's target: the session verifier when
    /// the origin matches, else a fresh per-conn one (conn-owned; the TLS
    /// verify hook runs asynchronously after the handshake now).
    fn setupConnVerifier(self: *Bridge, conn: *httpc.Conn, t: Target) !void {
        if (self.verifier) |v| {
            if (std.mem.eql(u8, v.host, t.host) and v.port == t.port) {
                conn.verifier = v;
                return;
            }
        }
        conn.owned_verifier = try platform.Verifier.init(self.alloc, t.host, t.port);
    }

    /// The legacy POST's HTTP response: 2xx = accepted (the JSON-RPC
    /// response arrives on the event stream); 401 re-auths once and
    /// resends; anything else synthesizes an error for the request id.
    fn handleLegacyPostResponse(self: *Bridge, conn: *httpc.Conn, resp: http.Response) void {
        defer self.maybeStartDelete();
        var r = resp;
        defer r.deinit(conn.alloc);

        if (r.status == 401 and !conn.role.post.auth_retried) {
            const wa = if (r.www_authenticate) |h| self.alloc.dupe(u8, h) catch null else null;
            defer if (wa) |h| self.alloc.free(h);
            const line = if (conn.role.post.line) |l| self.alloc.dupe(u8, l) catch null else null;
            defer if (line) |l| self.alloc.free(l);
            conn.close();
            if (line == null) return;
            if (self.tokens != null)
                self.reauthOn401(wa) catch |err| {
                    self.legacyPostFailed(line.?, @errorName(err));
                    return;
                }
            else
                self.ensureAuth(wa) catch |err| {
                    self.legacyPostFailed(line.?, @errorName(err));
                    return;
                };
            self.legacyPostResend(line.?);
            return;
        }

        // 403 + Bearer error="insufficient_scope" (RFC 6750 §3.1): valid
        // token, missing scope — step up once with the challenge's scope.
        if (r.status == 403 and !self.leg_step_up_done) {
            if (r.www_authenticate) |wa0| {
                const is_step_up = if (oauth.parseWwwAuthenticateAttr(wa0, "error")) |e|
                    std.mem.eql(u8, e, "insufficient_scope")
                else
                    false;
                if (is_step_up) {
                    const wa = self.alloc.dupe(u8, wa0) catch null;
                    defer if (wa) |h| self.alloc.free(h);
                    const line = if (conn.role.post.line) |l| self.alloc.dupe(u8, l) catch null else null;
                    defer if (line) |l| self.alloc.free(l);
                    conn.close();
                    if (line == null) return;
                    ulog.vprint("mcp-bridge: [oauth] 403 insufficient_scope, stepping up scope\n", .{});
                    self.leg_step_up_done = true;
                    const step_scope = if (wa) |h| oauth.parseWwwAuthenticateAttr(h, "scope") else null;
                    self.fullAuthFlow(wa, step_scope) catch |err| {
                        self.legacyPostFailed(line.?, @errorName(err));
                        return;
                    };
                    self.legacyPostResend(line.?);
                    return;
                }
            }
        }

        if (r.status >= 200 and r.status < 300) {
            conn.close();
            return; // accepted; the response arrives on the event stream
        }

        ulog.vprint("mcp-bridge: [sse] POST rejected: HTTP {d}\n", .{r.status});
        const line = conn.role.post.line;
        self.legacyPostFailed(if (line) |l| l else "", "SsePostRejected");
        conn.close();
    }

    fn legacyPostResend(self: *Bridge, line: []const u8) void {
        // Fresh conn to the same endpoint, auth_retried carried.
        const ep = self.leg_endpoint orelse {
            self.legacyPostFailed(line, "SseEndpointUnavailable");
            return;
        };
        var headers: std.ArrayList([]const u8) = .empty;
        defer headers.deinit(self.alloc);
        var auth_hdr: ?[]const u8 = null;
        defer if (auth_hdr) |h| self.alloc.free(h);
        self.commonHeaders(&headers, &auth_hdr) catch {
            self.legacyPostFailed(line, "OutOfMemory");
            return;
        };
        const req = httpc.buildRequest(self.alloc, "POST", ep.path, ep.host, "application/json, text/event-stream", "application/json", headers.items, line) catch {
            self.legacyPostFailed(line, "OutOfMemory");
            return;
        };
        const conn = httpc.Conn.startPost(self.alloc, &self.evp, self.handler(), ep, req, null, line, null) catch |err| {
            self.legacyPostFailed(line, @errorName(err));
            return;
        };
        conn.role.post.kind = .legacy;
        conn.role.post.auth_retried = true;
        conn.role.post.step_up_retried = self.leg_step_up_done;
        if (ep.secure) {
            self.setupConnVerifier(conn, ep) catch {
                conn.close();
                self.legacyPostFailed(line, "VerifierFailed");
                return;
            };
        }
        self.trackConn(conn);
    }

    fn legacyPostFailed(self: *Bridge, line: []const u8, msg: []const u8) void {
        const rid = mcp.getRequestId(line);
        if (rid) |r| {
            if (self.leg_pending.fetchRemove(r)) |kv| self.alloc.free(kv.key);
        }
        self.writeTransportError(rid, msg);
    }

    // ----------------------------------------------------- shared bits ----

    /// Extra headers every upstream request carries: configured custom
    /// headers + bearer token snapshot. The auth header backing is
    /// caller-owned (auth_hdr out-param).
    fn commonHeaders(self: *Bridge, headers: *std.ArrayList([]const u8), auth_hdr: *?[]const u8) !void {
        try headers.appendSlice(self.alloc, self.cfg.headers.items);
        if (try self.authHeader(auth_hdr)) |h| try headers.append(self.alloc, h);
    }

    fn buildHeaders(self: *Bridge, headers: *std.ArrayList([]const u8), session_hdr: *?[]const u8, auth_hdr: *?[]const u8) !void {
        try headers.appendSlice(self.alloc, self.cfg.headers.items);
        if (try self.authHeader(auth_hdr)) |h| try headers.append(self.alloc, h);
        if (self.session_id) |sid| {
            session_hdr.* = try std.fmt.allocPrint(self.alloc, "MCP-Session-Id: {s}", .{sid});
            try headers.append(self.alloc, session_hdr.*.?);
        }
        try headers.append(self.alloc, "MCP-Protocol-Version: 2025-03-26");
    }

    /// Build headers for a GET event stream: custom + auth + optional
    /// Last-Event-ID resume token. Extra owned headers must be freed by
    /// the caller via freeHeaderList.
    fn streamHeaders(self: *Bridge, last_event_id: ?[]const u8, headers: *std.ArrayList([]const u8), owned: *std.ArrayList([]const u8)) !void {
        var auth_hdr: ?[]const u8 = null;
        try self.commonHeaders(headers, &auth_hdr);
        if (auth_hdr) |h| try owned.append(self.alloc, h);
        if (last_event_id) |lei| {
            const h = try std.fmt.allocPrint(self.alloc, "Last-Event-ID: {s}", .{lei});
            try headers.append(self.alloc, h);
            try owned.append(self.alloc, h);
        }
    }

    // ------------------------------------------------------------ OAuth --

    /// Make sure we hold a usable access token. Runs discovery on first
    /// use, refreshes expired tokens, and falls back to a full grant flow
    /// (client-credentials when a secret is configured, else interactive
    /// authorization code + PKCE).
    /// RFC 8707 resource sent on the wire: the explicit --resource value,
    /// else the server URL itself (per the MCP authorization spec).
    fn wireResource(self: *Bridge) []const u8 {
        return if (self.cfg.oauth) |o| o.resource orelse self.cfg.url else self.cfg.url;
    }

    /// Resource used for the token cache key: only an explicit --resource
    /// namespaces the cache (multi-tenant); otherwise URL-only (legacy).
    fn cacheResource(self: *Bridge) ?[]const u8 {
        return if (self.cfg.oauth) |o| o.resource else null;
    }

    /// Another instance may have refreshed concurrently (refresh-token
    /// rotation invalidates the old refresh token). Reload the cache and
    /// adopt newer tokens when they differ from what we hold.
    fn reloadCacheIfChanged(self: *Bridge) bool {
        const fresh = (oauth.loadTokenCache(self.alloc, self.cfg.url, self.cacheResource()) catch null) orelse return false;
        if (self.tokens) |cur| {
            if (std.mem.eql(u8, fresh.access_token, cur.access_token)) return false;
        }
        self.tokens = fresh;
        ulog.vprint("mcp-bridge: [oauth] adopted tokens refreshed by another instance\n", .{});
        return true;
    }

    fn ensureAuth(self: *Bridge, www_authenticate: ?[]const u8) !void {
        const alloc = self.alloc;
        const now = std.time.timestamp();

        if (!self.tokens_loaded) {
            self.tokens_loaded = true;
            self.tokens = oauth.loadTokenCache(alloc, self.cfg.url, self.cacheResource()) catch null;
            if (self.tokens != null)
                ulog.vprint("mcp-bridge: [oauth] loaded cached tokens\n", .{});
        }

        if (self.tokens) |t| {
            if (!t.isExpired(now)) return;
            // Expired: refresh once if possible
            if (t.refresh_token) |rt| {
                if (self.refreshTokens(rt)) |_| return else |err| {
                    if (self.reloadCacheIfChanged()) return;
                    ulog.vprint("mcp-bridge: [oauth] refresh failed ({s}), full flow\n", .{@errorName(err)});
                }
            }
        } else if (www_authenticate == null and self.cfg.oauth == null) {
            return; // OAuth not configured and no 401 yet — nothing to do
        }

        try self.fullAuthFlow(www_authenticate, null);
    }

    /// 401 path: token rejected while still "valid". Force a refresh (once)
    /// if we have a refresh token, else run the full flow.
    fn reauthOn401(self: *Bridge, www_authenticate: ?[]const u8) !void {
        if (self.tokens) |t| {
            if (t.refresh_token) |rt| {
                if (self.refreshTokens(rt)) |_| return else |_| {
                    if (self.reloadCacheIfChanged()) return;
                }
            }
        }
        try self.fullAuthFlow(www_authenticate, null);
    }

    fn refreshTokens(self: *Bridge, refresh_token: []const u8) !void {
        const disc = try self.discover(null);
        const cfg = self.cfg.oauth orelse OAuthCfg{};
        const client_id = cfg.client_id orelse
            (self.tokens orelse return oauth.OAuthError.BadResponse).client_id orelse
            return oauth.OAuthError.BadResponse;
        var t = try oauth.refresh(self.alloc, disc.as.token_endpoint, client_id, cfg.client_secret, refresh_token, self.wireResource());
        t.client_id = try self.alloc.dupe(u8, client_id);
        self.adoptTokens(t);
        try oauth.saveTokenCache(self.alloc, self.cfg.url, self.cacheResource(), self.tokens.?);
        ulog.vprint("mcp-bridge: [oauth] token refreshed\n", .{});
    }

    fn adoptTokens(self: *Bridge, t: oauth.TokenSet) void {
        self.tokens = t;
    }

    fn discover(self: *Bridge, www_authenticate: ?[]const u8) !oauth.Discovery {
        if (self.discovered) |d| return d;
        const d = try oauth.discover(self.alloc, self.cfg.target, www_authenticate);
        self.discovered = d;
        return d;
    }

    /// The full grant flow (client-credentials or interactive auth-code).
    /// scope_override comes from a 403 insufficient_scope challenge
    /// (RFC 6750 §3.1) and wins over the configured scope.
    fn fullAuthFlow(self: *Bridge, www_authenticate: ?[]const u8, scope_override: ?[]const u8) !void {
        const alloc = self.alloc;
        const cfg = self.cfg.oauth orelse OAuthCfg{};
        const disc = try self.discover(www_authenticate);
        const resource = self.wireResource();

        // Headless: client credentials when forced, or (auto) when a
        // secret is configured without an explicit grant choice
        const use_client_credentials = cfg.grant == .client_credentials or
            (cfg.grant == .auto and cfg.client_id != null and cfg.client_secret != null);
        if (use_client_credentials) {
            const cid = cfg.client_id orelse {
                log.err("--oauth-grant client_credentials requires --oauth-client-id and --oauth-client-secret", .{});
                return oauth.OAuthError.BadResponse;
            };
            const secret = cfg.client_secret orelse {
                log.err("--oauth-grant client_credentials requires --oauth-client-secret", .{});
                return oauth.OAuthError.BadResponse;
            };
            var t = try oauth.clientCredentials(alloc, disc.as.token_endpoint, cid, secret, scope_override orelse cfg.scope, resource);
            t.client_id = cid;
            self.adoptTokens(t);
            try oauth.saveTokenCache(alloc, self.cfg.url, self.cacheResource(), self.tokens.?);
            ulog.vprint("mcp-bridge: [oauth] client-credentials token acquired\n", .{});
            return;
        }

        // Interactive: authorization code + PKCE with loopback redirect
        const authz_ep = disc.as.authorization_endpoint orelse {
            log.err("authorization server has no authorization_endpoint and no client credentials configured", .{});
            return oauth.OAuthError.NoAuthorizationServer;
        };

        var listener = if (self.cfg.callback_host) |h|
            try loopback.Listener.initHost(alloc, self.cfg.auth_timeout_ms, h)
        else
            try loopback.Listener.init(self.cfg.auth_timeout_ms);
        defer listener.deinit();
        // Held /wait-for-auth pollers get EOF on any failure exit (no-op
        // once completeWaiters has run).
        defer listener.dropWaiters();

        // Multi-instance coordination (POSIX, issue #3): when another
        // mcp-bridge instance is mid-flow for the same server, wait for it
        // and adopt the tokens it caches instead of opening a second
        // browser tab. Windows skips this (mcp-remote parity).
        // Probes use the configured callback host (default loopback).
        const probe_host = self.cfg.callback_host orelse "127.0.0.1";
        var lock: ?oauth_lock.Lock = null;
        defer if (lock) |*l| l.release(alloc);
        if (comptime oauth_lock.is_supported) {
            var waits: u8 = 0;
            while (lock == null) {
                const ar = oauth_lock.acquire(alloc, self.cfg.url, self.cacheResource(), listener.port, probe_host) catch |err| {
                    log.err("oauth lockfile: {s}", .{@errorName(err)});
                    return err;
                };
                switch (ar) {
                    .acquired => |l| lock = l,
                    .held_by_other => |peer_port| {
                        waits += 1;
                        if (waits > 4) {
                            log.err("oauth lockfile: coordinating instance keeps failing", .{});
                            return error.OAuthLockContention;
                        }
                        ulog.vprint("mcp-bridge: [oauth] another instance is authenticating; waiting for it\n", .{});
                        if (loopback.waitForAuth(alloc, peer_port, self.cfg.auth_timeout_ms, probe_host) == .done) {
                            if (oauth.loadTokenCache(alloc, self.cfg.url, self.cacheResource()) catch null) |t| {
                                if (!t.isExpired(std.time.timestamp())) {
                                    self.adoptTokens(t);
                                    ulog.print("mcp-bridge: [oauth] authorization completed by another instance, token adopted\n", .{});
                                    return;
                                }
                            }
                        }
                        // Peer's flow failed or its tokens are unusable:
                        // loop and take over (its lock is released or stale).
                    },
                }
            }
            // We hold the lock — but another instance may have COMPLETED
            // its flow between our startup cache check and the acquisition.
            if (oauth.loadTokenCache(alloc, self.cfg.url, self.cacheResource()) catch null) |t| {
                if (!t.isExpired(std.time.timestamp())) {
                    self.adoptTokens(t);
                    ulog.vprint("mcp-bridge: [oauth] tokens appeared while acquiring the lock; adopted\n", .{});
                    return;
                }
            }
        }

        const redirect_uri = try listener.redirectUri(alloc);
        defer alloc.free(redirect_uri);

        const client_id = cfg.client_id orelse blk: {
            const reg_ep = disc.as.registration_endpoint orelse {
                log.err("no client_id configured and AS has no registration_endpoint (DCR)", .{});
                return oauth.OAuthError.NoRegistrationEndpoint;
            };
            ulog.vprint("mcp-bridge: [oauth] registering client via DCR\n", .{});
            break :blk try oauth.registerClient(alloc, reg_ep, redirect_uri, self.cfg.static_metadata);
        };
        defer if (cfg.client_id == null) alloc.free(client_id);

        const verifier = pkce.generateVerifier();
        const challenge = pkce.challengeS256(&verifier);
        var state_rand: [16]u8 = undefined;
        std.crypto.random.bytes(&state_rand);
        var state: [32]u8 = undefined;
        _ = std.fmt.bufPrint(&state, "{x}", .{state_rand}) catch unreachable;

        // Scope: step-up override (403 insufficient_scope challenge), else
        // configured, else the one the resource server demanded in its 401
        // challenge (RFC 9728 / MCP spec).
        const scope = scope_override orelse cfg.scope orelse
            if (www_authenticate) |wa| oauth.parseWwwAuthenticateScope(wa) else null;

        const auth_url = try oauth.buildAuthUrl(alloc, authz_ep, client_id, redirect_uri, &challenge, &state, scope, resource);
        defer alloc.free(auth_url);

        ulog.print("mcp-bridge: authorize at:\n{s}\n", .{auth_url});
        if (!loopback.openUrl(alloc, auth_url)) {
            ulog.print(
                "mcp-bridge: could not open a browser automatically; open the URL above manually.\n" ++
                    "mcp-bridge: over ssh, forward the callback port first: ssh -L {d}:localhost:{d} <this-host>\n",
                .{ listener.port, listener.port },
            );
        }

        const code = listener.waitForCode(alloc, &state) catch |err| {
            log.err("authorization redirect failed: {s}", .{@errorName(err)});
            return err;
        };
        defer alloc.free(code);

        var t = try oauth.exchangeCode(alloc, disc.as.token_endpoint, client_id, code, redirect_uri, &verifier, cfg.client_secret, resource);
        t.client_id = try alloc.dupe(u8, client_id);
        self.adoptTokens(t);
        try oauth.saveTokenCache(alloc, self.cfg.url, self.cacheResource(), self.tokens.?);
        // Tokens are on disk — NOW release the waiting second instances.
        listener.completeWaiters();
        ulog.print("mcp-bridge: [oauth] authorization complete, token cached\n", .{});
    }

    /// Inject the bearer token header when we hold one. `auth_hdr` is owned
    /// by the caller (freed via the same defer pattern as session_hdr).
    fn authHeader(self: *Bridge, auth_hdr: *?[]const u8) !?[]const u8 {
        const t = self.tokens orelse return null;
        if (t.isExpired(std.time.timestamp())) return null;
        auth_hdr.* = try std.fmt.allocPrint(self.alloc, "Authorization: Bearer {s}", .{t.access_token});
        return auth_hdr.*.?;
    }
};

/// A value-taking CLI flag matched in any of these forms:
///   --name value        (two argv entries)
///   --name=value
///   --name "value"      (single argv entry — GUI MCP clients glue these)
///   -h value            (optional short form)
/// Returns .no if the current arg is not this flag, .missing if the value
/// is absent, else .value.
const FlagMatch = union(enum) { no, missing, value: []const u8 };

fn matchValueFlag(args: []const []const u8, i: *usize, long: []const u8, short: ?[]const u8) ?FlagMatch {
    const a = args[i.*];
    if (std.mem.eql(u8, a, long) or (short != null and std.mem.eql(u8, a, short.?))) {
        if (i.* + 1 >= args.len) return .missing;
        i.* += 1;
        return .{ .value = args[i.*] };
    }
    if (std.mem.startsWith(u8, a, long) and a.len > long.len and
        (a[long.len] == '=' or a[long.len] == ' '))
    {
        const v = std.mem.trim(u8, a[long.len + 1 ..], " \t\"'");
        if (v.len == 0) return .missing;
        return .{ .value = v };
    }
    return null;
}

/// Remote stdio forward run (issue #15): stdio+tcp / stdio+ssh target —
/// plain line forwarding, no HTTP, no OAuth. Mirrors the tail of main().
fn runForward(alloc: std.mem.Allocator, cfg: *const Config, ft: stdiofwd.Target) !void {
    if (cfg.debug) {
        if (oauth.tokensDir(alloc) catch null) |d| {
            if (oauth.pathInDir(alloc, d, cfg.url, null, "_debug.log") catch null) |p|
                ulog.openDebugFile(p);
        }
    }
    var bridge = try Bridge.init(alloc, cfg, undefined, null);
    bridge.out = bridge.queuedOut();
    bridge.fwd = .{ .target = ft };
    defer bridge.deinit();
    bridge.attachStdio();
    bridge.fwdStart() catch |err| {
        log.err("cannot start the forward target: {s}", .{@errorName(err)});
        bridge.shutdownStdio();
        std.process.exit(1);
    };
    ulog.vprint("mcp-bridge: event loop starting\n", .{});
    bridge.run() catch |err| {
        ulog.vprint("DIAG runForward: run() FAILED: {s}\n", .{@errorName(err)});
        bridge.shutdownStdio();
        return err;
    };
    ulog.vprint("DIAG runForward: run() returned cleanly\n", .{});
    bridge.shutdownStdio();
    ulog.vprint("DIAG runForward: shutdownStdio done, exiting {d}\n", .{bridge.fwd.?.exit_status});
    std.process.exit(bridge.fwd.?.exit_status);
}

pub fn main() !void {
    var gpa_state = std.heap.GeneralPurposeAllocator(.{}){};
    const alloc = gpa_state.allocator();

    const args = try std.process.argsAlloc(alloc);

    var cfg = Config{ .target = undefined };
    var url: ?[]const u8 = null;
    var oauth_flag = false;
    var oauth_client_id: ?[]const u8 = null;
    var oauth_client_secret: ?[]const u8 = null;
    var oauth_scope: ?[]const u8 = null;
    var oauth_grant: ?[]const u8 = null;
    var oauth_resource: ?[]const u8 = null;
    var oauth_logout = false;
    var transport_flag: ?[]const u8 = null;
    var config_path: ?[]const u8 = null;
    var extra_positional: std.ArrayList([]const u8) = .empty;
    defer extra_positional.deinit(alloc);
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--version")) {
            std.fs.File.stdout().writeAll("mcp-bridge " ++ build_options.version ++ "\n") catch {};
            std.process.exit(0);
        } else if (std.mem.eql(u8, a, "--verbose") or std.mem.eql(u8, a, "-v")) {
            cfg.verbose = true;
        } else if (std.mem.eql(u8, a, "--silent")) {
            cfg.silent = true;
        } else if (std.mem.eql(u8, a, "--debug")) {
            cfg.debug = true;
        } else if (std.mem.eql(u8, a, "--enable-proxy")) {
            cfg.enable_proxy = true;
        } else if (matchValueFlag(args, &i, "--auth-timeout", null)) |m| {
            const v = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
            const secs = std.fmt.parseInt(u32, v, 10) catch {
                log.err("invalid --auth-timeout '{s}' (positive seconds)", .{v});
                usage();
            };
            if (secs == 0 or secs > 4_000_000) {
                log.err("invalid --auth-timeout '{s}' (positive seconds)", .{v});
                usage();
            }
            cfg.auth_timeout_ms = secs * 1000;
        } else if (matchValueFlag(args, &i, "--host", null)) |m| {
            cfg.callback_host = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
        } else if (matchValueFlag(args, &i, "--ssh-client", null)) |m| {
            const v = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
            cfg.ssh_client = std.meta.stringToEnum(@import("stdiofwd.zig").Client, v) orelse {
                log.err("invalid --ssh-client '{s}' (openssh | plink)", .{v});
                usage();
            };
        } else if (matchValueFlag(args, &i, "--ssh-identity", null)) |m| {
            cfg.ssh_identity = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
        } else if (matchValueFlag(args, &i, "--ssh-hostkey", null)) |m| {
            cfg.ssh_hostkey = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
        } else if (matchValueFlag(args, &i, "--static-oauth-client-metadata", null)) |m| {
            const v = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
            // @file.json reads from disk (mcp-remote parity); else inline JSON.
            cfg.static_metadata = if (std.mem.startsWith(u8, v, "@"))
                std.fs.cwd().readFileAlloc(alloc, v[1..], 1 << 16) catch |err| {
                    log.err("--static-oauth-client-metadata {s}: {s}", .{ v, @errorName(err) });
                    usage();
                }
            else
                v;
            // Validate now: must be a JSON object.
            const probe = std.json.parseFromSlice(std.json.Value, alloc, cfg.static_metadata.?, .{}) catch {
                log.err("--static-oauth-client-metadata is not valid JSON", .{});
                usage();
            };
            defer probe.deinit();
            switch (probe.value) {
                .object => {},
                else => {
                    log.err("--static-oauth-client-metadata must be a JSON object", .{});
                    usage();
                },
            }
        } else if (matchValueFlag(args, &i, "--ignore-tool", null)) |m| {
            const v = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
            try cfg.ignore_tools.append(alloc, v);
        } else if (matchValueFlag(args, &i, "--header", "-H")) |m| {
            const v = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
            try cfg.headers.append(alloc, v);
        } else if (std.mem.eql(u8, a, "--oauth")) {
            oauth_flag = true;
        } else if (matchValueFlag(args, &i, "--oauth-client-id", null)) |m| {
            oauth_client_id = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
        } else if (matchValueFlag(args, &i, "--oauth-client-secret", null)) |m| {
            oauth_client_secret = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
        } else if (matchValueFlag(args, &i, "--oauth-scope", null)) |m| {
            oauth_scope = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
        } else if (matchValueFlag(args, &i, "--oauth-grant", null)) |m| {
            oauth_grant = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
        } else if (matchValueFlag(args, &i, "--resource", null)) |m| {
            oauth_resource = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
        } else if (std.mem.eql(u8, a, "--oauth-logout")) {
            oauth_logout = true;
        } else if (matchValueFlag(args, &i, "--transport", null)) |m| {
            transport_flag = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
        } else if (matchValueFlag(args, &i, "--config", null)) |m| {
            config_path = switch (m) {
                .missing => usage(),
                .value => |v| v,
                .no => unreachable,
            };
        } else if (url == null) {
            url = a;
        } else {
            try extra_positional.append(alloc, a);
        }
    }
    const u = url orelse usage();
    // Logging gates must be live before ANY mode runs: forward mode
    // returns below without ever reaching the HTTP path, so setting
    // these after that branch left --verbose/--silent/--debug inert
    // for stdio+tcp:// and stdio+ssh:// (issue #18).
    ulog.verbose = cfg.verbose;
    ulog.silent = cfg.silent;
    if (stdiofwd.parse(alloc, u, extra_positional.items) catch {
        log.err("invalid stdio target '{s}'", .{u});
        usage();
    }) |ft| {
        if (cfg.headers.items.len > 0 or oauth_flag or oauth_client_id != null or
            oauth_client_secret != null or oauth_scope != null or oauth_grant != null or
            oauth_resource != null or oauth_logout or transport_flag != null or
            config_path != null or cfg.enable_proxy or cfg.static_metadata != null or
            cfg.callback_host != null)
        {
            log.err("stdio forward mode accepts only --ignore-tool, --verbose/-v, --silent, --debug and the --ssh-* options", .{});
            usage();
        }
        if (extra_positional.items.len > 0 and std.meta.activeTag(ft) != .ssh) {
            log.err("trailing arguments are only valid with stdio+ssh://", .{});
            usage();
        }
        var ft_mut = ft;
        switch (ft_mut) {
            .ssh => |*sh| {
                sh.client = cfg.ssh_client;
                sh.identity = cfg.ssh_identity;
                sh.hostkey = cfg.ssh_hostkey;
            },
            .tcp => if (cfg.ssh_client != .openssh or cfg.ssh_identity != null or cfg.ssh_hostkey != null) {
                log.err("--ssh-client/--ssh-identity/--ssh-hostkey are only valid with stdio+ssh://", .{});
                usage();
            },
        }
        if (cfg.ssh_hostkey != null and cfg.ssh_client != .plink) {
            log.err("--ssh-hostkey is plink-only; OpenSSH uses known_hosts", .{});
            usage();
        }
        cfg.url = u;
        return runForward(alloc, &cfg, ft_mut);
    }
    if (extra_positional.items.len > 0) usage(); // extra args are stdio+ssh-only
    cfg.target = parseUrl(u) catch usage();
    cfg.url = u;
    if (cfg.enable_proxy) proxy.initFromEnv(alloc);

    // Config file (flags override file values)
    const cf_path = config_path orelse (config_file.defaultPath(alloc) catch null) orelse "";
    var cf: ?config_file.ConfigFile = if (cf_path.len > 0)
        config_file.load(alloc, cf_path) catch |err| blk: {
            log.err("config file {s}: {s}", .{ cf_path, @errorName(err) });
            break :blk null;
        }
    else
        null;
    defer if (cf) |*c| c.deinit();

    var file_sc: ?config_file.ServerConfig = null;
    if (cf) |*c| file_sc = c.lookup(cfg.url);

    // Config-file headers join the CLI --header set; on a name collision
    // the CLI entry wins (flags override file values). File header lines
    // are arena-backed and live until cf deinit at return, same lifetime
    // as the argv slices.
    if (file_sc) |sc| {
        if (sc.headers.len > 0) {
            const merged = try config_file.mergeHeaders(alloc, cfg.headers.items, sc.headers);
            cfg.headers.clearRetainingCapacity();
            try cfg.headers.appendSlice(alloc, merged);
        }
    }

    const resource: ?[]const u8 = oauth_resource orelse if (file_sc) |sc| sc.resource else null;

    // --debug: full diagnostics (both classes, regardless of --verbose and
    // --silent) appended to <tokens_dir>/<hash>_debug.log — the hash is the
    // token-cache key, mcp-remote's ~/.mcp-auth/<hash>_debug.log analog.
    if (cfg.debug) {
        if (oauth.tokensDir(alloc) catch null) |d| {
            if (oauth.pathInDir(alloc, d, cfg.url, resource, "_debug.log") catch null) |p|
                ulog.openDebugFile(p);
        }
    }
    const transport_str: ?[]const u8 = transport_flag orelse if (file_sc) |sc| sc.transport else null;
    if (transport_str) |ts| {
        cfg.transport = TransportStrategy.parse(ts) orelse {
            log.err("invalid --transport '{s}' (expected http-first|http-only|sse-first|sse-only)", .{ts});
            usage();
        };
    }
    const grant_str: ?[]const u8 = oauth_grant orelse if (file_sc) |sc| sc.grant else null;
    const grant: Grant = if (grant_str) |g| blk: {
        if (std.mem.eql(u8, g, "authorization_code")) break :blk .authorization_code;
        if (std.mem.eql(u8, g, "client_credentials")) break :blk .client_credentials;
        if (std.mem.eql(u8, g, "auto")) break :blk .auto;
        log.err("invalid --oauth-grant '{s}' (expected authorization_code|client_credentials|auto)", .{g});
        usage();
    } else .auto;

    if (oauth_logout) {
        try oauth.deleteTokenCache(alloc, cfg.url, resource);
        ulog.print("mcp-bridge: deleted cached tokens for {s}\n", .{cfg.url});
        return;
    }

    if (oauth_flag or (file_sc != null and file_sc.?.oauth)) {
        cfg.oauth = .{
            .client_id = oauth_client_id orelse if (file_sc) |sc| sc.client_id else null,
            .client_secret = oauth_client_secret orelse if (file_sc) |sc| sc.client_secret else null,
            .scope = oauth_scope orelse if (file_sc) |sc| sc.scope else null,
            .resource = resource,
            .grant = grant,
        };
    }

    ulog.vprint("mcp-bridge: {s}://{s}:{d}{s}\n", .{
        if (cfg.target.secure) "https" else "http",
        cfg.target.host,
        cfg.target.port,
        cfg.target.path,
    });

    // Verifier (TLS only)
    var verifier: ?platform.Verifier = null;
    if (cfg.target.secure) {
        verifier = platform.Verifier.init(alloc, cfg.target.host, cfg.target.port) catch |err| {
            log.err("verifier init failed: {s}", .{@errorName(err)});
            return err;
        };
    }

    var bridge = try Bridge.init(alloc, &cfg, undefined, if (verifier != null) &verifier.? else null);
    bridge.out = bridge.queuedOut();
    defer bridge.deinit();
    bridge.attachStdio();

    // Transport strategy: sse-first probes the event stream up front;
    // sse-only commits; http-first defers probing to the first POST's
    // status; http-only never probes.
    switch (cfg.transport) {
        .http_only => bridge.probed = true,
        .http_first => {},
        .sse_only => {
            bridge.mode = .legacy;
            bridge.probed = true;
        },
        .sse_first => {
            bridge.probe_via_get = true;
            bridge.startLegacyTransport(false);
        },
    }

    // Preload a cached token so the first request doesn't eat a 401
    // (skipped when the user passed an explicit Authorization header).
    var has_auth_header = false;
    for (cfg.headers.items) |h| {
        if (std.ascii.startsWithIgnoreCase(h, "authorization:")) has_auth_header = true;
    }
    if (!has_auth_header and cfg.target.secure) {
        bridge.tokens = oauth.loadTokenCache(alloc, cfg.url, bridge.cacheResource()) catch null;
        bridge.tokens_loaded = true;
        if (bridge.tokens != null)
            ulog.vprint("mcp-bridge: [oauth] using cached token\n", .{});
    }

    ulog.vprint("mcp-bridge: event loop starting\n", .{});
    try bridge.run();
    bridge.shutdownStdio();

    if (bridge.fatal) |err| return err;
    ulog.vprint("mcp-bridge: stdin closed, exiting\n", .{});
}
