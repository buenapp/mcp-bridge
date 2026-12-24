// Tests for the event-driven HTTP connection state machine (issue #7):
// in-process mock servers (plain HTTP on 127.0.0.1, one thread each — the
// server side may block; the client under test never does) and a private
// event port driven to completion.

const std = @import("std");
const http = @import("http.zig");
const httpc = @import("httpc.zig");
const evport = @import("born");
const sse = @import("sse.zig");
const syncreq = @import("syncreq.zig");

const testkit = @import("testkit.zig");
const Req = testkit.Req;
const readRequest = testkit.readRequest;
const writeAll = testkit.sockWriteAll;
const drainUntilClose = testkit.drainUntilClose;
const Mock = testkit.Mock;
const sockClose = testkit.sockClose;

// -------------------------------------------------------- test harness ----

const Ctx = struct {
    alloc: std.mem.Allocator,
    done: bool = false,
    /// onResponse captures
    resp_status: ?u16 = null,
    resp_body: ?[]u8 = null, // owned dupe
    resp_session_id: ?[]u8 = null, // owned dupe
    resp_server_closed: bool = false,
    /// onStreamHead captures + decision
    head_status: ?u16 = null,
    head_is_sse: bool = false,
    head_www_authenticate: ?[]u8 = null,
    /// conn.retryAfter() as seen inside onResponse / onStreamHead
    resp_retry_after: ?[]u8 = null,
    head_retry_after: ?[]u8 = null,
    proceed: bool = true,
    /// onEvent captures (owned dupes)
    events: std.ArrayList([]u8) = .empty,
    /// onEnd captures
    ended: bool = false,
    end_err: ?anyerror = null,

    fn deinit(self: *Ctx) void {
        if (self.resp_body) |b| self.alloc.free(b);
        if (self.resp_session_id) |s| self.alloc.free(s);
        if (self.head_www_authenticate) |s| self.alloc.free(s);
        if (self.resp_retry_after) |s| self.alloc.free(s);
        if (self.head_retry_after) |s| self.alloc.free(s);
        for (self.events.items) |e| self.alloc.free(e);
        self.events.deinit(self.alloc);
    }
};

fn onResponse(ctx: *anyopaque, conn: *httpc.Conn, resp: http.Response) void {
    const self: *Ctx = @ptrCast(@alignCast(ctx));
    var r = resp;
    self.resp_status = r.status;
    self.resp_body = self.alloc.dupe(u8, r.body) catch null;
    self.resp_session_id = if (r.mcp_session_id) |s| self.alloc.dupe(u8, s) catch null else null;
    self.resp_server_closed = r.server_closed;
    if (conn.retryAfter()) |ra| self.resp_retry_after = self.alloc.dupe(u8, ra) catch null;
    r.deinit(conn.alloc);
    conn.close();
    self.done = true;
}

fn onStreamHead(ctx: *anyopaque, conn: *httpc.Conn, status: u16, is_sse: bool, session_id: ?[]const u8, www_authenticate: ?[]const u8) void {
    const self: *Ctx = @ptrCast(@alignCast(ctx));
    _ = session_id;
    self.head_status = status;
    self.head_is_sse = is_sse;
    if (www_authenticate) |wa| self.head_www_authenticate = self.alloc.dupe(u8, wa) catch null;
    if (conn.retryAfter()) |ra| self.head_retry_after = self.alloc.dupe(u8, ra) catch null;
    if (self.proceed) {
        conn.proceedStream();
    } else {
        conn.close();
        self.done = true;
    }
}

fn onEvent(ctx: *anyopaque, conn: *httpc.Conn, ev: *const sse.Event) void {
    const self: *Ctx = @ptrCast(@alignCast(ctx));
    _ = conn;
    const dupe = self.alloc.dupe(u8, ev.data) catch return;
    self.events.append(self.alloc, dupe) catch self.alloc.free(dupe);
}

fn onEnd(ctx: *anyopaque, conn: *httpc.Conn, err: ?anyerror) void {
    const self: *Ctx = @ptrCast(@alignCast(ctx));
    self.ended = true;
    self.end_err = err;
    conn.close();
    self.done = true;
}

/// Ctx + handler bound to the ctx's final address (never via an init
/// function — a returned-by-value struct would leave ctx dangling).
fn harness(ctx: *Ctx) httpc.Handler {
    return .{
        .ctx = ctx,
        .onResponse = onResponse,
        .onStreamHead = onStreamHead,
        .onEvent = onEvent,
        .onEnd = onEnd,
    };
}

/// Drive the private event port until the ctx completes (bounded).
fn runToDone(evp: *evport.EvPort, ctx: *Ctx) !void {
    var events: [16]evport.Event = undefined;
    var idle_rounds: usize = 0;
    while (!ctx.done and idle_rounds < 100) {
        const n = try evp.wait(&events, 100);
        if (n == 0) {
            idle_rounds += 1;
            continue;
        }
        idle_rounds = 0;
        for (events[0..n]) |ev| {
            if (ev.udata) |ud| {
                const conn: *httpc.Conn = @ptrCast(@alignCast(ud));
                conn.onEvent(ev);
            }
        }
    }
    if (!ctx.done) return error.TestTimedOut;
}

fn reap(conn: *httpc.Conn) void {
    conn.reapClose();
    conn.deinitMem();
}

// --------------------------------------------------------------- tests ----

fn mockJsonMain(mock: *Mock) void {
    const alloc = mock.alloc;
    var c = mock.server.accept() catch return;
    defer sockClose(&c.stream);
    var req = readRequest(alloc, &c.stream) catch return;
    defer req.deinit(alloc);
    const body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}";
    var hb: [256]u8 = undefined;
    const resp = std.fmt.bufPrint(&hb, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nMCP-Session-Id: sess-1\r\n\r\n{s}", .{ body.len, body }) catch return;
    writeAll(&c.stream, resp) catch return;
    drainUntilClose(&c.stream);
}

test "httpc post: JSON response with session id" {
    var gpa_state = std.heap.GeneralPurposeAllocator(.{ .thread_safe = true }){};
    defer if (gpa_state.deinit() == .leak) @panic("memory leak");
    const alloc = gpa_state.allocator();

    var mock = try Mock.start(alloc);
    try mock.spawn(mockJsonMain);

    var evp = try evport.EvPort.init(alloc);
    defer evp.deinit();
    var ctx = Ctx{ .alloc = alloc };
    const hnd = harness(&ctx);
    defer ctx.deinit();

    const url = try std.fmt.allocPrint(alloc, "http://127.0.0.1:{d}/mcp", .{mock.port()});
    defer alloc.free(url);
    const target = try http.parseUrl(url);

    const line = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}";
    const req = try httpc.buildRequest(alloc, "POST", target.path, target.host, "application/json, text/event-stream", "application/json", &.{}, line);
    const conn = try httpc.Conn.startPost(alloc, &evp, hnd, target, req, "1", line, null);
    try runToDone(&evp, &ctx);
    reap(conn);

    try std.testing.expectEqual(@as(u16, 200), ctx.resp_status.?);
    try std.testing.expect(std.mem.indexOf(u8, ctx.resp_body.?, "\"ok\":true") != null);
    try std.testing.expectEqualStrings("sess-1", ctx.resp_session_id.?);
    try std.testing.expect(!ctx.resp_server_closed);

    mock.join();
}

fn mockChunkedMain(mock: *Mock) void {
    const alloc = mock.alloc;
    var c = mock.server.accept() catch return;
    defer sockClose(&c.stream);
    var req = readRequest(alloc, &c.stream) catch return;
    defer req.deinit(alloc);
    writeAll(&c.stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n") catch return;
    writeAll(&c.stream, "11\r\n{\"jsonrpc\":\"2.0\",\r\n") catch return;
    writeAll(&c.stream, "13\r\n\"id\":2,\"result\":{}}\r\n") catch return;
    writeAll(&c.stream, "0\r\n\r\n") catch return;
    drainUntilClose(&c.stream);
}

test "httpc post: chunked transfer-encoding reassembled" {
    var gpa_state = std.heap.GeneralPurposeAllocator(.{ .thread_safe = true }){};
    defer if (gpa_state.deinit() == .leak) @panic("memory leak");
    const alloc = gpa_state.allocator();

    var mock = try Mock.start(alloc);
    try mock.spawn(mockChunkedMain);

    var evp = try evport.EvPort.init(alloc);
    defer evp.deinit();
    var ctx = Ctx{ .alloc = alloc };
    const hnd = harness(&ctx);
    defer ctx.deinit();

    const url = try std.fmt.allocPrint(alloc, "http://127.0.0.1:{d}/mcp", .{mock.port()});
    defer alloc.free(url);
    const target = try http.parseUrl(url);

    const line = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}";
    const req = try httpc.buildRequest(alloc, "POST", target.path, target.host, "application/json, text/event-stream", "application/json", &.{}, line);
    const conn = try httpc.Conn.startPost(alloc, &evp, hnd, target, req, "2", line, null);
    try runToDone(&evp, &ctx);
    reap(conn);

    try std.testing.expectEqual(@as(u16, 200), ctx.resp_status.?);
    try std.testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}", ctx.resp_body.?);

    mock.join();
}

fn mockSsePostMain(mock: *Mock) void {
    const alloc = mock.alloc;
    var c = mock.server.accept() catch return;
    defer sockClose(&c.stream);
    var req = readRequest(alloc, &c.stream) catch return;
    defer req.deinit(alloc);
    writeAll(&c.stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n") catch return;
    // A server-pushed notification first (non-matching id), then the
    // response matching expect_id 1.
    writeAll(&c.stream, "43\r\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/x\"}\n\n\r\n") catch return;
    writeAll(&c.stream, "3b\r\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n\r\n") catch return;
    drainUntilClose(&c.stream);
}

test "httpc post: SSE-framed response — push events + id match" {
    var gpa_state = std.heap.GeneralPurposeAllocator(.{ .thread_safe = true }){};
    defer if (gpa_state.deinit() == .leak) @panic("memory leak");
    const alloc = gpa_state.allocator();

    var mock = try Mock.start(alloc);
    try mock.spawn(mockSsePostMain);

    var evp = try evport.EvPort.init(alloc);
    defer evp.deinit();
    var ctx = Ctx{ .alloc = alloc };
    const hnd = harness(&ctx);
    defer ctx.deinit();

    const url = try std.fmt.allocPrint(alloc, "http://127.0.0.1:{d}/mcp", .{mock.port()});
    defer alloc.free(url);
    const target = try http.parseUrl(url);

    const line = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}";
    const req = try httpc.buildRequest(alloc, "POST", target.path, target.host, "application/json, text/event-stream", "application/json", &.{}, line);
    const conn = try httpc.Conn.startPost(alloc, &evp, hnd, target, req, "1", line, null);
    try runToDone(&evp, &ctx);
    reap(conn);

    // The non-matching event arrived as a push...
    try std.testing.expectEqual(@as(usize, 1), ctx.events.items.len);
    try std.testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/x\"}", ctx.events.items[0]);
    // ...and the matching event became the response.
    try std.testing.expectEqual(@as(u16, 200), ctx.resp_status.?);
    try std.testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}", ctx.resp_body.?);
    try std.testing.expect(ctx.resp_server_closed); // SSE response ⇒ conn not reusable

    mock.join();
}

fn mockSseGetMain(mock: *Mock) void {
    const alloc = mock.alloc;
    var c = mock.server.accept() catch return;
    var req = readRequest(alloc, &c.stream) catch {
        sockClose(&c.stream);
        return;
    };
    defer req.deinit(alloc);
    writeAll(&c.stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n") catch return;
    writeAll(&c.stream, "event: endpoint\ndata: /messages?session_id=t1\n\n") catch return;
    writeAll(&c.stream, "event: message\nid: ev-9\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/y\"}\n\n") catch return;
    sockClose(&c.stream); // clean stream end
}

test "httpc sse_get: head, events, clean EOF" {
    var gpa_state = std.heap.GeneralPurposeAllocator(.{ .thread_safe = true }){};
    defer if (gpa_state.deinit() == .leak) @panic("memory leak");
    const alloc = gpa_state.allocator();

    var mock = try Mock.start(alloc);
    try mock.spawn(mockSseGetMain);

    var evp = try evport.EvPort.init(alloc);
    defer evp.deinit();
    var ctx = Ctx{ .alloc = alloc };
    const hnd = harness(&ctx);
    defer ctx.deinit();

    const url = try std.fmt.allocPrint(alloc, "http://127.0.0.1:{d}/sse", .{mock.port()});
    defer alloc.free(url);
    const target = try http.parseUrl(url);

    const req = try httpc.buildRequest(alloc, "GET", target.path, target.host, "text/event-stream", null, &.{}, null);
    const conn = try httpc.Conn.startStreamGet(alloc, &evp, hnd, target, req, null);
    try runToDone(&evp, &ctx);
    reap(conn);

    try std.testing.expectEqual(@as(u16, 200), ctx.head_status.?);
    try std.testing.expect(ctx.head_is_sse);
    try std.testing.expectEqual(@as(usize, 2), ctx.events.items.len);
    try std.testing.expectEqualStrings("/messages?session_id=t1", ctx.events.items[0]);
    try std.testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/y\"}", ctx.events.items[1]);
    try std.testing.expect(ctx.ended);
    try std.testing.expect(ctx.end_err == null);

    mock.join();
}

fn mockTokenStreamMain(mock: *Mock) void {
    const alloc = mock.alloc;
    var c = mock.server.accept() catch return;
    var req = readRequest(alloc, &c.stream) catch {
        sockClose(&c.stream);
        return;
    };
    defer req.deinit(alloc);
    writeAll(&c.stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n") catch return;
    // OpenAI-shaped completion stream: 5 token chunks then [DONE].
    writeAll(&c.stream, "data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\n") catch return;
    writeAll(&c.stream, "data: {\"choices\":[{\"delta\":{\"content\":\" world\"}}]}\n\n") catch return;
    writeAll(&c.stream, "data: {\"choices\":[{\"delta\":{\"content\":\"!\"}}]}\n\n") catch return;
    writeAll(&c.stream, "data: {\"choices\":[{\"delta\":{\"content\":\" How\"}}]}\n\n") catch return;
    writeAll(&c.stream, "data: {\"choices\":[{\"delta\":{\"content\":\" now?\"}}]}\n\n") catch return;
    writeAll(&c.stream, "data: [DONE]\n\n") catch return;
    sockClose(&c.stream); // clean stream end
}

test "httpc post stream: token stream delivered whole, clean end (issue #30)" {
    var gpa_state = std.heap.GeneralPurposeAllocator(.{ .thread_safe = true }){};
    defer if (gpa_state.deinit() == .leak) @panic("memory leak");
    const alloc = gpa_state.allocator();

    var mock = try Mock.start(alloc);
    try mock.spawn(mockTokenStreamMain);

    var evp = try evport.EvPort.init(alloc);
    defer evp.deinit();
    var ctx = Ctx{ .alloc = alloc };
    const hnd = harness(&ctx);
    defer ctx.deinit();

    const url = try std.fmt.allocPrint(alloc, "http://127.0.0.1:{d}/v1/chat/completions", .{mock.port()});
    defer alloc.free(url);
    const target = try http.parseUrl(url);

    const line = "{\"model\":\"m\",\"stream\":true,\"messages\":[]}";
    const req = try httpc.buildRequest(alloc, "POST", target.path, target.host, "text/event-stream", "application/json", &.{}, line);
    const conn = try httpc.Conn.startPostStream(alloc, &evp, hnd, target, req, null);
    try runToDone(&evp, &ctx);
    defer reap(conn);

    // The head was consulted, not swallowed.
    try std.testing.expectEqual(@as(u16, 200), ctx.head_status.?);
    try std.testing.expect(ctx.head_is_sse);
    // Every event reached onEvent; nothing became a response.
    try std.testing.expectEqual(@as(?u16, null), ctx.resp_status);
    try std.testing.expectEqual(@as(usize, 6), ctx.events.items.len);
    try std.testing.expectEqualStrings("{\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}", ctx.events.items[0]);
    try std.testing.expectEqualStrings("[DONE]", ctx.events.items[5]);
    // Stream end is clean (no SseEndedWithoutResponse sentinel).
    try std.testing.expect(ctx.ended);
    try std.testing.expect(ctx.end_err == null);

    mock.join();
}

test "httpc post stream: handler declines the head (close)" {
    var gpa_state = std.heap.GeneralPurposeAllocator(.{ .thread_safe = true }){};
    defer if (gpa_state.deinit() == .leak) @panic("memory leak");
    const alloc = gpa_state.allocator();

    var mock = try Mock.start(alloc);
    try mock.spawn(mockTokenStreamMain);

    var evp = try evport.EvPort.init(alloc);
    defer evp.deinit();
    var ctx = Ctx{ .alloc = alloc, .proceed = false };
    const hnd = harness(&ctx);
    defer ctx.deinit();

    const url = try std.fmt.allocPrint(alloc, "http://127.0.0.1:{d}/v1/chat/completions", .{mock.port()});
    defer alloc.free(url);
    const target = try http.parseUrl(url);

    const line = "{\"model\":\"m\",\"stream\":true,\"messages\":[]}";
    const req = try httpc.buildRequest(alloc, "POST", target.path, target.host, "text/event-stream", "application/json", &.{}, line);
    const conn = try httpc.Conn.startPostStream(alloc, &evp, hnd, target, req, null);
    try runToDone(&evp, &ctx);
    defer reap(conn);

    // Head was offered, the handler closed: no events, no response, no onEnd.
    try std.testing.expectEqual(@as(u16, 200), ctx.head_status.?);
    try std.testing.expect(ctx.head_is_sse);
    try std.testing.expectEqual(@as(usize, 0), ctx.events.items.len);
    try std.testing.expectEqual(@as(?u16, null), ctx.resp_status);
    try std.testing.expect(!ctx.ended);

    mock.join();
}

fn mock404Main(mock: *Mock) void {
    const alloc = mock.alloc;
    var c = mock.server.accept() catch return;
    defer sockClose(&c.stream);
    var req = readRequest(alloc, &c.stream) catch return;
    defer req.deinit(alloc);
    writeAll(&c.stream, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") catch return;
    drainUntilClose(&c.stream);
}

test "httpc post: error status surfaces with empty body" {
    var gpa_state = std.heap.GeneralPurposeAllocator(.{ .thread_safe = true }){};
    defer if (gpa_state.deinit() == .leak) @panic("memory leak");
    const alloc = gpa_state.allocator();

    var mock = try Mock.start(alloc);
    try mock.spawn(mock404Main);

    var evp = try evport.EvPort.init(alloc);
    defer evp.deinit();
    var ctx = Ctx{ .alloc = alloc };
    const hnd = harness(&ctx);
    defer ctx.deinit();

    const url = try std.fmt.allocPrint(alloc, "http://127.0.0.1:{d}/mcp", .{mock.port()});
    defer alloc.free(url);
    const target = try http.parseUrl(url);

    const line = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}";
    const req = try httpc.buildRequest(alloc, "POST", target.path, target.host, "application/json, text/event-stream", "application/json", &.{}, line);
    const conn = try httpc.Conn.startPost(alloc, &evp, hnd, target, req, "1", line, null);
    try runToDone(&evp, &ctx);
    reap(conn);

    try std.testing.expectEqual(@as(u16, 405), ctx.resp_status.?);
    try std.testing.expectEqualStrings("", ctx.resp_body.?);
    try std.testing.expect(ctx.resp_server_closed);

    mock.join();
}

fn mock503RetryAfterMain(mock: *Mock) void {
    const alloc = mock.alloc;
    var c = mock.server.accept() catch return;
    defer sockClose(&c.stream);
    var req = readRequest(alloc, &c.stream) catch return;
    defer req.deinit(alloc);
    writeAll(&c.stream, "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 7\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy") catch return;
    drainUntilClose(&c.stream);
}

fn mockSseRetryAfterMain(mock: *Mock) void {
    const alloc = mock.alloc;
    var c = mock.server.accept() catch return;
    defer sockClose(&c.stream);
    var req = readRequest(alloc, &c.stream) catch return;
    defer req.deinit(alloc);
    writeAll(&c.stream, "HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/event-stream\r\nretry-after: Wed, 21 Oct 2026 07:28:00 GMT\r\nConnection: close\r\n\r\n") catch return;
    drainUntilClose(&c.stream);
}

test "httpc post: Retry-After is readable from onResponse" {
    var gpa_state = std.heap.GeneralPurposeAllocator(.{ .thread_safe = true }){};
    defer if (gpa_state.deinit() == .leak) @panic("memory leak");
    const alloc = gpa_state.allocator();

    var mock = try Mock.start(alloc);
    try mock.spawn(mock503RetryAfterMain);

    var evp = try evport.EvPort.init(alloc);
    defer evp.deinit();
    var ctx = Ctx{ .alloc = alloc };
    const hnd = harness(&ctx);
    defer ctx.deinit();

    const url = try std.fmt.allocPrint(alloc, "http://127.0.0.1:{d}/v1/chat/completions", .{mock.port()});
    defer alloc.free(url);
    const target = try http.parseUrl(url);
    const body = "{}";
    const req = try httpc.buildRequest(alloc, "POST", target.path, target.host, "text/event-stream", "application/json", &.{}, body);
    const conn = try httpc.Conn.startPostStream(alloc, &evp, hnd, target, req, null);
    try runToDone(&evp, &ctx);
    reap(conn);

    try std.testing.expectEqual(@as(u16, 503), ctx.resp_status.?);
    try std.testing.expectEqualStrings("busy", ctx.resp_body.?);
    try std.testing.expectEqualStrings("7", ctx.resp_retry_after.?);

    mock.join();
}

test "httpc post stream: Retry-After is readable from onStreamHead" {
    var gpa_state = std.heap.GeneralPurposeAllocator(.{ .thread_safe = true }){};
    defer if (gpa_state.deinit() == .leak) @panic("memory leak");
    const alloc = gpa_state.allocator();

    var mock = try Mock.start(alloc);
    try mock.spawn(mockSseRetryAfterMain);

    var evp = try evport.EvPort.init(alloc);
    defer evp.deinit();
    var ctx = Ctx{ .alloc = alloc, .proceed = false };
    const hnd = harness(&ctx);
    defer ctx.deinit();

    const url = try std.fmt.allocPrint(alloc, "http://127.0.0.1:{d}/v1/messages", .{mock.port()});
    defer alloc.free(url);
    const target = try http.parseUrl(url);
    const body = "{}";
    const req = try httpc.buildRequest(alloc, "POST", target.path, target.host, "text/event-stream", "application/json", &.{}, body);
    const conn = try httpc.Conn.startPostStream(alloc, &evp, hnd, target, req, null);
    try runToDone(&evp, &ctx);
    reap(conn);

    try std.testing.expectEqual(@as(u16, 429), ctx.head_status.?);
    try std.testing.expectEqualStrings("Wed, 21 Oct 2026 07:28:00 GMT", ctx.head_retry_after.?);

    mock.join();
}

test "httpc post: connect failure surfaces via onEnd" {
    var gpa_state = std.heap.GeneralPurposeAllocator(.{ .thread_safe = true }){};
    defer if (gpa_state.deinit() == .leak) @panic("memory leak");
    const alloc = gpa_state.allocator();

    // Find a port nothing listens on.
    const addr = try std.net.Address.parseIp4("127.0.0.1", 0);
    var server = try addr.listen(.{});
    const port = server.listen_address.getPort();
    server.deinit();

    var evp = try evport.EvPort.init(alloc);
    defer evp.deinit();
    var ctx = Ctx{ .alloc = alloc };
    const hnd = harness(&ctx);
    defer ctx.deinit();

    const url = try std.fmt.allocPrint(alloc, "http://127.0.0.1:{d}/mcp", .{port});
    defer alloc.free(url);
    const target = try http.parseUrl(url);

    const line = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}";
    const req = try httpc.buildRequest(alloc, "POST", target.path, target.host, "application/json, text/event-stream", "application/json", &.{}, line);
    // Loopback refusal is timing-dependent: connect() may fail
    // synchronously (startPost errors) instead of EINPROGRESS-then-onEnd.
    const conn = httpc.Conn.startPost(alloc, &evp, hnd, target, req, "1", line, null) catch |err| {
        try std.testing.expectEqual(httpc.Error.ConnectFailed, err);
        return;
    };
    try runToDone(&evp, &ctx);
    reap(conn);

    try std.testing.expect(ctx.ended);
    try std.testing.expectEqual(error.ConnectFailed, ctx.end_err.?);
}

test "httpc connect: a refused address falls back to the next one" {
    const alloc = std.testing.allocator;
    var mock = try Mock.startOnLastLocalhost(alloc) orelse return error.SkipZigTest;
    try mock.spawn(mockJsonMain);
    defer mock.releaseAndJoin();

    var evp = try evport.EvPort.init(alloc);
    defer evp.deinit();
    var ctx = Ctx{ .alloc = alloc };
    defer ctx.deinit();

    const target: http.Target = .{ .secure = false, .host = "localhost", .port = mock.port(), .path = "/" };
    const req = try httpc.buildRequest(alloc, "POST", target.path, target.host, "application/json", "application/json", &.{}, "{}");
    const conn = try httpc.Conn.startPost(alloc, &evp, harness(&ctx), target, req, "1", "{}", null);
    defer reap(conn);
    try runToDone(&evp, &ctx);

    try std.testing.expectEqual(null, ctx.end_err);
    try std.testing.expectEqual(200, ctx.resp_status);
    try std.testing.expectEqual(null, conn.addrs.list);
}

test "syncreq: ConnectFailed once every address refused" {
    const alloc = std.testing.allocator;
    var mock = try Mock.startOnLastLocalhost(alloc) orelse return error.SkipZigTest;
    const target: http.Target = .{ .secure = false, .host = "localhost", .port = mock.port(), .path = "/" };
    mock.join(); // closes the listener

    try std.testing.expectError(error.ConnectFailed, syncreq.request(alloc, "GET", target, "application/json", null, &.{}, null, null));
}

// Request buffer ownership. std.testing.allocator fails a test that leaks
// or frees twice.

fn mockCloseMain(mock: *Mock) void {
    var c = mock.server.accept() catch return;
    defer sockClose(&c.stream);
    var req = readRequest(mock.alloc, &c.stream) catch return;
    req.deinit(mock.alloc);
}

test "syncreq: a request that fails after connecting frees its buffer once" {
    const alloc = std.testing.allocator;
    var mock = try Mock.start(alloc);
    try mock.spawn(mockCloseMain);
    defer mock.releaseAndJoin();

    const target: http.Target = .{ .secure = false, .host = "127.0.0.1", .port = mock.port(), .path = "/" };
    const result = syncreq.request(alloc, "GET", target, "application/json", null, &.{}, null, null);
    if (result) |resp| {
        var r = resp;
        r.deinit(alloc);
        return error.TestExpectedError;
    } else |_| {}
}

test "httpc start: every allocation failure frees the request once" {
    const alloc = std.testing.allocator;
    const addr = try std.net.Address.parseIp4("127.0.0.1", 0);
    var server = try addr.listen(.{});
    defer server.deinit();
    const target: http.Target = .{ .secure = false, .host = "127.0.0.1", .port = server.listen_address.getPort(), .path = "/" };

    const fail_index_max = 32;
    for (0..fail_index_max) |fail_index| {
        var evp = try evport.EvPort.init(alloc);
        defer evp.deinit();
        var ctx = Ctx{ .alloc = alloc };
        defer ctx.deinit();

        var failing = std.testing.FailingAllocator.init(alloc, .{});
        const fa = failing.allocator();
        const req = try httpc.buildRequest(fa, "POST", target.path, target.host, "application/json", "application/json", &.{}, "{}");
        failing.fail_index = failing.alloc_index + fail_index;

        const conn = httpc.Conn.startPost(fa, &evp, harness(&ctx), target, req, "1", "{}", null) catch {
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            continue;
        };
        reap(conn);
        try std.testing.expect(fail_index >= 3); // id, line and conn each failed once
        return;
    }
    return error.TestUnexpectedResult;
}

const IdleCtx = struct {
    responses: u8 = 0,
    failed: bool = false,

    fn onResponse(ctx: *anyopaque, conn: *httpc.Conn, resp: http.Response) void {
        const self: *IdleCtx = @ptrCast(@alignCast(ctx));
        var r = resp;
        r.deinit(conn.alloc);
        self.responses += 1;
        conn.makeIdle();
    }

    fn onEnd(ctx: *anyopaque, conn: *httpc.Conn, _: ?anyerror) void {
        const self: *IdleCtx = @ptrCast(@alignCast(ctx));
        self.failed = true;
        conn.close();
    }

    fn pump(self: *IdleCtx, evp: *evport.EvPort, responses: u8) !void {
        var events: [16]evport.Event = undefined;
        while (self.responses < responses and !self.failed) {
            const n = try evp.wait(&events, 10_000);
            if (n == 0) return error.TestTimedOut;
            for (events[0..n]) |ev| {
                const conn: *httpc.Conn = @ptrCast(@alignCast(ev.udata orelse continue));
                conn.onEvent(ev);
            }
        }
        try std.testing.expect(!self.failed);
    }
};

fn mockTwoResponsesMain(mock: *Mock) void {
    var c = mock.server.accept() catch return;
    defer sockClose(&c.stream);
    for (0..2) |_| {
        var req = readRequest(mock.alloc, &c.stream) catch return;
        req.deinit(mock.alloc);
        writeAll(&c.stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}") catch return;
    }
    drainUntilClose(&c.stream);
}

test "httpc reuse: the new request replaces the previous buffer" {
    const alloc = std.testing.allocator;
    var mock = try Mock.start(alloc);
    try mock.spawn(mockTwoResponsesMain);
    defer mock.releaseAndJoin();

    var evp = try evport.EvPort.init(alloc);
    defer evp.deinit();
    var ctx: IdleCtx = .{};
    const handler: httpc.Handler = .{
        .ctx = &ctx,
        .onResponse = IdleCtx.onResponse,
        .onStreamHead = onStreamHead,
        .onEvent = onEvent,
        .onEnd = IdleCtx.onEnd,
    };
    const target: http.Target = .{ .secure = false, .host = "127.0.0.1", .port = mock.port(), .path = "/" };

    const first = try httpc.buildRequest(alloc, "POST", target.path, target.host, "application/json", "application/json", &.{}, "{}");
    const conn = try httpc.Conn.startPost(alloc, &evp, handler, target, first, null, null, null);
    defer reap(conn);
    try ctx.pump(&evp, 1);

    const second = try httpc.buildRequest(alloc, "POST", target.path, target.host, "application/json", "application/json", &.{}, "{}");
    try conn.reuseForPost(second, null, "{}");
    try ctx.pump(&evp, 2);
}
