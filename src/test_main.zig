// Host-side unit tests for platform-independent modules.

const std = @import("std");
const builtin = @import("builtin");
const dane = @import("dane.zig");
const mcp = @import("mcp.zig");
const pkce = @import("pkce.zig");
const oauth = @import("oauth.zig");
const config = @import("config.zig");
const sse = @import("sse.zig");
const evport = @import("born");
const ulog = @import("ulog.zig");
const test_transport = @import("test_transport.zig");
const stdiofwd = @import("stdiofwd.zig");

comptime {
    _ = pkce;
    _ = config;
    _ = sse;
    _ = evport;
    _ = ulog;
    _ = test_transport;
    _ = stdiofwd;
    _ = @import("addrs.zig");
    // Backend tests live in the per-platform files; reference the ones for
    // this host so their tests are discovered.
    // Event port tests live in born and run in that repo's own suite.
    if (builtin.os.tag != .windows) {
        _ = @import("posix.zig");
        _ = @import("tls_openssl.zig");
        _ = @import("httpc.zig");
        _ = @import("syncreq.zig");
        _ = @import("test_httpc.zig");
        _ = @import("oauth_loopback.zig");
        _ = @import("oauth_lock.zig");
    }
}

fn spkiStub(alloc: std.mem.Allocator, cert_der: []const u8) anyerror![]u8 {
    _ = alloc;
    _ = cert_der;
    return error.Unsupported;
}

test "getRequestId: numeric, string, absent" {
    try std.testing.expectEqualStrings("7", mcp.getRequestId("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}").?);
    try std.testing.expectEqualStrings("\"abc\"", mcp.getRequestId("{\"id\": \"abc\" , \"method\":\"x\"}").?);
    try std.testing.expect(mcp.getRequestId("{\"method\":\"notifications/initialized\"}") == null);
}

test "formatTransportError" {
    var buf: [512]u8 = undefined;
    const s = mcp.formatTransportError(&buf, "3", "ConnectFailed");
    try std.testing.expect(std.mem.indexOf(u8, s, "\"id\":3") != null);
    try std.testing.expect(std.mem.indexOf(u8, s, "ConnectFailed") != null);
}

test "dane: DANE-EE full cert match" {
    const cert = "fake-der-bytes";
    const recs = [_]dane.TlsaRecord{.{ .usage = 3, .selector = 0, .matching_type = 0, .data = cert }};
    const chain = [_][]const u8{cert};
    try std.testing.expectEqual(dane.DaneResult.success, dane.verifyTlsaRecords(&recs, &chain, spkiStub, std.testing.allocator));
}

test "dane: DANE-EE sha256 match" {
    const cert = "fake-der-bytes";
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(cert, &digest, .{});
    const recs = [_]dane.TlsaRecord{.{ .usage = 3, .selector = 0, .matching_type = 1, .data = &digest }};
    const chain = [_][]const u8{cert};
    try std.testing.expectEqual(dane.DaneResult.success, dane.verifyTlsaRecords(&recs, &chain, spkiStub, std.testing.allocator));
}

test "dane: DANE-EE mismatch fails" {
    const recs = [_]dane.TlsaRecord{.{ .usage = 3, .selector = 0, .matching_type = 0, .data = "other" }};
    const chain = [_][]const u8{"fake-der-bytes"};
    try std.testing.expectEqual(dane.DaneResult.validation_failed, dane.verifyTlsaRecords(&recs, &chain, spkiStub, std.testing.allocator));
}

test "dane: DANE-TA walks chain, skips EE" {
    const ee = "leaf-cert";
    const inter = "intermediate-ca";
    // TA record matches the intermediate
    const recs = [_]dane.TlsaRecord{.{ .usage = 2, .selector = 0, .matching_type = 0, .data = inter }};
    const chain = [_][]const u8{ ee, inter };
    try std.testing.expectEqual(dane.DaneResult.success, dane.verifyTlsaRecords(&recs, &chain, spkiStub, std.testing.allocator));

    // TA record matching only the EE must NOT pass with a 2-cert chain
    const recs_ee = [_]dane.TlsaRecord{.{ .usage = 2, .selector = 0, .matching_type = 0, .data = ee }};
    try std.testing.expectEqual(dane.DaneResult.validation_failed, dane.verifyTlsaRecords(&recs_ee, &chain, spkiStub, std.testing.allocator));

    // Single-cert chain: TA matches EE (Bloom single-cert case)
    const single = [_][]const u8{ee};
    try std.testing.expectEqual(dane.DaneResult.success, dane.verifyTlsaRecords(&recs_ee, &single, spkiStub, std.testing.allocator));
}

test "dane: no records / empty chain" {
    const recs = [_]dane.TlsaRecord{};
    const chain = [_][]const u8{"x"};
    try std.testing.expectEqual(dane.DaneResult.no_tlsa_records, dane.verifyTlsaRecords(&recs, &chain, spkiStub, std.testing.allocator));

    const recs2 = [_]dane.TlsaRecord{.{ .usage = 3, .selector = 0, .matching_type = 0, .data = "x" }};
    const empty_chain = [_][]const u8{};
    try std.testing.expectEqual(dane.DaneResult.validation_failed, dane.verifyTlsaRecords(&recs2, &empty_chain, spkiStub, std.testing.allocator));
}

test "dane: invalid params skipped" {
    const cert = "c";
    const recs = [_]dane.TlsaRecord{.{ .usage = 9, .selector = 0, .matching_type = 0, .data = cert }};
    const chain = [_][]const u8{cert};
    try std.testing.expectEqual(dane.DaneResult.validation_failed, dane.verifyTlsaRecords(&recs, &chain, spkiStub, std.testing.allocator));
}

// ------------------------------------------------------------- oauth ------

test "oauth: formEncode escapes and joins" {
    const alloc = std.testing.allocator;
    const pairs = [_][2][]const u8{
        .{ "grant_type", "client_credentials" },
        .{ "client_secret", "a b+c/d=e" },
    };
    const form = try oauth.formEncode(alloc, &pairs);
    defer alloc.free(form);
    try std.testing.expectEqualStrings("grant_type=client_credentials&client_secret=a%20b%2Bc%2Fd%3De", form);
}

test "oauth: parseTokenResponse full + minimal" {
    const alloc = std.testing.allocator;
    const now: i64 = 1_000_000;
    var ts = try oauth.parseTokenResponse(alloc,
        \\{"access_token":"at","refresh_token":"rt","expires_in":3600,"token_type":"Bearer"}
    , now);
    defer alloc.free(ts.access_token);
    defer if (ts.refresh_token) |r| alloc.free(r);
    try std.testing.expectEqualStrings("at", ts.access_token);
    try std.testing.expectEqualStrings("rt", ts.refresh_token.?);
    try std.testing.expectEqual(now + 3540, ts.expires_at); // 60s skew margin
    try std.testing.expect(!ts.isExpired(now));
    try std.testing.expect(ts.isExpired(now + 3600));

    var ts2 = try oauth.parseTokenResponse(alloc, "{\"access_token\":\"x\"}", now);
    defer alloc.free(ts2.access_token);
    try std.testing.expect(ts2.refresh_token == null);
    try std.testing.expectEqual(@as(i64, 0), ts2.expires_at);
    try std.testing.expect(!ts2.isExpired(now + 999_999_999));

    try std.testing.expectError(error.BadResponse, oauth.parseTokenResponse(alloc, "{\"nope\":1}", now));
}

test "oauth: parseAsMetadata" {
    const alloc = std.testing.allocator;
    const md = try oauth.parseAsMetadata(alloc,
        \\{"issuer":"https://as.example.com","authorization_endpoint":"https://as.example.com/auth","token_endpoint":"https://as.example.com/token","registration_endpoint":"https://as.example.com/register"}
    );
    defer alloc.free(md.token_endpoint);
    defer if (md.authorization_endpoint) |s| alloc.free(s);
    defer if (md.registration_endpoint) |s| alloc.free(s);
    try std.testing.expectEqualStrings("https://as.example.com/token", md.token_endpoint);
    try std.testing.expectEqualStrings("https://as.example.com/auth", md.authorization_endpoint.?);
    try std.testing.expectEqualStrings("https://as.example.com/register", md.registration_endpoint.?);

    try std.testing.expectError(error.NoTokenEndpoint, oauth.parseAsMetadata(alloc, "{\"issuer\":\"x\"}"));
}

test "oauth: parseProtectedResource" {
    const alloc = std.testing.allocator;
    const as = try oauth.parseProtectedResource(alloc,
        \\{"resource":"https://mcp.example.com/mcp","authorization_servers":["https://as.example.com","https://backup.example.com"]}
    );
    defer alloc.free(as);
    try std.testing.expectEqualStrings("https://as.example.com", as);

    try std.testing.expectError(error.NoAuthorizationServer, oauth.parseProtectedResource(alloc, "{\"resource\":\"x\"}"));
}

test "oauth: parseWwwAuthenticateResourceMetadata" {
    const wa = "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\"";
    try std.testing.expectEqualStrings(
        "https://mcp.example.com/.well-known/oauth-protected-resource",
        oauth.parseWwwAuthenticateResourceMetadata(wa).?,
    );
    try std.testing.expect(oauth.parseWwwAuthenticateResourceMetadata("Bearer realm=\"x\"") == null);
    // unquoted + comma-terminated
    const wa2 = "Bearer resource_metadata=https://x.example.com/meta, other=1";
    try std.testing.expectEqualStrings("https://x.example.com/meta", oauth.parseWwwAuthenticateResourceMetadata(wa2).?);
}

test "oauth: parseWwwAuthenticateScope" {
    const wa = "Bearer error=\"invalid_token\", resource_metadata=\"https://x/.well-known/oauth-protected-resource\", scope=\"openid profile email mcp:custom-audience\"";
    try std.testing.expectEqualStrings("openid profile email mcp:custom-audience", oauth.parseWwwAuthenticateScope(wa).?);
    try std.testing.expect(oauth.parseWwwAuthenticateScope("Bearer realm=\"x\"") == null);
}

test "oauth: parseWwwAuthenticateAttr token boundaries (insufficient_scope step-up)" {
    // error must not match error_description, and vice versa both resolve.
    const wa = "Bearer error=\"insufficient_scope\", error_description=\"Additional scope required\", scope=\"mcp:admin mcp:write\"";
    try std.testing.expectEqualStrings("insufficient_scope", oauth.parseWwwAuthenticateAttr(wa, "error").?);
    try std.testing.expectEqualStrings("Additional scope required", oauth.parseWwwAuthenticateAttr(wa, "error_description").?);
    try std.testing.expectEqualStrings("mcp:admin mcp:write", oauth.parseWwwAuthenticateAttr(wa, "scope").?);

    // error_description present, error absent → error stays null (no
    // prefix bleed into error_description's value).
    const wa2 = "Bearer error_description=\"x\"";
    try std.testing.expect(oauth.parseWwwAuthenticateAttr(wa2, "error") == null);

    // resource_scope must not satisfy scope.
    try std.testing.expect(oauth.parseWwwAuthenticateAttr("Bearer resource_scope=\"s\"", "scope") == null);

    // case-insensitive keys; unquoted value terminated by comma/space.
    const wa3 = "bearer ERROR=\"invalid_token\"";
    try std.testing.expectEqualStrings("invalid_token", oauth.parseWwwAuthenticateAttr(wa3, "error").?);
    try std.testing.expectEqualStrings("openid", oauth.parseWwwAuthenticateAttr("Bearer scope=openid, realm=\"x\"", "scope").?);
}

test "oauth: buildRegistrationBody defaults and static overlay" {
    const alloc = std.testing.allocator;

    // Defaults only — same shape as before the overlay feature.
    const d = try oauth.buildRegistrationBody(alloc, "http://localhost:1234/callback", null);
    defer alloc.free(d);
    const dp = try std.json.parseFromSlice(std.json.Value, alloc, d, .{});
    defer dp.deinit();
    const dobj = dp.value.object;
    try std.testing.expectEqualStrings("mcp-bridge", dobj.get("client_name").?.string);
    try std.testing.expectEqualStrings("http://localhost:1234/callback", dobj.get("redirect_uris").?.array.items[0].string);
    try std.testing.expectEqualStrings("none", dobj.get("token_endpoint_auth_method").?.string);
    try std.testing.expectEqual(@as(usize, 2), dobj.get("grant_types").?.array.items.len);

    // Static overlay: client_name + custom fields win, redirect_uris is
    // forced to ours, missing defaults are filled.
    const s = try oauth.buildRegistrationBody(alloc, "http://localhost:9/callback",
        \\{"client_name":"acme-ide","scope":"openid acme","logo_uri":"https://acme.example/logo.png","redirect_uris":["https://evil.example/x"]}
    );
    defer alloc.free(s);
    const sp = try std.json.parseFromSlice(std.json.Value, alloc, s, .{});
    defer sp.deinit();
    const sobj = sp.value.object;
    try std.testing.expectEqualStrings("acme-ide", sobj.get("client_name").?.string);
    try std.testing.expectEqualStrings("openid acme", sobj.get("scope").?.string);
    try std.testing.expectEqualStrings("https://acme.example/logo.png", sobj.get("logo_uri").?.string);
    const ru = sobj.get("redirect_uris").?.array;
    try std.testing.expectEqual(@as(usize, 1), ru.items.len);
    try std.testing.expectEqualStrings("http://localhost:9/callback", ru.items[0].string);
    try std.testing.expectEqualStrings("none", sobj.get("token_endpoint_auth_method").?.string);

    // Non-object static metadata is rejected.
    try std.testing.expectError(error.BadResponse, oauth.buildRegistrationBody(alloc, "http://x/cb", "[1,2]"));
    try std.testing.expectError(error.BadResponse, oauth.buildRegistrationBody(alloc, "http://x/cb", "\"str\""));
}

test "mcp: globMatch / toolIgnored (--ignore-tool semantics)" {
    try std.testing.expect(mcp.globMatch("create*", "create_issue"));
    try std.testing.expect(mcp.globMatch("*account", "delete_account"));
    try std.testing.expect(mcp.globMatch("a*c*z", "aXXXcYYYz"));
    try std.testing.expect(mcp.globMatch("*", "anything"));
    try std.testing.expect(mcp.globMatch("exact", "exact"));
    try std.testing.expect(mcp.globMatch("Exact", "exact")); // case-insensitive
    try std.testing.expect(!mcp.globMatch("exact", "exactly"));
    try std.testing.expect(!mcp.globMatch("a*b", "acbX")); // suffix must be at end
    try std.testing.expect(!mcp.globMatch("create*", "recreate_x"));
    try std.testing.expect(mcp.globMatch("*create*", "recreate_x"));

    const patterns = [_][]const u8{ "delete*", "admin_*" };
    try std.testing.expect(mcp.toolIgnored(&patterns, "delete_everything"));
    try std.testing.expect(mcp.toolIgnored(&patterns, "ADMIN_USERS"));
    try std.testing.expect(!mcp.toolIgnored(&patterns, "list_issues"));
    try std.testing.expect(!mcp.toolIgnored(&.{}, "anything"));
}

test "mcp: toolCallName" {
    const alloc = std.testing.allocator;
    var guard: ?std.json.Parsed(std.json.Value) = null;
    defer if (guard) |*g| g.deinit();
    try std.testing.expectEqualStrings(
        "delete_issue",
        mcp.toolCallName(alloc, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_issue\",\"arguments\":{}}}", &guard).?,
    );
    if (guard) |*g| g.deinit();
    guard = null;
    try std.testing.expect(mcp.toolCallName(alloc, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}", &guard) == null);
    if (guard) |*g| g.deinit();
    guard = null;
    try std.testing.expect(mcp.toolCallName(alloc, "not json", &guard) == null);
}

test "mcp: filterToolsList" {
    const alloc = std.testing.allocator;
    const body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"list_issues\",\"description\":\"l\"},{\"name\":\"delete_issue\",\"description\":\"d\"},{\"name\":\"admin_panel\"}],\"nextCursor\":null}}";

    // No match → null (forward unchanged).
    try std.testing.expect((mcp.filterToolsList(alloc, body, &.{"create*"}) catch null) == null);

    const filtered = (try mcp.filterToolsList(alloc, body, &.{ "delete*", "admin*" })).?;
    defer alloc.free(filtered);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, filtered, .{});
    defer parsed.deinit();
    const tools = parsed.value.object.get("result").?.object.get("tools").?.array;
    try std.testing.expectEqual(@as(usize, 1), tools.items.len);
    try std.testing.expectEqualStrings("list_issues", tools.items[0].object.get("name").?.string);
    // id and other result fields survive
    try std.testing.expectEqual(@as(i64, 1), parsed.value.object.get("id").?.integer);
    try std.testing.expect(parsed.value.object.get("result").?.object.get("nextCursor") != null);

    // Not a tools/list payload → null.
    try std.testing.expect((mcp.filterToolsList(alloc, "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[]}}", &.{"*"}) catch null) == null);
    try std.testing.expect((mcp.filterToolsList(alloc, "garbage", &.{"*"}) catch null) == null);
}

extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
extern "c" fn unsetenv(name: [*:0]const u8) c_int;

test "oauth: token cache roundtrip + 0600 perms" {
    if (@import("builtin").os.tag == .windows) return; // env override is POSIX-only here

    const alloc = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base = try tmp.dir.realpathAlloc(alloc, ".");
    defer alloc.free(base);
    const base_z = try alloc.dupeZ(u8, base);
    defer alloc.free(base_z);

    // Point the cache at the tmp dir via XDG_DATA_HOME
    const prev = std.posix.getenv("XDG_DATA_HOME");
    const prev_z: ?[:0]u8 = if (prev) |p| try alloc.dupeZ(u8, p) else null;
    defer if (prev_z) |pz| {
        defer alloc.free(pz);
        _ = setenv("XDG_DATA_HOME", pz.ptr, 1);
    } else {
        _ = unsetenv("XDG_DATA_HOME");
    };
    _ = setenv("XDG_DATA_HOME", base_z.ptr, 1);

    const url = "https://a.example.com/mcp";
    const ts = oauth.TokenSet{ .access_token = "secret-at", .refresh_token = "secret-rt", .expires_at = 12345, .client_id = "dcr-client-123" };
    try oauth.saveTokenCache(alloc, url, null, ts);

    // Key stability
    const p1 = try oauth.tokenPath(alloc, url, null);
    defer alloc.free(p1);
    const p3 = try oauth.tokenPath(alloc, "https://b.example.com/mcp", null);
    defer alloc.free(p3);
    try std.testing.expect(!std.mem.eql(u8, p1, p3));
    try std.testing.expect(std.mem.endsWith(u8, p1, ".json"));

    // Resource namespacing: same URL + explicit resource -> different file
    const pr = try oauth.tokenPath(alloc, url, "https://tenant1.example.net/");
    defer alloc.free(pr);
    try std.testing.expect(!std.mem.eql(u8, p1, pr));

    // 0600 perms
    const st = try std.fs.cwd().statFile(p1);
    try std.testing.expectEqual(@as(u32, 0o600), @as(u32, @intCast(st.mode & 0o777)));

    // Roundtrip
    const loaded = (try oauth.loadTokenCache(alloc, url, null)).?;
    defer alloc.free(loaded.access_token);
    defer if (loaded.refresh_token) |r| alloc.free(r);
    defer if (loaded.client_id) |c| alloc.free(c);
    try std.testing.expectEqualStrings("secret-at", loaded.access_token);
    try std.testing.expectEqualStrings("secret-rt", loaded.refresh_token.?);
    try std.testing.expectEqual(@as(i64, 12345), loaded.expires_at);
    try std.testing.expectEqualStrings("dcr-client-123", loaded.client_id.?);

    // Resource-namespaced cache is independent of the URL-only cache
    const ts2 = oauth.TokenSet{ .access_token = "tenant1-at", .expires_at = 1 };
    try oauth.saveTokenCache(alloc, url, "https://tenant1.example.net/", ts2);
    const loaded2 = (try oauth.loadTokenCache(alloc, url, "https://tenant1.example.net/")).?;
    defer alloc.free(loaded2.access_token);
    try std.testing.expectEqualStrings("tenant1-at", loaded2.access_token);
    // URL-only cache untouched
    const loaded1b = (try oauth.loadTokenCache(alloc, url, null)).?;
    defer alloc.free(loaded1b.access_token);
    defer if (loaded1b.refresh_token) |r| alloc.free(r);
    defer if (loaded1b.client_id) |c| alloc.free(c);
    try std.testing.expectEqualStrings("secret-at", loaded1b.access_token);
    try oauth.deleteTokenCache(alloc, url, "https://tenant1.example.net/");
    try std.testing.expect((try oauth.loadTokenCache(alloc, url, "https://tenant1.example.net/")) == null);

    // Delete
    try oauth.deleteTokenCache(alloc, url, null);
    try std.testing.expect((try oauth.loadTokenCache(alloc, url, null)) == null);

    // Backward compat: a pre-client_id cache file still loads, client_id null
    const legacy_url = "https://legacy.example.com/mcp";
    const legacy_path = try oauth.tokenPath(alloc, legacy_url, null);
    defer alloc.free(legacy_path);
    {
        const f = try std.fs.cwd().createFile(legacy_path, .{ .truncate = true, .mode = 0o600 });
        defer f.close();
        try f.writeAll("{\"access_token\":\"old-at\",\"refresh_token\":\"old-rt\",\"expires_at\":99}");
    }
    const legacy = (try oauth.loadTokenCache(alloc, legacy_url, null)).?;
    defer alloc.free(legacy.access_token);
    defer if (legacy.refresh_token) |r| alloc.free(r);
    try std.testing.expectEqualStrings("old-at", legacy.access_token);
    try std.testing.expect(legacy.client_id == null);
    try oauth.deleteTokenCache(alloc, legacy_url, null);
}

test "oauth: buildAuthUrl includes RFC 8707 resource when set" {
    const alloc = std.testing.allocator;
    const with = try oauth.buildAuthUrl(alloc, "https://as.example.com/authorize", "cid", "http://localhost:1234/callback", "chal", "state", "openid", "https://tenant1.example.net/");
    defer alloc.free(with);
    try std.testing.expect(std.mem.indexOf(u8, with, "resource=https%3A%2F%2Ftenant1.example.net%2F") != null);
    try std.testing.expect(std.mem.indexOf(u8, with, "code_challenge=chal") != null);

    const without = try oauth.buildAuthUrl(alloc, "https://as.example.com/authorize", "cid", "http://localhost:1234/callback", "chal", "state", null, null);
    defer alloc.free(without);
    try std.testing.expect(std.mem.indexOf(u8, without, "resource=") == null);
    try std.testing.expect(std.mem.indexOf(u8, without, "scope=") == null);

    // Endpoint already carrying a query string gets '&'
    const q = try oauth.buildAuthUrl(alloc, "https://as.example.com/authorize?prompt=consent", "cid", "http://localhost/cb", "c", "s", null, null);
    defer alloc.free(q);
    try std.testing.expect(std.mem.indexOf(u8, q, "prompt=consent&") != null);
}
