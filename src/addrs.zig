// The resolved addresses of one host, tried in resolver order.
//
// A non-blocking connect usually reports a refusal only after it has started,
// so the caller keeps the cursor until a connect completes and takes the next
// address each time one fails.

const std = @import("std");
const socket = @import("born").socket;

pub const AddressCursor = struct {
    list: ?*std.net.AddressList = null,
    next_index: usize = 0,

    /// Resolve `host`. Blocks in the system resolver.
    pub fn resolve(alloc: std.mem.Allocator, host: []const u8, port: u16) !AddressCursor {
        return .{ .list = try std.net.getAddressList(alloc, host, port) };
    }

    /// The next untried address, or null once all were returned.
    pub fn next(self: *AddressCursor) ?std.net.Address {
        const list = self.list orelse return null;
        if (self.next_index >= list.addrs.len) return null;
        defer self.next_index += 1;
        return list.addrs[self.next_index];
    }

    /// Free the list. Safe to call more than once; next() then returns null.
    pub fn deinit(self: *AddressCursor) void {
        if (self.list) |list| list.deinit();
        self.* = .{};
    }
};

/// `addr` as born's address type, or null for a family born does not connect.
pub fn toBorn(addr: std.net.Address) ?socket.Address {
    return switch (addr.any.family) {
        std.posix.AF.INET => .{ .in = @bitCast(addr.in.sa) },
        std.posix.AF.INET6 => .{ .in6 = @bitCast(addr.in6.sa) },
        else => null,
    };
}

test "AddressCursor: returns each address once, in order" {
    var cursor = try AddressCursor.resolve(std.testing.allocator, "127.0.0.1", 80);
    defer cursor.deinit();
    const addr = cursor.next().?;
    try std.testing.expect(addr.eql(try std.net.Address.parseIp4("127.0.0.1", 80)));
    try std.testing.expect(cursor.next() == null);
    cursor.deinit();
    try std.testing.expect(cursor.next() == null);
}

test "toBorn: keeps family, port and address" {
    const v4 = toBorn(try std.net.Address.parseIp4("192.0.2.7", 8443)).?;
    const v4_want = try socket.Address.parseIp4("192.0.2.7", 8443);
    try std.testing.expectEqual(v4_want.any.family, v4.any.family);
    try std.testing.expectEqual(v4_want.in.port, v4.in.port);
    try std.testing.expectEqual(v4_want.in.addr, v4.in.addr);

    const v6 = toBorn(try std.net.Address.parseIp6("2001:db8::7", 8443)).?;
    const v6_want = try socket.Address.parseIp6("2001:db8::7", 8443);
    try std.testing.expectEqual(v6_want.any.family, v6.any.family);
    try std.testing.expectEqual(v6_want.in6.port, v6.in6.port);
    try std.testing.expectEqualSlices(u8, &v6_want.in6.addr, &v6.in6.addr);
}
