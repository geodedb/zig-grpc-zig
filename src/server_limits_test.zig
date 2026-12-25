// What one client, or one user of a shared connection, can cost the others.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const auth = @import("features/auth.zig");
const transport = @import("transport.zig");
const GrpcServer = @import("server.zig").GrpcServer;

const Client = support.Client;
const TestServer = support.TestServer;

fn echoHandler(request: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    try trans.writeMessage(request);
}

var gate: std.Io.Event = .unset;

fn gatedHandler(request: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    try gate.wait(trans.io);
    try trans.writeMessage(request);
}

fn echoServer(require_auth: bool) !*GrpcServer {
    const s = try TestServer.create();
    s.require_auth = require_auth;
    try s.handlers.append(s.allocator, .{ .name = "/Echo", .handler_fn = echoHandler });
    try s.handlers.append(s.allocator, .{ .name = "/Gated", .handler_fn = gatedHandler });
    return s;
}

/// A token the test servers accept. Caller frees.
fn validToken() ![]u8 {
    var signer = auth.Auth.init(testing.allocator, support.TEST_SECRET);
    return signer.generateToken("user", 3600);
}

/// One call with a valid token that must succeed.
fn expectEcho(c: *Client, sid: u31) !void {
    const token = try validToken();
    defer testing.allocator.free(token);
    const m = try support.grpcMessage(c.a, "hello");
    defer c.a.free(m);
    try c.headers(sid, "/Echo", &.{.{ "authorization", token }}, false);
    try c.data(sid, m, true);
    const r = try c.await(sid);
    try testing.expectEqual(@as(?u8, 0), r.status);
    try testing.expectEqualStrings("hello", r.message());
}

test "a connection outlives any number of early refusals" {
    var ts = try TestServer.start(try echoServer(true));
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    try expectEcho(&c, 1);
    var sid: u31 = 3;
    while (sid < 3 + 2 * 1500) : (sid += 2) {
        try c.headers(sid, "/Echo", &.{}, false);
        try testing.expectEqual(@as(?u8, 16), (try c.await(sid)).status);
    }
    // Frames that were on their way are ignored, also on the streams that
    // were refused first. Their bytes go back to the connection's window.
    try c.data(3, "late", false);
    try c.data(3, "late", true);
    var trailers: std.ArrayList(u8) = .empty;
    defer trailers.deinit(c.a);
    try support.appendField(c.a, &trailers, "x", "y");
    try c.frame(.HEADERS, support.FF.END_HEADERS | support.FF.END_STREAM, 5, trailers.items);
    try c.windowUpdate(7, 1);
    try c.frame(.RST_STREAM, 0, 9, &.{ 0, 0, 0, 8 });
    try expectEcho(&c, sid);
    try testing.expectEqual(@as(?u32, null), c.goaway);
}

test "a connection that only sends refused calls is closed" {
    var ts = try TestServer.start(try echoServer(true));
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    var sid: u31 = 1;
    while (sid < 2 * 2100) : (sid += 2) c.headers(sid, "/Echo", &.{}, true) catch break;
    try c.awaitClose();
}

test "refused calls do not end a connection that others use" {
    var ts = try TestServer.start(try echoServer(true));
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    try expectEcho(&c, 1);
    var sid: u31 = 3;
    while (sid < 2 * 2100) : (sid += 2) try c.headers(sid, "/Echo", &.{}, true);
    try expectEcho(&c, sid);
    try testing.expectEqual(@as(?u32, null), c.goaway);
}

test "a message that cannot be taken ends its own call only" {
    var ts = try TestServer.start(try echoServer(false));
    defer ts.deinit();
    gate.reset();
    defer gate.set(testing.io);
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    const m = try support.grpcMessage(c.a, "one");
    defer c.a.free(m);
    for ([_]u31{ 1, 3 }) |sid| {
        try c.headers(sid, "/Gated", &.{}, false);
        try c.data(sid, m, true);
    }
    try c.headers(5, "/Echo", &.{}, false);
    try c.data(5, "\x00\x00\x40\x00\x01", false); // 4 MiB + 1
    try testing.expectEqual(@as(?u8, 8), (try c.await(5)).status);
    try testing.expectEqual(transport.HTTP2_ERROR_NO_ERROR, try c.awaitReset(5));
    try c.headers(7, "/Echo", &.{}, false);
    try c.data(7, "\x02\x00\x00\x00\x01x", true); // no such flag
    try testing.expectEqual(@as(?u8, 13), (try c.await(7)).status);
    gate.set(testing.io);
    for ([_]u31{ 1, 3 }) |sid| try testing.expectEqualStrings("one", (try c.await(sid)).message());
}
