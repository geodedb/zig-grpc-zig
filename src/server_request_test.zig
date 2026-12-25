// How the server assembles requests from frames: one buffer per stream, one
// message per call, bounded memory.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const auth = @import("features/auth.zig");
const transport = @import("transport.zig");

const Client = support.Client;
const TestServer = support.TestServer;

/// Answers "<path>|<request>".
fn describeHandler(request: []const u8, path: []const u8, trans: *transport.Transport, a: std.mem.Allocator) anyerror!void {
    const out = try std.mem.concat(a, u8, &.{ path, "|", request });
    defer a.free(out);
    try trans.writeMessage(out);
}

var counted_calls: std.atomic.Value(u32) = .init(0);

fn countingHandler(request: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    _ = counted_calls.fetchAdd(1, .monotonic);
    try trans.writeMessage(request);
}

fn describeServer() !*@import("server.zig").GrpcServer {
    const s = try TestServer.create();
    for ([_][]const u8{ "/A", "/B" }) |name|
        try s.handlers.append(s.allocator, .{ .name = name, .handler_fn = describeHandler });
    try s.handlers.append(s.allocator, .{ .name = "/Count", .handler_fn = countingHandler });
    return s;
}

test "requests whose DATA frames interleave keep their own path and message" {
    var ts = try TestServer.start(try describeServer());
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();

    const m1 = try support.grpcMessage(c.a, "first-stream-message");
    defer c.a.free(m1);
    const m3 = try support.grpcMessage(c.a, "third-stream-message");
    defer c.a.free(m3);

    try c.headers(1, "/A", &.{}, false);
    try c.headers(3, "/B", &.{}, false);
    // Cut stream 1 inside the gRPC prefix, stream 3 inside its message.
    try c.data(1, m1[0..3], false);
    try c.data(3, m3[0..9], false);
    try c.data(1, m1[3..12], false);
    try c.data(3, m3[9..], true);
    try c.data(1, m1[12..], true);

    try testing.expectEqualStrings("/B|third-stream-message", (try c.await(3)).message());
    try testing.expectEqualStrings("/A|first-stream-message", (try c.await(1)).message());
}

test "a request is authorized by the token of its own stream" {
    const s = try describeServer();
    s.require_auth = true;
    var ts = try TestServer.start(s);
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();

    var signer = auth.Auth.init(c.a, support.TEST_SECRET);
    const token = try signer.generateToken("user", 3600);
    defer c.a.free(token);
    const m1 = try support.grpcMessage(c.a, "without-token");
    defer c.a.free(m1);
    const m3 = try support.grpcMessage(c.a, "with-token");
    defer c.a.free(m3);

    try c.headers(1, "/A", &.{}, false);
    try c.headers(3, "/B", &.{.{ "authorization", token }}, false);
    // Stream 1 stops inside its message while stream 3 sends all of its own.
    try c.data(1, m1[0..13], false);
    try c.data(3, m3, true);
    try c.data(1, m1[13..], true);

    const r1 = try c.await(1);
    try testing.expectEqual(@as(?u8, 16), r1.status);
    try testing.expectEqualStrings("", r1.message());
    const r3 = try c.await(3);
    try testing.expectEqual(@as(?u8, 0), r3.status);
    try testing.expectEqualStrings("/B|with-token", r3.message());
}

test "a second message on one call is refused, not dropped" {
    var ts = try TestServer.start(try describeServer());
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();

    const one = try support.grpcMessage(c.a, "one");
    defer c.a.free(one);
    const two = try std.mem.concat(c.a, u8, &.{ one, one });
    defer c.a.free(two);

    counted_calls.store(0, .monotonic);
    // Both messages in one frame.
    try c.headers(1, "/Count", &.{}, false);
    try c.data(1, two, true);
    try testing.expectEqual(@as(?u8, 12), (try c.await(1)).status);
    // One frame each.
    try c.headers(3, "/Count", &.{}, false);
    try c.data(3, one, false);
    try c.data(3, one, true);
    try testing.expectEqual(@as(?u8, 12), (try c.await(3)).status);
    try testing.expectEqual(@as(u32, 0), counted_calls.load(.monotonic));
    // The connection still serves calls.
    try c.headers(5, "/Count", &.{}, false);
    try c.data(5, one, true);
    try testing.expectEqualStrings("one", (try c.await(5)).message());
}

test "bytes buffered for incomplete requests are bounded per connection" {
    const s = try describeServer();
    s.max_conn_buffered_bytes = 64 * 1024;
    var ts = try TestServer.start(s);
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();

    const big = try c.a.alloc(u8, 40 * 1024);
    defer c.a.free(big);
    @memset(big, 'x');
    const m = try support.grpcMessage(c.a, big);
    defer c.a.free(m);
    const split = 16 * 1024;

    // Two half-sent requests fit, a third does not.
    inline for (.{ 1, 3 }) |sid| {
        try c.headers(sid, "/Count", &.{}, false);
        try c.data(sid, m[0..split], false);
        try c.data(sid, m[split .. split + 14 * 1024], false);
    }
    try c.headers(5, "/Count", &.{}, false);
    try c.data(5, m[0..split], true);
    try testing.expectEqual(@as(?u8, 8), (try c.await(5)).status);

    // Ending one gives its bytes back.
    try c.frame(.RST_STREAM, 0, 1, &.{ 0, 0, 0, 8 });
    try c.data(3, m[split + 14 * 1024 ..], true);
    try testing.expectEqualStrings(big, (try c.await(3)).message());
    const small = try support.grpcMessage(c.a, big[0 .. 16 * 1024 - 5]);
    defer c.a.free(small);
    try c.headers(7, "/Count", &.{}, false);
    try c.data(7, small, true);
    try testing.expectEqualStrings(small[5..], (try c.await(7)).message());
}

test "frames that cross the server's stream reset leave the connection up" {
    var ts = try TestServer.start(try describeServer());
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    const m = try support.grpcMessage(c.a, "after");
    defer c.a.free(m);

    // Not a valid request: the server resets stream 1.
    try c.headers(1, "/A", &.{.{ "Upper", "case" }}, false);
    // Sent before the client can know. The trailers add an entry to the
    // header table that the next request refers to.
    try c.data(1, "ignored", false);
    var trailers: std.ArrayList(u8) = .empty;
    defer trailers.deinit(c.a);
    try trailers.appendSlice(c.a, &(.{ 0x44, 0x02 } ++ "/B".*)); // :path, indexed
    try c.frame(.HEADERS, support.FF.END_HEADERS | support.FF.END_STREAM, 1, trailers.items);

    var block: std.ArrayList(u8) = .empty;
    defer block.deinit(c.a);
    try support.appendField(c.a, &block, ":method", "POST");
    try support.appendField(c.a, &block, ":scheme", "http");
    try block.append(c.a, 0xbe); // newest table entry
    try support.appendField(c.a, &block, "content-type", "application/grpc");
    try c.frame(.HEADERS, support.FF.END_HEADERS, 3, block.items);
    try c.data(3, m, true);

    try testing.expectEqualStrings("/B|after", (try c.await(3)).message());
    try testing.expectEqual(@as(?u32, transport.HTTP2_ERROR_PROTOCOL_ERROR), (try c.await(1)).rst);
    try testing.expectEqual(@as(?u32, null), c.goaway);
}

test "a refused call is reset and its remaining frames are ignored" {
    var ts = try TestServer.start(try describeServer());
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    const one = try support.grpcMessage(c.a, "one");
    defer c.a.free(one);

    try c.headers(1, "/A", &.{}, false);
    try c.data(1, one, false);
    try c.data(1, one, false);
    try testing.expectEqual(@as(?u8, 12), (try c.await(1)).status);
    try testing.expectEqual(transport.HTTP2_ERROR_NO_ERROR, try c.awaitReset(1));
    // More than the connection window in total: it must be given back.
    const chunk = try c.a.alloc(u8, 16 * 1024);
    defer c.a.free(chunk);
    @memset(chunk, 0);
    var sent: usize = 0;
    while (sent < 2 * 1024 * 1024) : (sent += chunk.len) {
        while (c.conn_credit < chunk.len) try c.step();
        c.conn_credit -= @intCast(chunk.len);
        try c.data(1, chunk, false);
    }
    try c.data(1, "", true);
    try c.headers(3, "/A", &.{}, false);
    try c.data(3, one, true);
    try testing.expectEqualStrings("/A|one", (try c.await(3)).message());
}
