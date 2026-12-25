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

test "a header list past the advertised size resets the stream only" {
    var ts = try TestServer.start(try describeServer());
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    const m = try support.grpcMessage(c.a, "next");
    defer c.a.free(m);

    // One table entry of 3000 bytes, then references to it.
    var block: std.ArrayList(u8) = .empty;
    defer block.deinit(c.a);
    try block.appendSlice(c.a, &(.{ 0x40, 0x01, 'k', 0x7f, 0xb9, 0x16 })); // value length 3000
    try block.appendNTimes(c.a, 'v', 3000);
    try block.appendNTimes(c.a, 0xbe, 4000);
    // The last field enters the table although the list is refused.
    try block.appendSlice(c.a, &(.{ 0x44, 0x02 } ++ "/B".*));
    try c.frame(.HEADERS, support.FF.END_HEADERS, 1, block.items);
    try testing.expectEqual(transport.HTTP2_ERROR_ENHANCE_YOUR_CALM, try c.awaitReset(1));

    block.clearRetainingCapacity();
    try support.appendField(c.a, &block, ":method", "POST");
    try support.appendField(c.a, &block, ":scheme", "http");
    try block.append(c.a, 0xbe);
    try support.appendField(c.a, &block, "content-type", "application/grpc");
    try c.frame(.HEADERS, support.FF.END_HEADERS, 3, block.items);
    try c.data(3, m, true);
    try testing.expectEqualStrings("/B|next", (try c.await(3)).message());
}

test "ambiguous request headers are malformed" {
    var ts = try TestServer.start(try describeServer());
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    const m = try support.grpcMessage(c.a, "12345");
    defer c.a.free(m);

    const cases = [_][]const support.Header{
        &.{ .{ "content-length", "10" }, .{ "content-length", "10" } },
        &.{.{ "content-length", "+10" }},
        &.{.{ "content-length", "1_0" }},
        &.{.{ "content-length", "" }},
        &.{.{ "content-type", "text/plain" }},
        &.{ .{ "authorization", "a" }, .{ "authorization", "b" } },
    };
    var sid: u31 = 1;
    for (cases) |extra| {
        try c.headers(sid, "/A", extra, false);
        try testing.expectEqual(transport.HTTP2_ERROR_PROTOCOL_ERROR, try c.awaitReset(sid));
        sid += 2;
    }
    try c.headers(sid, "/A", &.{.{ "content-length", "10" }}, false);
    try c.data(sid, m, true);
    try testing.expectEqualStrings("/A|12345", (try c.await(sid)).message());
}

test "a request with the wrong content-length does not reach a handler" {
    var ts = try TestServer.start(try describeServer());
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    const m = try support.grpcMessage(c.a, "12345");
    defer c.a.free(m);
    counted_calls.store(0, .monotonic);
    try c.headers(1, "/Count", &.{.{ "content-length", "11" }}, false);
    try c.data(1, m, true);
    try testing.expectEqual(transport.HTTP2_ERROR_PROTOCOL_ERROR, try c.awaitReset(1));
    try testing.expectEqual(@as(u32, 0), counted_calls.load(.monotonic));
}

test "a path longer than the server stores is not a known method" {
    const s = try describeServer();
    const name = "/" ++ "p" ** 255;
    try s.handlers.append(s.allocator, .{ .name = name, .handler_fn = describeHandler });
    var ts = try TestServer.start(s);
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    const m = try support.grpcMessage(c.a, "x");
    defer c.a.free(m);
    try c.headers(1, name ++ "more", &.{}, false);
    try c.data(1, m, true);
    try testing.expectEqual(@as(?u8, 12), (try c.await(1)).status);
    try c.headers(3, name, &.{}, false);
    try c.data(3, m, true);
    try testing.expectEqual(@as(?u8, 0), (try c.await(3)).status);
}

test "a call without a valid token is answered before its body" {
    const s = try describeServer();
    s.require_auth = true;
    var ts = try TestServer.start(s);
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    var signer = auth.Auth.init(c.a, support.TEST_SECRET);

    try c.headers(1, "/A", &.{}, false);
    try testing.expectEqual(@as(?u8, 16), (try c.await(1)).status);
    try testing.expectEqual(transport.HTTP2_ERROR_NO_ERROR, try c.awaitReset(1));
    try c.headers(3, "/A", &.{.{ "authorization", "not-a-token" }}, false);
    try testing.expectEqual(@as(?u8, 16), (try c.await(3)).status);

    // A token of any length the header limit allows is checked as a whole.
    const token = try signer.generateToken("u" ** 1200, 3600);
    defer c.a.free(token);
    const m = try support.grpcMessage(c.a, "x");
    defer c.a.free(m);
    try c.headers(5, "/A", &.{.{ "authorization", token }}, false);
    try c.data(5, m, true);
    try testing.expectEqual(@as(?u8, 0), (try c.await(5)).status);
}

var block_gate: std.Io.Event = .unset;

fn blockingHandler(request: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    try block_gate.wait(trans.io);
    try trans.writeMessage(request);
}

test "queued requests count for the connection's byte limit" {
    const s = try describeServer();
    s.max_conn_buffered_bytes = 40 * 1024;
    try s.handlers.append(s.allocator, .{ .name = "/Block", .handler_fn = blockingHandler });
    var ts = try TestServer.start(s);
    defer ts.deinit();
    block_gate.reset();
    defer block_gate.set(testing.io);
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    const m = try support.grpcMessage(c.a, "q" ** (16 * 1024 - 5));
    defer c.a.free(m);

    // One is being served, one is queued, the third is too much.
    for ([_]u31{ 1, 3, 5 }) |sid| {
        try c.headers(sid, "/Block", &.{}, false);
        try c.data(sid, m, true);
    }
    try testing.expectEqual(@as(?u8, 8), (try c.await(5)).status);
    block_gate.set(testing.io);
    try testing.expectEqualStrings(m[5..], (try c.await(1)).message());
    try testing.expectEqualStrings(m[5..], (try c.await(3)).message());
}

test "a client that resets stream after stream is disconnected" {
    var ts = try TestServer.start(try describeServer());
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    const cancel = [_]u8{ 0, 0, 0, 8 };
    var sid: u31 = 1;
    // Many resets are fine.
    for (0..500) |_| {
        try c.headers(sid, "/A", &.{}, false);
        try c.frame(.RST_STREAM, 0, sid, &cancel);
        sid += 2;
    }
    const m = try support.grpcMessage(c.a, "x");
    defer c.a.free(m);
    try c.headers(sid, "/A", &.{}, false);
    try c.data(sid, m, true);
    try testing.expectEqualStrings("/A|x", (try c.await(sid)).message());
    // More than a thousand in a short time are not.
    for (0..501) |_| {
        sid += 2;
        try c.headers(sid, "/A", &.{}, false);
        try c.frame(.RST_STREAM, 0, sid, &cancel);
    }
    try c.awaitClose();
    try testing.expectEqual(@as(?u32, 0xb), c.goaway);
}

fn sendBody(c: *Client, sid: u31, body: []const u8) !void {
    var stream_credit: i64 = c.peer_initial_window;
    var rest = body;
    while (rest.len > 0) {
        if (c.stream_credit.fetchRemove(sid)) |kv| stream_credit += kv.value;
        const n: usize = @intCast(@min(@min(c.conn_credit, stream_credit), @min(rest.len, 16 * 1024)));
        if (n == 0) {
            try c.step();
            continue;
        }
        c.conn_credit -= @intCast(n);
        stream_credit -= @intCast(n);
        try c.data(sid, rest[0..n], n == rest.len);
        rest = rest[n..];
    }
}

test "a large request on a stream with a high id gets window updates" {
    var ts = try TestServer.start(try describeServer());
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    while (c.peer_initial_window == 65535) try c.step();
    const text = try c.a.alloc(u8, 2 * 1024 * 1024);
    defer c.a.free(text);
    @memset(text, 'z');
    const m = try support.grpcMessage(c.a, text);
    defer c.a.free(m);
    try c.windowUpdate(0, 1 << 24);
    try c.headers(4097, "/A", &.{}, false);
    try c.windowUpdate(4097, 1 << 24);
    try sendBody(&c, 4097, m);
    const r = try c.await(4097);
    try testing.expectEqual(@as(?u8, 0), r.status);
    try testing.expectEqual(5 + "/A|".len + text.len, r.data.items.len);
}

test "a response on a stream with a high id waits for the stream's window" {
    const s = try describeServer();
    s.flow_credit_timeout_ns = 10 * std.time.ns_per_s;
    var ts = try TestServer.start(s);
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    while (c.peer_initial_window == 65535) try c.step();
    // The connection has credit, the stream only the default window.
    try c.windowUpdate(0, 1 << 24);
    const m = try support.grpcMessage(c.a, "w" ** 200_000);
    defer c.a.free(m);
    try c.headers(2001, "/A", &.{}, false);
    try sendBody(&c, 2001, m);
    // The server's reader answers a PING while the response is still being
    // made, so one alone would not show that nothing comes.
    for (1..11) |i| {
        try testing.io.sleep(.fromMilliseconds(50), .awake);
        try c.frame(.PING, 0, 0, "12345678");
        while (c.ping_acks < i) try c.step();
    }
    try testing.expect((try c.response(2001)).data.items.len <= 65535);
    try c.windowUpdate(2001, 1 << 24);
    const r = try c.await(2001);
    try testing.expectEqual(@as(?u8, 0), r.status);
    try testing.expectEqual(5 + "/A|".len + 200_000, r.data.items.len);
}

test "flow control works on streams with high ids" {
    var ts = try TestServer.start(try describeServer());
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    // Read the server's SETTINGS first.
    while (c.peer_initial_window == 65535) try c.step();
    const text = try c.a.alloc(u8, 2 * 1024 * 1024);
    defer c.a.free(text);
    @memset(text, 'z');
    const m = try support.grpcMessage(c.a, text);
    defer c.a.free(m);

    c.auto_credit = false;
    try c.windowUpdate(0, 1 << 24);
    try c.headers(4097, "/A", &.{}, false);
    try sendBody(&c, 4097, m);
    // The response fills the stream's window and not more.
    const r = try c.response(4097);
    while (r.data.items.len < 65535) try c.step();
    try c.frame(.PING, 0, 0, "12345678");
    while (c.ping_acks == 0) try c.step();
    try testing.expectEqual(@as(usize, 65535), (try c.response(4097)).data.items.len);
    try c.windowUpdate(4097, 1 << 24);
    const done = try c.await(4097);
    try testing.expectEqual(@as(?u8, 0), done.status);
    try testing.expectEqual(5 + "/A|".len + text.len, done.data.items.len);
}

test "a stream with a high id can be reset while its response waits" {
    var ts = try TestServer.start(try describeServer());
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    const m = try support.grpcMessage(c.a, "w" ** 200_000);
    defer c.a.free(m);
    try c.windowUpdate(0, 1 << 24);
    while (c.peer_initial_window == 65535) try c.step();
    try c.headers(2001, "/A", &.{}, false);
    try sendBody(&c, 2001, m);
    while ((try c.response(2001)).data.items.len < 65535) try c.step();
    try c.frame(.RST_STREAM, 0, 2001, &.{ 0, 0, 0, 8 });
    // The server serves the next call at once.
    const small = try support.grpcMessage(c.a, "next");
    defer c.a.free(small);
    try c.headers(2003, "/A", &.{}, false);
    try c.data(2003, small, true);
    try testing.expectEqualStrings("/A|next", (try c.await(2003)).message());
}

test "a response may be larger than the client's window" {
    var ts = try TestServer.start(try describeServer());
    defer ts.deinit();
    ts.server.flow_credit_timeout_ns = 3 * std.time.ns_per_s;
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    const text = "l" ** (200 * 1024);
    const m = try support.grpcMessage(c.a, text);
    defer c.a.free(m);
    while (c.peer_initial_window == 65535) try c.step();
    try c.headers(1, "/A", &.{}, false);
    try sendBody(&c, 1, m);
    var got: usize = 0;
    while (true) {
        const r = try c.response(1);
        if (r.ended) break;
        const len = r.data.items.len;
        if (len > got) try c.windowUpdate(1, @intCast(len - got));
        got = len;
        try c.step();
    }
    const r = try c.await(1);
    try testing.expectEqual(@as(?u8, 0), r.status);
    try testing.expectEqual(5 + "/A|".len + text.len, r.data.items.len);
}
