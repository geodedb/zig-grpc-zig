//! How the server sends responses that are larger than the client's windows:
//! in portions, in bounded time, and never on a stream that was reset.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const transport = @import("transport.zig");
const server_mod = @import("server.zig");

const Client = support.Client;
const TestServer = support.TestServer;
const window = 65535;

/// Every octet depends on its place, so that a lost or repeated one shows.
fn fill(bytes: []u8) void {
    for (bytes, 0..) |*b, i| b.* = @truncate(i *% 31 +% (i >> 8));
}

/// Answers with as many octets as the request says.
fn largeHandler(request: []const u8, _: []const u8, trans: *transport.Transport, a: std.mem.Allocator) anyerror!void {
    const message = try a.alloc(u8, try std.fmt.parseInt(usize, request, 10));
    defer a.free(message);
    fill(message);
    try trans.writeMessage(message);
}

/// The same in two messages of a stream.
fn streamHandler(request: []const u8, _: []const u8, trans: *transport.Transport, a: std.mem.Allocator) anyerror!void {
    const message = try a.alloc(u8, try std.fmt.parseInt(usize, request, 10));
    defer a.free(message);
    fill(message);
    try trans.writeStreamMessage(message, true);
    try trans.writeStreamMessage(message, false);
    try trans.endStream();
}

var counted: std.atomic.Value(u32) = .init(0);

fn countHandler(_: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    _ = counted.fetchAdd(1, .monotonic);
    try trans.writeMessage("");
}

var handler_ended: std.atomic.Value(bool) = .init(false);

fn watchedHandler(request: []const u8, method: []const u8, trans: *transport.Transport, a: std.mem.Allocator) anyerror!void {
    defer handler_ended.store(true, .release);
    return largeHandler(request, method, trans, a);
}

fn startServer(credit_timeout_ns: u64) !TestServer {
    const s = try TestServer.create();
    try s.handlers.append(s.allocator, .{ .name = "/Large", .handler_fn = largeHandler });
    try s.handlers.append(s.allocator, .{ .name = "/Stream", .handler_fn = streamHandler });
    try s.handlers.append(s.allocator, .{ .name = "/Count", .handler_fn = countHandler });
    try s.handlers.append(s.allocator, .{ .name = "/Watched", .handler_fn = watchedHandler });
    s.flow_credit_timeout_ns = credit_timeout_ns;
    return TestServer.start(s);
}

/// A client that gives no credit by itself.
fn connect(ts: *const TestServer) !Client {
    var c = try Client.connect(ts.server.server.socket.address);
    c.auto_credit = false;
    return c;
}

fn sendRequest(c: *Client, sid: u31, path: []const u8, size: usize) !void {
    var buffer: [20]u8 = undefined;
    const m = try support.grpcMessage(c.a, try std.fmt.bufPrint(&buffer, "{d}", .{size}));
    defer c.a.free(m);
    try c.headers(sid, path, &.{}, false);
    try c.data(sid, m, true);
}

/// Take one message of `size` octets off the front of `body`.
fn expectMessage(body: []const u8, size: usize) ![]const u8 {
    try testing.expect(body.len >= 5 + size);
    try testing.expectEqual(size, std.mem.readInt(u32, body[1..5], .big));
    const expected = try testing.allocator.alloc(u8, size);
    defer testing.allocator.free(expected);
    fill(expected);
    try testing.expect(std.mem.eql(u8, expected, body[5..][0..size]));
    return body[5 + size ..];
}

fn received(c: *Client, sid: u31) !usize {
    return (try c.response(sid)).data.items.len;
}

/// Read a response, giving credit only when a window is used up.
fn receive(c: *Client, sid: u31, connection_credit: u32, stream_credit: u32) !*support.Response {
    var connection_left: i64 = window;
    var stream_left: i64 = window;
    while (true) {
        const before = try received(c, sid);
        const r = try c.response(sid);
        if (r.ended or r.rst != null) return r;
        try c.step();
        const n: i64 = @intCast(try received(c, sid) - before);
        connection_left -= n;
        stream_left -= n;
        try testing.expect(connection_left >= 0 and stream_left >= 0);
        if (connection_left == 0 or stream_left == 0) {
            try c.windowUpdate(sid, stream_credit);
            try c.windowUpdate(0, connection_credit);
            stream_left += stream_credit;
            connection_left += connection_credit;
        }
    }
}

const patience_ns = 10 * std.time.ns_per_s;

test "a response of any size is sent as both windows allow" {
    var ts = try startServer(patience_ns);
    defer ts.deinit();
    // The sizes in the middle fill one window exactly, and exceed it by one.
    for ([_]usize{ 60_000, window - 5, window - 4, 70_000, 300_000, 3_900_000 }) |size| {
        errdefer std.debug.print("size {d}\n", .{size});
        var c = try connect(&ts);
        defer c.deinit();
        try sendRequest(&c, 1, "/Large", size);
        const r = try receive(&c, 1, window, window);
        try testing.expectEqual(0, r.status);
        try testing.expectEqual(0, (try expectMessage(r.data.items, size)).len);
    }
    for ([_][2]u32{ .{ 7000, window }, .{ window, 7000 } }) |credit| {
        var c = try connect(&ts);
        defer c.deinit();
        try sendRequest(&c, 1, "/Stream", 150_000);
        const r = try receive(&c, 1, credit[0], credit[1]);
        try testing.expectEqual(0, r.status);
        const second = try expectMessage(r.data.items, 150_000);
        try testing.expectEqual(0, (try expectMessage(second, 150_000)).len);
    }
}

test "a client that gives credit octet by octet does not hold a handler for ever" {
    // Each octet comes well within the time for credit.
    var ts = try startServer(1 * std.time.ns_per_s);
    defer ts.deinit();
    var c = try connect(&ts);
    defer c.deinit();
    try c.windowUpdate(0, 1 << 20);
    try sendRequest(&c, 1, "/Large", 100_000);
    const started = std.Io.Clock.awake.now(c.io);
    while ((try c.response(1)).rst == null) {
        // One second, and one more for each 64 KiB: under three.
        try testing.expect(started.durationTo(std.Io.Clock.awake.now(c.io)).nanoseconds < 20 * std.time.ns_per_s);
        if (try received(&c, 1) >= window) {
            try c.io.sleep(.fromMilliseconds(5), .awake);
            try c.windowUpdate(1, 1);
        }
        try c.step();
    }
    try testing.expectEqual(transport.HTTP2_ERROR_FLOW_CONTROL_ERROR, (try c.response(1)).rst);
}

test "nothing follows the reset of a response that got no credit" {
    var ts = try startServer(200 * std.time.ns_per_ms);
    defer ts.deinit();
    var c = try connect(&ts);
    defer c.deinit();
    try c.windowUpdate(0, 1 << 20);
    for ([_][]const u8{ "/Large", "/Stream" }, 0..) |path, i| {
        const sid: u31 = @intCast(1 + 4 * i);
        try sendRequest(&c, sid, path, 70_000);
        try testing.expectEqual(transport.HTTP2_ERROR_FLOW_CONTROL_ERROR, try c.awaitReset(sid));
        try testing.expectEqual(window, try received(&c, sid));
        // The answer to the next call comes from the same thread, so what
        // that thread still sent on the stream has arrived before it.
        try sendRequest(&c, sid + 2, "/Large", 10);
        try testing.expectEqual(0, (try c.await(sid + 2)).status);
        try testing.expectEqual(null, (try c.response(sid)).status);
        try testing.expect(!(try c.response(sid)).ended);
    }
}

test "answers on other streams and PING come through while a response waits" {
    var ts = try startServer(patience_ns);
    defer ts.deinit();
    var c = try connect(&ts);
    defer c.deinit();
    try c.windowUpdate(0, 1 << 20);
    try sendRequest(&c, 1, "/Large", 200_000);
    while (try received(&c, 1) < window) try c.step();
    try c.frame(.PING, 0, 0, "12345678");
    while (c.ping_acks == 0) try c.step();
    // Not gRPC, so the thread that reads answers it.
    var block: std.ArrayList(u8) = .empty;
    defer block.deinit(c.a);
    inline for (.{ .{ ":method", "GET" }, .{ ":scheme", "http" }, .{ ":path", "/" } }) |h| try support.appendField(c.a, &block, h[0], h[1]);
    try c.frame(.HEADERS, support.FF.END_HEADERS | support.FF.END_STREAM, 3, block.items);
    try testing.expectEqualStrings("415", &(try c.await(3)).http_status);
    try c.windowUpdate(1, 1 << 20);
    const r = try c.await(1);
    try testing.expectEqual(0, r.status);
    try testing.expectEqual(0, (try expectMessage(r.data.items, 200_000)).len);
}

test "the server can be ended while a response waits for credit" {
    var ts = try startServer(60 * std.time.ns_per_s);
    var c = try connect(&ts);
    defer c.deinit();
    const started = std.Io.Clock.awake.now(c.io);
    {
        defer ts.deinit();
        try sendRequest(&c, 1, "/Large", 200_000);
        while (try received(&c, 1) < window) try c.step();
    }
    try testing.expect(started.durationTo(std.Io.Clock.awake.now(c.io)).nanoseconds < 30 * std.time.ns_per_s);
}

/// Reads up to the PING; no frame of the stream may come before it.
fn expectOnlyPing(c: *Client) !void {
    while (true) {
        const f = try c.readFrame();
        defer c.a.free(f.payload);
        if (f.frame_type == @intFromEnum(support.FT.PING)) return;
        try testing.expect(f.stream_id != 1);
    }
}

fn send(trans: *transport.Transport, result: *anyerror!void) void {
    result.* = trans.writeMessageOnStream(1, "x" ** 1000);
}

test "a portion whose stream is reset before it is written is not sent" {
    var peer: support.ScriptedServer = undefined;
    try peer.start(expectOnlyPing, .{ .conn_window_increment = 0 });
    {
        // Either side's transport does; this one is at hand.
        var client = try @import("client.zig").GrpcClient.init(testing.allocator, testing.io, "127.0.0.1", peer.port());
        defer client.deinit();
        const trans = &client.transport;
        var result: anyerror!void = {};
        // The sender reserves credit and then waits for its turn to write.
        trans.write_mutex.lockUncancelable(trans.io);
        const sender = try std.Thread.spawn(.{}, send, .{ trans, &result });
        while (creditOf(trans) == window) try testing.io.sleep(.fromMilliseconds(1), .awake);
        trans.markStreamReset(1);
        trans.write_mutex.unlock(trans.io);
        sender.join();
        try testing.expectError(error.StreamReset, result);
        try testing.expectEqual(window, creditOf(trans));
        try trans.writeFrame(.PING, 0, 0, "12345678");
    }
    try peer.finish();
}

fn creditOf(trans: *transport.Transport) i32 {
    trans.flow_mutex.lockUncancelable(trans.io);
    defer trans.flow_mutex.unlock(trans.io);
    return trans.conn_send_window;
}

/// Read one frame. Nothing may come on a stream that the server has reset.
fn stepChecked(c: *Client, sid: u31, connection_left: *i64) !void {
    const r = (try c.response(sid)).*;
    const before = r.data.items.len;
    try c.step();
    const after = try received(c, sid);
    connection_left.* -= @intCast(after - before);
    if (r.rst != null) {
        try testing.expectEqual(before, after);
        try testing.expectEqual(r.ended, (try c.response(sid)).ended);
    }
}

test "a reset in the middle of a response costs no credit of the connection" {
    var ts = try startServer(patience_ns);
    defer ts.deinit();
    var c = try connect(&ts);
    defer c.deinit();
    var connection_left: i64 = window;
    const size = 200_000;
    for (0..100) |i| {
        errdefer std.debug.print("round {d}\n", .{i});
        const sid: u31 = @intCast(4 * i + 1);
        const credit: u32 = @intCast(1_000_000 - connection_left);
        try c.windowUpdate(0, credit);
        connection_left += credit;
        try sendRequest(&c, sid, "/Large", size);
        try c.windowUpdate(sid, 1 << 20);
        for (0..i % 7) |_| try stepChecked(&c, sid, &connection_left);
        const by_server = i % 2 == 0;
        // An increment of 0 is an error of the stream, which the server
        // answers with a reset (RFC 7540 §6.9).
        if (by_server) try c.windowUpdate(sid, 0) else try c.frame(.RST_STREAM, 0, sid, &.{ 0, 0, 0, 8 });
        // The answer to the next call shows that the stream is finished.
        try sendRequest(&c, sid + 2, "/Large", 0);
        while (!(try c.response(sid + 2)).ended) {
            const before = try received(&c, sid + 2);
            try stepChecked(&c, sid, &connection_left);
            connection_left -= @intCast(try received(&c, sid + 2) - before);
        }
    }
    // The server has the same idea of the window: it sends as much as the
    // client allows.
    const rest: usize = @intCast(connection_left - 5);
    try sendRequest(&c, 1001, "/Large", rest);
    try c.windowUpdate(1001, 1 << 20);
    const r = try c.await(1001);
    try testing.expectEqual(0, r.status);
    try testing.expectEqual(0, (try expectMessage(r.data.items, rest)).len);
}

test {
    _ = @import("send_limit.zig");
}

test "a request that is reset while it is queued does not run" {
    // Streams on both sides of `MAX_TRACKED_STREAMS`.
    for ([_]u31{ 3, 2001 }) |sid| {
        errdefer std.debug.print("stream {d}\n", .{sid});
        counted.store(0, .monotonic);
        var ts = try startServer(20 * std.time.ns_per_s);
        defer ts.deinit();
        var c = try connect(&ts);
        defer c.deinit();
        // The handlers of a connection run one after the other, and this one
        // waits for credit.
        try sendRequest(&c, 1, "/Large", 100_000);
        while (try received(&c, 1) < window) try c.step();
        try sendRequest(&c, sid, "/Count", 0);
        try c.frame(.RST_STREAM, 0, sid, "\x00\x00\x00\x08");
        try sendRequest(&c, sid + 2, "/Count", 0);
        try c.frame(.PING, 0, 0, "12345678");
        while (c.ping_acks == 0) try c.step();
        try c.windowUpdate(1, 1 << 20);
        try c.windowUpdate(0, 1 << 20);
        try testing.expectEqual(@as(?u8, 0), (try c.await(sid + 2)).status);
        try testing.expectEqual(1, counted.load(.monotonic));
    }
}

fn disconnect(c: *Client) !void {
    _ = std.c.shutdown(c.stream.socket.handle, 2);
}

/// DATA belongs to a stream, so this ends the connection.
fn breakProtocol(c: *Client) !void {
    try c.data(0, "x", false);
    while (c.goaway == null) try c.step();
}

test "a response that waits for credit ends with its connection" {
    for ([_]*const fn (*Client) anyerror!void{ disconnect, breakProtocol }, 0..) |end, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        handler_ended.store(false, .monotonic);
        counted.store(0, .monotonic);
        // Without a limit only the end of the connection wakes the handler.
        var ts = try startServer(0);
        defer ts.deinit();
        var c = try connect(&ts);
        defer c.deinit();
        try sendRequest(&c, 1, "/Watched", 100_000);
        while (try received(&c, 1) < window) try c.step();
        // These wait in the queue, and are dropped.
        try sendRequest(&c, 3, "/Count", 0);
        try c.headers(2001, "/Count", &.{.{ "grpc-encoding", "gzip" }}, false);
        try c.data(2001, "\x01\x00\x00\x00\x04zzzz", true);
        try end(&c);
        for (0..1000) |_| {
            if (handler_ended.load(.acquire)) break;
            try testing.io.sleep(.fromMilliseconds(10), .awake);
        } else return error.TestTimeout;
        try testing.expectEqual(0, counted.load(.monotonic));
    }
}
