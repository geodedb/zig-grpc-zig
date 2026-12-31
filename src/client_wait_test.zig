//! What a client does with other frames while its request waits for credit.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const transport = @import("transport.zig");
const ClientMux = @import("client_mux.zig").ClientMux;
const GrpcClient = @import("client.zig").GrpcClient;

const Client = support.Client;
const FF = support.FF;
/// The first stream of both clients here.
const sid = 3;

fn awaitBlocked(c: *Client) !void {
    while ((try c.response(sid)).data.items.len < 65535) try c.step();
}

fn answer(c: *Client) !void {
    try c.frame(.HEADERS, FF.END_HEADERS, sid, "\x88");
    try c.data(sid, "\x00\x00\x00\x00\x02ok", false);
    try c.frame(.HEADERS, FF.END_HEADERS | FF.END_STREAM, sid, &transport.OK_TRAILERS_BYTES);
}

/// Gives credit only for an ACK.
fn settings(c: *Client) !void {
    try awaitBlocked(c);
    try c.frame(.SETTINGS, 0, 0, "\x00\x05\x00\x00\x40\x00");
    while (true) {
        const f = try c.readFrame();
        defer c.a.free(f.payload);
        if (f.frame_type == @intFromEnum(support.FT.SETTINGS) and f.flags & 1 != 0) break;
    }
    try c.windowUpdate(sid, 1 << 20);
    while (!(try c.response(sid)).ended) try c.step();
    try answer(c);
}

test "SETTINGS are acknowledged while a request waits for credit" {
    inline for (.{ GrpcClient, ClientMux }) |T| {
        errdefer std.debug.print("{s}\n", .{@typeName(T)});
        const got = try call(T, settings);
        defer if (got) |bytes| testing.allocator.free(bytes) else |_| {};
        try testing.expectEqualStrings("ok", try got);
    }
}

/// An answer larger than the client takes, before the request is complete.
fn largeAnswer(c: *Client) !void {
    try awaitBlocked(c);
    try c.frame(.HEADERS, FF.END_HEADERS, sid, "\x88");
    try c.data(sid, "\x00\x00\x00\x1f\x40" ++ "x" ** 8000, false);
    try c.data(sid, "\x00\x00\x00\x1f\x40" ++ "x" ** 8000, false);
}

test "a client keeps only so much of an answer while it is sending" {
    try testing.expectError(error.MessageTooLarge, try call(GrpcClient, largeAnswer));
}

/// One call. An error of the script counts more than its result.
fn call(comptime T: type, script: support.ScriptedServer.Script) !anyerror![]u8 {
    var server: support.ScriptedServer = undefined;
    try server.start(script, .{});
    const got: anyerror![]u8 = blk: {
        var client = try T.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        defer client.deinit();
        if (T == GrpcClient) client.transport.last_stream_id = sid;
        client.transport.max_recv_message_bytes = 10_000;
        client.transport.flow_credit_timeout_ns = 5 * std.time.ns_per_s;
        break :blk client.call("/A", "m" ** 70_000, .none);
    };
    errdefer if (got) |bytes| testing.allocator.free(bytes) else |_| {};
    try server.finish();
    return got;
}

fn nothing(_: *Client) !void {}

test "connecting does not wait for frames that may never come" {
    var best_ms: i64 = std.math.maxInt(i64);
    // The fastest of some, because the machine may be busy.
    for (0..10) |_| {
        var server: support.ScriptedServer = undefined;
        try server.start(nothing, .{ .conn_window_increment = 0 });
        const started = std.Io.Clock.awake.now(testing.io);
        var client = try GrpcClient.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        best_ms = @min(best_ms, started.durationTo(std.Io.Clock.awake.now(testing.io)).toMilliseconds());
        client.deinit();
        try server.finish();
    }
    try testing.expect(best_ms < 150);
}

/// Sends GOAWAY between its SETTINGS and the ACK.
fn earlyGoaway(server: *std.Io.net.Server, result: *anyerror!void) void {
    result.* = serveEarlyGoaway(server);
}

fn serveEarlyGoaway(server: *std.Io.net.Server) !void {
    const stream = try server.accept(testing.io);
    defer stream.close(testing.io);
    const goaway = "\x00\x00\x08\x07\x00\x00\x00\x00\x00" ++ "\x00" ** 8;
    try support.writeAll(testing.io, stream, "\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++ goaway ++ "\x00\x00\x00\x04\x01\x00\x00\x00\x00");
    // Until the client has closed the connection.
    var buffer: [256]u8 = undefined;
    while (true) {
        var parts = [_][]u8{&buffer};
        const n = testing.io.vtable.netRead(testing.io.userdata, stream.socket.handle, &parts) catch return;
        if (n == 0) return;
    }
}

test "a GOAWAY that comes while connecting is not lost" {
    inline for (.{ GrpcClient, ClientMux }) |T| {
        errdefer std.debug.print("{s}\n", .{@typeName(T)});
        const address: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        var listener = try address.listen(testing.io, .{});
        defer listener.deinit(testing.io);
        var result: anyerror!void = {};
        const thread = try std.Thread.spawn(.{}, earlyGoaway, .{ &listener, &result });
        const got: anyerror![]u8 = blk: {
            // Connecting may report it already, or else the first call does.
            var client = T.init(testing.allocator, testing.io, "127.0.0.1", listener.socket.address.getPort()) catch |err| break :blk err;
            defer client.deinit();
            client.call_timeout_ns = 3 * std.time.ns_per_s;
            break :blk client.call("/A", "m", .none);
        };
        thread.join();
        try result;
        try testing.expectError(error.GoAway, got);
    }
}

test "a client has the server's window once it is connected" {
    var ts = try support.TestServer.start(try support.TestServer.create());
    defer ts.deinit();
    for (0..20) |_| {
        var client = try GrpcClient.init(testing.allocator, testing.io, "127.0.0.1", ts.server.server.socket.address.getPort());
        defer client.deinit();
        try testing.expectEqual(transport.ADVERTISED_INITIAL_WINDOW_SIZE, client.transport.conn_send_window);
    }
}
