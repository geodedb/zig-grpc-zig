//! How long a client may take to send a request.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const transport = @import("transport.zig");
const ClientMux = @import("client_mux.zig").ClientMux;
const GrpcClient = @import("client.zig").GrpcClient;

const Client = support.Client;
const FF = support.FF;
const ms = std.time.ns_per_ms;
const window = 65535;
const size = 66_000;
/// The first stream of both clients here.
const sid = 3;

fn awaitBlocked(c: *Client) !void {
    while ((try c.response(sid)).data.items.len < window) try c.step();
}

fn answer(c: *Client) !void {
    try c.frame(.HEADERS, FF.END_HEADERS, sid, "\x88");
    try c.data(sid, "\x00\x00\x00\x00\x02ok", false);
    try c.frame(.HEADERS, FF.END_HEADERS | FF.END_STREAM, sid, &transport.OK_TRAILERS_BYTES);
}

/// Give the client 10 seconds to leave. True: it is still there. The script
/// then lets its call go on, so that the test fails and does not hang.
fn stillThere(c: *Client) !bool {
    const end = std.Io.Clock.awake.now(testing.io).addDuration(.fromSeconds(10));
    while (true) {
        const left = std.Io.Clock.awake.now(testing.io).durationTo(end).toMilliseconds();
        if (left <= 0) return true;
        var fds = [_]std.posix.pollfd{.{ .fd = c.stream.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        if (try std.posix.poll(&fds, @intCast(left)) == 0) return true;
        c.step() catch return false;
    }
}

fn trickle(c: *Client) !void {
    try awaitBlocked(c);
    for (0..80) |_| {
        const before = (try c.response(sid)).data.items.len;
        try c.windowUpdate(sid, 1);
        while ((try c.response(sid)).data.items.len == before) {
            if ((try c.response(sid)).rst != null) return;
            try c.step();
        }
        try testing.io.sleep(.fromMilliseconds(100), .awake);
    }
    try c.windowUpdate(sid, 1 << 20);
    while (!(try c.response(sid)).ended) try c.step();
    try answer(c);
}

test "a server that gives credit octet by octet does not hold a call for ever" {
    inline for (.{ GrpcClient, ClientMux }) |T| {
        errdefer std.debug.print("{s}\n", .{@typeName(T)});
        try expectCall(T, trickle, .{ .credit_ns = 1500 * ms }, error.FlowControlTimeout);
    }
}

fn partialHeader(c: *Client) !void {
    try awaitBlocked(c);
    try support.writeAll(c.io, c.stream, "\x00\x00\x04\x08\x00");
    if (!try stillThere(c)) return;
    try support.writeAll(c.io, c.stream, "\x00\x00\x00\x00\x00\x00\x00\x01");
    try c.windowUpdate(sid, 1 << 20);
    try answer(c);
    return error.ClientStillThere;
}

fn partialPayload(c: *Client) !void {
    try awaitBlocked(c);
    try support.writeAll(c.io, c.stream, "\x00\x00\x04\x08\x00\x00\x00\x00\x00\x00\x00");
    if (!try stillThere(c)) return;
    try support.writeAll(c.io, c.stream, "\x00\x01");
    try c.windowUpdate(sid, 1 << 20);
    try answer(c);
    return error.ClientStillThere;
}

fn silent(c: *Client) !void {
    try awaitBlocked(c);
    if (!try stillThere(c)) return;
    try c.windowUpdate(sid, 1 << 20);
    try answer(c);
    return error.ClientStillThere;
}

/// The request is sent, but not answered.
fn creditOnly(c: *Client) !void {
    try awaitBlocked(c);
    try c.windowUpdate(sid, 1 << 20);
    while (!(try c.response(sid)).ended) try c.step();
    if (!try stillThere(c)) return;
    try answer(c);
    return error.ClientStillThere;
}

test "a truncated frame does not hold a call that is sending" {
    for ([_]support.ScriptedServer.Script{ partialHeader, partialPayload }, 0..) |script, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        // The frame cannot be finished later, so the connection is lost.
        try expectCall(GrpcClient, script, .{ .credit_ns = 1000 * ms }, error.DeadlineExceeded);
        try expectCall(GrpcClient, script, .{ .credit_ns = 0, .call_ns = 1000 * ms }, error.DeadlineExceeded);
    }
}

test "the limit of a call holds while it is sending, and afterwards" {
    for ([_]support.ScriptedServer.Script{ silent, creditOnly }, 0..) |script, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        try expectCall(GrpcClient, script, .{ .call_ns = 1000 * ms }, error.DeadlineExceeded);
        try expectCall(GrpcClient, script, .{ .credit_ns = 0, .call_ns = 1000 * ms }, error.DeadlineExceeded);
    }
}

const Limits = struct { credit_ns: u64 = 30_000 * ms, call_ns: u64 = 0 };

fn expectCall(comptime T: type, script: support.ScriptedServer.Script, limits: Limits, expected: anyerror) !void {
    var server: support.ScriptedServer = undefined;
    try server.start(script, .{});
    const got = blk: {
        var client = try T.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        defer client.deinit();
        if (T == GrpcClient) client.transport.last_stream_id = sid;
        client.transport.flow_credit_timeout_ns = limits.credit_ns;
        client.call_timeout_ns = limits.call_ns;
        break :blk client.call("/A", "m" ** size, .none);
    };
    defer if (got) |bytes| testing.allocator.free(bytes) else |_| {};
    try server.finish();
    try testing.expectError(expected, got);
}

fn nothing(_: *Client) !void {}

const FakeTls = struct {
    fn read(_: *anyopaque, _: []u8) anyerror!usize {
        return 0;
    }
    fn write(_: *anyopaque, data: []const u8) anyerror!usize {
        return data.len;
    }
    fn close(_: *anyopaque) void {}
};

test "GrpcClient over TLS waits for credit without a limit or not at all" {
    for ([_]struct { u64, anyerror }{
        .{ 1000 * ms, error.DeadlineUnsupported },
        .{ 0, error.ConnectionClosed },
    }) |case| {
        var server: support.ScriptedServer = undefined;
        try server.start(nothing, .{});
        {
            var client = try GrpcClient.init(testing.allocator, testing.io, "127.0.0.1", server.port());
            defer client.deinit();
            var ctx: u8 = 0;
            client.transport.tls_io = .{ .ctx = &ctx, .read_fn = FakeTls.read, .write_fn = FakeTls.write, .close_fn = FakeTls.close };
            client.transport.flow_credit_timeout_ns = case[0];
            try testing.expectError(case[1], client.call("/A", "m" ** size, .none));
        }
        try server.finish();
    }
}
