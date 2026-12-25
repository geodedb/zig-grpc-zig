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
