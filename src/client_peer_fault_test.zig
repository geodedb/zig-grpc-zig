//! Flow-control frames that a server must not send (RFC 7540 §6.5.2, §6.9):
//! they end the stream or the connection, with a reason for the server.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const transport = @import("transport.zig");
const ClientMux = @import("client_mux.zig").ClientMux;
const GrpcClient = @import("client.zig").GrpcClient;

const Client = support.Client;
const window = 65535;
const FF = support.FF;
/// The first stream of both clients here.
const sid = 3;

fn awaitBlocked(c: *Client) !void {
    while ((try c.response(sid)).data.items.len < window) try c.step();
}

fn awaitRequest(c: *Client) !void {
    while (!(try c.response(sid)).ended) try c.step();
}

fn Fault(comptime t: support.FT, comptime stream_id: u31, comptime payload: []const u8, comptime code: u32) type {
    return struct {
        fn send(c: *Client) !void {
            // Twice, because a used up window takes 2^31-1 once.
            var frames: std.ArrayList(u8) = .empty;
            defer frames.deinit(c.a);
            for (0..2) |_| try support.encodeFrame(c.a, &frames, @intFromEnum(t), 0, stream_id, payload);
            try support.writeAll(c.io, c.stream, frames.items);
            if (stream_id != 0) return testing.expectEqual(code, try c.awaitReset(sid));
            while (c.goaway == null) try c.step();
            try testing.expectEqual(code, c.goaway.?);
        }
        fn whileSending(c: *Client) !void {
            // Neither window has any credit left then.
            c.auto_credit = false;
            try awaitBlocked(c);
            try send(c);
        }
        fn afterwards(c: *Client) !void {
            try awaitRequest(c);
            try send(c);
        }
    };
}

const Case = struct { []const u8, support.ScriptedServer.Script, support.ScriptedServer.Script, anyerror };

fn case(comptime name: []const u8, comptime F: type, comptime expected: anyerror) Case {
    return .{ name, F.whileSending, F.afterwards, expected };
}

const max_increment = "\x7f\xff\xff\xff";
const too_large_window = "\x00\x04\x80\x00\x00\x00";

const stream_cases = [_]Case{
    case("zero", Fault(.WINDOW_UPDATE, sid, "\x00\x00\x00\x00", transport.HTTP2_ERROR_PROTOCOL_ERROR), error.StreamReset),
    case("overflow", Fault(.WINDOW_UPDATE, sid, max_increment, transport.HTTP2_ERROR_FLOW_CONTROL_ERROR), error.StreamReset),
};

const connection_cases = [_]Case{
    case("zero", Fault(.WINDOW_UPDATE, 0, "\x00\x00\x00\x00", transport.HTTP2_ERROR_PROTOCOL_ERROR), error.ProtocolError),
    case("overflow", Fault(.WINDOW_UPDATE, 0, max_increment, transport.HTTP2_ERROR_FLOW_CONTROL_ERROR), error.FlowControlError),
    case("length", Fault(.WINDOW_UPDATE, 0, "\x00\x00\x01", transport.HTTP2_ERROR_FRAME_SIZE_ERROR), error.FrameSizeError),
    case("window setting", Fault(.SETTINGS, 0, too_large_window, transport.HTTP2_ERROR_FLOW_CONTROL_ERROR), error.FlowControlError),
    case("settings length", Fault(.SETTINGS, 0, "\x00\x04\x00", transport.HTTP2_ERROR_FRAME_SIZE_ERROR), error.FrameSizeError),
};

test "a fault on a stream that is sending ends the stream" {
    for (stream_cases) |c| {
        try expectCall(GrpcClient, c[0], c[1], 70_000, c[3]);
        try expectCall(ClientMux, c[0], c[1], 200_000, c[3]);
    }
}

fn zeroAfterRequest(c: *Client) !void {
    try awaitRequest(c);
    try c.windowUpdate(sid, 0);
    try c.frame(.HEADERS, FF.END_HEADERS, sid, "\x88");
    try c.data(sid, "\x00\x00\x00\x00\x02ok", false);
    try c.frame(.HEADERS, FF.END_HEADERS | FF.END_STREAM, sid, &transport.OK_TRAILERS_BYTES);
    c.awaitClose() catch {};
    try testing.expectEqual(null, (try c.response(sid)).rst);
}

test "a fault on a stream whose request is complete is ignored" {
    inline for (.{ GrpcClient, ClientMux }) |T| {
        // The mux may read the frame before the call notes that it has sent.
        const got = try call(T, zeroAfterRequest, 10);
        defer if (got) |bytes| testing.allocator.free(bytes) else |_| {};
        try testing.expectEqualStrings("ok", try got);
    }
}

test "a fault of the connection ends the connection" {
    for (connection_cases) |c| {
        try expectCall(GrpcClient, c[0], c[1], 200_000, c[3]);
        try expectCall(ClientMux, c[0], c[1], 200_000, error.PeerGone);
        try expectCall(GrpcClient, c[0], c[2], 10, c[3]);
        try expectCall(ClientMux, c[0], c[2], 10, c[3]);
    }
}

fn expectCall(comptime T: type, name: []const u8, script: support.ScriptedServer.Script, size: usize, expected: anyerror) !void {
    errdefer std.debug.print("{s}, {s}, {d} octets\n", .{ @typeName(T), name, size });
    const got = try call(T, script, size);
    defer if (got) |bytes| testing.allocator.free(bytes) else |_| {};
    try testing.expectError(expected, got);
}

/// One call. An error of the script counts more than its result.
fn call(comptime T: type, script: support.ScriptedServer.Script, size: usize) !anyerror![]u8 {
    const message = try testing.allocator.alloc(u8, size);
    defer testing.allocator.free(message);
    @memset(message, 'm');
    var server: support.ScriptedServer = undefined;
    try server.start(script, .{ .conn_window_increment = 0 });
    const got: anyerror![]u8 = blk: {
        var client = try T.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        defer client.deinit();
        if (T == GrpcClient) client.transport.last_stream_id = sid;
        client.transport.flow_credit_timeout_ns = 5 * std.time.ns_per_s;
        client.call_timeout_ns = 5 * std.time.ns_per_s;
        break :blk client.call("/A", message, .none);
    };
    errdefer if (got) |bytes| testing.allocator.free(bytes) else |_| {};
    try server.finish();
    return got;
}
