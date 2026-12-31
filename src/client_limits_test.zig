// What a server can cost a client, and what a client leaves behind.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const auth = @import("features/auth.zig");
const hpack = @import("hpack_decoder.zig");
const transport = @import("transport.zig");
const GrpcClient = @import("client.zig").GrpcClient;
const ClientMux = @import("client_mux.zig").ClientMux;

const FF = support.FF;
const Peer = support.Client;
const ScriptedServer = support.ScriptedServer;
const ms = std.time.ns_per_ms;

/// The id of the first call, once its request has arrived.
fn awaitRequest(p: *Peer) !u31 {
    while (true) {
        try p.step();
        var it = p.responses.iterator();
        while (it.next()) |entry| if (entry.value_ptr.ended) return entry.key_ptr.*;
    }
}

test "a server that stays silent does not hold up init" {
    // The kernel takes the connection; nobody accepts it.
    var listener = try (try std.Io.net.IpAddress.parse("127.0.0.1", 0)).listen(testing.io, .{});
    defer listener.deinit(testing.io);
    const port = listener.socket.address.getPort();
    try testing.expectError(error.DeadlineExceeded, GrpcClient.initWithTimeout(testing.allocator, testing.io, "127.0.0.1", port, 200 * ms));
    try testing.expectError(error.DeadlineExceeded, ClientMux.initWithTimeout(testing.allocator, testing.io, "127.0.0.1", port, 200 * ms));
}

fn noCall(_: *Peer) anyerror!void {}

test "the time limit of init ends with it" {
    inline for (.{ GrpcClient, ClientMux }) |C| {
        var server: ScriptedServer = undefined;
        try server.start(noCall, .{});
        {
            var c = try C.initWithTimeout(testing.allocator, testing.io, "127.0.0.1", server.port(), 20 * std.time.ns_per_s);
            defer c.deinit();
            try testing.expectEqual(null, c.transport.read_deadline_ns);
        }
        try server.finish();
    }
}

test "a server that goes away during the handshake is an error" {
    inline for (.{ GrpcClient, ClientMux }) |C| {
        var server: ScriptedServer = undefined;
        try server.start(noCall, .{ .goaway_in_handshake = true });
        try testing.expectError(error.GoAway, C.init(testing.allocator, testing.io, "127.0.0.1", server.port()));
        try server.finish();
    }
}

/// Messages without an end, until the client has had enough.
fn endlessScript(p: *Peer) anyerror!void {
    const sid = try awaitRequest(p);
    try p.frame(.HEADERS, FF.END_HEADERS, sid, &transport.RESPONSE_HEADERS_BYTES);
    const m = try support.grpcMessage(p.a, "m" ** (16 * 1024 - 5));
    defer p.a.free(m);
    while (true) {
        p.body(sid, m, false) catch return;
        if ((try p.response(sid)).rst != null) return;
    }
}

test "streamCall ends a stream that brings too much" {
    var server: ScriptedServer = undefined;
    try server.start(endlessScript, .{});
    {
        var c = try GrpcClient.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        defer c.deinit();
        c.max_stream_bytes = 100 * 1024;
        c.call_timeout_ns = 20 * std.time.ns_per_s;
        var out: std.ArrayList([]u8) = .empty;
        defer {
            for (out.items) |m| testing.allocator.free(m);
            out.deinit(testing.allocator);
        }
        try testing.expectError(error.StreamTooLarge, c.streamCall("/M", "x", .none, &out));
        // What came before it is there.
        try testing.expect(out.items.len >= 5 and out.items.len <= 6);
    }
    try server.finish();
}

fn emptyMessagesScript(p: *Peer) anyerror!void {
    const sid = try awaitRequest(p);
    try p.frame(.HEADERS, FF.END_HEADERS, sid, &transport.RESPONSE_HEADERS_BYTES);
    for (0..100) |_| p.data(sid, &([_]u8{0} ** (5 * 1000)), false) catch return;
    _ = p.awaitReset(sid) catch {};
}

test "empty messages count towards the limit of streamCall" {
    var server: ScriptedServer = undefined;
    try server.start(emptyMessagesScript, .{});
    {
        var c = try GrpcClient.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        defer c.deinit();
        c.max_stream_bytes = 100 * 1024;
        c.call_timeout_ns = 20 * std.time.ns_per_s;
        var out: std.ArrayList([]u8) = .empty;
        defer {
            for (out.items) |m| testing.allocator.free(m);
            out.deinit(testing.allocator);
        }
        try testing.expectError(error.StreamTooLarge, c.streamCall("/M", "x", .none, &out));
    }
    try server.finish();
}

/// The header fields of the first call, as this server receives them.
fn tokenScript(p: *Peer) anyerror!void {
    while (true) {
        const f = try p.readFrame();
        defer p.a.free(f.payload);
        if (f.frame_type != @intFromEnum(support.FT.HEADERS)) continue;
        // Nobody on the way may store the token (RFC 7541 §7.1.3).
        const never_indexed = "\x10\x0dauthorization";
        try testing.expect(std.mem.indexOf(u8, f.payload, never_indexed) != null);
        var arena = std.heap.ArenaAllocator.init(p.a);
        defer arena.deinit();
        var fields: std.ArrayList(hpack.Field) = .empty;
        try p.decoder.decode(f.payload, arena.allocator(), &fields);
        for (fields.items) |field| {
            if (!std.mem.eql(u8, field.name, "authorization")) continue;
            var verifier = auth.Auth.init(p.a, support.TEST_SECRET);
            const claims = try verifier.verifyToken(field.value);
            p.a.free(claims.sub);
            break;
        } else return error.TestNoToken;
        try p.frame(.HEADERS, FF.END_HEADERS, f.stream_id, &transport.RESPONSE_HEADERS_BYTES);
        try p.data(f.stream_id, "\x00\x00\x00\x00\x00", false);
        return p.frame(.HEADERS, FF.END_HEADERS | FF.END_STREAM, f.stream_id, &transport.OK_TRAILERS_BYTES);
    }
}

test "both kinds of call send the token" {
    inline for (.{ false, true }) |streaming| {
        var server: ScriptedServer = undefined;
        try server.start(tokenScript, .{});
        {
            var c = try GrpcClient.init(testing.allocator, testing.io, "127.0.0.1", server.port());
            defer c.deinit();
            try c.setAuth(support.TEST_SECRET);
            if (streaming) {
                var out: std.ArrayList([]u8) = .empty;
                defer {
                    for (out.items) |m| testing.allocator.free(m);
                    out.deinit(testing.allocator);
                }
                try c.streamCall("/M", "x", .none, &out);
                try testing.expectEqual(1, out.items.len);
            } else testing.allocator.free(try c.call("/M", "x", .none));
        }
        try server.finish();
    }
}

fn badFlagScript(p: *Peer) anyerror!void {
    const sid = try awaitRequest(p);
    try p.frame(.HEADERS, FF.END_HEADERS, sid, &transport.RESPONSE_HEADERS_BYTES);
    try p.data(sid, "\x05\x00\x00\x00\x01x", false);
    try testing.expectEqual(8, try p.awaitReset(sid));
}

test "a call that fails in the client is cancelled at the server" {
    inline for (.{ GrpcClient, ClientMux }) |C| {
        var server: ScriptedServer = undefined;
        try server.start(badFlagScript, .{});
        {
            var c = try C.init(testing.allocator, testing.io, "127.0.0.1", server.port());
            defer c.deinit();
            try testing.expectError(error.InvalidGrpcPrefix, c.call("/M", "x", .none));
        }
        try server.finish();
    }
}

const MuxCall = struct {
    mux: *ClientMux,
    result: ?anyerror = null,

    fn run(self: *MuxCall) void {
        if (self.mux.call("/M", "x", .none)) |answer| testing.allocator.free(answer) else |err| self.result = err;
    }
};

test "ClientMux.deinit ends the calls that are running and waits for them" {
    for (0..20) |_| {
        var server: ScriptedServer = undefined;
        try server.start(noCall, .{});
        const mux = try ClientMux.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        var calls: [8]MuxCall = @splat(.{ .mux = mux });
        var threads: [calls.len]std.Thread = undefined;
        for (&calls, &threads) |*call, *thread| thread.* = try std.Thread.spawn(.{}, MuxCall.run, .{call});
        while (true) {
            mux.streams_mutex.lockUncancelable(testing.io);
            const open = mux.streams.count();
            mux.streams_mutex.unlock(testing.io);
            if (open == calls.len) break;
            try testing.io.sleep(.fromMilliseconds(1), .awake);
        }
        mux.deinit();
        for (threads) |thread| thread.join();
        for (&calls) |*call| try testing.expect(call.result != null);
        try server.finish();
    }
}
