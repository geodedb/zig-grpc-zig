// How the clients read responses: frames of any shape, statuses, windows.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const client_mod = @import("client.zig");
const mux_mod = @import("client_mux.zig");
const transport = @import("transport.zig");
const http2f = @import("http2/frame.zig");

const Peer = support.Client;
const ScriptedServer = support.ScriptedServer;
const FF = support.FF;

fn respond(p: *Peer, sid: u31, message: []const u8) !void {
    const m = try support.grpcMessage(p.a, message);
    defer p.a.free(m);
    try p.frame(.HEADERS, FF.END_HEADERS, sid, &transport.RESPONSE_HEADERS_BYTES);
    try p.data(sid, m, false);
    try p.frame(.HEADERS, FF.END_HEADERS | FF.END_STREAM, sid, &transport.OK_TRAILERS_BYTES);
}

/// Runs one call of each client against `script` and checks the message.
fn expectBoth(script: ScriptedServer.Script, options: ScriptedServer.Options, expected: []const u8) !void {
    const a = testing.allocator;
    {
        var server: ScriptedServer = undefined;
        try server.start(script, options);
        const got = blk: {
            var c = try client_mod.GrpcClient.init(a, testing.io, "127.0.0.1", server.port());
            defer c.deinit();
            break :blk c.call("/M", "x", .none);
        };
        defer if (got) |g| a.free(g) else |_| {};
        try server.finish();
        try testing.expectEqualStrings(expected, try got);
    }
    {
        var server: ScriptedServer = undefined;
        try server.start(script, options);
        const got = blk: {
            const c = try mux_mod.ClientMux.init(a, testing.io, "127.0.0.1", server.port());
            defer c.deinit();
            break :blk c.call("/M", "x", .none);
        };
        defer if (got) |g| a.free(g) else |_| {};
        try server.finish();
        try testing.expectEqualStrings(expected, try got);
    }
}

/// The id of the client's request, once it was sent completely.
fn awaitRequest(p: *Peer) !u31 {
    while (true) {
        try p.step();
        var it = p.responses.iterator();
        while (it.next()) |e| if (e.value_ptr.ended) return e.key_ptr.*;
    }
}

fn unknownFrameScript(p: *Peer) anyerror!void {
    const sid = try awaitRequest(p);
    try p.rawFrame(0x0c, 0xff, 0, "extension");
    try p.rawFrame(0xf3, 0, sid, "");
    try respond(p, sid, "answer");
}

test "the clients ignore frames of unknown types" {
    try expectBoth(unknownFrameScript, .{}, "answer");
}

test "Frame.decode refuses unknown types and short payloads" {
    const Bytes = struct {
        rest: []const u8,
        pub fn readInt(self: *@This(), comptime T: type, endian: std.builtin.Endian) !T {
            const n = @divExact(@typeInfo(T).int.bits, 8);
            if (self.rest.len < n) return error.EndOfStream;
            defer self.rest = self.rest[n..];
            return std.mem.readInt(T, self.rest[0..n], endian);
        }
        pub fn readAll(self: *@This(), buf: []u8) !usize {
            const n = @min(buf.len, self.rest.len);
            @memcpy(buf[0..n], self.rest[0..n]);
            self.rest = self.rest[n..];
            return n;
        }
    };
    var unknown = Bytes{ .rest = &.{ 0, 0, 0, 0x0c, 0, 0, 0, 0, 0 } };
    try testing.expectError(error.UnknownFrameType, http2f.Frame.decode(&unknown, testing.allocator));
    var short = Bytes{ .rest = &.{ 0, 0, 4, 0, 0, 0, 0, 0, 1, 'a' } };
    try testing.expectError(error.EndOfStream, http2f.Frame.decode(&short, testing.allocator));
    // The reserved bit of the stream id is ignored.
    var ok = Bytes{ .rest = &.{ 0, 0, 1, 0, 0, 0x80, 0, 0, 1, 'a' } };
    var f = try http2f.Frame.decode(&ok, testing.allocator);
    defer f.deinit(testing.allocator);
    try testing.expectEqual(@as(u31, 1), f.stream_id);
    try testing.expectEqualStrings("a", f.payload);
}
