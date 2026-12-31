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

/// Runs one call of each client against `script` and checks the message, or
/// the error.
fn expectBoth(script: ScriptedServer.Script, options: ScriptedServer.Options, request: []const u8, expected: anyerror![]const u8) !void {
    inline for (.{ client_mod.GrpcClient, mux_mod.ClientMux }) |C| {
        const a = testing.allocator;
        var server: ScriptedServer = undefined;
        try server.start(script, options);
        const got = blk: {
            var c = try C.init(a, testing.io, "127.0.0.1", server.port());
            defer c.deinit();
            break :blk c.call("/M", request, .none);
        };
        defer if (got) |g| a.free(g) else |_| {};
        try server.finish();
        if (expected) |e| {
            try testing.expectEqualStrings(e, try got);
        } else |e| {
            try testing.expectError(e, got);
        }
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
    try expectBoth(unknownFrameScript, .{}, "x", "answer");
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

/// Cuts one 40 KiB response at several places, also inside the prefix, pads
/// some of the frames and sends an empty one.
fn splitScript(p: *Peer) anyerror!void {
    const sid = try awaitRequest(p);
    const m = try support.grpcMessage(p.a, long_text);
    defer p.a.free(m);
    try p.frame(.HEADERS, FF.END_HEADERS, sid, &transport.RESPONSE_HEADERS_BYTES);
    var from: usize = 0;
    for ([_]usize{ 1, 3, 5, 6, 6, 9000, 20_000, 36_000, m.len }) |to| {
        const padded = try std.mem.concat(p.a, u8, &.{ "\x07", m[from..to], "\x00" ** 7 });
        defer p.a.free(padded);
        if (to % 2 == 0) try p.frame(.DATA, FF.PADDED, sid, padded) else try p.data(sid, m[from..to], false);
        from = to;
    }
    try p.frame(.HEADERS, FF.END_HEADERS | FF.END_STREAM, sid, &transport.OK_TRAILERS_BYTES);
}

const long_text = "0123456789abcdef" ** (40 * 64);

test "a response message may be split and padded in any way" {
    try expectBoth(splitScript, .{}, "x", long_text);
}

/// Trailers in a HEADERS frame and a CONTINUATION, compressed with the table.
fn continuationScript(p: *Peer) anyerror!void {
    const sid = try awaitRequest(p);
    const m = try support.grpcMessage(p.a, "answer");
    defer p.a.free(m);
    try p.frame(.HEADERS, FF.END_HEADERS, sid, &transport.RESPONSE_HEADERS_BYTES);
    try p.data(sid, m, false);
    try p.frame(.HEADERS, FF.END_STREAM, sid, transport.OK_TRAILERS_BYTES[0..6]);
    try p.frame(.CONTINUATION, FF.END_HEADERS, sid, transport.OK_TRAILERS_BYTES[6..]);
}

test "response headers may continue in a second frame" {
    try expectBoth(continuationScript, .{}, "x", "answer");
}

fn endWith(p: *Peer, comptime fields: []const support.Header, message: bool) !void {
    const sid = try awaitRequest(p);
    var block: std.ArrayList(u8) = .empty;
    defer block.deinit(p.a);
    if (message) {
        const m = try support.grpcMessage(p.a, "partial result");
        defer p.a.free(m);
        try p.frame(.HEADERS, FF.END_HEADERS, sid, &transport.RESPONSE_HEADERS_BYTES);
        try p.data(sid, m, false);
    }
    for (fields) |f| try support.appendField(p.a, &block, f[0], f[1]);
    try p.frame(.HEADERS, FF.END_HEADERS | FF.END_STREAM, sid, block.items);
}

fn endsWith(comptime fields: []const support.Header, comptime message: bool) ScriptedServer.Script {
    return struct {
        fn run(p: *Peer) anyerror!void {
            try endWith(p, fields, message);
        }
    }.run;
}

test "a status other than OK is an error" {
    const denied = [_]support.Header{ .{ ":status", "200" }, .{ "grpc-status", "16" } };
    try expectBoth(endsWith(&denied, false), .{}, "x", error.GrpcUnauthenticated);
    try expectBoth(endsWith(&.{.{ "grpc-status", "13" }}, true), .{}, "x", error.GrpcInternal);
    try expectBoth(endsWith(&.{.{ "grpc-status", "99" }}, true), .{}, "x", error.GrpcUnknown);
    try expectBoth(endsWith(&.{.{ "x", "y" }}, true), .{}, "x", error.MissingGrpcStatus);
    try expectBoth(endsWith(&.{.{ ":status", "503" }}, false), .{}, "x", error.GrpcUnavailable);
    try expectBoth(endsWith(&.{.{ "grpc-status", "0" }}, true), .{}, "x", "partial result");
}

test "streamCall returns the messages and the status" {
    const a = testing.allocator;
    var server: ScriptedServer = undefined;
    try server.start(struct {
        fn run(p: *Peer) anyerror!void {
            const sid = try awaitRequest(p);
            const two = try std.mem.concat(p.a, u8, &.{ "\x00\x00\x00\x00\x03one", "\x00\x00\x00\x00\x03two" });
            defer p.a.free(two);
            try p.frame(.HEADERS, FF.END_HEADERS, sid, &transport.RESPONSE_HEADERS_BYTES);
            try p.data(sid, two[0..10], false);
            try p.data(sid, two[10..], false);
            var block: std.ArrayList(u8) = .empty;
            defer block.deinit(p.a);
            try support.appendField(p.a, &block, "grpc-status", "10");
            try p.frame(.HEADERS, FF.END_HEADERS | FF.END_STREAM, sid, block.items);
        }
    }.run, .{});
    var out: std.ArrayList([]u8) = .empty;
    defer {
        for (out.items) |m| a.free(m);
        out.deinit(a);
    }
    const result = blk: {
        var c = try client_mod.GrpcClient.init(a, testing.io, "127.0.0.1", server.port());
        defer c.deinit();
        break :blk c.streamCall("/M", "x", .none, &out);
    };
    try server.finish();
    try testing.expectError(error.GrpcAborted, result);
    try testing.expectEqual(@as(usize, 2), out.items.len);
    try testing.expectEqualStrings("two", out.items[1]);
}

fn sized(comptime n: usize) ScriptedServer.Script {
    return struct {
        fn run(p: *Peer) anyerror!void {
            const sid = try awaitRequest(p);
            const text = try p.a.alloc(u8, n);
            defer p.a.free(text);
            for (text, 0..) |*b, i| b.* = @truncate(i *% 31 +% i / 251);
            const m = try support.grpcMessage(p.a, text);
            defer p.a.free(m);
            try p.frame(.HEADERS, FF.END_HEADERS, sid, &transport.RESPONSE_HEADERS_BYTES);
            try p.body(sid, m, false);
            try p.frame(.HEADERS, FF.END_HEADERS | FF.END_STREAM, sid, &transport.OK_TRAILERS_BYTES);
        }
    }.run;
}

fn tooLargeScript(p: *Peer) anyerror!void {
    const sid = try awaitRequest(p);
    try p.frame(.HEADERS, FF.END_HEADERS, sid, &transport.RESPONSE_HEADERS_BYTES);
    // The prefix alone tells the size, 4 MiB and one byte.
    try p.data(sid, "\x00\x00\x40\x00\x01", false);
}

test "responses around the size of a frame and of several megabytes" {
    // With its prefix, a message of 16379 bytes fills one frame.
    inline for (.{ 0, 1, 16378, 16379, 16380, 16384, 32763, 32764, 3 * 1024 * 1024 + 17, 4 * 1024 * 1024 }) |n| {
        const text = try testing.allocator.alloc(u8, n);
        defer testing.allocator.free(text);
        for (text, 0..) |*b, i| b.* = @truncate(i *% 31 +% i / 251);
        try expectBoth(sized(n), .{}, "x", text);
    }
    try expectBoth(tooLargeScript, .{}, "x", error.MessageTooLarge);
}

fn withEncoding(comptime encoding: ?[]const u8, comptime flag: u8, comptime bytes: []const u8) ScriptedServer.Script {
    return struct {
        fn run(p: *Peer) anyerror!void {
            const sid = try awaitRequest(p);
            var block: std.ArrayList(u8) = .empty;
            defer block.deinit(p.a);
            try support.appendField(p.a, &block, ":status", "200");
            if (encoding) |e| try support.appendField(p.a, &block, "grpc-encoding", e);
            try p.frame(.HEADERS, FF.END_HEADERS, sid, block.items);
            const m = try support.grpcMessage(p.a, bytes);
            defer p.a.free(m);
            m[0] = flag;
            try p.data(sid, m, false);
            try p.frame(.HEADERS, FF.END_HEADERS | FF.END_STREAM, sid, &transport.OK_TRAILERS_BYTES);
        }
    }.run;
}

test "a response message is decompressed when it says so" {
    const gzip = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\x03\xcb\x48\xcd\xc9\xc9\x57\xc8\xa0\x3b\x09\x00\x2f\xfa\xf8\x48\x78\x00\x00\x00";
    const zlib = "\x78\x9c\xcb\x48\xcd\xc9\xc9\x57\xc8\xa0\x3b\x09\x00\x77\xba\x2c\x11";
    const plain = "hello " ** 20;
    try expectBoth(withEncoding("gzip", 1, gzip), .{}, "x", plain);
    try expectBoth(withEncoding("deflate", 1, zlib), .{}, "x", plain);
    try expectBoth(withEncoding("gzip", 0, plain), .{}, "x", plain);
    try expectBoth(withEncoding("gzip", 0, gzip), .{}, "x", gzip);
    try expectBoth(withEncoding("snappy", 1, gzip), .{}, "x", error.UnsupportedCompression);
    try expectBoth(withEncoding("identity", 1, gzip), .{}, "x", error.UnsupportedCompression);
    try expectBoth(withEncoding(null, 1, gzip), .{}, "x", error.UnsupportedCompression);
    try expectBoth(withEncoding("gzip", 1, gzip[0 .. gzip.len - 3]), .{}, "x", error.DecompressionFailed);
}

fn silentScript(p: *Peer) anyerror!void {
    // The client gives up: a reset, or the end of the connection.
    const sid = try awaitRequest(p);
    _ = p.awaitReset(sid) catch |err| if (err != error.EndOfStream) return err;
}

test "a call ends at its time limit" {
    inline for (.{ client_mod.GrpcClient, mux_mod.ClientMux }) |C| {
        var server: ScriptedServer = undefined;
        try server.start(silentScript, .{});
        {
            var c = try C.init(testing.allocator, testing.io, "127.0.0.1", server.port());
            defer c.deinit();
            c.call_timeout_ns = 200 * std.time.ns_per_ms;
            try testing.expectError(error.DeadlineExceeded, c.call("/M", "x", .none));
        }
        try server.finish();
    }
}

fn goawayScript(p: *Peer) anyerror!void {
    try p.frame(.GOAWAY, 0, 0, &(.{0} ** 8));
}

test "a call after the end of the connection fails at once" {
    var server: ScriptedServer = undefined;
    try server.start(goawayScript, .{});
    {
        const c = try mux_mod.ClientMux.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        defer c.deinit();
        // The reader takes in the GOAWAY on its own.
        var tries: u32 = 0;
        while (tries < 2000) : (tries += 1) {
            c.streams_mutex.lockUncancelable(testing.io);
            defer c.streams_mutex.unlock(testing.io);
            if (c.closed != null) break;
            try testing.io.sleep(.fromMilliseconds(10), .awake);
        }
        c.call_timeout_ns = 3 * std.time.ns_per_s;
        try testing.expectError(error.GoAway, c.call("/M", "x", .none));
    }
    try server.finish();
}

fn goaway(p: *Peer, last: u31) !void {
    var payload = [_]u8{0} ** 8;
    std.mem.writeInt(u32, payload[0..4], last, .big);
    try p.frame(.GOAWAY, 0, 0, &payload);
}

fn answerAfterGoawayScript(p: *Peer) anyerror!void {
    const sid = try awaitRequest(p);
    try goaway(p, std.math.maxInt(u31));
    try goaway(p, sid);
    try respond(p, sid, "answer");
}

fn notProcessedScript(p: *Peer) anyerror!void {
    _ = try awaitRequest(p);
    try goaway(p, 0);
}

test "a server that goes away still answers the calls it has taken" {
    try expectBoth(answerAfterGoawayScript, .{}, "x", "answer");
    try expectBoth(notProcessedScript, .{}, "x", error.GoAway);
}

fn twoCallsScript(p: *Peer) anyerror!void {
    // The ids of the first two calls of a ClientMux.
    while (!(try p.response(3)).ended or !(try p.response(5)).ended) try p.step();
    try goaway(p, 5);
    try goaway(p, 3);
    try respond(p, 3, "first");
}

const MuxCall = struct {
    mux: *mux_mod.ClientMux,
    result: anyerror![]u8 = error.NotRun,

    fn run(self: *MuxCall) void {
        self.result = self.mux.call("/M", "x", .none);
    }
};

test "ClientMux ends only the calls above the last stream id" {
    var server: ScriptedServer = undefined;
    try server.start(twoCallsScript, .{});
    {
        const c = try mux_mod.ClientMux.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        defer c.deinit();
        c.call_timeout_ns = 10 * std.time.ns_per_s;
        var calls = [_]MuxCall{ .{ .mux = c }, .{ .mux = c } };
        var threads: [2]std.Thread = undefined;
        for (&threads, &calls) |*t, *k| t.* = try std.Thread.spawn(.{}, MuxCall.run, .{k});
        for (threads) |t| t.join();
        defer for (calls) |k| if (k.result) |r| testing.allocator.free(r) else |_| {};

        var answered: u32 = 0;
        for (calls) |k| {
            if (k.result) |r| {
                try testing.expectEqualStrings("first", r);
                answered += 1;
            } else |err| try testing.expectEqual(error.GoAway, err);
        }
        try testing.expectEqual(@as(u32, 1), answered);
        try testing.expectError(error.GoAway, c.call("/M", "x", .none));
    }
    try server.finish();
}

fn cutOff(comptime bytes: []const u8) ScriptedServer.Script {
    return struct {
        fn run(p: *Peer) anyerror!void {
            const sid = try awaitRequest(p);
            try p.frame(.HEADERS, FF.END_HEADERS, sid, &transport.RESPONSE_HEADERS_BYTES);
            try support.writeAll(p.io, p.stream, bytes);
            part_sent.store(true, .release);
        }
    }.run;
}

/// Set when `cutOff` has written its part of a frame.
var part_sent: std.atomic.Value(bool) = .init(false);

/// One call with a time limit; whether the part of the frame was there in time.
fn waitsForRest(comptime C: type, script: ScriptedServer.Script, limit_ms: u64) !bool {
    part_sent.store(false, .release);
    var server: ScriptedServer = undefined;
    try server.start(script, .{});
    const in_time = in_time: {
        var c = try C.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        defer c.deinit();
        c.call_timeout_ns = limit_ms * std.time.ns_per_ms;
        try testing.expectError(error.DeadlineExceeded, c.call("/M", "x", .none));
        break :in_time part_sent.load(.acquire);
    };
    // Where the call ended first, the script may have failed.
    server.finish() catch |err| if (in_time) return err;
    return in_time;
}

test "the time limit also ends the wait for the rest of a frame" {
    // A frame header, and a DATA frame of 100 bytes, that stop in the middle.
    inline for (.{ "\x00\x00\x64\x00", "\x00\x00\x64\x00\x00\x00\x00\x00\x01abc" }) |bytes| {
        inline for (.{ client_mod.GrpcClient, mux_mod.ClientMux }) |C| {
            // A loaded machine may need more than one attempt.
            var limit_ms: u64 = 300;
            while (!try waitsForRest(C, cutOff(bytes), limit_ms)) : (limit_ms *= 3) {
                if (limit_ms > 20_000) return error.TestTimeout;
            }
        }
    }
}

fn noCallScript(p: *Peer) anyerror!void {
    if (awaitRequest(p)) |_| return error.TestUnexpectedRequest else |err| switch (err) {
        error.EndOfStream, error.ConnectionResetByPeer => {},
        else => return err,
    }
}

test "GrpcClient refuses a time limit it cannot keep" {
    const Tls = struct {
        fn read(_: *anyopaque, _: []u8) anyerror!usize {
            return 0;
        }
        fn write(_: *anyopaque, data: []const u8) anyerror!usize {
            return data.len;
        }
        fn close(_: *anyopaque) void {}
    };
    var server: ScriptedServer = undefined;
    try server.start(noCallScript, .{});
    {
        var c = try client_mod.GrpcClient.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        defer c.deinit();
        var ctx: u8 = 0;
        c.transport.tls_io = .{ .ctx = &ctx, .read_fn = Tls.read, .write_fn = Tls.write, .close_fn = Tls.close };
        c.call_timeout_ns = std.time.ns_per_s;
        try testing.expectError(error.DeadlineUnsupported, c.call("/M", "x", .none));
    }
    try server.finish();
}
