// A call runs at most once: what a client is told was not processed never
// reaches a handler, and nothing is started for a client that has gone.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const transport = @import("transport.zig");
const GrpcServer = @import("server.zig").GrpcServer;
const ClientMux = @import("client_mux.zig").ClientMux;

const Client = support.Client;
const TestServer = support.TestServer;

/// The calls that reached the handler; a request is one byte, its number.
var ran: [256]std.atomic.Value(bool) = @splat(.init(false));
var started: std.Io.Event = .unset;

fn reset() void {
    for (&ran) |*r| r.store(false, .release);
    started.reset();
}

fn ranCount() usize {
    var n: usize = 0;
    for (&ran) |*r| n += @intFromBool(r.load(.acquire));
    return n;
}

/// Runs until the connection has ended.
fn untilGoneHandler(request: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    ran[request[0]].store(true, .release);
    started.set(trans.io);
    while (true) {
        trans.flow_mutex.lockUncancelable(trans.io);
        const gone = trans.peer_gone;
        trans.flow_mutex.unlock(trans.io);
        if (gone) return;
        try trans.io.sleep(.fromMilliseconds(1), .awake);
    }
}

fn startServer() !TestServer {
    reset();
    const s: *GrpcServer = try TestServer.create();
    try s.handlers.append(s.allocator, .{ .name = "/Wait", .handler_fn = untilGoneHandler });
    return TestServer.start(s);
}

fn sendCall(c: *Client, sid: u31) !void {
    const m = try support.grpcMessage(c.a, &.{@intCast(sid)});
    defer c.a.free(m);
    try c.headers(sid, "/Wait", &.{}, false);
    try c.data(sid, m, true);
}

/// One call is being served, the others are in the queue.
fn callsInQueue(c: *Client, serving: u31, queued: []const u31) !void {
    try sendCall(c, serving);
    try started.wait(testing.io);
    for (queued) |sid| try sendCall(c, sid);
    try c.frame(.PING, 0, 0, "12345678");
    while (c.ping_acks == 0) try c.step();
}

test "calls above the last stream id of a GOAWAY never reach a handler" {
    var ts = try startServer();
    {
        defer ts.deinit();
        var c = try Client.connect(ts.server.server.socket.address);
        defer c.deinit();
        try callsInQueue(&c, 1, &.{ 3, 5 });
        // DATA on stream 0 is a connection error.
        try c.data(0, "x", false);
        try c.awaitClose();
        try testing.expectEqual(@as(?u32, transport.HTTP2_ERROR_PROTOCOL_ERROR), c.goaway);
        try testing.expectEqual(@as(?u31, 1), c.goaway_last);
    }
    try testing.expect(ran[1].load(.acquire));
    try testing.expectEqual(1, ranCount());
}

test "a GOAWAY names the highest call that was taken, not the latest" {
    var ts = try startServer();
    {
        defer ts.deinit();
        var c = try Client.connect(ts.server.server.socket.address);
        defer c.deinit();
        // Stream 3 stays incomplete, 5 is taken before it.
        try c.headers(3, "/Wait", &.{}, false);
        try callsInQueue(&c, 5, &.{7});
        // A HEADERS block cut short by another frame is a connection error.
        try c.frame(.HEADERS, 0, 9, "");
        try c.frame(.PING, 0, 0, "12345678");
        try c.awaitClose();
        try testing.expectEqual(@as(?u31, 5), c.goaway_last);
    }
    try testing.expectEqual(1, ranCount());
}

test "a GOAWAY before any call names no stream" {
    var ts = try startServer();
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    try c.data(0, "x", false);
    try c.awaitClose();
    try testing.expectEqual(@as(?u31, 0), c.goaway_last);
}

test "queued calls of a client that has gone are not started" {
    var ts = try startServer();
    {
        defer ts.deinit();
        var c = try Client.connect(ts.server.server.socket.address);
        defer c.deinit();
        try callsInQueue(&c, 1, &.{ 3, 5, 7 });
    }
    try testing.expectEqual(1, ranCount());
}

test "GrpcServer.deinit waits for the running call only" {
    var ts = try startServer();
    var c = Client.connect(ts.server.server.socket.address) catch |err| {
        ts.deinit();
        return err;
    };
    defer c.deinit();
    callsInQueue(&c, 1, &.{ 3, 5, 7 }) catch |err| {
        ts.deinit();
        return err;
    };
    ts.deinit();
    try testing.expectEqual(1, ranCount());
}

const MuxCall = struct {
    mux: *ClientMux,
    number: u8,
    result: ?anyerror = null,

    fn run(self: *MuxCall) void {
        if (self.mux.call("/Wait", &.{self.number}, .none)) |answer| {
            testing.allocator.free(answer);
        } else |err| self.result = err;
    }
};

test "a ClientMux call that ends with GoAway never reached a handler" {
    var ts = try startServer();
    var calls: [6]MuxCall = undefined;
    {
        defer ts.deinit();
        const mux = try ClientMux.init(testing.allocator, testing.io, "127.0.0.1", ts.server.server.socket.address.getPort());
        defer mux.deinit();
        var threads: [calls.len]std.Thread = undefined;
        for (&calls, &threads, 0..) |*call, *thread, i| {
            call.* = .{ .mux = mux, .number = @intCast(i) };
            thread.* = try std.Thread.spawn(.{}, MuxCall.run, .{call});
        }
        defer for (threads) |thread| thread.join();
        // All calls have their stream, one is being served.
        while (true) {
            mux.streams_mutex.lockUncancelable(testing.io);
            const open = mux.streams.count();
            mux.streams_mutex.unlock(testing.io);
            if (open == calls.len) break;
            try testing.io.sleep(.fromMilliseconds(1), .awake);
        }
        try started.wait(testing.io);
        try testing.io.sleep(.fromMilliseconds(100), .awake);
        try mux.transport.writeFrame(.DATA, 0, 0, "x");
    }
    var refused: usize = 0;
    for (&calls) |*call| {
        const err = call.result orelse return error.TestUnexpectedResult;
        if (err != error.GoAway) continue;
        refused += 1;
        try testing.expect(!ran[call.number].load(.acquire));
    }
    try testing.expect(refused > 0);
    try testing.expectEqual(1, ranCount());
}
