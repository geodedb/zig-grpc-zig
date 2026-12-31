//! What ends a `ClientMux` call whose request still waits for credit: a
//! reset, an answer, GOAWAY; and that such a call does not hold up others.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const transport = @import("transport.zig");
const ClientMux = @import("client_mux.zig").ClientMux;

const Client = support.Client;
const FF = support.FF;
const window = 65535;
const large = 200_000;
/// The first stream of a `ClientMux`, and the next.
const first = 3;
const second = 5;

const refusal = "\x88" ++ "\x00\x0bgrpc-status\x018";
const cancel = "\x00\x00\x00\x08";

/// Read until the client has used up the window of the stream.
fn awaitBlocked(c: *Client, sid: u31) !void {
    while ((try c.response(sid)).data.items.len < window) try c.step();
}

fn awaitRequest(c: *Client, sid: u31) !void {
    while (!(try c.response(sid)).ended) try c.step();
}

fn answer(c: *Client, sid: u31) !void {
    try c.frame(.HEADERS, FF.END_HEADERS, sid, "\x88");
    try c.data(sid, "\x00\x00\x00\x00\x02ok", false);
    try c.frame(.HEADERS, FF.END_HEADERS | FF.END_STREAM, sid, &transport.OK_TRAILERS_BYTES);
}

fn goAway(c: *Client, last: u8, code: u8) !void {
    try c.frame(.GOAWAY, 0, 0, &.{ 0, 0, 0, last, 0, 0, 0, code });
}

fn reset(c: *Client) !void {
    try awaitBlocked(c, first);
    try c.frame(.RST_STREAM, 0, first, cancel);
}

fn resetHighId(c: *Client) !void {
    try awaitBlocked(c, 2001);
    try c.frame(.RST_STREAM, 0, 2001, cancel);
}

fn refuse(c: *Client) !void {
    try awaitBlocked(c, first);
    try c.frame(.HEADERS, FF.END_HEADERS | FF.END_STREAM, first, refusal);
    // The client gives up the rest of its request.
    try testing.expectEqual(transport.HTTP2_ERROR_CANCEL, try c.awaitReset(first));
}

fn answerAndReset(c: *Client) !void {
    try awaitBlocked(c, first);
    try answer(c, first);
    try c.frame(.RST_STREAM, 0, first, "\x00\x00\x00\x00");
}

fn answerOnly(c: *Client) !void {
    try awaitBlocked(c, first);
    try answer(c, first);
    try testing.expectEqual(transport.HTTP2_ERROR_CANCEL, try c.awaitReset(first));
}

/// The stream ends with DATA, so that there is no status.
fn endWithData(c: *Client) !void {
    try awaitBlocked(c, first);
    try c.frame(.HEADERS, FF.END_HEADERS, first, "\x88");
    try c.data(first, "\x00\x00\x00\x00\x02ok", true);
}

fn goAwayBelow(c: *Client) !void {
    try awaitBlocked(c, first);
    try goAway(c, first - 2, 0);
}

fn goAwayAtId(c: *Client) !void {
    try awaitBlocked(c, first);
    try goAway(c, first, 0);
    try c.windowUpdate(first, 1 << 20);
    try awaitRequest(c, first);
    try testing.expectEqual(5 + large, (try c.response(first)).data.items.len);
    try answer(c, first);
}

fn goAwayTwice(c: *Client) !void {
    try awaitBlocked(c, first);
    try goAway(c, first, 0);
    try goAway(c, first - 2, 0);
}

fn goAwayAndClose(c: *Client) !void {
    try awaitBlocked(c, first);
    try goAway(c, first, 0xb);
    // As `close`, which the fixture still has to do.
    _ = std.c.shutdown(c.stream.socket.handle, 2);
}

const Case = struct {
    name: []const u8,
    script: support.ScriptedServer.Script,
    expected: anyerror![]const u8,
    sid: u31 = first,
};

test "a request that waits for credit ends with its stream" {
    const cases = [_]Case{
        .{ .name = "reset", .script = reset, .expected = error.StreamReset },
        .{ .name = "reset, high id", .script = resetHighId, .expected = error.StreamReset, .sid = 2001 },
        .{ .name = "refusal", .script = refuse, .expected = error.GrpcResourceExhausted },
        .{ .name = "answer and reset", .script = answerAndReset, .expected = "ok" },
        .{ .name = "answer", .script = answerOnly, .expected = "ok" },
        .{ .name = "end with DATA", .script = endWithData, .expected = error.MissingGrpcStatus },
        .{ .name = "GOAWAY below the id", .script = goAwayBelow, .expected = error.GoAway },
        .{ .name = "GOAWAY at the id", .script = goAwayAtId, .expected = "ok" },
        .{ .name = "second GOAWAY below the id", .script = goAwayTwice, .expected = error.GoAway },
        .{ .name = "GOAWAY at the id, then the end", .script = goAwayAndClose, .expected = error.PeerGone },
    };
    var failed: usize = 0;
    for (cases) |case| check(case) catch |err| {
        std.debug.print("{s}: {}\n", .{ case.name, err });
        failed += 1;
    };
    try testing.expectEqual(0, failed);
}

fn check(case: Case) !void {
    var server: support.ScriptedServer = undefined;
    try server.start(case.script, .{});
    const got = blk: {
        const mux = try ClientMux.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        defer mux.deinit();
        mux.next_stream_id = case.sid;
        // Who is not woken ends with `FlowControlTimeout`.
        mux.transport.flow_credit_timeout_ns = 5 * std.time.ns_per_s;
        break :blk mux.call("/A", "m" ** large, .none);
    };
    defer if (got) |bytes| testing.allocator.free(bytes) else |_| {};
    try server.finish();
    if (case.expected) |expected| {
        try testing.expectEqualStrings(expected, try got);
    } else |expected| try testing.expectError(expected, got);
}

/// The large request gets credit only when the small call has its answer.
fn smallFirst(c: *Client) !void {
    try awaitBlocked(c, first);
    try awaitRequest(c, second);
    try answer(c, second);
    try c.windowUpdate(first, 1 << 20);
    try awaitRequest(c, first);
    try answer(c, first);
}

fn callLarge(mux: *ClientMux, result: *anyerror![]u8) void {
    result.* = mux.call("/A", "m" ** large, .none);
}

test "a small call does not wait for a large one" {
    var server: support.ScriptedServer = undefined;
    try server.start(smallFirst, .{});
    {
        const mux = try ClientMux.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        defer mux.deinit();
        mux.transport.flow_credit_timeout_ns = 5 * std.time.ns_per_s;
        var result: anyerror![]u8 = undefined;
        const thread = try std.Thread.spawn(.{}, callLarge, .{ mux, &result });
        // Its id is taken once the next one is another.
        while (true) {
            mux.streams_mutex.lockUncancelable(mux.io);
            defer mux.streams_mutex.unlock(mux.io);
            if (mux.next_stream_id == second) break;
        }
        const small = mux.call("/A", "small", .none);
        thread.join();
        defer if (result) |bytes| testing.allocator.free(bytes) else |_| {};
        defer if (small) |bytes| testing.allocator.free(bytes) else |_| {};
        try testing.expectEqualStrings("ok", try small);
        try testing.expectEqualStrings("ok", try result);
    }
    try server.finish();
}

fn answerAll(c: *Client) !void {
    try c.windowUpdate(0, 1 << 28);
    var sid: u31 = first;
    while (sid < first + 2 * 64) : (sid += 2) {
        try c.windowUpdate(sid, 1 << 20);
    }
    var answered: usize = 0;
    while (answered < 64) {
        try c.step();
        var it = c.responses.iterator();
        while (it.next()) |entry| {
            const r = entry.value_ptr;
            if (!r.ended or r.status != null) continue;
            r.status = 0;
            answered += 1;
            // Every octet of a request is the same, and tells its size.
            const body = r.data.items;
            const size = std.mem.readInt(u32, body[1..5], .big);
            try testing.expectEqual(5 + size, body.len);
            try testing.expect(std.mem.allEqual(u8, body[5..], @truncate(size)));
            try answer(c, entry.key_ptr.*);
        }
    }
}

fn callMany(mux: *ClientMux, thread_index: usize, failures: *std.atomic.Value(u32)) void {
    for (0..8) |i| {
        const size = 40_000 * (i % 4) + thread_index + 1;
        const message = testing.allocator.alloc(u8, size) catch return;
        defer testing.allocator.free(message);
        @memset(message, @truncate(size));
        const reply = mux.call("/A", message, .none) catch {
            _ = failures.fetchAdd(1, .monotonic);
            continue;
        };
        testing.allocator.free(reply);
    }
}

test "large and small calls of many threads keep their messages" {
    var server: support.ScriptedServer = undefined;
    try server.start(answerAll, .{});
    var failures: std.atomic.Value(u32) = .init(0);
    {
        const mux = try ClientMux.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        defer mux.deinit();
        var threads: [8]std.Thread = undefined;
        for (&threads, 0..) |*thread, i| thread.* = try std.Thread.spawn(.{}, callMany, .{ mux, i, &failures });
        for (threads) |thread| thread.join();
    }
    try server.finish();
    try testing.expectEqual(0, failures.load(.monotonic));
}

test "a frame whose stream has ended before it is written is not sent" {
    var server: support.ScriptedServer = undefined;
    try server.start(expectNoData, .{ .conn_window_increment = 0 });
    {
        const mux = try ClientMux.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        defer mux.deinit();
        const trans = &mux.transport;
        const before = trans.conn_send_window;
        try testing.expectEqual(10, trans.tryReserveSendCredit(second, 10));
        try testing.expectEqual(before - 10, trans.conn_send_window);
        trans.markStreamReset(second);
        try testing.expectError(error.StreamReset, trans.writeReserved(0, second, "0123456789"));
        try testing.expectEqual(before, trans.conn_send_window);
    }
    try server.finish();
}

fn expectNoData(c: *Client) !void {
    c.awaitClose() catch {};
    try testing.expectEqual(0, (try c.response(second)).data.items.len);
}
