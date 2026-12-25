//! Flow control of the clients on streams with ids from
//! `MAX_TRACKED_STREAMS` on.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const transport = @import("transport.zig");
const Transport = transport.Transport;
const GrpcClient = @import("client.zig").GrpcClient;
const ClientMux = @import("client_mux.zig").ClientMux;

const Client = support.Client;
const ScriptedServer = support.ScriptedServer;

/// The first odd id past the arrays.
const first_id = transport.MAX_TRACKED_STREAMS + 1;
/// More than one window of 1 MiB.
const large = 1_200_000;
const reply = "\x00\x00\x00\x00\x02ok";
const headers = "\x88";

/// Either client, connected to a scripted server.
const Peer = union(enum) {
    client: GrpcClient,
    mux: *ClientMux,

    fn connect(self: *Peer, kind: std.meta.Tag(Peer), port: u16) !void {
        self.* = switch (kind) {
            .client => .{ .client = try .init(testing.allocator, testing.io, "127.0.0.1", port) },
            .mux => .{ .mux = try .init(testing.allocator, testing.io, "127.0.0.1", port) },
        };
        switch (kind) {
            .client => self.client.transport.last_stream_id = first_id,
            .mux => self.mux.next_stream_id = first_id,
        }
        self.connection().flow_credit_timeout_ns = 10 * std.time.ns_per_s;
    }

    fn deinit(self: *Peer) void {
        switch (self.*) {
            .client => |*c| c.deinit(),
            .mux => |m| m.deinit(),
        }
    }

    fn connection(self: *Peer) *Transport {
        return switch (self.*) {
            .client => |*c| &c.transport,
            .mux => |m| &m.transport,
        };
    }

    fn call(self: *Peer, message: []const u8) ![]u8 {
        return switch (self.*) {
            .client => |*c| c.call("/A", message, .none),
            .mux => |m| m.call("/A", message, .none),
        };
    }
};

fn answer(c: *Client, sid: u31) !void {
    try c.frame(.HEADERS, support.FF.END_HEADERS, sid, headers);
    try c.data(sid, reply, false);
    try c.frame(.HEADERS, support.FF.END_HEADERS | support.FF.END_STREAM, sid, &transport.OK_TRAILERS_BYTES);
}

/// The connection has credit for the whole request, the stream only the
/// default window.
fn holdStreamCredit(c: *Client) !void {
    const sid: u31 = first_id;
    try c.windowUpdate(0, 1 << 24);
    while ((try c.response(sid)).data.items.len < 65535) try c.step();
    for (1..11) |i| {
        try c.io.sleep(.fromMilliseconds(30), .awake);
        try c.frame(.PING, 0, 0, "12345678");
        while (c.ping_acks < i) try c.step();
    }
    try testing.expectEqual(65535, (try c.response(sid)).data.items.len);
    try c.windowUpdate(sid, 1 << 24);
    while (!(try c.response(sid)).ended) try c.step();
    try testing.expectEqual(5 + large, (try c.response(sid)).data.items.len);
    try answer(c, sid);
}

test "the clients keep to the send window of a stream with a high id" {
    const message = "m" ** large;
    for ([_]std.meta.Tag(Peer){ .client, .mux }) |kind| {
        errdefer std.debug.print("{t}\n", .{kind});
        var server: ScriptedServer = undefined;
        try server.start(holdStreamCredit, .{});
        const got = blk: {
            var peer: Peer = undefined;
            try peer.connect(kind, server.port());
            defer peer.deinit();
            break :blk peer.call(message);
        };
        defer if (got) |bytes| testing.allocator.free(bytes) else |_| {};
        try server.finish();
        try testing.expectEqualStrings("ok", try got);
    }
}

const streamed = 3 * 1024 * 1024;
var stream_sent: std.atomic.Value(bool) = .init(false);

/// Answers with more than the window that the client advertises, as the
/// client allows it.
fn sendMuch(c: *Client) !void {
    const sid: u31 = first_id;
    while (!(try c.response(sid)).ended) try c.step();
    try c.frame(.HEADERS, support.FF.END_HEADERS, sid, headers);
    const message = try support.grpcMessage(c.a, "s" ** 16_000);
    defer c.a.free(message);
    var sent: usize = 0;
    var stream_credit = c.peer_initial_window;
    while (sent < streamed) {
        if (c.stream_credit.fetchRemove(sid)) |kv| stream_credit += kv.value;
        if (@min(c.conn_credit, stream_credit) < message.len) {
            try c.step();
            continue;
        }
        try c.data(sid, message, false);
        c.conn_credit -= @intCast(message.len);
        stream_credit -= @intCast(message.len);
        sent += message.len;
    }
    try c.frame(.HEADERS, support.FF.END_HEADERS | support.FF.END_STREAM, sid, &transport.OK_TRAILERS_BYTES);
    stream_sent.store(true, .release);
}

test "the clients give credit to a stream with a high id" {
    for ([_]std.meta.Tag(Peer){ .client, .mux }) |kind| {
        errdefer std.debug.print("{t}\n", .{kind});
        stream_sent.store(false, .release);
        var server: ScriptedServer = undefined;
        try server.start(sendMuch, .{});
        {
            var peer: Peer = undefined;
            try peer.connect(kind, server.port());
            defer peer.deinit();
            var replies: std.ArrayList([]u8) = .empty;
            defer {
                for (replies.items) |r| testing.allocator.free(r);
                replies.deinit(testing.allocator);
            }
            switch (peer) {
                .client => |*c| try c.streamCall("/A", "", .none, &replies),
                // It has no call for more than one message; what counts here
                // is that the server could send them all.
                .mux => |m| if (m.call("/A", "", .none)) |r| testing.allocator.free(r) else |_| {},
            }
            var tries: usize = 0;
            while (!stream_sent.load(.acquire) and tries < 1000) : (tries += 1) try testing.io.sleep(.fromMilliseconds(10), .awake);
        }
        try server.finish();
        try testing.expect(stream_sent.load(.acquire));
    }
}

/// Answers every other call and resets the others: small ones when they are
/// complete, large ones in the middle.
fn answerOrReset(c: *Client) !void {
    // The client closes the connection at some point.
    answerOrResetUntilClosed(c) catch {};
}

fn answerOrResetUntilClosed(c: *Client) !void {
    var sid: u31 = first_id;
    try c.windowUpdate(0, 1 << 24);
    while (true) : (sid += 2) {
        while (true) {
            const r = try c.response(sid);
            if (r.ended or r.data.items.len >= 65535) break;
            try c.step();
        }
        if ((try c.response(sid)).ended and sid % 4 == 1) try answer(c, sid) else try c.frame(.RST_STREAM, 0, sid, "\x00\x00\x00\x08");
    }
}

test "the state of a finished stream is dropped" {
    for ([_]std.meta.Tag(Peer){ .client, .mux }) |kind| {
        errdefer std.debug.print("{t}\n", .{kind});
        var server: ScriptedServer = undefined;
        try server.start(answerOrReset, .{});
        {
            var peer: Peer = undefined;
            try peer.connect(kind, server.port());
            defer peer.deinit();
            var answered: usize = 0;
            for (0..20) |i| {
                // A reset ends a waiting ClientMux call only at the timeout.
                const message = if (i % 5 == 4 and kind == .client) "m" ** large else "small";
                const r = peer.call(message) catch continue;
                testing.allocator.free(r);
                answered += 1;
            }
            try testing.expectEqual(@as(usize, if (kind == .client) 8 else 10), answered);
            try testing.expectEqual(0, peer.connection().high_streams.count());
        }
        try server.finish();
    }
}
