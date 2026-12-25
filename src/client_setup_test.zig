const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const net = std.Io.net;
const GrpcClient = @import("client.zig").GrpcClient;
const OK_TRAILERS_BYTES = @import("transport.zig").OK_TRAILERS_BYTES;
const ClientMux = @import("client_mux.zig").ClientMux;

/// Upper bound for the client's close to become visible on the peer socket.
const close_timeout_ms: i32 = 10_000;

/// Loopback peer that accepts one connection and ends its sending side at
/// once, so the client's HTTP/2 setup fails while the peer socket stays open.
const Peer = struct {
    server: net.Server,
    conn: ?net.Stream = null,

    fn listen() !Peer {
        const address = try net.IpAddress.parseIp4("127.0.0.1", 0);
        return .{ .server = try address.listen(testing.io, .{ .reuse_address = true }) };
    }

    fn deinit(self: *Peer) void {
        if (self.conn) |conn| conn.close(testing.io);
        self.server.deinit(testing.io);
    }

    fn port(self: *const Peer) u16 {
        return self.server.socket.address.getPort();
    }

    fn acceptAndEndSending(self: *Peer) void {
        const conn = self.server.accept(testing.io) catch return;
        self.conn = conn;
        conn.shutdown(testing.io, .send) catch {};
    }

    /// Fails unless the client closed its socket: with both directions shut
    /// down the kernel reports HUP (or ERR after a reset) on the peer side.
    fn expectClientClosed(self: *const Peer) !void {
        const conn = self.conn orelse return error.TestUnexpectedResult;
        var fds = [_]std.posix.pollfd{.{ .fd = conn.socket.handle, .events = 0, .revents = 0 }};
        const ready = try std.posix.poll(&fds, close_timeout_ms);
        if (ready == 0) return error.ClientSocketLeaked;
    }
};

fn expectSetupFailureClosesSocket(comptime Client: type, allocator: std.mem.Allocator) !void {
    var peer = try Peer.listen();
    defer peer.deinit();

    const thread = try std.Thread.spawn(.{}, Peer.acceptAndEndSending, .{&peer});
    const result = Client.init(allocator, testing.io, "127.0.0.1", peer.port());
    thread.join();

    if (result) |_| return error.TestUnexpectedResult else |_| {}
    try peer.expectClientClosed();
}

test "GrpcClient.init closes the socket when setup fails" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    try expectSetupFailureClosesSocket(GrpcClient, testing.allocator);
    // Allocation failures after connect take the same exit.
    for (0..8) |fail_index| {
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        try expectSetupFailureClosesSocket(GrpcClient, failing.allocator());
    }
}

test "ClientMux.init closes the socket when setup fails" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    try expectSetupFailureClosesSocket(ClientMux, testing.allocator);
    // Index 0 is the allocation of the ClientMux itself, before connect.
    for (1..10) |fail_index| {
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        try expectSetupFailureClosesSocket(ClientMux, failing.allocator());
    }
}

/// Server side of the HTTP/2 setup (SETTINGS, ACK, WINDOW_UPDATE) followed by
/// the complete response "hi" on stream 1.
const setup_and_response = [_]u8{
    0, 0, 0, 4, 0, 0, 0, 0, 0,
    0, 0, 0, 4, 1, 0, 0, 0, 0,
    0, 0, 4, 8, 0, 0, 0, 0, 0,
    0, 0, 0, 1, //
    0, 0, 7, 0,
    0, 0, 0, 0,
    1,
    0, 0, 0,                     0, 2,         'h', 'i', //
    0, 0, OK_TRAILERS_BYTES.len, 1, 0x4 | 0x1, 0,   0,
    0,
    1, //
} ++ OK_TRAILERS_BYTES;

fn acceptAndRespond(peer: *Peer) void {
    const conn = peer.server.accept(testing.io) catch return;
    peer.conn = conn;
    var writer = conn.writer(testing.io, &.{});
    writer.interface.writeAll(&setup_and_response) catch {};
}

test "GrpcClient.streamCall releases messages on allocation failure" {
    var completed: u32 = 0;
    for (0..64) |fail_index| {
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        const allocator = failing.allocator();

        var peer = try Peer.listen();
        defer peer.deinit();
        const thread = try std.Thread.spawn(.{}, acceptAndRespond, .{&peer});
        const result = GrpcClient.init(allocator, testing.io, "127.0.0.1", peer.port());
        thread.join();
        var client = result catch continue;
        defer client.deinit();

        var out: std.ArrayList([]u8) = .empty;
        defer {
            for (out.items) |message| allocator.free(message);
            out.deinit(allocator);
        }
        client.streamCall("/Echo", "x", .none, &out) catch continue;
        try testing.expectEqual(@as(usize, 1), out.items.len);
        try testing.expectEqualStrings("hi", out.items[0]);
        completed += 1;
    }
    try testing.expect(completed > 0);
}
