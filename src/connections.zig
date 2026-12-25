//! The connections a `GrpcServer` is serving. Every connection thread stays
//! joinable, so the server can end the connections and wait for the threads
//! before the memory they use goes away.

const std = @import("std");
const net = std.Io.net;
const compat = @import("compat.zig");

/// How long a connection may take, in milliseconds. 0 turns a limit off.
pub const Deadlines = struct {
    /// From accept to the end of the TLS and HTTP/2 handshakes.
    handshake_ms: u64 = 30_000,
    /// From the end of the handshakes to the first call: one that passed the
    /// auth gate, or without a gate one that arrived completely. Nothing else
    /// the client sends extends it.
    first_call_ms: u64 = 30_000,
    /// For one request to arrive, from HEADERS to END_STREAM. Past it only
    /// that stream is refused.
    receive_ms: u64 = 10 * 60_000,
    /// Without a call and without any frame from the client.
    idle_ms: u64 = 60 * 60_000,
    /// Without HEADERS or DATA while the only calls are incomplete requests.
    request_ms: u64 = 60_000,
    /// One write to the socket (at most `Transport.WRITE_CHUNK_BYTES`).
    write_ms: u64 = 30_000,

    /// How often to look: a quarter of the shortest limit, at most once a
    /// second when the limits are long.
    pub fn intervalMs(self: Deadlines) u64 {
        var shortest: u64 = 4000;
        for ([_]u64{ self.handshake_ms, self.first_call_ms, self.idle_ms, self.request_ms, self.write_ms }) |ms| {
            if (ms > 0) shortest = @min(shortest, ms);
        }
        return @max(shortest / 4, 10);
    }
};

/// Monotonic milliseconds; never 0.
pub fn nowMs() i64 {
    return @intCast(@max(1, @divTrunc(compat.nanoTimestamp(), std.time.ns_per_ms)));
}

/// One accepted connection. Owned by `Connections` until its thread was
/// joined.
pub const Connection = struct {
    stream: net.Stream,
    thread: std.Thread = undefined,
    /// The socket is open and may be shut down from another thread. Guarded
    /// by `Connections.mutex`; the connection thread clears it with
    /// `Connections.disown` before it closes the socket, because the
    /// descriptor number can be reused right after.
    open: bool = true,
    /// The thread is about to return and can be joined.
    done: std.atomic.Value(bool) = .init(false),
    node: std.DoublyLinkedList.Node = .{},

    /// `Connections.enforce` closed it.
    expired: std.atomic.Value(bool) = .init(false),
    accepted_ms: i64,
    /// The handshakes are finished.
    ready: std.atomic.Value(bool) = .init(false),
    /// When they were; written before `ready`.
    ready_ms: i64 = 0,
    /// The connection has had its first call, see `Deadlines.first_call_ms`.
    called: std.atomic.Value(bool) = .init(false),
    /// `Connections.makeRoom` asked it to end; 0: not. Guarded by
    /// `Connections.mutex`.
    evicted_ms: i64 = 0,
    /// Last frame from the client, or last call that ended.
    active_ms: std.atomic.Value(i64),
    /// Last HEADERS or DATA from the client, or last call that ended.
    progress_ms: std.atomic.Value(i64),
    /// When the write to the socket that is running now began; 0: none.
    write_since_ms: std.atomic.Value(i64) = .init(0),
    /// Streams opened by the client that we have not finished answering;
    /// bounded by SETTINGS_MAX_CONCURRENT_STREAMS (§5.1.2). Incremented by
    /// the reader, decremented by whoever drops or answers the stream.
    active_streams: std.atomic.Value(u32) = .init(0),
    /// Those of them that wait for the client: the request is incomplete, or
    /// the reader's answer needs send credit.
    waiting_streams: std.atomic.Value(u32) = .init(0),

    fn init(stream: net.Stream) Connection {
        const now = nowMs();
        return .{
            .stream = stream,
            .accepted_ms = now,
            .active_ms = .init(now),
            .progress_ms = .init(now),
        };
    }

    pub fn handshakeDone(self: *Connection) void {
        self.touch();
        self.ready_ms = nowMs();
        self.ready.store(true, .release);
    }

    /// The reader has handled a frame.
    pub fn frameHandled(self: *Connection, carries_request: bool, waiting: u32) void {
        const now = nowMs();
        self.active_ms.store(now, .monotonic);
        if (carries_request) self.progress_ms.store(now, .monotonic);
        self.waiting_streams.store(waiting, .release);
    }

    /// A stream is finished.
    pub fn streamEnded(self: *Connection) void {
        self.touch();
        _ = self.active_streams.fetchSub(1, .seq_cst);
    }

    fn touch(self: *Connection) void {
        const now = nowMs();
        self.active_ms.store(now, .monotonic);
        self.progress_ms.store(now, .monotonic);
    }

    /// The limit this connection has exceeded, for the log.
    fn exceeded(self: *const Connection, limits: Deadlines, now: i64) ?[]const u8 {
        if (!self.ready.load(.acquire))
            return if (past(self.accepted_ms, limits.handshake_ms, now)) "handshake" else null;
        if (past(self.write_since_ms.load(.acquire), limits.write_ms, now)) return "write";
        if (!self.called.load(.acquire) and past(self.ready_ms, limits.first_call_ms, now)) return "first call";
        const active = self.active_streams.load(.acquire);
        if (active == 0)
            return if (past(self.active_ms.load(.monotonic), limits.idle_ms, now)) "idle" else null;
        // Only when nothing else is going on: other calls of the connection
        // must not suffer.
        if (active <= self.waiting_streams.load(.acquire) and
            past(self.progress_ms.load(.monotonic), limits.request_ms, now)) return "request";
        return null;
    }

    /// Since when nobody has needed this connection, or null when it has a
    /// call. `gated`: a call needs a token, so what a connection does before
    /// its first call is none.
    fn unusedSince(self: *const Connection, gated: bool) ?i64 {
        const called = self.called.load(.acquire);
        if (self.active_streams.load(.acquire) > 0 and (called or !gated)) return null;
        return if (called) self.progress_ms.load(.monotonic) else self.accepted_ms;
    }

    fn past(since_ms: i64, limit_ms: u64, now: i64) bool {
        return limit_ms > 0 and since_ms > 0 and now - since_ms > @min(limit_ms, std.math.maxInt(i64));
    }
};

/// Whether two peers count as one for the per-address limit: the same IPv4
/// address (also when mapped into IPv6), or the same IPv6 /64, which is what
/// one client usually gets.
fn samePeer(a: net.IpAddress, b: net.IpAddress) bool {
    return std.mem.eql(u8, &peerKey(a), &peerKey(b));
}

fn peerKey(address: net.IpAddress) [9]u8 {
    const v4_mapped = [_]u8{0} ** 10 ++ [_]u8{0xff} ** 2;
    switch (address) {
        .ip4 => |ip| return .{4} ++ ip.bytes ++ [_]u8{0} ** 4,
        .ip6 => |ip| {
            if (std.mem.startsWith(u8, &ip.bytes, &v4_mapped))
                return .{4} ++ ip.bytes[12..16].* ++ [_]u8{0} ** 4;
            return .{6} ++ ip.bytes[0..8].*;
        },
    }
}

pub const Connections = struct {
    mutex: std.Io.Mutex = .init,
    list: std.DoublyLinkedList = .{},

    /// Not the server's allocator: embedders exist that release the server's
    /// parts themselves instead of calling `GrpcServer.deinit`.
    const allocator = std.heap.c_allocator;

    /// Run `threadMain(context, connection)` on a thread of its own.
    /// `threadMain` must call `disown` before it closes the socket. On error
    /// the caller still owns the socket.
    pub fn spawn(
        self: *Connections,
        io: std.Io,
        stream: net.Stream,
        stack_size: usize,
        context: anytype,
        comptime threadMain: fn (@TypeOf(context), *Connection) void,
    ) !void {
        const Entry = struct {
            fn run(ctx: @TypeOf(context), connection: *Connection) void {
                threadMain(ctx, connection);
                // Last access: the connection is freed after the join.
                connection.done.store(true, .release);
            }
        };
        const connection = try allocator.create(Connection);
        errdefer allocator.destroy(connection);
        connection.* = .init(stream);

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        connection.thread = try std.Thread.spawn(.{ .stack_size = stack_size }, Entry.run, .{ context, connection });
        self.list.append(&connection.node);
    }

    /// The connection thread closes the socket now.
    pub fn disown(self: *Connections, io: std.Io, connection: *Connection) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        connection.open = false;
    }

    /// Join and free the connections whose thread has finished.
    pub fn reap(self: *Connections, io: std.Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var it = self.list.first;
        while (it) |node| {
            it = node.next;
            const connection: *Connection = @fieldParentPtr("node", node);
            if (!connection.done.load(.acquire)) continue;
            self.list.remove(node);
            connection.thread.join();
            allocator.destroy(connection);
        }
    }

    /// Open connections from the same peer as `address`.
    pub fn countFrom(self: *Connections, io: std.Io, address: net.IpAddress) usize {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var n: usize = 0;
        var it = self.list.first;
        while (it) |node| : (it = node.next) {
            const connection: *Connection = @fieldParentPtr("node", node);
            if (connection.open and samePeer(connection.stream.socket.address, address)) n += 1;
        }
        return n;
    }

    /// Shut down the connections that exceed a limit; their threads then end.
    pub fn enforce(self: *Connections, io: std.Io, limits: Deadlines) void {
        const now = nowMs();
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var it = self.list.first;
        while (it) |node| : (it = node.next) {
            const connection: *Connection = @fieldParentPtr("node", node);
            if (!connection.open or connection.expired.load(.monotonic)) continue;
            const limit = connection.exceeded(limits, now) orelse continue;
            connection.expired.store(true, .release);
            std.log.warn("closing connection: {s} time limit exceeded", .{limit});
            _ = std.c.shutdown(connection.stream.socket.handle, 2);
        }
    }

    /// A connection is left alone for this long after it was accepted and
    /// after each call.
    const MIN_UNUSED_MS = 250;
    /// How long to wait for a connection that was asked to end.
    const EVICTION_MS = 1000;

    /// Every place is taken: end the connection that has been unused for the
    /// longest time, first among those that never had a call. Returns whether
    /// one was asked to end. It has to be called again until there is room.
    pub fn makeRoom(self: *Connections, io: std.Io, gated: bool) bool {
        const now = nowMs();
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var best: ?*Connection = null;
        var best_since: i64 = 0;
        var it = self.list.first;
        while (it) |node| : (it = node.next) {
            const connection: *Connection = @fieldParentPtr("node", node);
            if (connection.evicted_ms > 0 and !connection.done.load(.acquire) and now - connection.evicted_ms < EVICTION_MS) return false;
            if (!connection.open or connection.expired.load(.monotonic)) continue;
            const since = connection.unusedSince(gated) orelse continue;
            if (now - since < MIN_UNUSED_MS) continue;
            if (best) |b| {
                const called = connection.called.load(.acquire);
                const best_called = b.called.load(.acquire);
                if (called and !best_called) continue;
                if (called == best_called and since >= best_since) continue;
            }
            best = connection;
            best_since = since;
        }
        const connection = best orelse return false;
        connection.evicted_ms = now;
        connection.expired.store(true, .release);
        _ = std.c.shutdown(connection.stream.socket.handle, 2);
        return true;
    }

    /// End every connection and wait for all threads. Nothing may be added
    /// any more. A handler that is running is waited for.
    pub fn closeAll(self: *Connections, io: std.Io) void {
        {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            var it = self.list.first;
            while (it) |node| : (it = node.next) {
                const connection: *Connection = @fieldParentPtr("node", node);
                // `shutdown` wakes a thread blocked on the socket; `close`
                // would not. SHUT_RDWR == 2.
                if (connection.open) _ = std.c.shutdown(connection.stream.socket.handle, 2);
            }
        }
        while (self.list.popFirst()) |node| {
            const connection: *Connection = @fieldParentPtr("node", node);
            connection.thread.join();
            allocator.destroy(connection);
        }
    }
};

test "samePeer" {
    const parse = net.IpAddress.parse;
    try std.testing.expect(samePeer(try parse("192.0.2.1", 1), try parse("192.0.2.1", 2)));
    try std.testing.expect(!samePeer(try parse("192.0.2.1", 1), try parse("192.0.2.2", 1)));
    try std.testing.expect(samePeer(try parse("192.0.2.1", 1), try parse("::ffff:192.0.2.1", 1)));
    try std.testing.expect(samePeer(try parse("2001:db8::1", 1), try parse("2001:db8::ffff:1", 1)));
    try std.testing.expect(!samePeer(try parse("2001:db8::1", 1), try parse("2001:db8:0:1::1", 1)));
}

test "intervalMs" {
    try std.testing.expectEqual(1000, (Deadlines{}).intervalMs());
    try std.testing.expectEqual(50, (Deadlines{ .request_ms = 200 }).intervalMs());
    try std.testing.expectEqual(1000, (Deadlines{ .handshake_ms = 0, .first_call_ms = 0, .idle_ms = 0, .request_ms = 0, .write_ms = 0 }).intervalMs());
}
