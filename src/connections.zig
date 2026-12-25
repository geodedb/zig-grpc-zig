//! The connections a `GrpcServer` is serving. Every connection thread stays
//! joinable, so the server can end the connections and wait for the threads
//! before the memory they use goes away.

const std = @import("std");
const net = std.Io.net;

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
};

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
        connection.* = .{ .stream = stream };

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
