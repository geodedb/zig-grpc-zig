//! Requests larger than the flow-control window of the peer (ENG-8296).
//!
//! `Collector` is a strict HTTP/2 peer with the default windows of RFC 7540:
//! 65535 octets for the connection and for each stream. It gives credit only
//! once a window is used up, so the client has to stop, read and go on, and it
//! notes every octet that was sent without credit.

const std = @import("std");
const builtin = @import("builtin");
const GrpcClient = @import("client.zig").GrpcClient;
const ClientMux = @import("client_mux.zig").ClientMux;
const transport = @import("transport.zig");

const testing = std.testing;
const io = testing.io;

const DATA = 0;
const HEADERS = 1;
const RST_STREAM = 3;
const SETTINGS = 4;
const PING = 6;
const GOAWAY = 7;
const WINDOW_UPDATE = 8;

/// What the collector does when the client has used up a window.
const Behavior = enum {
    credit,
    /// The connection gets much less credit than the stream.
    little_credit_for_connection,
    /// The stream gets much less credit than the connection.
    little_credit_for_stream,
    /// Raise SETTINGS_INITIAL_WINDOW_SIZE, then lower it so that the window
    /// of the stream is negative for a while.
    settings,
    /// Wait for the answer to a PING before the credit.
    ping,
    /// GOAWAY lets a call that it includes go on, until the connection ends.
    goaway,
    goaway_close,
    reset,
    /// End the stream without having read the request.
    refuse,
    early_reply,
    silent,
    close,
};

const Collector = struct {
    listener: std.Io.net.Server,
    behavior: Behavior,
    thread: std.Thread = undefined,
    stream: std.Io.net.Stream = undefined,

    connection_window: i64 = 65535,
    stream_window: i64 = 65535,
    initial_window: i64 = 65535,
    last_stream: u32 = 0,
    stops: usize = 0,

    received: usize = 0,
    message_length: usize = 0,
    compressed: ?u8 = null,
    header_block: [512]u8 = undefined,
    header_length: usize = 0,
    calls: usize = 0,
    overrun: bool = false,
    pongs: usize = 0,
    resets: usize = 0,

    fn start(self: *Collector, behavior: Behavior) !void {
        var address: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        self.* = .{ .listener = try address.listen(io, .{}), .behavior = behavior };
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn port(self: *const Collector) u16 {
        return self.listener.socket.address.getPort();
    }

    /// The client has to be closed before.
    fn finish(self: *Collector) void {
        self.thread.join();
        self.listener.deinit(io);
    }

    fn run(self: *Collector) void {
        self.stream = self.listener.accept(io) catch return;
        defer self.stream.close(io);
        self.serve() catch {};
    }

    fn serve(self: *Collector) !void {
        var buffer: [transport.DEFAULT_MAX_FRAME_SIZE]u8 = undefined;
        try self.read(buffer[0..transport.HTTP2_PREFACE.len]);
        try self.write(SETTINGS, 0, 0, "");
        while (true) {
            var head: [9]u8 = undefined;
            try self.read(&head);
            const payload = buffer[0..std.mem.readInt(u24, head[0..3], .big)];
            try self.read(payload);
            const flags = head[4];
            const stream_id = std.mem.readInt(u32, head[5..9], .big);
            switch (head[3]) {
                SETTINGS => if (flags & 1 == 0) try self.write(SETTINGS, 1, 0, ""),
                HEADERS => {
                    self.last_stream = stream_id;
                    self.stream_window = self.initial_window;
                    self.received = 0;
                    self.header_length = payload.len;
                    @memcpy(self.header_block[0..payload.len], payload);
                },
                DATA => try self.data(stream_id, flags, payload),
                RST_STREAM => self.resets += 1,
                PING => {
                    self.pongs += 1;
                    try self.credit(stream_id, 65535, 65535);
                },
                else => {},
            }
        }
    }

    fn data(self: *Collector, stream_id: u32, flags: u8, payload: []const u8) !void {
        if (self.received == 0) {
            self.compressed = payload[0];
            self.message_length = std.mem.readInt(u32, payload[1..5], .big);
        }
        self.received += payload.len;
        self.connection_window -= @intCast(payload.len);
        self.stream_window -= @intCast(payload.len);
        if (self.connection_window < 0 or self.stream_window < 0) {
            self.overrun = true;
            return error.Overrun;
        }
        if (flags & 1 != 0) {
            self.calls += 1;
            try self.reply(stream_id);
        } else if (self.connection_window == 0 or self.stream_window == 0) {
            self.stops += 1;
            try self.stopped(stream_id);
        }
    }

    fn stopped(self: *Collector, stream_id: u32) !void {
        switch (self.behavior) {
            .credit => try self.credit(stream_id, 65535, 65535),
            .little_credit_for_connection => try self.credit(stream_id, 7000, 65535),
            .little_credit_for_stream => try self.credit(stream_id, 65535, 7000),
            .settings => switch (self.stops) {
                1 => {
                    try self.credit(0, 1 << 20, 0);
                    try self.setInitialWindow(100_000);
                },
                2 => {
                    try self.setInitialWindow(1000);
                    try std.testing.expect(self.stream_window < 0);
                    try self.credit(stream_id, 0, 99_000);
                    try self.credit(stream_id, 0, 5000);
                },
                else => try self.credit(stream_id, 65535, 65535),
            },
            .ping => try self.write(PING, 0, 0, "12345678"),
            .goaway => {
                try self.write(GOAWAY, 0, 0, "\x7f\xff\xff\xff" ++ "\x00\x00\x00\x00");
                try self.credit(stream_id, 65535, 65535);
            },
            .goaway_close => {
                try self.write(GOAWAY, 0, 0, "\x7f\xff\xff\xff" ++ "\x00\x00\x00\x0b");
                return error.Closed;
            },
            .reset => try self.write(RST_STREAM, 0, stream_id, "\x00\x00\x00\x08"),
            .refuse => {
                try self.write(HEADERS, 5, stream_id, "\x88" ++ "\x40\x0bgrpc-status\x018");
                try self.write(RST_STREAM, 0, stream_id, "\x00\x00\x00\x00");
                // What the client may send in its next call.
                try self.credit(0, 65535, 0);
            },
            .early_reply => {
                try self.reply(stream_id);
                try self.write(RST_STREAM, 0, stream_id, "\x00\x00\x00\x00");
            },
            .silent => {},
            .close => return error.Closed,
        }
    }

    fn reply(self: *Collector, stream_id: u32) !void {
        try self.write(HEADERS, 4, stream_id, "\x88");
        try self.write(DATA, 0, stream_id, "\x00\x00\x00\x00\x02ok");
        try self.write(HEADERS, 5, stream_id, &transport.OK_TRAILERS_BYTES);
    }

    fn credit(self: *Collector, stream_id: u32, connection: u32, stream: u32) !void {
        var increment: [4]u8 = undefined;
        if (stream > 0) {
            self.stream_window += stream;
            std.mem.writeInt(u32, &increment, stream, .big);
            try self.write(WINDOW_UPDATE, 0, if (stream_id == 0) self.last_stream else stream_id, &increment);
        }
        if (connection > 0) {
            self.connection_window += connection;
            std.mem.writeInt(u32, &increment, connection, .big);
            try self.write(WINDOW_UPDATE, 0, 0, &increment);
        }
    }

    fn setInitialWindow(self: *Collector, size: u32) !void {
        self.stream_window += @as(i64, size) - self.initial_window;
        self.initial_window = size;
        var setting: [6]u8 = undefined;
        std.mem.writeInt(u16, setting[0..2], transport.SETTINGS_INITIAL_WINDOW_SIZE, .big);
        std.mem.writeInt(u32, setting[2..6], size, .big);
        try self.write(SETTINGS, 0, 0, &setting);
    }

    fn read(self: *Collector, buffer: []u8) !void {
        var done: usize = 0;
        while (done < buffer.len) {
            var parts = [_][]u8{buffer[done..]};
            const n = try io.vtable.netRead(io.userdata, self.stream.socket.handle, &parts);
            if (n == 0) return error.EndOfStream;
            done += n;
        }
    }

    fn write(self: *Collector, frame_type: u8, flags: u8, stream_id: u32, payload: []const u8) !void {
        var frame: [64]u8 = undefined;
        std.mem.writeInt(u24, frame[0..3], @intCast(payload.len), .big);
        frame[3] = frame_type;
        frame[4] = flags;
        std.mem.writeInt(u32, frame[5..9], stream_id, .big);
        @memcpy(frame[9..][0..payload.len], payload);
        const parts = [_][]const u8{frame[0 .. 9 + payload.len]};
        _ = try io.vtable.netWrite(io.userdata, self.stream.socket.handle, "", &parts, 1);
    }
};

const Outcome = struct { collector: Collector, result: anyerror!void };

/// One call with a message of `size` octets.
fn callWith(behavior: Behavior, size: usize, credit_timeout_ns: u64) !Outcome {
    const message = try testing.allocator.alloc(u8, size);
    defer testing.allocator.free(message);
    @memset(message, 'x');

    var outcome: Outcome = undefined;
    try outcome.collector.start(behavior);
    outcome.result = callOnce(outcome.collector.port(), message, credit_timeout_ns);
    // The counters are complete only then.
    outcome.collector.finish();
    return outcome;
}

fn callOnce(port: u16, message: []const u8, credit_timeout_ns: u64) !void {
    var client = try GrpcClient.init(testing.allocator, io, "127.0.0.1", port);
    defer client.deinit();
    client.transport.flow_credit_timeout_ns = credit_timeout_ns;
    const reply = try client.call("/test.Service/Export", message, .none);
    defer testing.allocator.free(reply);
    try testing.expectEqualStrings("ok", reply);
}

fn expectSent(outcome: Outcome, size: usize) !void {
    try testing.expect(!outcome.collector.overrun);
    try outcome.result;
    try testing.expectEqual(1, outcome.collector.calls);
    try testing.expectEqual(size, outcome.collector.message_length);
    try testing.expectEqual(size + 5, outcome.collector.received);
}

/// Long enough for a loaded machine; the tests that fail end with it.
const patience_ns = 5 * std.time.ns_per_s;

test "a request of any size is sent as the window allows" {
    // The last sizes fill one window exactly, and exceed it by one octet.
    for ([_]usize{ 60_000, 70_000, 300_000, 3_900_000, 65_530, 65_531 }) |size| {
        errdefer std.debug.print("size {d}\n", .{size});
        try expectSent(try callWith(.credit, size, patience_ns), size);
    }
}

test "without a timeout a request waits for credit, too" {
    try expectSent(try callWith(.credit, 300_000, 0), 300_000);
}

test "both windows and changes of the settings are kept to" {
    for ([_]Behavior{ .little_credit_for_connection, .little_credit_for_stream, .settings, .goaway }) |behavior| {
        errdefer std.debug.print("{t}\n", .{behavior});
        try expectSent(try callWith(behavior, 300_000, patience_ns), 300_000);
    }
}

test "a PING is answered while a request waits for credit" {
    const outcome = try callWith(.ping, 70_000, patience_ns);
    try expectSent(outcome, 70_000);
    try testing.expectEqual(1, outcome.collector.pongs);
}

test "a request that waits for credit ends with its stream or connection" {
    const cases = [_]struct { Behavior, anyerror }{
        .{ .reset, error.StreamReset },
        .{ .refuse, error.GrpcResourceExhausted },
        .{ .goaway_close, error.ConnectionClosed },
        .{ .close, error.ConnectionClosed },
    };
    for (cases) |case| {
        const behavior, const expected = case;
        errdefer std.debug.print("{t}\n", .{behavior});
        const outcome = try callWith(behavior, 300_000, patience_ns);
        try testing.expectError(expected, outcome.result);
        try testing.expect(!outcome.collector.overrun);
    }
}

test "a reply that comes before the request is complete is returned" {
    const outcome = try callWith(.early_reply, 300_000, patience_ns);
    try outcome.result;
    // The client gives up the stream, whose request stays incomplete.
    try testing.expectEqual(0, outcome.collector.calls);
    try testing.expectEqual(1, outcome.collector.resets);
}

test "a request that gets no credit ends after the timeout" {
    const outcome = try callWith(.silent, 70_000, 100 * std.time.ns_per_ms);
    try testing.expectError(error.FlowControlTimeout, outcome.result);
    try testing.expectEqual(1, outcome.collector.resets);
}

test "a client can go on after a refused request" {
    var collector: Collector = undefined;
    try collector.start(.refuse);
    defer collector.finish();
    var client = try GrpcClient.init(testing.allocator, io, "127.0.0.1", collector.port());
    defer client.deinit();
    client.transport.flow_credit_timeout_ns = patience_ns;
    const large = [_]u8{'x'} ** 70_000;
    try testing.expectError(error.GrpcResourceExhausted, client.call("/test.Service/Export", &large, .none));
    const reply = try client.call("/test.Service/Export", "small", .none);
    defer testing.allocator.free(reply);
    try testing.expectEqualStrings("ok", reply);
}

test "ClientMux sends a request of any size" {
    for ([_]usize{ 60_000, 70_000, 300_000 }) |size| {
        const message = try testing.allocator.alloc(u8, size);
        defer testing.allocator.free(message);
        @memset(message, 'x');
        var collector: Collector = undefined;
        try collector.start(.credit);
        defer collector.finish();
        const mux = try ClientMux.init(testing.allocator, io, "127.0.0.1", collector.port());
        defer mux.deinit();
        mux.transport.flow_credit_timeout_ns = patience_ns;
        const reply = try mux.call("/test.Service/Export", message, .none);
        defer testing.allocator.free(reply);
        try testing.expectEqualStrings("ok", reply);
        try testing.expect(!collector.overrun);
        try testing.expectEqual(size + 5, collector.received);
    }
}

test "a request can be marked as compressed" {
    var collector: Collector = undefined;
    try collector.start(.credit);
    {
        defer collector.finish();
        var client = try GrpcClient.init(testing.allocator, io, "127.0.0.1", collector.port());
        defer client.deinit();
        var metadata: std.StringHashMapUnmanaged([]const u8) = .empty;
        defer metadata.deinit(testing.allocator);
        try metadata.put(testing.allocator, "grpc-encoding", "gzip");
        const stream_id = try client.transport.nextClientStreamId();
        try client.transport.writeRequestWithOptions(stream_id, "zipped", "/test.Service/Export", .{
            .metadata = &metadata,
            .compressed = true,
            .reader = .caller,
        });
        testing.allocator.free(try client.transport.readMessageOnStream(stream_id));
    }
    try testing.expectEqual(1, collector.compressed);
    try testing.expect(std.mem.indexOf(u8, collector.header_block[0..collector.header_length], "\x0dgrpc-encoding\x04gzip") != null);
}
