//! Test support: a frame-level HTTP/2 client and a server fixture, for tests
//! that need control over how a request is cut into frames.

const std = @import("std");
const net = std.Io.net;
const testing = std.testing;
const hpack = @import("hpack_decoder.zig");
const server_mod = @import("server.zig");
const transport = @import("transport.zig");
const http2f = @import("http2/frame.zig");

pub const FT = http2f.FrameType;
pub const FF = http2f.FrameFlags;

/// Generous: the tests run on loaded machines.
pub const read_timeout_ms: i32 = 20_000;

pub const TEST_SECRET = "test-only-key";

/// A running server on a loopback port.
pub const TestServer = struct {
    server: *server_mod.GrpcServer,
    thread: std.Thread,

    /// Append handlers and change limits before `start`.
    pub fn create() !*server_mod.GrpcServer {
        const s = try testing.allocator.create(server_mod.GrpcServer);
        errdefer testing.allocator.destroy(s);
        s.* = try server_mod.GrpcServer.initWithBind(testing.allocator, testing.io, "127.0.0.1", 0, TEST_SECRET);
        s.allow_unauthenticated = true;
        return s;
    }

    pub fn start(s: *server_mod.GrpcServer) !TestServer {
        return .{ .server = s, .thread = try std.Thread.spawn(.{}, run, .{s}) };
    }

    fn run(s: *server_mod.GrpcServer) void {
        s.start() catch |err| std.log.err("server ended: {}", .{err});
    }

    pub fn deinit(self: *TestServer) void {
        self.server.stop();
        self.thread.join();
        self.server.deinit();
        testing.allocator.destroy(self.server);
    }
};

pub fn writeAll(io: std.Io, stream: net.Stream, data: []const u8) !void {
    var sent: usize = 0;
    while (sent < data.len) {
        const trailing = [_][]const u8{data[sent..]};
        const n = try io.vtable.netWrite(io.userdata, stream.socket.handle, "", &trailing, 1);
        if (n == 0) return error.WriteFailed;
        sent += n;
    }
}

pub fn encodeFrame(a: std.mem.Allocator, out: *std.ArrayList(u8), frame_type: u8, flags: u8, sid: u31, payload: []const u8) !void {
    var header: [9]u8 = undefined;
    std.mem.writeInt(u24, header[0..3], @intCast(payload.len), .big);
    header[3] = frame_type;
    header[4] = flags;
    std.mem.writeInt(u32, header[5..9], sid, .big);
    try out.appendSlice(a, &header);
    try out.appendSlice(a, payload);
}

/// Append one field as an HPACK literal without indexing.
pub fn appendField(a: std.mem.Allocator, out: *std.ArrayList(u8), name: []const u8, value: []const u8) !void {
    try out.append(a, 0x00);
    inline for (.{ name, value }) |s| {
        try appendInt7(a, out, s.len);
        try out.appendSlice(a, s);
    }
}

fn appendInt7(a: std.mem.Allocator, out: *std.ArrayList(u8), len: usize) !void {
    if (len < 127) return out.append(a, @intCast(len));
    try out.append(a, 127);
    var n = len - 127;
    while (n >= 128) : (n >>= 7) try out.append(a, @intCast((n & 0x7f) | 0x80));
    try out.append(a, @intCast(n));
}

pub const Header = struct { []const u8, []const u8 };

/// What a stream got back.
pub const Response = struct {
    data: std.ArrayList(u8) = .empty,
    status: ?u8 = null,
    http_status: [3]u8 = "000".*,
    is_grpc: bool = false,
    /// A header block after the first one had a pseudo-header.
    late_pseudo_header: bool = false,
    header_blocks: u32 = 0,
    rst: ?u32 = null,
    ended: bool = false,

    /// The first message, without its gRPC prefix.
    pub fn message(self: *const Response) []const u8 {
        if (self.data.items.len < 5) return "";
        return self.data.items[5..];
    }

    fn done(self: *const Response) bool {
        return self.ended or self.rst != null;
    }
};

pub const Client = struct {
    a: std.mem.Allocator,
    io: std.Io,
    stream: net.Stream,
    decoder: hpack.Decoder,
    responses: std.AutoHashMapUnmanaged(u31, Response) = .empty,
    /// Error code and last stream id of the server's GOAWAY.
    goaway: ?u32 = null,
    goaway_last: ?u31 = null,
    /// Send credit the peer granted, connection wide and per stream.
    conn_credit: i64 = 65535,
    stream_credit: std.AutoHashMapUnmanaged(u31, i64) = .empty,
    peer_initial_window: i64 = 65535,
    ping_acks: usize = 0,
    /// Of the first header block that arrived.
    first_header_byte: ?u8 = null,
    /// Give every DATA byte back to the server's connection window.
    auto_credit: bool = true,

    pub fn connectRaw(address: net.IpAddress) !Client {
        return .{
            .a = testing.allocator,
            .io = testing.io,
            .stream = try address.connect(testing.io, .{ .mode = .stream }),
            .decoder = hpack.Decoder.init(testing.allocator),
        };
    }

    pub fn connect(address: net.IpAddress) !Client {
        var c = try connectRaw(address);
        errdefer c.deinit();
        try writeAll(c.io, c.stream, transport.HTTP2_PREFACE);
        try c.frame(.SETTINGS, 0, 0, "");
        return c;
    }

    /// A client whose first call has succeeded. Where the server has a short
    /// time limit, that can take more than one connection on a loaded machine.
    pub fn connectAndCall(address: net.IpAddress, firstCall: *const fn (*Client) anyerror!void) !Client {
        var tries: u32 = 0;
        while (true) : (tries += 1) {
            var c = try connectRaw(address);
            if (c.handshakeAndCall(firstCall)) |_| return c else |err| {
                c.deinit();
                // Nobody took the connection.
                if (err == error.TestTimeout or tries == 20) return err;
            }
        }
    }

    fn handshakeAndCall(self: *Client, firstCall: *const fn (*Client) anyerror!void) !void {
        try writeAll(self.io, self.stream, transport.HTTP2_PREFACE);
        try self.frame(.SETTINGS, 0, 0, "");
        try firstCall(self);
    }

    pub fn deinit(self: *Client) void {
        self.stream.close(self.io);
        self.decoder.deinit();
        var it = self.responses.valueIterator();
        while (it.next()) |r| r.data.deinit(self.a);
        self.responses.deinit(self.a);
        self.stream_credit.deinit(self.a);
    }

    pub fn frame(self: *Client, t: FT, flags: u8, sid: u31, payload: []const u8) !void {
        return self.rawFrame(@intFromEnum(t), flags, sid, payload);
    }

    pub fn rawFrame(self: *Client, t: u8, flags: u8, sid: u31, payload: []const u8) !void {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.a);
        try encodeFrame(self.a, &out, t, flags, sid, payload);
        try writeAll(self.io, self.stream, out.items);
    }

    /// Request HEADERS (gRPC content type) plus `extra` fields.
    pub fn headers(self: *Client, sid: u31, path: []const u8, extra: []const Header, end_stream: bool) !void {
        var block: std.ArrayList(u8) = .empty;
        defer block.deinit(self.a);
        try appendField(self.a, &block, ":method", "POST");
        try appendField(self.a, &block, ":scheme", "http");
        try appendField(self.a, &block, ":path", path);
        try appendField(self.a, &block, "content-type", "application/grpc");
        for (extra) |h| try appendField(self.a, &block, h[0], h[1]);
        try self.frame(.HEADERS, FF.END_HEADERS | @as(u8, if (end_stream) FF.END_STREAM else 0), sid, block.items);
    }

    pub fn data(self: *Client, sid: u31, bytes: []const u8, end_stream: bool) !void {
        try self.frame(.DATA, if (end_stream) FF.END_STREAM else 0, sid, bytes);
    }

    /// Send `bytes` as DATA in full frames as the peer's windows allow.
    pub fn body(self: *Client, sid: u31, bytes: []const u8, end_stream: bool) !void {
        var stream_credit: i64 = self.peer_initial_window;
        var rest = bytes;
        while (rest.len > 0) {
            if (self.stream_credit.fetchRemove(sid)) |kv| stream_credit += kv.value;
            const credit = @min(self.conn_credit, stream_credit);
            const n: usize = @intCast(@max(0, @min(credit, @min(rest.len, 16 * 1024))));
            if (n == 0) {
                try self.step();
                continue;
            }
            self.conn_credit -= @intCast(n);
            stream_credit -= @intCast(n);
            try self.data(sid, rest[0..n], end_stream and n == rest.len);
            rest = rest[n..];
        }
    }

    pub fn windowUpdate(self: *Client, sid: u31, increment: u32) !void {
        var payload: [4]u8 = undefined;
        std.mem.writeInt(u32, &payload, increment, .big);
        try self.frame(.WINDOW_UPDATE, 0, sid, &payload);
    }

    /// Next frame of the server; `error.TestTimeout` instead of hanging.
    pub fn readFrame(self: *Client) !transport.Transport.RawFrame {
        var header: [9]u8 = undefined;
        try self.readExact(&header);
        const payload = try self.a.alloc(u8, std.mem.readInt(u24, header[0..3], .big));
        errdefer self.a.free(payload);
        try self.readExact(payload);
        return .{
            .frame_type = header[3],
            .flags = header[4],
            .stream_id = @intCast(std.mem.readInt(u32, header[5..9], .big) & 0x7fff_ffff),
            .payload = payload,
        };
    }

    fn readExact(self: *Client, buf: []u8) !void {
        var got: usize = 0;
        while (got < buf.len) {
            var fds = [_]std.posix.pollfd{.{ .fd = self.stream.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
            if (try std.posix.poll(&fds, read_timeout_ms) == 0) return error.TestTimeout;
            var bufs = [_][]u8{buf[got..]};
            const n = try self.io.vtable.netRead(self.io.userdata, self.stream.socket.handle, &bufs);
            if (n == 0) return error.EndOfStream;
            got += n;
        }
    }

    pub fn response(self: *Client, sid: u31) !*Response {
        const gop = try self.responses.getOrPut(self.a, sid);
        if (!gop.found_existing) gop.value_ptr.* = .{};
        return gop.value_ptr;
    }

    /// Read one frame and account for it.
    pub fn step(self: *Client) !void {
        const f = try self.readFrame();
        defer self.a.free(f.payload);
        switch (f.frame_type) {
            @intFromEnum(FT.DATA) => {
                const r = try self.response(f.stream_id);
                try r.data.appendSlice(self.a, f.payload);
                if (f.flags & FF.END_STREAM != 0) r.ended = true;
                // The server may have closed after its last answer.
                if (self.auto_credit and f.payload.len > 0) self.windowUpdate(0, @intCast(f.payload.len)) catch {};
            },
            @intFromEnum(FT.HEADERS) => {
                const r = try self.response(f.stream_id);
                var arena = std.heap.ArenaAllocator.init(self.a);
                defer arena.deinit();
                var fields: std.ArrayList(hpack.Field) = .empty;
                try self.decoder.decode(f.payload, arena.allocator(), &fields);
                if (self.first_header_byte == null) self.first_header_byte = f.payload[0];
                r.header_blocks += 1;
                for (fields.items) |h| {
                    if (r.header_blocks > 1 and h.name[0] == ':') r.late_pseudo_header = true;
                    if (std.mem.eql(u8, h.name, "content-type")) r.is_grpc = std.mem.eql(u8, h.value, "application/grpc");
                    if (std.mem.eql(u8, h.name, "grpc-status")) r.status = try std.fmt.parseInt(u8, h.value, 10);
                    if (std.mem.eql(u8, h.name, ":status") and h.value.len == 3) r.http_status = h.value[0..3].*;
                }
                if (f.flags & FF.END_STREAM != 0) r.ended = true;
            },
            @intFromEnum(FT.RST_STREAM) => (try self.response(f.stream_id)).rst = std.mem.readInt(u32, f.payload[0..4], .big),
            @intFromEnum(FT.GOAWAY) => {
                self.goaway_last = @truncate(std.mem.readInt(u32, f.payload[0..4], .big));
                self.goaway = std.mem.readInt(u32, f.payload[4..8], .big);
            },
            @intFromEnum(FT.PING) => if (f.flags & 1 != 0) {
                self.ping_acks += 1;
            },
            @intFromEnum(FT.SETTINGS) => if (f.flags & 1 == 0) {
                var i: usize = 0;
                while (i + 6 <= f.payload.len) : (i += 6) {
                    if (std.mem.readInt(u16, f.payload[i..][0..2], .big) == transport.SETTINGS_INITIAL_WINDOW_SIZE)
                        self.peer_initial_window = std.mem.readInt(u32, f.payload[i + 2 ..][0..4], .big);
                }
                try self.frame(.SETTINGS, 1, 0, "");
            },
            @intFromEnum(FT.WINDOW_UPDATE) => {
                const inc: i64 = std.mem.readInt(u32, f.payload[0..4], .big);
                if (f.stream_id == 0) {
                    self.conn_credit += inc;
                } else {
                    const gop = try self.stream_credit.getOrPut(self.a, f.stream_id);
                    if (!gop.found_existing) gop.value_ptr.* = 0;
                    gop.value_ptr.* += inc;
                }
            },
            else => {},
        }
    }

    /// Read until `sid` was answered or reset.
    pub fn await(self: *Client, sid: u31) !*Response {
        while (!(try self.response(sid)).done()) try self.step();
        return self.response(sid);
    }

    /// Read until `sid` was reset; its error code.
    pub fn awaitReset(self: *Client, sid: u31) !u32 {
        while (true) {
            if ((try self.response(sid)).rst) |code| return code;
            try self.step();
        }
    }

    /// Read until the server closed the connection.
    pub fn awaitClose(self: *Client) !void {
        while (true) self.step() catch |err| switch (err) {
            error.EndOfStream, error.ConnectionResetByPeer => return,
            else => return err,
        };
    }
};

/// `message` with its gRPC prefix. Caller frees.
pub fn grpcMessage(a: std.mem.Allocator, message: []const u8) ![]u8 {
    const out = try a.alloc(u8, 5 + message.len);
    transport.encodeGrpcPrefix(out[0..5], @intCast(message.len));
    @memcpy(out[5..], message);
    return out;
}

/// A scripted server for client tests: accepts one connection, answers the
/// HTTP/2 handshake and runs `script` on a thread of its own.
pub const ScriptedServer = struct {
    pub const Script = *const fn (*Client) anyerror!void;
    pub const Options = struct {
        /// SETTINGS payload of the server.
        settings: []const u8 = "",
        /// Say GOAWAY after the SETTINGS, before their ACK.
        goaway_in_handshake: bool = false,
        /// Extra connection window granted in the handshake.
        conn_window_increment: u32 = 1 << 20,
    };

    listener: net.Server,
    script: Script,
    options: Options,
    thread: std.Thread = undefined,
    result: anyerror!void = {},

    pub fn start(self: *ScriptedServer, script: Script, options: Options) !void {
        const address = try net.IpAddress.parse("127.0.0.1", 0);
        self.* = .{
            .listener = try address.listen(testing.io, .{ .reuse_address = true }),
            .script = script,
            .options = options,
        };
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    pub fn port(self: *ScriptedServer) u16 {
        return self.listener.socket.address.getPort();
    }

    /// Wait for the script and return its result.
    pub fn finish(self: *ScriptedServer) !void {
        self.thread.join();
        self.listener.deinit(testing.io);
        return self.result;
    }

    fn run(self: *ScriptedServer) void {
        self.result = self.serve();
    }

    fn serve(self: *ScriptedServer) !void {
        var c = Client{
            .a = testing.allocator,
            .io = testing.io,
            .stream = try self.listener.accept(testing.io),
            .decoder = hpack.Decoder.init(testing.allocator),
        };
        defer c.deinit();
        var preface: [transport.HTTP2_PREFACE.len]u8 = undefined;
        try c.readExact(&preface);
        try testing.expectEqualStrings(transport.HTTP2_PREFACE, &preface);
        try c.frame(.SETTINGS, 0, 0, self.options.settings);
        if (self.options.goaway_in_handshake) {
            try c.frame(.GOAWAY, 0, 0, &(.{0} ** 8));
            // The client may have left on reading the GOAWAY.
            c.frame(.SETTINGS, 1, 0, "") catch {};
            c.awaitClose() catch {};
            return;
        }
        if (self.options.conn_window_increment > 0) try c.windowUpdate(0, self.options.conn_window_increment);
        // Last, because the client is connected then and may leave.
        try c.frame(.SETTINGS, 1, 0, "");
        try self.script(&c);
        // Leave the socket open until the client is done with it.
        c.awaitClose() catch {};
    }
};
