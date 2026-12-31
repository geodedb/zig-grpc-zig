//! How a client reads the response of one call: messages out of DATA frames
//! of any shape, and the status out of the headers and trailers. Shared by
//! `GrpcClient` and `ClientMux`.

const std = @import("std");
const client_flow = @import("client_flow.zig");
const transport = @import("transport.zig");
const hpack = @import("hpack_decoder.zig");
const compression = @import("features/compression.zig");
const http2 = struct {
    pub const frame = @import("http2/frame.zig");
};

/// The gRPC statuses other than OK.
pub const StatusError = error{
    GrpcCancelled,
    GrpcUnknown,
    GrpcInvalidArgument,
    GrpcDeadlineExceeded,
    GrpcNotFound,
    GrpcAlreadyExists,
    GrpcPermissionDenied,
    GrpcResourceExhausted,
    GrpcFailedPrecondition,
    GrpcAborted,
    GrpcOutOfRange,
    GrpcUnimplemented,
    GrpcInternal,
    GrpcUnavailable,
    GrpcDataLoss,
    GrpcUnauthenticated,
};

fn statusResult(code: u32) StatusError!void {
    return switch (code) {
        0 => {},
        1 => error.GrpcCancelled,
        3 => error.GrpcInvalidArgument,
        4 => error.GrpcDeadlineExceeded,
        5 => error.GrpcNotFound,
        6 => error.GrpcAlreadyExists,
        7 => error.GrpcPermissionDenied,
        8 => error.GrpcResourceExhausted,
        9 => error.GrpcFailedPrecondition,
        10 => error.GrpcAborted,
        11 => error.GrpcOutOfRange,
        12 => error.GrpcUnimplemented,
        13 => error.GrpcInternal,
        14 => error.GrpcUnavailable,
        15 => error.GrpcDataLoss,
        16 => error.GrpcUnauthenticated,
        // 2, and codes this version does not know.
        else => error.GrpcUnknown,
    };
}

/// The status of a response that carries none, from its HTTP status
/// (gRPC "HTTP to gRPC status code mapping").
fn httpStatusResult(http_status: []const u8) error{ MissingGrpcStatus, GrpcInternal, GrpcUnauthenticated, GrpcPermissionDenied, GrpcUnimplemented, GrpcUnavailable, GrpcUnknown }!void {
    const code = std.fmt.parseInt(u16, http_status, 10) catch return error.MissingGrpcStatus;
    return switch (code) {
        200 => error.MissingGrpcStatus,
        400 => error.GrpcInternal,
        401 => error.GrpcUnauthenticated,
        403 => error.GrpcPermissionDenied,
        404 => error.GrpcUnimplemented,
        429, 502, 503, 504 => error.GrpcUnavailable,
        else => error.GrpcUnknown,
    };
}

/// One gRPC message as it came, without its prefix.
pub const RawMessage = struct {
    /// The message's own compressed flag.
    compressed: bool,
    bytes: []const u8,
};

/// Collects DATA payloads and hands out complete messages.
pub const MessageBuffer = struct {
    bytes: std.ArrayList(u8) = .empty,
    /// Bytes at the front that belong to messages already handed out.
    taken: usize = 0,

    pub fn deinit(self: *MessageBuffer, allocator: std.mem.Allocator) void {
        self.bytes.deinit(allocator);
    }

    pub fn append(self: *MessageBuffer, allocator: std.mem.Allocator, data: []const u8) std.mem.Allocator.Error!void {
        const rest = self.bytes.items.len - self.taken;
        if (self.taken > 0) {
            std.mem.copyForwards(u8, self.bytes.items[0..rest], self.bytes.items[self.taken..]);
            self.bytes.shrinkRetainingCapacity(rest);
            self.taken = 0;
        }
        try self.bytes.appendSlice(allocator, data);
    }

    /// The next complete message without its prefix; valid until the next
    /// `append`. Call it until it returns null after every `append`: that
    /// bounds the buffer, because a message above `max_bytes` is refused as
    /// soon as its prefix is there.
    pub fn next(self: *MessageBuffer, max_bytes: usize) !?RawMessage {
        const rest = self.bytes.items[self.taken..];
        if (rest.len < 5) {
            // The flag is wrong whatever follows.
            if (rest.len > 0 and rest[0] > 1) return error.InvalidGrpcPrefix;
            return null;
        }
        const prefix = try transport.decodeGrpcPrefix(rest);
        if (prefix.msg_len > max_bytes) return transport.TransportError.MessageTooLarge;
        const end = 5 + @as(usize, prefix.msg_len);
        if (rest.len < end) return null;
        self.taken += end;
        return .{ .compressed = prefix.compressed, .bytes = rest[5..end] };
    }

    /// The response ended here: nothing may be left over.
    pub fn finish(self: *const MessageBuffer) error{TruncatedMessage}!void {
        if (self.bytes.items.len != self.taken) return error.TruncatedMessage;
    }
};

/// What the headers and trailers of a response say.
pub const Status = struct {
    http: [3]u8 = "200".*,
    grpc: ?u32 = null,
    /// `grpc-encoding`; null: none, or one we do not know.
    encoding: ?compression.Compression.Algorithm = null,

    pub fn read(self: *Status, fields: []const hpack.Field) void {
        for (fields) |f| {
            if (std.mem.eql(u8, f.name, ":status")) {
                self.http = if (f.value.len == 3) f.value[0..3].* else "000".*;
            } else if (std.mem.eql(u8, f.name, "grpc-status")) {
                self.grpc = std.fmt.parseInt(u32, f.value, 10) catch 2;
            } else if (std.mem.eql(u8, f.name, "grpc-encoding")) {
                self.encoding = if (std.mem.eql(u8, f.value, "gzip"))
                    .gzip
                else if (std.mem.eql(u8, f.value, "deflate"))
                    .deflate
                else
                    null;
            }
        }
    }

    /// The content of `message`, owned by the caller; at most `max_bytes`.
    /// Only a message whose own flag says so is decompressed.
    pub fn unpack(self: *const Status, allocator: std.mem.Allocator, message: RawMessage, max_bytes: usize) ![]u8 {
        if (!message.compressed) return allocator.dupe(u8, message.bytes);
        const algorithm = self.encoding orelse return error.UnsupportedCompression;
        var unpacker = compression.Compression.init(allocator);
        return unpacker.decompressLimited(message.bytes, algorithm, max_bytes);
    }

    /// What the call ends with, once the server has ended the stream.
    pub fn result(self: *const Status) !void {
        return if (self.grpc) |code| statusResult(code) else httpStatusResult(&self.http);
    }
};

/// Decode the header block that starts with `frame`, including the
/// CONTINUATION frames that follow it. Every block of a connection has to go
/// through here, also those of streams nobody waits for, to keep the header
/// table in step.
pub fn readHeaders(
    trans: *transport.Transport,
    decoder: *hpack.Decoder,
    frame: transport.Transport.RawFrame,
    arena: std.mem.Allocator,
) ![]const hpack.Field {
    const FF = http2.frame.FrameFlags;
    const stripped = try http2.frame.stripPadding(frame.payload, frame.flags, frame.flags & FF.PRIORITY != 0);
    var assembled: ?[]u8 = null;
    defer if (assembled) |b| trans.allocator.free(b);
    if (frame.flags & FF.END_HEADERS == 0)
        assembled = try trans.collectContinuations(frame.stream_id, stripped.body);
    var fields: std.ArrayList(hpack.Field) = .empty;
    try decoder.decode(assembled orelse stripped.body, arena, &fields);
    return fields.items;
}

/// Handle a frame that concerns the whole connection. False: the frame is
/// about a call, or the end of the connection, and the caller handles it.
pub fn handleConnectionFrame(trans: *transport.Transport, frame: transport.Transport.RawFrame) !bool {
    const FT = http2.frame.FrameType;
    const ACK = 0x1;
    // Unknown frame types are ignored (RFC 7540 §4.1).
    switch (std.enums.fromInt(FT, frame.frame_type) orelse return true) {
        .DATA, .HEADERS, .RST_STREAM, .GOAWAY => return false,
        .SETTINGS => if (frame.flags & ACK == 0) {
            try client_flow.settings(trans, frame.payload);
            try trans.writeFrame(.SETTINGS, ACK, 0, &.{});
        },
        // The request is complete, so a fault of its stream does no harm.
        .WINDOW_UPDATE => _ = try client_flow.windowUpdate(trans, frame),
        .PING => {
            if (frame.payload.len != 8) return transport.TransportError.ProtocolError;
            if (frame.flags & ACK == 0) try trans.writeFrame(.PING, ACK, 0, frame.payload);
        },
        .PRIORITY => {},
        // We disable push; a CONTINUATION is read together with its HEADERS.
        .PUSH_PROMISE, .CONTINUATION => return transport.TransportError.ProtocolError,
    }
    return true;
}

test "MessageBuffer: any split gives the same messages" {
    const a = std.testing.allocator;
    const wire = "\x00\x00\x00\x00\x03one\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05three";
    for (1..wire.len + 1) |step| {
        var b: MessageBuffer = .{};
        defer b.deinit(a);
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(a);
        var rest: []const u8 = wire;
        while (rest.len > 0) {
            const n = @min(step, rest.len);
            try b.append(a, rest[0..n]);
            rest = rest[n..];
            while (try b.next(5)) |m| {
                try out.appendSlice(a, m.bytes);
                try out.append(a, '|');
            }
        }
        try b.finish();
        try std.testing.expectEqualStrings("one||three|", out.items);
    }
}

test "MessageBuffer: limits" {
    const a = std.testing.allocator;
    const cases = .{
        .{ "\x00\x00\x00\x00\x06", error.MessageTooLarge },
        .{ "\x02", error.InvalidGrpcPrefix },
    };
    inline for (cases) |case| {
        var b: MessageBuffer = .{};
        defer b.deinit(a);
        try b.append(a, case[0]);
        try std.testing.expectError(case[1], b.next(5));
    }
    var b: MessageBuffer = .{};
    defer b.deinit(a);
    try b.append(a, "\x00\x00\x00\x00\x05abc");
    try std.testing.expectEqual(null, try b.next(5));
    try std.testing.expectError(error.TruncatedMessage, b.finish());
}
