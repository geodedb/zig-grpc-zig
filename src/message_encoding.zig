//! Compressed gRPC messages: the flag in the message prefix says whether a
//! message is compressed, the header `grpc-encoding` says how.

const std = @import("std");
const Compression = @import("features/compression.zig").Compression;
const zlib_format = @import("features/zlib_format.zig");

pub const header_name = "grpc-encoding";

pub const Metadata = std.StringHashMapUnmanaged([]const u8);

/// What a peer named in `grpc-encoding`.
pub const Encoding = enum {
    identity,
    gzip,
    deflate,
    /// A name that we do not know.
    unsupported,

    pub fn fromHeader(value: []const u8) Encoding {
        inline for (.{ .identity, .gzip, .deflate }) |known| {
            if (std.mem.eql(u8, value, @tagName(known))) return known;
        }
        return .unsupported;
    }
};

/// A request message as it goes on the wire, with the metadata that names its
/// encoding.
pub const PackedRequest = struct {
    bytes: []u8,
    /// Goes into the message prefix.
    compressed: bool,
    /// The metadata of the caller, or a copy with the encoding added.
    metadata: ?*const Metadata,
    copy: Metadata = .empty,

    /// `self.metadata` may point into `self`, which must not be moved.
    /// `metadata` has to outlive it.
    pub fn init(self: *PackedRequest, compression: *Compression, message: []const u8, algorithm: Compression.Algorithm, metadata: ?*const Metadata) !void {
        const allocator = compression.allocator;
        self.* = .{
            .bytes = try compression.compress(message, algorithm),
            // `compress` leaves an empty message as it is.
            .compressed = algorithm != .none and message.len > 0,
            .metadata = metadata,
        };
        if (!self.compressed) return;
        errdefer self.deinit(allocator);
        if (metadata) |m| self.copy = try m.clone(allocator);
        try self.copy.put(allocator, header_name, @tagName(algorithm));
        self.metadata = &self.copy;
    }

    pub fn deinit(self: *PackedRequest, allocator: std.mem.Allocator) void {
        allocator.free(self.bytes);
        self.copy.deinit(allocator);
    }
};

pub const UnpackError = error{
    UnsupportedEncoding,
    MissingEncoding,
    DecompressionFailed,
    TooLong,
    OutOfMemory,
};

/// The message as the sender had it, at most `max_len` octets. The caller
/// owns the result.
pub fn unpack(allocator: std.mem.Allocator, message: []const u8, compressed: bool, encoding: Encoding, max_len: usize) UnpackError![]u8 {
    if (!compressed or (message.len == 0 and encoding != .unsupported)) return allocator.dupe(u8, message);
    return switch (encoding) {
        .identity => error.MissingEncoding,
        .unsupported => error.UnsupportedEncoding,
        .gzip, .deflate => zlib_format.unpack(allocator, message, max_len),
    };
}

pub const Refusal = struct { status: u8, message: []const u8 };

/// The gRPC status with which a server answers a request that it could not
/// unpack.
pub fn refusal(err: UnpackError) Refusal {
    return switch (err) {
        error.UnsupportedEncoding => .{ .status = 12, .message = "unsupported grpc-encoding, use identity, gzip or deflate" },
        error.MissingEncoding => .{ .status = 13, .message = "compressed message without grpc-encoding" },
        error.DecompressionFailed => .{ .status = 13, .message = "cannot decompress the message" },
        error.TooLong => .{ .status = 8, .message = "message too large after decompression" },
        error.OutOfMemory => .{ .status = 8, .message = "out of memory" },
    };
}
