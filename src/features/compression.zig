const std = @import("std");
const zlib_format = @import("zlib_format.zig");

pub const CompressionError = error{
    CompressionFailed,
    DecompressionFailed,
    OutOfMemory,
};

pub const Compression = struct {
    pub const Algorithm = enum {
        none,
        gzip,
        deflate,
    };

    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) Compression {
        return .{ .allocator = allocator };
    }

    /// The caller owns the result. An empty message stays empty.
    pub fn compress(self: *Compression, data: []const u8, algorithm: Algorithm) ![]u8 {
        if (algorithm == .none or data.len == 0) return self.allocator.dupe(u8, data);
        return zlib_format.pack(self.allocator, data, if (algorithm == .gzip) .gzip else .zlib);
    }

    /// Decompresses `data`, whose output may be at most 64 times as long.
    pub fn decompress(self: *Compression, data: []const u8, algorithm: Algorithm) ![]u8 {
        return self.decompressLimited(data, algorithm, data.len *| 64);
    }

    /// Decompresses `data`; an output longer than `max_len` is
    /// `DecompressionFailed`, and no larger buffer is ever allocated. Reads
    /// gzip and zlib whichever of the two `algorithm` names, since `compress`
    /// wrote zlib for `.gzip` up to version 0.1.17.
    pub fn decompressLimited(self: *Compression, data: []const u8, algorithm: Algorithm, max_len: usize) ![]u8 {
        if (algorithm == .none or data.len == 0) {
            if (data.len > max_len) return CompressionError.DecompressionFailed;
            return self.allocator.dupe(u8, data);
        }
        return zlib_format.unpack(self.allocator, data, max_len) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.TooLong, error.DecompressionFailed => error.DecompressionFailed,
        };
    }
};
