//! gzip (RFC 1952) and zlib (RFC 1950), which gRPC and HTTP call "deflate",
//! over the zlib library.

const std = @import("std");
const c = @cImport({
    @cInclude("zlib.h");
});

pub const Format = enum { gzip, zlib };

const window_bits = 15;
/// Added to `window_bits`: write gzip.
const gzip_flag = 16;
/// Added to `window_bits`: read gzip as well as zlib.
const detect_flag = 32;
/// zlib's default.
const memory_level = 8;

/// The caller owns the result.
pub fn pack(allocator: std.mem.Allocator, data: []const u8, format: Format) error{ CompressionFailed, OutOfMemory }![]u8 {
    var stream = std.mem.zeroes(c.z_stream);
    const bits: c_int = if (format == .gzip) window_bits + gzip_flag else window_bits;
    if (c.deflateInit2_(&stream, c.Z_DEFAULT_COMPRESSION, c.Z_DEFLATED, bits, memory_level, c.Z_DEFAULT_STRATEGY, c.ZLIB_VERSION, @sizeOf(c.z_stream)) != c.Z_OK)
        return error.CompressionFailed;
    defer _ = c.deflateEnd(&stream);

    const input_len = std.math.cast(c_uint, data.len) orelse return error.CompressionFailed;
    const bound = std.math.cast(c_uint, c.deflateBound(&stream, input_len)) orelse return error.CompressionFailed;
    const buffer = try allocator.alloc(u8, bound);
    errdefer allocator.free(buffer);
    stream.next_in = @constCast(data.ptr);
    stream.avail_in = input_len;
    stream.next_out = buffer.ptr;
    stream.avail_out = bound;
    if (c.deflate(&stream, c.Z_FINISH) != c.Z_STREAM_END) return error.CompressionFailed;
    return allocator.realloc(buffer, buffer.len - stream.avail_out);
}

/// Unpack `data`, which has to be exactly one gzip or zlib stream. More than
/// `max_len` octets are `error.TooLong`; no larger buffer is allocated. The
/// caller owns the result.
pub fn unpack(allocator: std.mem.Allocator, data: []const u8, max_len: usize) error{ DecompressionFailed, TooLong, OutOfMemory }![]u8 {
    var stream = std.mem.zeroes(c.z_stream);
    if (c.inflateInit2_(&stream, window_bits + detect_flag, c.ZLIB_VERSION, @sizeOf(c.z_stream)) != c.Z_OK)
        return error.DecompressionFailed;
    defer _ = c.inflateEnd(&stream);
    stream.next_in = @constCast(data.ptr);
    stream.avail_in = std.math.cast(c_uint, data.len) orelse return error.DecompressionFailed;

    var buffer = try allocator.alloc(u8, @min(@max(data.len *| 4, 64), max_len));
    errdefer allocator.free(buffer);
    var written: usize = 0;
    while (true) {
        // Once the limit is reached, one octet of room shows whether there
        // is more.
        var spare: [1]u8 = undefined;
        const room = if (written < buffer.len) buffer[written..] else &spare;
        const offered = std.math.lossyCast(c_uint, room.len);
        stream.next_out = room.ptr;
        stream.avail_out = offered;
        const result = c.inflate(&stream, c.Z_NO_FLUSH);
        const produced = offered - stream.avail_out;
        if (written == buffer.len and produced > 0) return error.TooLong;
        written += produced;
        if (result == c.Z_STREAM_END) break;
        // Z_BUF_ERROR: the data ends before the stream does.
        if (result != c.Z_OK) return error.DecompressionFailed;
        if (written == buffer.len and buffer.len < max_len)
            buffer = try allocator.realloc(buffer, @min(buffer.len *| 2, max_len));
    }
    if (stream.avail_in != 0) return error.DecompressionFailed;
    return allocator.realloc(buffer, written);
}

test "unpack gives back what pack was given, at every size around the first buffer" {
    const allocator = std.testing.allocator;
    var data: [300]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i / 100);
    for (0..data.len + 1) |len| for ([_]Format{ .gzip, .zlib }) |format| {
        const bytes = try pack(allocator, data[0..len], format);
        defer allocator.free(bytes);
        const plain = try unpack(allocator, bytes, len);
        defer allocator.free(plain);
        try std.testing.expectEqualSlices(u8, data[0..len], plain);
        if (len > 0) try std.testing.expectError(error.TooLong, unpack(allocator, bytes, len - 1));
    };
}

fn roundTrip(allocator: std.mem.Allocator) !void {
    const bytes = try pack(allocator, "x" ** 1000, .gzip);
    defer allocator.free(bytes);
    allocator.free(try unpack(allocator, bytes, 1000));
}

test "nothing leaks when memory runs out" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, roundTrip, .{});
}
