//! Compressed request messages, from the clients to the handler.

const std = @import("std");
const support = @import("h2_test_support.zig");
const transport = @import("transport.zig");
const Compression = @import("features/compression.zig").Compression;
const GrpcClient = @import("client.zig").GrpcClient;
const ClientMux = @import("client_mux.zig").ClientMux;
const Handler = @import("server.zig").Handler;
const TestServer = support.TestServer;

test {
    _ = @import("features/zlib_format.zig");
}

const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;

const text = "the quick brown fox jumps over the lazy dog. " ** 64;

const handlers = [_]Handler{
    .{ .name = "/Check", .handler_fn = check },
    .{ .name = "/Empty", .handler_fn = checkEmpty },
};

var checked: std.atomic.Value(u32) = .init(0);

/// Handlers have to get the message as it was before the compression.
fn check(request: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    if (!std.mem.eql(u8, request, text)) return error.WrongMessage;
    _ = checked.fetchAdd(1, .monotonic);
    try trans.writeMessage("ok");
}

fn checkEmpty(request: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    if (request.len != 0) return error.WrongMessage;
    _ = checked.fetchAdd(1, .monotonic);
    try trans.writeMessage("ok");
}

fn startServer() !TestServer {
    const s = try TestServer.create();
    for (handlers) |h| try s.handlers.append(s.allocator, h);
    return TestServer.start(s);
}

fn portOf(ts: *const TestServer) u16 {
    return ts.server.server.socket.address.getPort();
}

/// The handler ran once more, and the client got its reply.
fn expectChecked(before: u32, reply: anyerror![]u8) !void {
    const bytes = try reply;
    defer allocator.free(bytes);
    try testing.expectEqualStrings("ok", bytes);
    try testing.expectEqual(before + 1, checked.load(.monotonic));
}

/// Unpack with the decoder of the standard library, which shares no code
/// with ours.
fn expectFormat(container: std.compress.flate.Container, bytes: []const u8, expected: []const u8) !void {
    var in: std.Io.Reader = .fixed(bytes);
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    var decoder: std.compress.flate.Decompress = .init(&in, container, &.{});
    _ = try decoder.reader.streamRemaining(&out.writer);
    try testing.expectEqualStrings(expected, out.written());
}

test "gzip and deflate are the formats that gRPC names so" {
    var compression = Compression.init(allocator);
    const gzip = try compression.compress(text, .gzip);
    defer allocator.free(gzip);
    try expectFormat(.gzip, gzip, text);
    const deflate = try compression.compress(text, .deflate);
    defer allocator.free(deflate);
    try expectFormat(.zlib, deflate, text);
}

test "decompress still reads what earlier versions wrote as gzip" {
    var compression = Compression.init(allocator);
    const zlib = try compression.compress(text, .deflate);
    defer allocator.free(zlib);
    const plain = try compression.decompress(zlib, .gzip);
    defer allocator.free(plain);
    try testing.expectEqualStrings(text, plain);
}

test "decompressLimited stops at the limit" {
    var compression = Compression.init(allocator);
    for ([_]Compression.Algorithm{ .gzip, .deflate }) |algorithm| {
        const zeros = try allocator.alloc(u8, 1_000_000);
        defer allocator.free(zeros);
        @memset(zeros, 0);
        const packed_zeros = try compression.compress(zeros, algorithm);
        defer allocator.free(packed_zeros);

        const plain = try compression.decompressLimited(packed_zeros, algorithm, zeros.len);
        defer allocator.free(plain);
        try testing.expectEqual(zeros.len, plain.len);
        try testing.expectError(error.DecompressionFailed, compression.decompressLimited(packed_zeros, algorithm, zeros.len - 1));
        // Cut short, or followed by something else.
        try testing.expectError(error.DecompressionFailed, compression.decompressLimited(packed_zeros[0 .. packed_zeros.len - 1], algorithm, zeros.len));
        const longer = try std.mem.concat(allocator, u8, &.{ packed_zeros, "x" });
        defer allocator.free(longer);
        try testing.expectError(error.DecompressionFailed, compression.decompressLimited(longer, algorithm, zeros.len));
    }
}

test "the clients send compressed messages marked as such" {
    var ts = try startServer();
    defer ts.deinit();
    const port = portOf(&ts);
    var client = try GrpcClient.init(allocator, io, "127.0.0.1", port);
    defer client.deinit();
    const mux = try ClientMux.init(allocator, io, "127.0.0.1", port);
    defer mux.deinit();

    for ([_]Compression.Algorithm{ .none, .gzip, .deflate }) |algorithm| {
        const before = checked.load(.monotonic);
        try expectChecked(before, client.call("/Check", text, algorithm));
        try expectChecked(before + 1, mux.call("/Check", text, algorithm));
        try expectChecked(before + 2, client.call("/Empty", "", algorithm));

        var replies: std.ArrayList([]u8) = .empty;
        defer {
            for (replies.items) |reply| allocator.free(reply);
            replies.deinit(allocator);
        }
        try client.streamCall("/Check", text, algorithm, &replies);
        try testing.expectEqual(1, replies.items.len);
        try testing.expectEqual(before + 4, checked.load(.monotonic));
    }
}

test "ClientMux adds the encoding to the metadata of the caller" {
    var ts = try startServer();
    defer ts.deinit();
    const mux = try ClientMux.init(allocator, io, "127.0.0.1", portOf(&ts));
    defer mux.deinit();
    var metadata: std.StringHashMapUnmanaged([]const u8) = .empty;
    defer metadata.deinit(allocator);
    try metadata.put(allocator, "x-request-id", "7");

    const before = checked.load(.monotonic);
    try expectChecked(before, mux.callWithMetadata("/Check", text, .gzip, &metadata));
    try testing.expectEqual(1, metadata.count());
}

const Case = struct {
    encoding: ?[]const u8,
    message: []const u8,
    marked: bool,
    status: u8,
};

test "the server unpacks marked messages and refuses what it cannot unpack" {
    var ts = try startServer();
    defer ts.deinit();
    var compression = Compression.init(allocator);
    const gzip = try compression.compress(text, .gzip);
    defer allocator.free(gzip);
    const deflate = try compression.compress(text, .deflate);
    defer allocator.free(deflate);
    // Small on the wire, one octet over the limit when unpacked.
    const zeros = try allocator.alloc(u8, transport.DEFAULT_MAX_RECV_MESSAGE_BYTES + 1);
    defer allocator.free(zeros);
    @memset(zeros, 0);
    const bomb = try compression.compress(zeros, .gzip);
    defer allocator.free(bomb);

    const cases = [_]Case{
        .{ .encoding = "gzip", .message = gzip, .marked = true, .status = 0 },
        .{ .encoding = "deflate", .message = deflate, .marked = true, .status = 0 },
        .{ .encoding = null, .message = text, .marked = false, .status = 0 },
        .{ .encoding = "gzip", .message = text, .marked = false, .status = 0 },
        .{ .encoding = "snappy", .message = text, .marked = false, .status = 0 },
        // Unimplemented: the server does not know the encoding.
        .{ .encoding = "snappy", .message = "x", .marked = true, .status = 12 },
        // Internal: marked, but not compressed or without its encoding.
        .{ .encoding = null, .message = gzip, .marked = true, .status = 13 },
        .{ .encoding = "identity", .message = gzip, .marked = true, .status = 13 },
        .{ .encoding = "gzip", .message = text, .marked = true, .status = 13 },
        // Resource exhausted: larger than a message may be.
        .{ .encoding = "gzip", .message = bomb, .marked = true, .status = 8 },
    };
    var client = try support.Client.connect(ts.server.server.socket.address);
    defer client.deinit();
    for (cases, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        const sid: u31 = @intCast(2 * i + 1);
        const encoding: []const support.Header = if (case.encoding) |name| &.{.{ "grpc-encoding", name }} else &.{};
        try client.headers(sid, "/Check", encoding, false);
        const message = try support.grpcMessage(allocator, case.message);
        defer allocator.free(message);
        message[0] = @intFromBool(case.marked);
        try client.body(sid, message, true);
        try testing.expectEqual(@as(?u8, case.status), (try client.await(sid)).status);
    }
}

test "a request that names two encodings is malformed" {
    var ts = try startServer();
    defer ts.deinit();
    var client = try support.Client.connect(ts.server.server.socket.address);
    defer client.deinit();
    try client.headers(1, "/Check", &.{ .{ "grpc-encoding", "gzip" }, .{ "grpc-encoding", "identity" } }, false);
    try testing.expectEqual(transport.HTTP2_ERROR_PROTOCOL_ERROR, try client.awaitReset(1));
}

test "requests that cannot be unpacked give their buffer back" {
    const s = try TestServer.create();
    for (handlers) |h| try s.handlers.append(s.allocator, h);
    s.max_conn_buffered_bytes = 64 * 1024;
    var ts = try TestServer.start(s);
    defer ts.deinit();
    var client = try support.Client.connect(ts.server.server.socket.address);
    defer client.deinit();
    // Together more than the connection may have buffered.
    const garbage = try support.grpcMessage(allocator, "g" ** 30_000);
    defer allocator.free(garbage);
    garbage[0] = 1;
    for (0..5) |i| {
        const sid: u31 = @intCast(2 * i + 1);
        try client.headers(sid, "/Check", &.{.{ "grpc-encoding", "gzip" }}, false);
        try client.body(sid, garbage, true);
        try testing.expectEqual(@as(?u8, 13), (try client.await(sid)).status);
    }
}
