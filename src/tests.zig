const std = @import("std");
const testing = std.testing;
const benchmark = @import("benchmark.zig");

test "benchmark handler" {
    var gpa = std.heap.DebugAllocator(.{}).init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const request = "test_request";
    const response = try benchmark.benchmarkHandler(request, allocator);
    defer allocator.free(response);

    // Verify response contains the request
    try testing.expect(std.mem.indexOf(u8, response, request) != null);
    // Verify response contains timestamp
    try testing.expect(std.mem.indexOf(u8, response, "processed at") != null);
}

test "compression - gzip" {
    const compression = @import("features/compression.zig");

    var gpa = std.heap.DebugAllocator(.{}).init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var comp = compression.Compression.init(allocator);

    // Test data
    const original = "Hello, World! This is a test of gzip compression. " ** 10;

    // Compress
    const compressed = try comp.compress(original, .gzip);
    defer allocator.free(compressed);

    // Compressed should be smaller than original
    try testing.expect(compressed.len < original.len);

    // Decompress
    const decompressed = try comp.decompress(compressed, .gzip);
    defer allocator.free(decompressed);

    // Should match original
    try testing.expectEqualStrings(original, decompressed);
}

test "compression - deflate" {
    const compression = @import("features/compression.zig");

    var gpa = std.heap.DebugAllocator(.{}).init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var comp = compression.Compression.init(allocator);

    // Test data
    const original = "Deflate compression test data. " ** 20;

    // Compress
    const compressed = try comp.compress(original, .deflate);
    defer allocator.free(compressed);

    // Compressed should be smaller
    try testing.expect(compressed.len < original.len);

    // Decompress
    const decompressed = try comp.decompress(compressed, .deflate);
    defer allocator.free(decompressed);

    // Should match original
    try testing.expectEqualStrings(original, decompressed);
}

test "health check - setStatus does not leak duped keys" {
    const health = @import("features/health.zig");

    var gpa = std.heap.DebugAllocator(.{}).init;
    defer std.testing.expect(gpa.deinit() == .ok) catch @panic("HealthCheck leaked memory");
    const allocator = gpa.allocator();

    var hc = health.HealthCheck.init(allocator);
    defer hc.deinit();

    // Insert and update repeatedly: each set must not leak its key, and the
    // dedup path on update must not leak either.
    try hc.setStatus("svc.a", .SERVING);
    try hc.setStatus("svc.b", .SERVING);
    try hc.setStatus("svc.a", .NOT_SERVING); // update — must reuse existing key
    try hc.setStatus("svc.c", .SERVING);

    try testing.expectEqual(health.HealthStatus.NOT_SERVING, hc.getStatus("svc.a"));
    try testing.expectEqual(health.HealthStatus.SERVING, hc.getStatus("svc.b"));
    try testing.expectEqual(health.HealthStatus.SERVING, hc.getStatus("svc.c"));
}

test "compression - none algorithm" {
    const compression = @import("features/compression.zig");

    var gpa = std.heap.DebugAllocator(.{}).init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var comp = compression.Compression.init(allocator);

    const original = "No compression test";

    // Compress with none
    const compressed = try comp.compress(original, .none);
    defer allocator.free(compressed);

    // Should be same length
    try testing.expectEqual(original.len, compressed.len);
    try testing.expectEqualStrings(original, compressed);

    // Decompress
    const decompressed = try comp.decompress(compressed, .none);
    defer allocator.free(decompressed);

    try testing.expectEqualStrings(original, decompressed);
}

test "compression - undecodable input returns an error" {
    const compression = @import("features/compression.zig");
    var comp = compression.Compression.init(testing.allocator);

    const garbage = [_]u8{0xff} ** 64;
    try testing.expectError(error.DecompressionFailed, comp.decompress(&garbage, .gzip));
    try testing.expectError(error.DecompressionFailed, comp.decompress(&garbage, .deflate));
}

test "compression - output beyond the expansion bound returns an error" {
    const compression = @import("features/compression.zig");
    var comp = compression.Compression.init(testing.allocator);

    const original = try testing.allocator.alloc(u8, 256 * 1024);
    defer testing.allocator.free(original);
    @memset(original, 0);

    const compressed = try comp.compress(original, .gzip);
    defer testing.allocator.free(compressed);
    try testing.expect(original.len > compressed.len * 64);

    try testing.expectError(error.DecompressionFailed, comp.decompress(compressed, .gzip));
}

test "compression - decompressed output stays within the given limit" {
    const compression = @import("features/compression.zig");
    var comp = compression.Compression.init(testing.allocator);

    const original = try testing.allocator.alloc(u8, 256 * 1024);
    defer testing.allocator.free(original);
    @memset(original, 0);
    const compressed = try comp.compress(original, .gzip);
    defer testing.allocator.free(compressed);

    // Exactly at the limit, whatever the ratio.
    const out = try comp.decompressLimited(compressed, .gzip, original.len);
    defer testing.allocator.free(out);
    try testing.expectEqualSlices(u8, original, out);

    // One byte over it, without ever allocating more than the limit.
    var failing = testing.FailingAllocator.init(testing.allocator, .{});
    var limited = compression.Compression.init(failing.allocator());
    try testing.expectError(error.DecompressionFailed, limited.decompressLimited(compressed, .gzip, original.len - 1));
    try testing.expect(failing.allocated_bytes < 3 * original.len);
    try testing.expectError(error.DecompressionFailed, limited.decompressLimited("abcd", .none, 3));
}

test "compression - allocation failures keep buffer ownership" {
    const compression = @import("features/compression.zig");

    // Compresses about 20 times, so decompress has to grow its buffer.
    const original = "ownership " ** 60;
    var plain = compression.Compression.init(testing.allocator);
    const compressed = try plain.compress(original, .deflate);
    defer testing.allocator.free(compressed);
    try testing.expect(original.len > compressed.len * 8);

    // In-place shrinking is refused so that the final shrink allocates too.
    var completed: u32 = 0;
    for (0..16) |fail_index| {
        var failing = testing.FailingAllocator.init(testing.allocator, .{
            .fail_index = fail_index,
            .resize_fail_index = 0,
        });
        const allocator = failing.allocator();
        var comp = compression.Compression.init(allocator);

        if (comp.compress(original, .deflate)) |out| {
            defer allocator.free(out);
            try testing.expectEqualSlices(u8, compressed, out);
            completed += 1;
        } else |err| try testing.expectEqual(error.OutOfMemory, err);
    }
    try testing.expect(completed > 0);

    completed = 0;
    for (0..16) |fail_index| {
        var failing = testing.FailingAllocator.init(testing.allocator, .{
            .fail_index = fail_index,
            .resize_fail_index = 0,
        });
        const allocator = failing.allocator();
        var comp = compression.Compression.init(allocator);

        if (comp.decompress(compressed, .deflate)) |out| {
            defer allocator.free(out);
            try testing.expectEqualStrings(original, out);
            completed += 1;
        } else |err| try testing.expectEqual(error.OutOfMemory, err);
    }
    try testing.expect(completed > 0);
}

test {
    // Socket ownership while a client connection is being set up.
    _ = @import("client_setup_test.zig");
}

test {
    // Full HPACK decoder used by the server reader (h2spec gate).
    _ = @import("hpack_decoder.zig");
}
