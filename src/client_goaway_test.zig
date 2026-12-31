//! GOAWAY that arrives while a `GrpcClient` sends a request. `error.GoAway`
//! says that the server has not processed the call, which may be repeated.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const transport = @import("transport.zig");
const GrpcClient = @import("client.zig").GrpcClient;

const Client = support.Client;
const FF = support.FF;
const window = 65535;
const size = 200_000;
const first = 3;
const second = 5;

fn awaitBlocked(c: *Client) !void {
    while ((try c.response(first)).data.items.len < window) try c.step();
}

fn goAway(c: *Client, last: u8, code: u8) !void {
    try c.frame(.GOAWAY, 0, 0, &.{ 0, 0, 0, last, 0, 0, 0, code });
}

/// Take the rest of the request and answer it.
fn complete(c: *Client) !void {
    try c.windowUpdate(first, 1 << 20);
    while (!(try c.response(first)).ended) try c.step();
    try testing.expectEqual(5 + size, (try c.response(first)).data.items.len);
    try c.frame(.HEADERS, FF.END_HEADERS, first, "\x88");
    try c.data(first, "\x00\x00\x00\x00\x02ok", false);
    try c.frame(.HEADERS, FF.END_HEADERS | FF.END_STREAM, first, &transport.OK_TRAILERS_BYTES);
}

/// No other stream may be opened.
fn expectNothing(c: *Client) !void {
    c.awaitClose() catch {};
    try testing.expect(!c.responses.contains(second));
}

fn atId(c: *Client) !void {
    try awaitBlocked(c);
    try goAway(c, first, 0);
    try complete(c);
    try expectNothing(c);
}

fn atIdWithError(c: *Client) !void {
    try awaitBlocked(c);
    try goAway(c, first, 0xb);
    try complete(c);
    try expectNothing(c);
}

fn below(c: *Client) !void {
    try awaitBlocked(c);
    try goAway(c, first - 2, 0);
    try expectNothing(c);
}

fn belowLater(c: *Client) !void {
    try awaitBlocked(c);
    try goAway(c, first, 0);
    try goAway(c, first - 2, 0);
    try expectNothing(c);
}

fn atIdThenClose(c: *Client) !void {
    try awaitBlocked(c);
    try goAway(c, first, 0);
    _ = std.c.shutdown(c.stream.socket.handle, 2);
}

fn atIdThenSilent(c: *Client) !void {
    try awaitBlocked(c);
    try goAway(c, first, 0);
    try expectNothing(c);
}

const Case = struct {
    name: []const u8,
    script: support.ScriptedServer.Script,
    first: anyerror![]const u8,
    second: anyerror = error.GoAway,
    credit_ms: u64 = 5000,
};

test "GOAWAY while a request waits for credit" {
    const cases = [_]Case{
        .{ .name = "at the id", .script = atId, .first = "ok" },
        .{ .name = "at the id, with an error code", .script = atIdWithError, .first = "ok" },
        .{ .name = "below the id", .script = below, .first = error.GoAway },
        .{ .name = "at the id, then below", .script = belowLater, .first = error.GoAway },
        .{ .name = "at the id, then the end", .script = atIdThenClose, .first = error.ConnectionClosed, .second = error.ConnectionClosed },
        .{ .name = "at the id, then nothing", .script = atIdThenSilent, .first = error.FlowControlTimeout, .credit_ms = 100 },
    };
    var failed: usize = 0;
    for (cases) |case| check(case) catch |err| {
        std.debug.print("{s}: {}\n", .{ case.name, err });
        failed += 1;
    };
    try testing.expectEqual(0, failed);
}

fn check(case: Case) !void {
    var server: support.ScriptedServer = undefined;
    try server.start(case.script, .{});
    var got: [2]anyerror![]u8 = undefined;
    {
        var client = try GrpcClient.init(testing.allocator, testing.io, "127.0.0.1", server.port());
        defer client.deinit();
        client.transport.last_stream_id = first;
        client.transport.flow_credit_timeout_ns = case.credit_ms * std.time.ns_per_ms;
        client.call_timeout_ns = 10 * std.time.ns_per_s;
        got[0] = client.call("/A", "m" ** size, .none);
        got[1] = client.call("/A", "m", .none);
    }
    defer for (got) |r| if (r) |bytes| testing.allocator.free(bytes) else |_| {};
    try server.finish();
    if (case.first) |expected| {
        try testing.expectEqualStrings(expected, try got[0]);
    } else |expected| try testing.expectError(expected, got[0]);
    try testing.expectError(case.second, got[1]);
}
