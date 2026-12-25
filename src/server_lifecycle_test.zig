// Accept loop, shutdown and deadlines of the server.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const server_mod = @import("server.zig");
const transport = @import("transport.zig");

const Client = support.Client;
const TestServer = support.TestServer;

fn echoHandler(request: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    try trans.writeMessage(request);
}

fn echoServer() !*server_mod.GrpcServer {
    const s = try TestServer.create();
    try s.handlers.append(s.allocator, .{ .name = "/Echo", .handler_fn = echoHandler });
    return s;
}

fn expectEcho(c: *Client, sid: u31) !void {
    const m = try support.grpcMessage(c.a, "hello");
    defer c.a.free(m);
    try c.headers(sid, "/Echo", &.{}, false);
    try c.data(sid, m, true);
    try testing.expectEqualStrings("hello", (try c.await(sid)).message());
}

test "the accept loop survives running out of file descriptors" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var ts = try TestServer.start(try echoServer());
    defer ts.deinit();
    // One round trip, so the accept loop is running.
    var first = try Client.connect(ts.server.server.socket.address);
    defer first.deinit();
    try expectEcho(&first, 1);

    // Leave exactly one free descriptor for the socket of the second client.
    // The accept that is waiting has its descriptor already; the next one
    // finds none.
    const old = try std.posix.getrlimit(.NOFILE);
    const probe = std.c.dup(first.stream.socket.handle);
    _ = std.c.close(probe);
    try std.posix.setrlimit(.NOFILE, .{ .cur = @intCast(probe + 1), .max = old.max });
    var second = Client.connect(ts.server.server.socket.address) catch |err| {
        try std.posix.setrlimit(.NOFILE, old);
        return err;
    };
    defer second.deinit();
    testing.io.sleep(.fromMilliseconds(300), .awake) catch {};
    try std.posix.setrlimit(.NOFILE, old);

    try expectEcho(&second, 1);
    var third = try Client.connect(ts.server.server.socket.address);
    defer third.deinit();
    try expectEcho(&third, 1);
}

test "deinit ends the open connections and waits for their threads" {
    const before = try threadCount();
    var ts = try TestServer.start(try echoServer());
    var clients: [4]Client = undefined;
    for (&clients) |*c| {
        c.* = try Client.connect(ts.server.server.socket.address);
        try expectEcho(c, 1);
    }
    defer for (&clients) |*c| c.deinit();

    ts.deinit();
    for (&clients) |*c| try c.awaitClose();
    // A joined thread can stay in /proc for a moment.
    var tries: u32 = 0;
    while (try threadCount() > before and tries < 200) : (tries += 1)
        testing.io.sleep(.fromMilliseconds(10), .awake) catch {};
    try testing.expectEqual(before, try threadCount());
}

fn threadCount() !usize {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var dir = try std.Io.Dir.openDirAbsolute(testing.io, "/proc/self/task", .{ .iterate = true });
    defer dir.close(testing.io);
    var it = dir.iterate();
    var n: usize = 0;
    while (try it.next(testing.io)) |_| n += 1;
    return n;
}
