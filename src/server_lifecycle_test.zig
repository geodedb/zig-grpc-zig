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

fn firstEcho(c: *Client) !void {
    try expectEcho(c, 1);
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
    var tries: u32 = 0;
    while (ts.server.accept_error_count.load(.monotonic) == 0 and tries < 2000) : (tries += 1)
        testing.io.sleep(.fromMilliseconds(10), .awake) catch {};
    try std.posix.setrlimit(.NOFILE, old);
    try testing.expect(ts.server.accept_error_count.load(.monotonic) > 0);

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
    try testing.expect(try threadCount() <= before);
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

fn slowHandler(request: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    try trans.io.sleep(.fromMilliseconds(2000), .awake);
    try trans.writeMessage(request);
}

var write_failed: std.atomic.Value(bool) = .init(false);

fn bigResponseHandler(_: []const u8, _: []const u8, trans: *transport.Transport, a: std.mem.Allocator) anyerror!void {
    const big = try a.alloc(u8, 32 * 1024 * 1024);
    defer a.free(big);
    @memset(big, 'x');
    trans.writeMessage(big) catch write_failed.store(true, .release);
}

test "a client that does not finish the handshake is disconnected" {
    const s = try echoServer();
    s.deadlines.handshake_ms = 1000;
    var ts = try TestServer.start(s);
    defer ts.deinit();
    var silent = try Client.connectRaw(ts.server.server.socket.address);
    defer silent.deinit();
    var partial = try Client.connectRaw(ts.server.server.socket.address);
    defer partial.deinit();
    try support.writeAll(partial.io, partial.stream, transport.HTTP2_PREFACE[0..10]);
    var good = try Client.connectAndCall(ts.server.server.socket.address, firstEcho);
    defer good.deinit();
    try silent.awaitClose();
    try partial.awaitClose();
    // The deadline ends with the handshake.
    try expectEcho(&good, 3);
}

fn slowCall(c: *Client) !void {
    const m = try support.grpcMessage(c.a, "slow");
    defer c.a.free(m);
    try c.headers(1, "/Slow", &.{}, false);
    try c.data(1, m, true);
    try testing.expectEqualStrings("slow", (try c.await(1)).message());
}

test "a connection without calls is closed after the idle time" {
    const s = try echoServer();
    s.deadlines.idle_ms = 1000;
    try s.handlers.append(s.allocator, .{ .name = "/Slow", .handler_fn = slowHandler });
    var ts = try TestServer.start(s);
    defer ts.deinit();
    // A call that takes longer than the idle time is not idle.
    var c = try Client.connectAndCall(ts.server.server.socket.address, slowCall);
    defer c.deinit();
    try c.awaitClose();
}

test "a request that makes no progress ends the connection" {
    const s = try echoServer();
    s.deadlines.request_ms = 1000;
    var ts = try TestServer.start(s);
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    // The limit may have run out before they are written.
    c.headers(1, "/Echo", &.{}, false) catch {};
    c.data(1, "\x00\x00", false) catch {};
    try c.awaitClose();
}

test "a client that does not read its response is disconnected" {
    const s = try echoServer();
    s.deadlines.write_ms = 1000;
    try s.handlers.append(s.allocator, .{ .name = "/Big", .handler_fn = bigResponseHandler });
    var ts = try TestServer.start(s);
    defer ts.deinit();
    write_failed.store(false, .release);
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    const m = try support.grpcMessage(c.a, "");
    defer c.a.free(m);
    try c.windowUpdate(0, 1 << 30);
    try c.headers(1, "/Big", &.{}, false);
    try c.windowUpdate(1, 1 << 30);
    try c.data(1, m, true);
    var tries: u32 = 0;
    while (!write_failed.load(.acquire)) : (tries += 1) {
        if (tries == 500) return error.TestTimeout;
        try testing.io.sleep(.fromMilliseconds(10), .awake);
    }
}

test "one address cannot take every connection" {
    const s = try echoServer();
    s.max_conns_per_addr = 2;
    var ts = try TestServer.start(s);
    defer ts.deinit();
    const address = ts.server.server.socket.address;
    var a = try Client.connect(address);
    try expectEcho(&a, 1);
    var b = try Client.connect(address);
    defer b.deinit();
    try expectEcho(&b, 1);
    var refused = try Client.connectRaw(address);
    defer refused.deinit();
    try refused.awaitClose();

    a.deinit();
    var tries: u32 = 0;
    while (true) : (tries += 1) {
        var again = try Client.connectRaw(address);
        defer again.deinit();
        support.writeAll(again.io, again.stream, transport.HTTP2_PREFACE) catch {};
        again.frame(.SETTINGS, 0, 0, "") catch {};
        if (expectEcho(&again, 1)) |_| break else |err| if (tries == 100) return err;
        try testing.io.sleep(.fromMilliseconds(10), .awake);
    }
}

test "a server needs a secret" {
    try testing.expectError(error.EmptySecret, server_mod.GrpcServer.initWithBind(testing.allocator, testing.io, "127.0.0.1", 0, ""));
}

test "a server without the auth gate says so unless that was chosen" {
    const s = try TestServer.create();
    var ts = try TestServer.start(s);
    defer ts.deinit();
    s.require_auth = false;
    s.allow_unauthenticated = false;
    try testing.expect(s.lacksAuthDecision());
    s.allow_unauthenticated = true;
    try testing.expect(!s.lacksAuthDecision());
    s.allow_unauthenticated = false;
    s.require_auth = true;
    try testing.expect(!s.lacksAuthDecision());
}

test "a failed init leaves no listener behind" {
    // A free port.
    var probe = try (try std.Io.net.IpAddress.parse("127.0.0.1", 0)).listen(testing.io, .{ .reuse_address = true });
    const address = probe.socket.address;
    probe.deinit(testing.io);

    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    const result = server_mod.GrpcServer.initWithBind(failing.allocator(), testing.io, "127.0.0.1", address.getPort(), "test-secret");
    try testing.expectError(error.OutOfMemory, result);
    if (address.connect(testing.io, .{ .mode = .stream })) |connection| {
        connection.close(testing.io);
        return error.TestStillListening;
    } else |err| try testing.expectEqual(error.ConnectionRefused, err);
}
