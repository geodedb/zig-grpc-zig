// What one client, or one user of a shared connection, can cost the others.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const auth = @import("features/auth.zig");
const transport = @import("transport.zig");
const GrpcServer = @import("server.zig").GrpcServer;

const Client = support.Client;
const TestServer = support.TestServer;

fn echoHandler(request: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    try trans.writeMessage(request);
}

var gate: std.Io.Event = .unset;

fn gatedHandler(request: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    try gate.wait(trans.io);
    try trans.writeMessage(request);
}

fn echoServer(require_auth: bool) !*GrpcServer {
    const s = try TestServer.create();
    s.require_auth = require_auth;
    try s.handlers.append(s.allocator, .{ .name = "/Echo", .handler_fn = echoHandler });
    try s.handlers.append(s.allocator, .{ .name = "/Gated", .handler_fn = gatedHandler });
    return s;
}

/// A token the test servers accept. Caller frees.
fn validToken() ![]u8 {
    var signer = auth.Auth.init(testing.allocator, support.TEST_SECRET);
    return signer.generateToken("user", 3600);
}

/// One call with a valid token that must succeed.
fn expectEcho(c: *Client, sid: u31) !void {
    const token = try validToken();
    defer testing.allocator.free(token);
    const m = try support.grpcMessage(c.a, "hello");
    defer c.a.free(m);
    try c.headers(sid, "/Echo", &.{.{ "authorization", token }}, false);
    try c.data(sid, m, true);
    const r = try c.await(sid);
    try testing.expectEqual(@as(?u8, 0), r.status);
    try testing.expectEqualStrings("hello", r.message());
}

test "a connection outlives any number of early refusals" {
    var ts = try TestServer.start(try echoServer(true));
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    try expectEcho(&c, 1);
    var sid: u31 = 3;
    while (sid < 3 + 2 * 1500) : (sid += 2) {
        try c.headers(sid, "/Echo", &.{}, false);
        try testing.expectEqual(@as(?u8, 16), (try c.await(sid)).status);
    }
    // Frames that were on their way are ignored, also on the streams that
    // were refused first. Their bytes go back to the connection's window.
    try c.data(3, "late", false);
    try c.data(3, "late", true);
    var trailers: std.ArrayList(u8) = .empty;
    defer trailers.deinit(c.a);
    try support.appendField(c.a, &trailers, "x", "y");
    try c.frame(.HEADERS, support.FF.END_HEADERS | support.FF.END_STREAM, 5, trailers.items);
    try c.windowUpdate(7, 1);
    try c.frame(.RST_STREAM, 0, 9, &.{ 0, 0, 0, 8 });
    try expectEcho(&c, sid);
    try testing.expectEqual(@as(?u32, null), c.goaway);
}

test "a connection that only sends refused calls is closed" {
    var ts = try TestServer.start(try echoServer(true));
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    var sid: u31 = 1;
    while (sid < 2 * 2100) : (sid += 2) c.headers(sid, "/Echo", &.{}, true) catch break;
    try c.awaitClose();
}

test "refused calls do not end a connection that others use" {
    var ts = try TestServer.start(try echoServer(true));
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    try expectEcho(&c, 1);
    var sid: u31 = 3;
    while (sid < 2 * 2100) : (sid += 2) try c.headers(sid, "/Echo", &.{}, true);
    try expectEcho(&c, sid);
    try testing.expectEqual(@as(?u32, null), c.goaway);
}

test "a message that cannot be taken ends its own call only" {
    var ts = try TestServer.start(try echoServer(false));
    defer ts.deinit();
    gate.reset();
    defer gate.set(testing.io);
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    const m = try support.grpcMessage(c.a, "one");
    defer c.a.free(m);
    for ([_]u31{ 1, 3 }) |sid| {
        try c.headers(sid, "/Gated", &.{}, false);
        try c.data(sid, m, true);
    }
    try c.headers(5, "/Echo", &.{}, false);
    try c.data(5, "\x00\x00\x40\x00\x01", false); // 4 MiB + 1
    try testing.expectEqual(@as(?u8, 8), (try c.await(5)).status);
    try testing.expectEqual(transport.HTTP2_ERROR_NO_ERROR, try c.awaitReset(5));
    try c.headers(7, "/Echo", &.{}, false);
    try c.data(7, "\x02\x00\x00\x00\x01x", true); // no such flag
    try testing.expectEqual(@as(?u8, 13), (try c.await(7)).status);
    gate.set(testing.io);
    for ([_]u31{ 1, 3 }) |sid| try testing.expectEqualStrings("one", (try c.await(sid)).message());
}

fn firstCall(c: *Client) !void {
    try expectEcho(c, 1);
}

/// Open a request that is not a gRPC call.
fn plainRequest(c: *Client, sid: u31) !void {
    var block: std.ArrayList(u8) = .empty;
    defer block.deinit(c.a);
    try support.appendField(c.a, &block, ":method", "POST");
    try support.appendField(c.a, &block, ":scheme", "http");
    try support.appendField(c.a, &block, ":path", "/");
    try c.frame(.HEADERS, support.FF.END_HEADERS, sid, block.items);
}

test "a connection must have a call soon, whatever else it sends" {
    const s = try echoServer(true);
    s.deadlines.first_call_ms = 1500;
    var ts = try TestServer.start(s);
    defer ts.deinit();
    const address = ts.server.server.socket.address;
    var ordinary = try Client.connectAndCall(address, firstCall);
    defer ordinary.deinit();
    var c = try Client.connect(address);
    defer c.deinit();
    // Refused calls, other requests and control frames do not count.
    c.headers(1, "/Echo", &.{}, false) catch {};
    plainRequest(&c, 3) catch {};
    const began = std.Io.Clock.Timestamp.now(testing.io, .awake);
    while (true) {
        c.frame(.PING, 0, 0, "12345678") catch break;
        c.data(3, "", false) catch break;
        c.step() catch break;
        if (began.untilNow(testing.io).raw.toSeconds() > 20) return error.TestTimeout;
    }
    // The one with a call may stay without another.
    try expectEcho(&ordinary, 3);
}

test "without the auth gate the first complete call counts" {
    const s = try echoServer(false);
    s.deadlines.first_call_ms = 1500;
    var ts = try TestServer.start(s);
    defer ts.deinit();
    const address = ts.server.server.socket.address;
    var ordinary = try Client.connectAndCall(address, firstCall);
    defer ordinary.deinit();
    var c = try Client.connect(address);
    defer c.deinit();
    c.headers(1, "/Echo", &.{}, false) catch {};
    const began = std.Io.Clock.Timestamp.now(testing.io, .awake);
    while (true) {
        c.data(1, "", false) catch break;
        c.frame(.PING, 0, 0, "12345678") catch break;
        c.step() catch break;
        if (began.untilNow(testing.io).raw.toSeconds() > 20) return error.TestTimeout;
    }
    try expectEcho(&ordinary, 3);
}

/// Takes every place it can get and keeps it busy with PINGs.
const Crowd = struct {
    address: std.Io.net.IpAddress,
    stop: std.atomic.Value(bool) = .init(false),
    /// Connections that were opened.
    opened: std.atomic.Value(u32) = .init(0),

    fn run(self: *Crowd) void {
        var clients: [6]?Client = @splat(null);
        defer for (&clients) |*slot| if (slot.*) |*c| c.deinit();
        while (!self.stop.load(.acquire)) {
            for (&clients) |*slot| {
                if (slot.*) |*c| {
                    c.frame(.PING, 0, 0, "12345678") catch {
                        c.deinit();
                        slot.* = null;
                    };
                } else {
                    slot.* = Client.connect(self.address) catch null;
                    if (slot.* != null) _ = self.opened.fetchAdd(1, .release);
                }
            }
            testing.io.sleep(.fromMilliseconds(5), .awake) catch {};
        }
    }
};

test "clients without a call make room when every place is taken" {
    const s = try echoServer(true);
    s.conn_sem.permits = 4;
    s.max_conns_per_addr = 0;
    s.deadlines.first_call_ms = 0;
    var ts = try TestServer.start(s);
    defer ts.deinit();
    const address = ts.server.server.socket.address;
    // This one has a call that is running all the time.
    gate.reset();
    defer gate.set(testing.io);
    var busy = try Client.connectAndCall(address, firstCall);
    defer busy.deinit();
    const token = try validToken();
    defer testing.allocator.free(token);
    const m = try support.grpcMessage(testing.allocator, "busy");
    defer testing.allocator.free(m);
    try busy.headers(3, "/Gated", &.{.{ "authorization", token }}, false);
    try busy.data(3, m, true);

    var crowd: Crowd = .{ .address = address };
    const thread = try std.Thread.spawn(.{}, Crowd.run, .{&crowd});
    while (crowd.opened.load(.acquire) < 6) try testing.io.sleep(.fromMilliseconds(5), .awake);
    {
        defer {
            crowd.stop.store(true, .release);
            thread.join();
        }
        for (0..10) |_| {
            var c = try Client.connectAndCall(address, firstCall);
            c.deinit();
        }
        // More came than there are places.
        try testing.expect(crowd.opened.load(.acquire) > 6);
    }
    var after = try Client.connectAndCall(address, firstCall);
    defer after.deinit();
    gate.set(testing.io);
    try testing.expectEqualStrings("busy", (try busy.await(3)).message());
}

test "a request that takes too long to arrive is refused, others go on" {
    const s = try echoServer(true);
    s.deadlines.receive_ms = 1000;
    var ts = try TestServer.start(s);
    defer ts.deinit();
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    try expectEcho(&c, 1);
    const token = try validToken();
    defer testing.allocator.free(token);
    try c.headers(3, "/Echo", &.{.{ "authorization", token }}, false);
    try plainRequest(&c, 5);
    const began = std.Io.Clock.Timestamp.now(testing.io, .awake);
    while ((try c.response(3)).rst == null or (try c.response(5)).rst == null) {
        try c.data(3, "", false);
        try c.data(5, "", false);
        try c.frame(.PING, 0, 0, "12345678");
        try c.step();
        if (began.untilNow(testing.io).raw.toSeconds() > 20) return error.TestTimeout;
    }
    try testing.expectEqual(@as(?u8, 4), (try c.response(3)).status);
    try expectEcho(&c, 7);
    try testing.expectEqual(@as(?u32, null), c.goaway);
}
