// The form of the server's answers, and which calls get one.

const std = @import("std");
const testing = std.testing;
const support = @import("h2_test_support.zig");
const transport = @import("transport.zig");
const GrpcServer = @import("server.zig").GrpcServer;

const Client = support.Client;
const TestServer = support.TestServer;

var gate: std.Io.Event = .unset;
var started: std.Io.Event = .unset;

fn gatedHandler(request: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    started.set(trans.io);
    try gate.wait(trans.io);
    try trans.writeMessage(request);
}

/// Sends one message, waits, and ends the stream with a status.
fn halfHandler(request: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    try trans.writeStreamMessage(request, true);
    started.set(trans.io);
    try gate.wait(trans.io);
    try trans.endStreamWithStatus(trans.last_stream_id, 9, "halfway");
}

fn emptyHandler(_: []const u8, _: []const u8, trans: *transport.Transport, _: std.mem.Allocator) anyerror!void {
    try trans.endStream();
}

fn startServer() !TestServer {
    gate.reset();
    started.reset();
    const s: *GrpcServer = try TestServer.create();
    try s.handlers.append(s.allocator, .{ .name = "/Gated", .handler_fn = gatedHandler });
    try s.handlers.append(s.allocator, .{ .name = "/Half", .handler_fn = halfHandler });
    try s.handlers.append(s.allocator, .{ .name = "/Empty", .handler_fn = emptyHandler });
    return TestServer.start(s);
}

fn sendCall(c: *Client, sid: u31, path: []const u8) !void {
    const m = try support.grpcMessage(c.a, "hello");
    defer c.a.free(m);
    try c.headers(sid, path, &.{}, false);
    try c.data(sid, m, true);
}

/// A complete request that is not a gRPC call.
fn plainRequest(c: *Client, sid: u31) !void {
    var block: std.ArrayList(u8) = .empty;
    defer block.deinit(c.a);
    try support.appendField(c.a, &block, ":method", "POST");
    try support.appendField(c.a, &block, ":scheme", "http");
    try support.appendField(c.a, &block, ":path", "/");
    try c.frame(.HEADERS, support.FF.END_HEADERS | support.FF.END_STREAM, sid, block.items);
}

fn expectAnswer(c: *Client, sid: u31, status: u8) !void {
    const r = try c.await(sid);
    try testing.expectEqual(@as(?u8, status), r.status);
    try testing.expectEqualStrings("200", &r.http_status);
    try testing.expect(r.is_grpc);
    try testing.expect(!r.late_pseudo_header);
}

test "an answer without a message is a complete HTTP response" {
    var ts = try startServer();
    defer ts.deinit();
    defer gate.set(testing.io);
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    try sendCall(&c, 1, "/Unknown");
    try expectAnswer(&c, 1, 12);
    try sendCall(&c, 3, "/Empty");
    try expectAnswer(&c, 3, 0);
    try c.headers(5, "/Empty", &.{}, true);
    try expectAnswer(&c, 5, 13);
}

test "trailers after a message do not repeat the response headers" {
    var ts = try startServer();
    defer ts.deinit();
    defer gate.set(testing.io);
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    try sendCall(&c, 1, "/Half");
    try started.wait(testing.io);
    // The answers of other streams in between do not matter.
    try plainRequest(&c, 3);
    try testing.expectEqualStrings("415", &(try c.await(3)).http_status);
    try c.headers(5, "/Empty", &.{}, true);
    try expectAnswer(&c, 5, 13);
    gate.set(testing.io);
    try expectAnswer(&c, 1, 9);
}

test "a client without a header table is told that it stays empty" {
    var ts = try startServer();
    defer ts.deinit();
    defer gate.set(testing.io);
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    // SETTINGS_HEADER_TABLE_SIZE = 0.
    try c.frame(.SETTINGS, 0, 0, "\x00\x01\x00\x00\x00\x00");
    try sendCall(&c, 1, "/Empty");
    try expectAnswer(&c, 1, 0);
    try testing.expectEqual(@as(?u8, 0x20), c.first_header_byte);
    try sendCall(&c, 3, "/Empty");
    try expectAnswer(&c, 3, 0);
}

test "answers that wait for credit give back all their streams" {
    var ts = try startServer();
    defer ts.deinit();
    defer gate.set(testing.io);
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    // SETTINGS_INITIAL_WINDOW_SIZE = 0, and later 65535.
    try c.frame(.SETTINGS, 0, 0, "\x00\x04\x00\x00\x00\x00");
    var sid: u31 = 1;
    while (sid < 180) : (sid += 2) try plainRequest(&c, sid);
    try c.frame(.SETTINGS, 0, 0, "\x00\x04\x00\x00\xff\xff");
    // As many again have a place.
    while (sid < 360) : (sid += 2) try c.headers(sid, "/Gated", &.{}, false);
    try c.frame(.PING, 0, 0, "12345678");
    while (c.ping_acks == 0) try c.step();
    sid = 1;
    while (sid < 180) : (sid += 2) try testing.expectEqualStrings("415", &(try c.await(sid)).http_status);
    while (sid < 360) : (sid += 2) try testing.expectEqual(null, (try c.response(sid)).rst);
}

test "a client that says GOAWAY still gets its answers" {
    var ts = try startServer();
    defer ts.deinit();
    defer gate.set(testing.io);
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    try sendCall(&c, 1, "/Gated");
    try started.wait(testing.io);
    try sendCall(&c, 3, "/Gated");
    try c.headers(5, "/Gated", &.{}, false);
    try c.frame(.GOAWAY, 0, 0, &(.{0} ** 8));
    // Nothing new is taken.
    try sendCall(&c, 7, "/Gated");
    try testing.expectEqual(transport.HTTP2_ERROR_REFUSED_STREAM, try c.awaitReset(7));
    gate.set(testing.io);
    try c.data(5, "\x00\x00\x00\x00\x02ok", true);
    for ([_]u31{ 1, 3 }) |sid| try testing.expectEqualStrings("hello", (try c.await(sid)).message());
    try testing.expectEqualStrings("ok", (try c.await(5)).message());
    // Then the server closes the connection.
    try c.awaitClose();
}

test "a client that says GOAWAY without a call is disconnected" {
    var ts = try startServer();
    defer ts.deinit();
    defer gate.set(testing.io);
    var c = try Client.connect(ts.server.server.socket.address);
    defer c.deinit();
    try sendCall(&c, 1, "/Empty");
    _ = try c.await(1);
    try c.frame(.GOAWAY, 0, 0, &(.{0} ** 8));
    try c.awaitClose();
}
