//! `ClientMux` — multiplexed gRPC-over-HTTP/2 client.
//!
//! Wraps a single `Transport` connection and lets multiple threads issue
//! `call()` invocations concurrently. Each call gets a fresh odd-numbered
//! stream id; a dedicated reader thread demultiplexes incoming frames by
//! stream id into per-call completion slots.
//!
//! The single-call `GrpcClient` API in `client.zig` remains for simple
//! request/response use; `ClientMux` is what you reach for when you need
//! N concurrent in-flight RPCs on a single connection.

const std = @import("std");
const client_flow = @import("client_flow.zig");
const transport = @import("transport.zig");
const compression = @import("features/compression.zig");
const message_encoding = @import("message_encoding.zig");
const auth = @import("features/auth.zig");
const observability = @import("observability.zig");
const response = @import("client_response.zig");
const hpack = @import("hpack_decoder.zig");
const net = std.Io.net;
const http2 = struct {
    pub const frame = @import("http2/frame.zig");
};

const Allocator = std.mem.Allocator;

/// A condition with a time limit, which `std.Io.Condition` does not offer.
/// Used under `StreamSlot.mutex`.
const Signal = struct {
    epoch: std.atomic.Value(u32) = .init(0),

    fn broadcast(self: *Signal, io: std.Io) void {
        _ = self.epoch.fetchAdd(1, .release);
        io.futexWake(u32, &self.epoch.raw, std.math.maxInt(u32));
    }

    /// Returns after a broadcast, at the deadline, or for no reason.
    fn wait(self: *Signal, io: std.Io, mutex: *std.Io.Mutex, deadline: ?std.Io.Clock.Timestamp) void {
        const epoch = self.epoch.load(.acquire);
        mutex.unlock(io);
        defer mutex.lockUncancelable(io);
        const timeout: std.Io.Timeout = if (deadline) |d| .{ .deadline = d } else .none;
        io.futexWaitTimeout(u32, &self.epoch.raw, epoch, timeout) catch {};
    }
};

/// Per-stream completion slot. The owning call() thread allocates this on
/// its stack, registers it with the mux, writes its request, then blocks on
/// `cond` until the reader thread sets `end_stream` (or `err`).
pub const StreamSlot = struct {
    /// The messages of this stream, decompressed, one after the other. Built
    /// up by the reader thread; consumed by the caller after `end_stream` is
    /// signaled.
    data: std.ArrayList(u8) = .empty,
    /// A message of which only a part has arrived.
    buffer: response.MessageBuffer = .{},
    status: response.Status = .{},
    end_stream: bool = false,
    err: ?anyerror = null,
    /// `err` is a fault found here; the server may still be sending.
    failed_here: bool = false,
    /// `err` is that of the connection.
    connection_lost: bool = false,
    /// The request is complete.
    sent: bool = false,
    /// Why the call has to reset its stream.
    fault: ?client_flow.Fault = null,
    mutex: std.Io.Mutex = .init,
    cond: Signal = .{},

    pub fn deinit(self: *StreamSlot, allocator: Allocator) void {
        self.data.deinit(allocator);
        self.buffer.deinit(allocator);
    }

    /// The server has ended the stream.
    fn finish(self: *StreamSlot) void {
        self.end_stream = true;
        if (self.err != null) return;
        self.status.result() catch |err| {
            self.err = err;
            return;
        };
        self.buffer.finish() catch |err| {
            self.err = err;
        };
    }
};

/// Core of readerLoop's DATA handling, extracted for unit testing
/// (closes quality R2 / #57). Caller MUST hold `slot.mutex` and is
/// responsible for calling `slot.cond.broadcast` after this returns
/// whenever `slot.end_stream` is true.
///
/// `payload` is the DATA without padding; messages may be cut anywhere. All
/// messages of the stream together may have `max_recv_message_bytes`.
///
/// Invariant: on ANY failure (bad prefix, over-cap, OOM) this sets
/// BOTH `slot.err` and `slot.end_stream` — never just `err` — so a
/// caller blocked on `while (!slot.end_stream)` always wakes.
pub fn deliverData(
    slot: *StreamSlot,
    allocator: Allocator,
    payload: []const u8,
    end: bool,
    max_recv_message_bytes: u32,
) void {
    // It has failed already, or the server sends on after its end.
    if (slot.end_stream) return;
    takeMessages(slot, allocator, payload, max_recv_message_bytes) catch |err| {
        slot.err = err;
        slot.failed_here = true;
        slot.end_stream = true;
        return;
    };
    if (end) slot.end_stream = true;
}

fn takeMessages(slot: *StreamSlot, allocator: Allocator, payload: []const u8, max_bytes: u32) !void {
    try slot.buffer.append(allocator, payload);
    while (true) {
        const room = max_bytes - slot.data.items.len;
        const raw = try slot.buffer.next(room) orelse return;
        const message = try slot.status.unpack(allocator, raw, room);
        defer allocator.free(message);
        try slot.data.appendSlice(allocator, message);
    }
}

/// Compute the successor of a client-initiated stream id (odd,
/// monotonically increasing per RFC 7540 §5.1.1). Returns
/// `error.StreamIdExhausted` instead of wrapping — a wrapped id would
/// collide with a live stream in `streams` and corrupt demux
/// (closes security M2 / #51). Callers should open a fresh connection.
pub fn nextStreamId(current: u31) error{StreamIdExhausted}!u31 {
    if (current > std.math.maxInt(u31) - 2) return error.StreamIdExhausted;
    return current + 2;
}

pub const ClientMux = struct {
    allocator: Allocator,
    io: std.Io,
    transport: transport.Transport,
    compression: compression.Compression,
    /// Hostname provided at init time, owned by this struct (heap allocated
    /// via `allocator.dupe`). Combined with the port to form the
    /// `:authority` header for outgoing requests.
    host: []const u8,

    streams: std.AutoHashMap(u31, *StreamSlot) = undefined,
    streams_mutex: std.Io.Mutex = .init,
    peer: net.IpAddress,
    warned_of_clear_token: std.atomic.Value(bool) = .init(false),
    /// Calls that are running; `deinit` waits for them. Guarded by
    /// `streams_mutex`, as is the signal that there are none.
    calls: usize = 0,
    calls_ended: std.Io.Condition = .init,
    /// Why no new call is possible: the server has said GOAWAY, or the reader
    /// has stopped.
    /// Guarded by `streams_mutex`.
    closed: ?anyerror = null,
    /// Header table of the connection. Reader thread only.
    decoder: hpack.Decoder,
    /// Most time a call waits for its response, in nanoseconds; then it fails
    /// with `error.DeadlineExceeded` and its stream is reset. 0 (default): no
    /// limit. Waiting for send credit has its own limit,
    /// `Transport.flow_credit_timeout_ns`. Set it before the first call.
    call_timeout_ns: u64 = 0,
    /// Held from stream-id allocation until that stream's HEADERS are on the
    /// wire, not for the DATA, which may have to wait for credit. RFC 7540
    /// §5.1.1 requires new stream ids to appear in increasing order; without
    /// this, two callers could allocate 5 and 7 and write 7 first, which a
    /// conforming server (grpc-go, or ours) treats as a connection error.
    open_mutex: std.Io.Mutex = .init,

    /// Next outgoing stream id. Client-initiated streams must be odd
    /// (RFC 7540 §5.1.1) and monotonically increasing. We reserve id 1 for
    /// the legacy single-call code path that lives in `Transport`, so the
    /// mux starts allocating at 3.
    next_stream_id: u31 = 3,

    reader_thread: std.Thread = undefined,
    reader_started: bool = false,
    shutdown: std.atomic.Value(bool) = .init(false),

    /// Connect with the default time limit for the HTTP/2 handshake.
    pub fn init(allocator: Allocator, io: std.Io, host: []const u8, port: u16) !*ClientMux {
        return initWithTimeout(allocator, io, host, port, transport.DEFAULT_HANDSHAKE_TIMEOUT_NS);
    }

    /// Like `init` with another time limit for the HTTP/2 handshake, in
    /// nanoseconds; then `error.DeadlineExceeded`. 0: no limit. The TCP
    /// connect before it has the limit of the operating system.
    pub fn initWithTimeout(allocator: Allocator, io: std.Io, host: []const u8, port: u16, handshake_timeout_ns: u64) !*ClientMux {
        const self = try allocator.create(ClientMux);
        errdefer allocator.destroy(self);

        const address = try net.IpAddress.resolve(io, host, port);
        const conn = try address.connect(io, .{ .mode = .stream });
        // Until `self.transport` owns the socket; its deinit closes it.
        var conn_owned = true;
        errdefer if (conn_owned) conn.close(io);
        transport.setRpcSocketOptions(conn.socket.handle);

        const host_owned = try allocator.dupe(u8, host);
        errdefer allocator.free(host_owned);

        const authority = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ host, port });
        defer allocator.free(authority);

        self.* = .{
            .allocator = allocator,
            .io = io,
            .transport = try transport.Transport.initClientWithTimeout(allocator, io, conn, authority, handshake_timeout_ns),
            .compression = compression.Compression.init(allocator),
            .host = host_owned,
            .streams = std.AutoHashMap(u31, *StreamSlot).init(allocator),
            .decoder = hpack.Decoder.init(allocator),
            .peer = address,
        };
        self.decoder.max_list_bytes = transport.ADVERTISED_MAX_HEADER_LIST_SIZE;
        conn_owned = false;
        errdefer self.transport.deinit();
        errdefer self.streams.deinit();

        self.reader_thread = try std.Thread.spawn(.{}, readerLoop, .{self});
        self.reader_started = true;

        return self;
    }

    /// End the connection. Calls that are running fail and are waited for; no
    /// call may begin any more.
    pub fn deinit(self: *ClientMux) void {
        self.shutdown.store(true, .release);

        // POSIX `close()` on one thread does not wake another thread blocked
        // in `read()` on the same fd; we need `shutdown(SHUT_RDWR, fd)` to
        // make the in-flight read return EOF/error so the reader thread can
        // exit. Best-effort: ignore failure (e.g. NotConnected if peer
        // already closed) since we'll close the fd next anyway.
        // SHUT_RDWR == 2 (POSIX).
        //
        // SONNY-1568: unconditional, mirroring `GrpcServer.handleConnection`.
        // `ClientMux.init` only builds plaintext transports today, so the
        // former `if (self.transport.tls_io == null)` guard was never false
        // here — but it encoded the same latent hang the server had: a
        // reader blocked inside a TLS read is only woken by `shutdown()` on
        // the underlying fd, so skipping it for TLS would wedge `join()`
        // forever the day a TLS-capable mux lands. `shutdown()` targets the
        // fd the TLS layer reads through, so it is correct for both.
        _ = std.c.shutdown(self.transport.stream.socket.handle, 2);

        if (self.reader_started) {
            self.reader_thread.join();
        }
        // Calls that are running fail now. Their threads still use `self`.
        self.broadcastError(error.ConnectionClosed);
        self.awaitCalls();

        self.transport.deinit();
        self.streams.deinit();
        self.decoder.deinit();
        self.allocator.free(self.host);
        self.allocator.destroy(self);
    }

    fn beginCall(self: *ClientMux) void {
        self.streams_mutex.lockUncancelable(self.io);
        defer self.streams_mutex.unlock(self.io);
        self.calls += 1;
    }

    /// The last access of a call to `self`.
    fn endCall(self: *ClientMux) void {
        const io = self.io;
        self.streams_mutex.lockUncancelable(io);
        defer self.streams_mutex.unlock(io);
        self.calls -= 1;
        if (self.calls == 0) self.calls_ended.broadcast(io);
    }

    fn awaitCalls(self: *ClientMux) void {
        self.streams_mutex.lockUncancelable(self.io);
        defer self.streams_mutex.unlock(self.io);
        while (self.calls > 0) self.calls_ended.waitUncancelable(self.io, &self.streams_mutex);
    }

    fn allocStreamId(self: *ClientMux) error{StreamIdExhausted}!u31 {
        self.streams_mutex.lockUncancelable(self.io);
        defer self.streams_mutex.unlock(self.io);
        const sid = self.next_stream_id;
        self.next_stream_id = try nextStreamId(sid);
        return sid;
    }

    fn registerStream(self: *ClientMux, sid: u31, slot: *StreamSlot) !void {
        self.streams_mutex.lockUncancelable(self.io);
        defer self.streams_mutex.unlock(self.io);
        if (self.closed) |err| return err;
        try self.streams.put(sid, slot);
    }

    fn unregisterStream(self: *ClientMux, sid: u31) void {
        self.streams_mutex.lockUncancelable(self.io);
        defer self.streams_mutex.unlock(self.io);
        _ = self.streams.remove(sid);
    }

    /// Wake every waiting call() with the same error. Used when the reader
    /// thread can no longer make progress (socket closed, GOAWAY, etc.) so
    /// nobody waits forever.
    fn broadcastError(self: *ClientMux, err: anyerror) void {
        self.streams_mutex.lockUncancelable(self.io);
        defer self.streams_mutex.unlock(self.io);
        // A call that registers from now on would wait for nobody.
        if (self.closed == null) self.closed = err;
        var it = self.streams.iterator();
        while (it.next()) |entry| {
            const slot = entry.value_ptr.*;
            slot.mutex.lockUncancelable(self.io);
            defer slot.mutex.unlock(self.io);
            // Its call may still be sending, and will find the answer.
            if (slot.end_stream) continue;
            slot.err = err;
            slot.connection_lost = true;
            slot.end_stream = true;
            slot.cond.broadcast(self.io);
        }
    }

    /// The server takes no new calls (RFC 7540 §6.8). Those above `last` were
    /// not processed and end with `error.GoAway`; the others go on.
    fn goAway(self: *ClientMux, last: u31) void {
        self.streams_mutex.lockUncancelable(self.io);
        defer self.streams_mutex.unlock(self.io);
        self.closed = error.GoAway;
        var it = self.streams.iterator();
        while (it.next()) |entry| {
            if (entry.key_ptr.* <= last) continue;
            const slot = entry.value_ptr.*;
            slot.mutex.lockUncancelable(self.io);
            defer slot.mutex.unlock(self.io);
            if (slot.end_stream) continue;
            slot.err = error.GoAway;
            slot.end_stream = true;
            self.wakeCall(entry.key_ptr.*, slot);
        }
    }

    /// Issue a unary RPC. `error.GoAway` means that the server has not
    /// processed the call, so it can be repeated on another connection.
    /// Servers of this library up to 0.1.17 can name a last stream id that is
    /// too low: with those a repeated call may run twice.
    /// Thread-safe — multiple threads can call this
    /// concurrently on the same `ClientMux`. Each call gets a fresh stream
    /// id and waits on its own completion slot.
    ///
    /// NOTE: deviation from template — instrumentation lives only in the
    /// inner `callWithMetadata` implementation. `call` is a one-line
    /// forwarder, so adding a second `__obs_span` here would emit TWO
    /// spans for one logical RPC. Both entry points still emit exactly
    /// one client span via the forwarded call.
    pub fn call(
        self: *ClientMux,
        method_path: []const u8,
        request: []const u8,
        compression_alg: compression.Compression.Algorithm,
    ) ![]u8 {
        return self.callWithMetadata(method_path, request, compression_alg, null);
    }

    /// Variant of `call` that emits per-RPC metadata (e.g. `authorization`)
    /// in the HEADERS frame. Closes GAP-0002 for the multiplexed path.
    pub fn callWithMetadata(
        self: *ClientMux,
        method_path: []const u8,
        request: []const u8,
        compression_alg: compression.Compression.Algorithm,
        metadata: ?*const std.StringHashMapUnmanaged([]const u8),
    ) ![]u8 {
        self.beginCall();
        defer self.endCall();
        // Observability seam (C-1 fix). Mirrors the established pattern
        // from `client.zig:117-155`: synthesize a `grpc://authority/path`
        // url, open a client span, close it with gRPC OK on the success
        // path, gRPC INTERNAL (13) via `errdefer` on any propagated
        // error. `defer span.end(null)` is the lifecycle close; the
        // explicit `endClientSpan` calls attach the gRPC status before
        // the defer fires (idempotent under enabled builds, comptime
        // no-op under `-Dwith_otel=false`).
        var __obs_url_buf: [256]u8 = undefined;
        const __obs_url = std.fmt.bufPrint(
            __obs_url_buf[0..],
            "grpc://{s}/{s}",
            .{ self.transport.authority, method_path },
        ) catch method_path;
        var __obs_span = observability.startClientSpan(.{
            .method = "POST",
            .route = method_path,
            .url = __obs_url,
        });
        defer __obs_span.end(null);
        errdefer observability.endClientSpan(__obs_span, 13); // gRPC INTERNAL

        if (metadata) |m| {
            if (m.contains("authorization") and
                auth.sendsTokenInClear(self.peer, self.transport.tls_io != null) and
                !self.warned_of_clear_token.swap(true, .monotonic))
                std.log.warn("sending an authorization token without TLS to another host", .{});
        }

        var packed_request: message_encoding.PackedRequest = undefined;
        try packed_request.init(&self.compression, request, compression_alg, metadata);
        defer packed_request.deinit(self.allocator);

        var slot: StreamSlot = .{};
        defer slot.deinit(self.allocator);

        const prepared = try self.transport.prepareRequest(packed_request.bytes, method_path, .{
            .metadata = packed_request.metadata,
            .compressed = packed_request.compressed,
        });
        defer prepared.deinit(self.allocator);

        const sid = try self.openStream(&slot, prepared);
        defer self.unregisterStream(sid);
        try self.sendBody(sid, &slot, prepared);

        const deadline: ?std.Io.Clock.Timestamp = if (self.call_timeout_ns == 0) null else .fromNow(self.io, .{
            .clock = .awake,
            .raw = .fromNanoseconds(self.call_timeout_ns),
        });
        self.awaitEnd(&slot, deadline) catch |err| {
            self.transport.writeRstStream(sid, 0x8); // CANCEL
            return err;
        };
        if (slot.err) |e| {
            // The server does not know yet that nobody wants the rest.
            if (slot.failed_here) self.transport.writeRstStream(sid, 0x8); // CANCEL
            return e;
        }

        const result = try self.allocator.dupe(u8, slot.data.items);
        observability.endClientSpan(__obs_span, 0); // gRPC OK
        return result;
    }

    /// Take the next id and send the HEADERS, one call at a time, because the
    /// ids have to arrive in ascending order. The caller unregisters it.
    fn openStream(self: *ClientMux, slot: *StreamSlot, request: transport.Transport.PreparedRequest) !u31 {
        self.open_mutex.lockUncancelable(self.io);
        defer self.open_mutex.unlock(self.io);
        const sid = try self.allocStreamId();
        try self.registerStream(sid, slot);
        errdefer self.unregisterStream(sid);
        try self.transport.openRequest(sid, request);
        return sid;
    }

    /// Send the rest of the request. Returns without an error if the stream
    /// ends before that; the slot then says how.
    fn sendBody(self: *ClientMux, sid: u31, slot: *StreamSlot, request: transport.Transport.PreparedRequest) !void {
        // `wakeCall` may have come before the transport knew the stream.
        if (!self.hasEnded(slot)) {
            const result = self.transport.finishRequest(sid, request, .other_thread);
            if (result) |_| self.noteSent(slot) else |err| if (!self.hasEnded(slot) or slot.connection_lost) return err;
        }
        if (slot.fault) |fault| return client_flow.resetFor(&self.transport, sid, fault);
        if (slot.sent) return;
        if (slot.err) |err| {
            if (err == error.StreamReset or err == error.GoAway or slot.connection_lost) return;
        }
        // For the server the stream is still open.
        self.transport.writeRstStream(sid, transport.HTTP2_ERROR_CANCEL);
    }

    fn noteSent(self: *ClientMux, slot: *StreamSlot) void {
        slot.mutex.lockUncancelable(self.io);
        defer slot.mutex.unlock(self.io);
        slot.sent = true;
    }

    /// If so, the reader thread does not touch the slot any more.
    fn hasEnded(self: *ClientMux, slot: *StreamSlot) bool {
        slot.mutex.lockUncancelable(self.io);
        defer slot.mutex.unlock(self.io);
        return slot.end_stream;
    }

    /// Wake the call whose slot has ended, also if it is still sending its
    /// request and waits for credit. The caller holds `slot.mutex`.
    fn wakeCall(self: *ClientMux, sid: u31, slot: *StreamSlot) void {
        slot.cond.broadcast(self.io);
        self.transport.markStreamReset(sid);
    }

    /// Block until the reader thread signals end-of-stream or an error.
    fn awaitEnd(self: *ClientMux, slot: *StreamSlot, deadline: ?std.Io.Clock.Timestamp) error{DeadlineExceeded}!void {
        slot.mutex.lockUncancelable(self.io);
        defer slot.mutex.unlock(self.io);
        while (!slot.end_stream) {
            if (deadline) |d| {
                if (d.durationFromNow(self.io).raw.nanoseconds <= 0) return error.DeadlineExceeded;
            }
            slot.cond.wait(self.io, &slot.mutex, deadline);
        }
    }

    /// End a call that is still sending because of a `fault` of the server.
    /// The call itself sends the RST_STREAM, before it returns.
    fn endStream(self: *ClientMux, sid: u31, fault: client_flow.Fault) void {
        // streams_mutex -> slot.mutex, see the .DATA arm of `readerLoop`.
        self.streams_mutex.lockUncancelable(self.io);
        defer self.streams_mutex.unlock(self.io);
        const slot = self.streams.get(sid) orelse return;
        slot.mutex.lockUncancelable(self.io);
        defer slot.mutex.unlock(self.io);
        if (slot.end_stream or slot.sent) return;
        slot.err = error.StreamReset;
        slot.fault = fault;
        slot.end_stream = true;
        self.wakeCall(sid, slot);
    }

    /// Take in the header block that starts with `frame`. An error ends the
    /// connection.
    fn handleHeaders(self: *ClientMux, frame: transport.Transport.RawFrame) !void {
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const result = response.readHeaders(&self.transport, &self.decoder, frame, arena.allocator());
        if (result) |_| {} else |err| if (err != error.HeaderListTooLarge) return err;

        // streams_mutex -> slot.mutex, see the .DATA arm of `readerLoop`.
        self.streams_mutex.lockUncancelable(self.io);
        defer self.streams_mutex.unlock(self.io);
        const slot = self.streams.get(frame.stream_id) orelse return;
        slot.mutex.lockUncancelable(self.io);
        defer slot.mutex.unlock(self.io);
        if (slot.end_stream) return;
        if (result) |fields| slot.status.read(fields) else |err| {
            slot.err = err;
            slot.failed_here = true;
            slot.end_stream = true;
        }
        if (frame.flags & http2.frame.FrameFlags.END_STREAM != 0) slot.finish();
        if (!slot.end_stream) return;
        self.wakeCall(frame.stream_id, slot);
        // The answer is complete. A reset that follows it, as after an answer
        // before the end of the request, does not change it.
        _ = self.streams.remove(frame.stream_id);
    }
};

fn readerLoop(self: *ClientMux) void {
    // SONNY-1568c: every exit path below (the `readFrame` error below, the
    // SETTINGS/PING ACK write failures, GOAWAY, CONTINUATION, and the
    // ordinary `shutdown`-flag loop exit `deinit` drives) means this mux's
    // read side is done. A caller parked in `writeRequestOnStreamWithMetadata`
    // -> `reserveSendCreditOrRst` waiting for the peer to credit a large
    // request body is invisible to `broadcastError` (that only signals
    // `StreamSlot.cond`, which a writer blocked on send credit is not
    // waiting on) and would otherwise sleep out the full
    // `flow_credit_timeout_ns` (30 s by default) before failing on the now-
    // dead socket. One `defer` covers every return below, mirroring
    // `GrpcServer.connectionReader`'s server-side fix for the same bug.
    defer self.transport.markPeerGone();
    while (!self.shutdown.load(.acquire)) {
        const frame = self.transport.readFrame() catch |err| {
            self.broadcastError(err);
            return;
        };
        const ftype = frame.frame_type;
        const flags = frame.flags;
        const sid = frame.stream_id;
        const payload = frame.payload;

        const FT = http2.frame.FrameType;
        const FF = http2.frame.FrameFlags;

        // Frames of unknown types are ignored (RFC 7540 §4.1).
        const known_type = std.enums.fromInt(FT, ftype) orelse {
            self.allocator.free(payload);
            continue;
        };
        switch (known_type) {
            .DATA => {
                const end = (flags & FF.END_STREAM) != 0;
                const data_len: u32 = @intCast(payload.len);
                // streams_mutex is held across the slot.mutex critical section
                // so a slot cannot be unregistered/freed by its owning call()
                // while the reader is using it (fixes a stack-slot UAF). Lock
                // order: streams_mutex -> slot.mutex, matching broadcastError.
                const stripped = http2.frame.stripPadding(payload, flags, false) catch |err| {
                    self.allocator.free(payload);
                    self.broadcastError(err);
                    return;
                };
                self.streams_mutex.lockUncancelable(self.io);
                if (self.streams.get(sid)) |slot| {
                    slot.mutex.lockUncancelable(self.io);
                    deliverData(slot, self.allocator, stripped.body, false, self.transport.max_recv_message_bytes);
                    if (end) slot.finish();
                    if (slot.end_stream) self.wakeCall(sid, slot);
                    slot.mutex.unlock(self.io);
                }
                self.streams_mutex.unlock(self.io);
                // free(payload) and maybeRefillRecvWindow stay OUTSIDE the
                // streams_mutex region: the latter can emit a WINDOW_UPDATE
                // (socket write) and must not serialize/contend under
                // streams_mutex or interact with write_mutex.
                self.allocator.free(payload);
                // Refill receive window so the server keeps sending
                // (NW-2). Without this the connection-level recv window
                // shrinks every DATA and never gets replenished, which
                // eventually deadlocks the peer.
                self.transport.maybeRefillRecvWindow(sid, data_len);
            },
            .HEADERS => {
                defer self.allocator.free(payload);
                self.handleHeaders(frame) catch |err| {
                    self.broadcastError(err);
                    return;
                };
            },
            .SETTINGS => {
                const is_ack = (flags & 0x1) != 0;
                if (!is_ack) {
                    // Apply peer settings (INITIAL_WINDOW_SIZE,
                    // MAX_FRAME_SIZE, etc.) before ACKing.
                    defer self.allocator.free(payload);
                    client_flow.settings(&self.transport, payload) catch |err| {
                        self.broadcastError(err);
                        return;
                    };
                    self.transport.writeFrame(.SETTINGS, 0x1, 0, &.{}) catch |err| {
                        self.broadcastError(err);
                        return;
                    };
                } else {
                    self.allocator.free(payload);
                }
            },
            .WINDOW_UPDATE => {
                // Credit the relevant send-window so the per-call
                // writers in callWithMetadata can wake up and continue
                // emitting DATA (NW-3).
                defer self.allocator.free(payload);
                const fault = client_flow.windowUpdate(&self.transport, frame) catch |err| {
                    self.broadcastError(err);
                    return;
                };
                if (fault) |f| self.endStream(sid, f);
            },
            .PING => {
                const is_ack = (flags & 0x1) != 0;
                if (!is_ack) {
                    var ping_data: [8]u8 = .{0} ** 8;
                    const copy_len = @min(payload.len, 8);
                    @memcpy(ping_data[0..copy_len], payload[0..copy_len]);
                    self.allocator.free(payload);
                    self.transport.writeFrame(.PING, 0x1, 0, ping_data[0..copy_len]) catch |err| {
                        self.broadcastError(err);
                        return;
                    };
                } else {
                    self.allocator.free(payload);
                }
            },
            .RST_STREAM => {
                // streams_mutex -> slot.mutex (see .DATA arm): held across the
                // slot critical section so the owning call() cannot
                // unregister/free the stack slot mid-use.
                self.streams_mutex.lockUncancelable(self.io);
                if (self.streams.get(sid)) |slot| {
                    slot.mutex.lockUncancelable(self.io);
                    defer slot.mutex.unlock(self.io);
                    // It does not change an answer that is complete.
                    if (!slot.end_stream) {
                        slot.err = error.StreamReset;
                        slot.end_stream = true;
                        self.wakeCall(sid, slot);
                    }
                }
                self.streams_mutex.unlock(self.io);
                // free(payload) stays outside the streams_mutex region.
                self.allocator.free(payload);
            },
            .GOAWAY => {
                defer self.allocator.free(payload);
                if (payload.len < 8) {
                    self.broadcastError(error.ProtocolError);
                    return;
                }
                self.goAway(@truncate(std.mem.readInt(u32, payload[0..4], .big)));
            },
            .CONTINUATION => {
                // `handleHeaders` reads those that belong to a HEADERS frame;
                // any other one is a connection error (§6.10).
                self.allocator.free(payload);
                self.broadcastError(error.ProtocolError);
                return;
            },
            else => {
                self.allocator.free(payload);
            },
        }
    }
}
