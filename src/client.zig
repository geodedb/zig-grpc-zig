const std = @import("std");
const transport = @import("transport.zig");
const compression = @import("features/compression.zig");
const message_encoding = @import("message_encoding.zig");
const auth = @import("features/auth.zig");
const streaming = @import("features/streaming.zig");
const response = @import("client_response.zig");
const hpack = @import("hpack_decoder.zig");
const compat = @import("compat.zig");
const http2 = struct {
    pub const frame = @import("http2/frame.zig");
};
const net = std.Io.net;

/// Public otel seam re-export. When `-Dwith_otel=false` (default),
/// `observability.enabled` is `false` and every span call is a
/// comptime-known no-op. When `-Dwith_otel=true`, callers can install
/// providers via `observability_init.Otel`.
pub const observability = @import("observability.zig");

/// Otel bootstrap helper, only present when `-Dwith_otel=true`. End
/// consumers parking a real `Otel` value in their `main()` call
/// `observability_init.Otel.init` then `installGlobals()` to publish
/// Tracer/Meter handles to the seam. Under the disabled build this is
/// an empty struct so the import never resolves the otel namespace.
pub const observability_init = if (observability.enabled)
    @import("observability_init.zig")
else
    struct {};

/// The gRPC statuses other than OK, as `call` and `streamCall` return them.
pub const StatusError = response.StatusError;

pub const GrpcClient = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    transport: transport.Transport,
    compression: compression.Compression,
    auth: ?auth.Auth,
    /// Header table of the connection; every response header goes through it.
    decoder: hpack.Decoder,
    /// Most time one call may take, in nanoseconds; then it fails with
    /// `error.DeadlineExceeded`. 0 (default): no limit. The connection cannot
    /// be used for further calls after that. With TLS a limit is
    /// `error.DeadlineUnsupported`: `TlsIo` can only wait without limit. The
    /// same goes for a request that has to wait for the server's window, unless
    /// `transport.flow_credit_timeout_ns` is 0.
    call_timeout_ns: u64 = 0,
    /// Most memory the messages of one `streamCall` may take, with 16 bytes
    /// for each on top; then it fails with `error.StreamTooLarge`. A single
    /// message is bounded by `transport.max_recv_message_bytes`.
    max_stream_bytes: usize = DEFAULT_MAX_STREAM_BYTES,
    peer: net.IpAddress,
    warned_of_clear_token: bool = false,
    /// Why no further call is possible on this connection.
    broken: ?anyerror = null,

    pub const DEFAULT_MAX_STREAM_BYTES = 64 * 1024 * 1024;

    /// Connect with the default time limit for the HTTP/2 handshake.
    pub fn init(allocator: std.mem.Allocator, io: std.Io, host: []const u8, port: u16) !GrpcClient {
        return initWithTimeout(allocator, io, host, port, transport.DEFAULT_HANDSHAKE_TIMEOUT_NS);
    }

    /// Like `init` with another time limit for the HTTP/2 handshake, in
    /// nanoseconds; then `error.DeadlineExceeded`. 0: no limit. The TCP
    /// connect before it has the limit of the operating system.
    pub fn initWithTimeout(allocator: std.mem.Allocator, io: std.Io, host: []const u8, port: u16, handshake_timeout_ns: u64) !GrpcClient {
        const address = try net.IpAddress.resolve(io, host, port);
        const connection = try address.connect(io, .{ .mode = .stream });
        errdefer connection.close(io);
        transport.setRpcSocketOptions(connection.socket.handle);

        const authority = try std.fmt.allocPrint(allocator, "{s}:{d}", .{ host, port });
        defer allocator.free(authority);

        return GrpcClient{
            .allocator = allocator,
            .io = io,
            .transport = try transport.Transport.initClientWithTimeout(allocator, io, connection, authority, handshake_timeout_ns),
            .compression = compression.Compression.init(allocator),
            .auth = null,
            .peer = address,
            .decoder = responseDecoder(allocator),
        };
    }

    pub fn deinit(self: *GrpcClient) void {
        self.decoder.deinit();
        self.transport.deinit();
    }

    fn responseDecoder(allocator: std.mem.Allocator) hpack.Decoder {
        var decoder = hpack.Decoder.init(allocator);
        decoder.max_list_bytes = transport.ADVERTISED_MAX_HEADER_LIST_SIZE;
        return decoder;
    }

    /// One call while it runs.
    const Exchange = struct {
        sid: u31,
        buffer: response.MessageBuffer = .{},
        status: response.Status = .{},
        /// The server has ended the stream.
        ended: bool = false,
        /// Where the messages go; null: only the first one is kept.
        out: ?*std.ArrayList([]u8),
        first: ?[]u8 = null,
        /// What `out` has got, as `max_stream_bytes` counts it.
        delivered_bytes: usize = 0,

        fn deinit(self: *Exchange, allocator: std.mem.Allocator) void {
            self.buffer.deinit(allocator);
            if (self.first) |m| allocator.free(m);
        }
    };

    /// Send the request and read until the server ends the stream. Returns
    /// an error unless the call ends with status OK.
    fn exchange(
        self: *GrpcClient,
        x: *Exchange,
        method_path: []const u8,
        request: *const message_encoding.PackedRequest,
    ) !void {
        if (self.broken) |err| return err;
        defer if (self.transport.goaway_received and self.broken == null) {
            self.broken = error.GoAway;
        };
        if (self.call_timeout_ns > 0 and self.transport.tls_io != null) return error.DeadlineUnsupported;
        if (self.call_timeout_ns > 0)
            self.transport.read_deadline_ns = compat.nanoTimestamp() + self.call_timeout_ns;
        defer self.transport.read_deadline_ns = null;

        self.transport.writeRequestWithOptions(x.sid, request.bytes, method_path, .{
            .metadata = request.metadata,
            .compressed = request.compressed,
            .reader = .caller,
        }) catch |err| switch (err) {
            // These concern the call only.
            error.FlowControlTimeout,
            error.DeadlineUnsupported,
            error.GoAway,
            error.StreamReset,
            error.MethodPathTooLong,
            error.AuthorityTooLong,
            error.OutOfMemory,
            => return err,
            else => return self.breaks(err),
        };
        // Do not let the server work for a call that has failed here.
        errdefer if (!x.ended and self.broken == null) self.transport.writeRstStream(x.sid, HTTP2_CANCEL);
        while (!x.ended) try self.readFrame(x);
        try x.status.result();
        try x.buffer.finish();
    }

    const HTTP2_CANCEL: u32 = 0x8;

    /// Note that the connection is unusable after `err`.
    fn breaks(self: *GrpcClient, err: anyerror) anyerror {
        self.broken = err;
        return err;
    }

    /// Read and handle one frame.
    fn readFrame(self: *GrpcClient, x: *Exchange) !void {
        const frame = self.transport.readFrame() catch |err| return self.breaks(err);
        defer self.allocator.free(frame.payload);
        const handled = response.handleConnectionFrame(&self.transport, frame) catch |err| return self.breaks(err);
        if (handled) return;

        const FF = http2.frame.FrameFlags;
        const ends = frame.flags & FF.END_STREAM != 0;
        // Frames of an earlier call that was given up may still arrive.
        const ours = frame.stream_id == x.sid;
        switch (@as(http2.frame.FrameType, @enumFromInt(frame.frame_type))) {
            .DATA => {
                self.transport.maybeRefillRecvWindow(frame.stream_id, @intCast(frame.payload.len));
                if (!ours) return;
                const stripped = http2.frame.stripPadding(frame.payload, frame.flags, false) catch |err| return self.breaks(err);
                try x.buffer.append(self.allocator, stripped.body);
                while (try x.buffer.next(self.transport.max_recv_message_bytes)) |message| try self.deliver(x, message);
                x.ended = ends;
            },
            .HEADERS => {
                var arena = std.heap.ArenaAllocator.init(self.allocator);
                defer arena.deinit();
                const fields = response.readHeaders(&self.transport, &self.decoder, frame, arena.allocator()) catch |err| switch (err) {
                    // The header table is still in step.
                    error.HeaderListTooLarge => return if (ours) err else {},
                    else => return self.breaks(err),
                };
                if (!ours) return;
                x.status.read(fields);
                x.ended = ends;
            },
            .RST_STREAM => if (ours) {
                x.ended = true;
                return error.StreamReset;
            },
            .GOAWAY => {
                self.broken = error.GoAway;
                if (frame.payload.len < 8) return self.breaks(error.ProtocolError);
                // The server still answers the calls up to this one.
                const last = std.mem.readInt(u32, frame.payload[0..4], .big) & 0x7fff_ffff;
                if (last < x.sid) return error.GoAway;
            },
            // `handleConnectionFrame` has taken the others.
            else => unreachable,
        }
    }

    fn deliver(self: *GrpcClient, x: *Exchange, raw: response.RawMessage) !void {
        if (x.out == null and x.first != null) return;
        const message = try x.status.unpack(self.allocator, raw, self.transport.max_recv_message_bytes);
        errdefer self.allocator.free(message);
        x.delivered_bytes += message.len + @sizeOf([]u8);
        if (x.delivered_bytes > self.max_stream_bytes) return error.StreamTooLarge;
        if (x.out) |out| try out.append(self.allocator, message) else x.first = message;
    }

    pub fn setAuth(self: *GrpcClient, secret_key: []const u8) !void {
        self.auth = auth.Auth.init(self.allocator, secret_key);
    }

    /// The token of one call, as request metadata.
    const Credentials = struct {
        token: ?[]u8 = null,
        headers: std.StringHashMapUnmanaged([]const u8) = .empty,

        fn deinit(self: *Credentials, allocator: std.mem.Allocator) void {
            self.headers.deinit(allocator);
            if (self.token) |token| allocator.free(token);
        }

        fn metadata(self: *const Credentials) ?*const std.StringHashMapUnmanaged([]const u8) {
            return if (self.token == null) null else &self.headers;
        }
    };

    /// Empty unless `setAuth` was called. The caller calls its `deinit`.
    fn credentials(self: *GrpcClient) !Credentials {
        var result: Credentials = .{};
        errdefer result.deinit(self.allocator);
        if (self.auth) |*auth_client| {
            const token = try auth_client.generateToken("client", 3600);
            result.token = token;
            try result.headers.put(self.allocator, "authorization", token);
            if (!self.warned_of_clear_token and auth.sendsTokenInClear(self.peer, self.transport.tls_io != null)) {
                self.warned_of_clear_token = true;
                std.log.warn("sending an authorization token without TLS to another host", .{});
            }
        }
        return result;
    }

    /// Server-streaming RPC: send a single request, then read messages until
    /// the server signals END_STREAM. Each message is appended to `out`,
    /// allocated by `self.allocator`. On return, the caller owns every slice
    /// in `out` and must free them (and clear the list) before reuse.
    ///
    /// `compression_alg` applies to the request. A response message is
    /// decompressed when it is marked as compressed, with the algorithm the
    /// server names in `grpc-encoding`.
    ///
    /// When the call ends with a status other than OK, that is returned as
    /// one of `StatusError`; `out` has the messages that came before it, also
    /// after `error.StreamTooLarge`, see `max_stream_bytes`.
    pub fn streamCall(
        self: *GrpcClient,
        method_path: []const u8,
        request: []const u8,
        compression_alg: compression.Compression.Algorithm,
        out: *std.ArrayList([]u8),
    ) !void {
        var creds = try self.credentials();
        defer creds.deinit(self.allocator);
        var packed_request: message_encoding.PackedRequest = undefined;
        try packed_request.init(&self.compression, request, compression_alg, creds.metadata());
        defer packed_request.deinit(self.allocator);

        var x = Exchange{
            .sid = try self.transport.nextClientStreamId(),
            .out = out,
        };
        defer x.deinit(self.allocator);
        try self.exchange(&x, method_path, &packed_request);
    }

    /// Unary RPC: returns the response message, owned by the caller. A status
    /// other than OK is one of `StatusError`. `error.GoAway` means that the
    /// server has not processed the call, so it can be repeated on another
    /// connection. Servers of this library up to 0.1.17 can name a last
    /// stream id that is too low: with those a repeated call may run twice.
    pub fn call(self: *GrpcClient, method_path: []const u8, request: []const u8, compression_alg: compression.Compression.Algorithm) ![]u8 {
        // Observability seam (Task 1.5). gRPC IS HTTP/2, so we use the
        // otel HTTP helper directly with a synthesized URL. The seam is
        // a comptime-known no-op when `-Dwith_otel=false`.
        //
        // Lifecycle: `startClientSpan` returns a `Span` value owned by
        // the caller. We close it explicitly on the success path with
        // gRPC status 0 and via `errdefer` with gRPC INTERNAL (13) on
        // any error. The defer span.end(null) below is the
        // belt-and-suspenders fallback the recipe requires — when the
        // seam is enabled, both `endClientSpan` and `span.end` are
        // idempotent for status reporting (only the first attribute
        // write wins; the second `end` is a redundant no-op). When the
        // seam is disabled the entire block compiles out.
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

        // Closes GAP-0002: the token goes out as request metadata.
        var creds = try self.credentials();
        defer creds.deinit(self.allocator);

        // Compress request
        var packed_request: message_encoding.PackedRequest = undefined;
        try packed_request.init(&self.compression, request, compression_alg, creds.metadata());
        defer packed_request.deinit(self.allocator);

        var x = Exchange{
            .sid = try self.transport.nextClientStreamId(),
            .out = null,
        };
        defer x.deinit(self.allocator);
        try self.exchange(&x, method_path, &packed_request);
        const result = x.first orelse return transport.TransportError.StreamEndedWithoutMessage;
        x.first = null;
        observability.endClientSpan(__obs_span, 0); // gRPC OK
        return result;
    }
};
