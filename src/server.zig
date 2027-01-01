const std = @import("std");
const proto = @import("proto/service.zig");
const transport = @import("transport.zig");
const compression = @import("features/compression.zig");
const message_encoding = @import("message_encoding.zig");
const auth = @import("features/auth.zig");
const streaming = @import("features/streaming.zig");
const health = @import("features/health.zig");
const net = std.Io.net;
const http2 = struct {
    pub const frame = @import("http2/frame.zig");
};
const hpack = @import("hpack_decoder.zig");
const connections = @import("connections.zig");
const LogLimit = @import("log_limit.zig").LogLimit;
const compat = @import("compat.zig");

pub const Transport = transport.Transport;
pub const TlsIo = transport.TlsIo;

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

pub const Handler = struct {
    name: []const u8,
    /// Handler receives: request bytes, method path, transport (for streaming writes), allocator.
    /// For unary RPCs, call trans.writeMessage(). For streaming, use writeStreamMessage()+endStream().
    handler_fn: *const fn ([]const u8, []const u8, *transport.Transport, std.mem.Allocator) anyerror!void,
};

/// gRPC server over HTTP/2.
///
/// THREADING MODEL (per accepted connection)
/// -----------------------------------------
/// Every accepted connection owns exactly TWO threads for its whole life:
///
///   * the **reader thread** (`connectionReader`) is the ONLY thread that
///     calls `Transport.readFrame`. It owns inbound frame parsing and the
///     HPACK decoder state, answers connection-level control frames
///     inline (SETTINGS ACK, PING ACK, WINDOW_UPDATE credit, RST_STREAM /
///     GOAWAY teardown), refills our receive windows, assembles inbound
///     DATA into complete gRPC messages, and hands each finished request
///     to the handler thread through a bounded `RequestQueue`.
///
///   * the **handler thread** is the connection thread spawned by
///     `start()` (`connectionThread` -> `handleConnection`). After
///     spawning the reader it does nothing but pop requests off the queue
///     and run dispatch + response writes, exactly as
///     before. Requests are still served strictly one at a time per
///     connection, so handler-visible ordering is unchanged.
///
/// WHY (SONNY-1560): before this split, the same thread read frames AND
/// ran the handler. While a handler was writing a large response nobody
/// drained the socket, so the peer's WINDOW_UPDATE frames were never
/// processed; once the peer's initial send window (1 MiB) was consumed the
/// writer parked in `Transport.reserveSendCredit` until
/// `flow_credit_timeout_ns` (30 s) expired. Flow control itself was always
/// correct — it simply never got fed. With a dedicated reader the credit
/// keeps flowing while the handler writes.
///
/// SHARED STATE AND THE LOCK THAT GUARDS IT
/// ----------------------------------------
///   * socket writes                 -> `Transport.write_mutex`. Both
///     threads write (reader: SETTINGS/PING ACK, WINDOW_UPDATE, RST_STREAM,
///     GOAWAY; handler: HEADERS/DATA/TRAILERS). Every multi-frame sequence
///     takes the mutex once, so frames can never interleave on the wire.
///   * send windows + `flow_epoch`   -> `Transport.flow_mutex` (unchanged).
///     The reader credits them via `processWindowUpdate` /
///     `applyPeerSettings`; the handler consumes them via
///     `reserveSendCredit`.
///   * the request queue             -> `RequestQueue.mutex` + `.cond`.
///   * receive windows, HPACK dynamic table, `last_method`,
///     `last_authorization` -> single-writer: the READER thread only.
///     Handlers must use the `path` argument passed to `handler_fn`, NOT
///     `Transport.lastMethod()` / `lastAuthorization()`, which now describe
///     whatever HEADERS frame the reader saw most recently. The per-request
///     values are snapshotted into the queued `PendingRequest`.
///   * `Transport.last_stream_id`    -> single-writer: the HANDLER thread
///     only. It is set from the popped request before dispatch, so
///     `writeMessage` / `writeStreamMessage` / `endStream` keep targeting
///     the stream being served.
///
/// TEARDOWN is deterministic: the reader exits on EOF or an error and
/// closes the queue (carrying any fatal error), dropping the calls that wait:
/// they are not run. The handler finishes the call it is serving, leaves the
/// loop, shuts the socket down and JOINS the reader before
/// `Transport.deinit()` closes the fd. `GrpcServer.deinit` ends
/// the open connections and joins their threads (`connections.zig`).
pub const GrpcServer = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    address: net.IpAddress,
    server: net.Server,
    handlers: std.ArrayList(Handler),
    compression: compression.Compression,
    auth: auth.Auth,
    health_check: health.HealthCheck,
    on_tls_accept: ?*const fn (net.Stream) anyerror!transport.TlsIo = null,
    /// When true, every incoming request must carry a valid `authorization`
    /// header that `Auth.verifyToken` accepts. Closes GAP-0001:
    ///   * Missing or empty header        -> grpc-status 16 (UNAUTHENTICATED)
    ///   * Token rejected by verifyToken  -> grpc-status 16 with @errorName
    /// When false (default), the server is unauthenticated and dispatches
    /// every request directly — the legacy behaviour, kept for tests and
    /// for endpoints that don't need an auth gate. `start` then logs a
    /// warning, see `allow_unauthenticated`.
    require_auth: bool = false,
    /// Set this when calls without a token are intended, for example because
    /// the handlers authenticate them. It only silences the warning.
    allow_unauthenticated: bool = false,
    /// Counting semaphore that bounds the number of concurrent
    /// connection threads (closes CC-1 + MW-4). The accept loop
    /// `wait`s for a permit before spawning, and `connectionThread`
    /// `post`s on exit. Sized from the `GRPC_ZIG_MAX_CONNS` env var,
    /// falling back to `DEFAULT_MAX_CONNS = 1024`.
    conn_sem: std.Io.Semaphore = .{ .permits = DEFAULT_MAX_CONNS },
    /// Per-stream send-credit timeout in nanoseconds, applied to every
    /// accepted connection's Transport. A slow-loris peer that opens
    /// streams but never advertises send-window credit can otherwise
    /// pin up to MAX_CONNS writer threads in `reserveSendCredit`. On
    /// timeout the writer emits `RST_STREAM(FLOW_CONTROL_ERROR)` for
    /// the offending stream and frees the thread. Sized from the
    /// `GRPC_ZIG_FLOW_CREDIT_TIMEOUT_MS` env var (milliseconds);
    /// `0` disables the timeout (legacy behaviour: park forever).
    /// Defaults to `DEFAULT_FLOW_CREDIT_TIMEOUT_MS = 30_000` (30 s).
    /// Closes GAP-FU-002.
    flow_credit_timeout_ns: u64 = DEFAULT_FLOW_CREDIT_TIMEOUT_MS * std.time.ns_per_ms,
    /// Monotonic count of connections that terminated with an error
    /// (anything other than a clean peer disconnect). Exposed so
    /// embedders can alert on error spikes without an otel build
    /// (closes quality R3 / #58).
    conn_error_count: std.atomic.Value(u64) = .init(0),
    /// Count of `accept` calls that failed and were repeated.
    accept_error_count: std.atomic.Value(u64) = .init(0),
    /// Stack size (bytes) for each spawned connection thread (CC-4).
    /// Sized from the `GRPC_ZIG_CONN_STACK_SIZE` env var, falling back to
    /// `DEFAULT_CONN_STACK_SIZE`. The default is deliberately larger than
    /// the original 512 KiB CC-4 value because a stack-trace-capturing
    /// allocator (e.g. Zig 0.16's `std.heap.DebugAllocator`, used by the
    /// shipped `examples/basic_server.zig`) runs the DWARF self-unwinder
    /// on its FIRST allocation inside `Transport.initServer` ->
    /// `allocStreamWindows`. The unwinder allocates large CFI register-rule
    /// state on the stack; 512 KiB overflowed into the guard page and
    /// SIGSEGV-ed the connection thread on the first accepted, still
    /// unauthenticated TCP connection (GAP-0018, remote DoS). Operators
    /// running a non-capturing allocator (`c_allocator`, arena, etc.) can
    /// reclaim memory by lowering this via the env var. Closes GAP-0018.
    conn_stack_size: usize = DEFAULT_CONN_STACK_SIZE,
    /// Request bytes one connection may hold in memory at a time: requests
    /// still being received, queued, and being served. A request that would
    /// go past it is answered with RESOURCE_EXHAUSTED. Sized from the
    /// `GRPC_ZIG_MAX_CONN_BUFFERED_BYTES` env var. A single request is
    /// bounded by `Transport.max_recv_message_bytes`.
    max_conn_buffered_bytes: usize = DEFAULT_MAX_CONN_BUFFERED_BYTES,
    /// Time limits of a connection; a connection that exceeds one is closed.
    /// Sized from `GRPC_ZIG_HANDSHAKE_TIMEOUT_MS`,
    /// `GRPC_ZIG_FIRST_CALL_TIMEOUT_MS`, `GRPC_ZIG_RECEIVE_TIMEOUT_MS`,
    /// `GRPC_ZIG_IDLE_TIMEOUT_MS`, `GRPC_ZIG_REQUEST_TIMEOUT_MS` and
    /// `GRPC_ZIG_WRITE_TIMEOUT_MS`.
    deadlines: connections.Deadlines = .{},
    /// Connections one client address (for IPv6: one /64) may have open; more
    /// are closed right after accept. 0 turns the limit off. Sized from
    /// `GRPC_ZIG_MAX_CONNS_PER_ADDR`. The default is half of all connections.
    /// Clients behind one proxy or NAT share the limit: when most of them come
    /// that way, raise it to nearly `GRPC_ZIG_MAX_CONNS` and let the proxy
    /// limit its clients.
    max_conns_per_addr: usize = DEFAULT_MAX_CONNS / 2,
    /// The connections being served; `deinit` waits for them.
    connections: connections.Connections = .{},
    /// Limits the messages about single calls, over all connections.
    call_log: LogLimit = .{},
    /// Connections closed to make room. Used by `start` only.
    evictions: u32 = 0,
    /// Set by `stop`.
    stopping: std.atomic.Value(bool) = .init(false),
    /// 1 while `start` runs. A futex: `deinit` waits for 0.
    accepting: std.atomic.Value(u32) = .init(0),

    /// Default `max_conn_buffered_bytes`: four messages of the largest size.
    pub const DEFAULT_MAX_CONN_BUFFERED_BYTES: usize = 4 * @as(usize, transport.DEFAULT_MAX_RECV_MESSAGE_BYTES + 5);

    /// Default cap on concurrent accepted connections when
    /// `GRPC_ZIG_MAX_CONNS` is unset.
    pub const DEFAULT_MAX_CONNS: usize = 1024;
    /// Default per-stream send-credit timeout (milliseconds) when
    /// `GRPC_ZIG_FLOW_CREDIT_TIMEOUT_MS` is unset.
    pub const DEFAULT_FLOW_CREDIT_TIMEOUT_MS: u64 = 30_000;

    /// Default connection-thread stack size (bytes) when
    /// `GRPC_ZIG_CONN_STACK_SIZE` is unset. 8 MiB — matches the glibc
    /// default pthread stack.
    ///
    /// WHY 8 MiB (not the old CC-4 value of 512 KiB): a stack-trace-
    /// capturing allocator (Zig 0.16's `std.heap.DebugAllocator`, which
    /// the shipped `examples/basic_server.zig` uses) runs the DWARF
    /// self-unwinder on its FIRST allocation. The unwinder
    /// (`Dwarf.SelfUnwinder.computeRules`) materializes large CFI
    /// register-rule state on the stack. Measured against the
    /// `conn-stack-test` reproduction under the DebugAllocator
    /// (`src/conn_stack_test_main.zig`): 512 KiB SIGSEGVs 8/8 runs on the
    /// first accepted connection inside `Transport.initServer` ->
    /// `allocStreamWindows`; 544 KiB and up pass reliably (544 KiB / 768 KiB
    /// / 1 MiB / 2 MiB / 4 MiB / 8 MiB each passed every run). The smallest
    /// reliably-passing measured value is ~544 KiB; doubling that for margin
    /// lands near 1.1 MiB. We deliberately set the DEFAULT higher — the
    /// glibc default of 8 MiB — so the safe default exactly matches what
    /// every connection thread got BEFORE the CC-4 optimization was
    /// introduced (zero regression risk for capturing allocators, and the
    /// guard page still backstops genuine runaway recursion). Operators
    /// using a non-capturing allocator (`c_allocator`, arena, etc.) can
    /// reclaim idle-connection memory by lowering this via
    /// `GRPC_ZIG_CONN_STACK_SIZE`. Closes GAP-0018.
    pub const DEFAULT_CONN_STACK_SIZE: usize = 8 * 1024 * 1024;

    /// Lower bound (bytes) accepted for `GRPC_ZIG_CONN_STACK_SIZE`. 64 KiB.
    /// The empirical DebugAllocator crash floor is just above 512 KiB, so
    /// 64 KiB is NOT a safety guarantee for capturing allocators — it is a
    /// sanity guard that stops an operator from reintroducing the crash
    /// class with an absurdly small value (e.g. 4096) that can't even hold
    /// the transport's own frames. Operators who KNOW they run a
    /// non-capturing allocator can legitimately set values below the
    /// DebugAllocator floor down to this minimum.
    pub const MIN_CONN_STACK_SIZE: usize = 64 * 1024;

    /// Default bind interface. Loopback-by-default (closes O1 / #53):
    /// binding every interface in cleartext h2c was a hostile-network
    /// footgun. Opt into a public bind explicitly via `initWithBind` or
    /// the `GRPC_ZIG_BIND_ADDR` env var (e.g. "0.0.0.0").
    pub const DEFAULT_BIND_ADDRESS: []const u8 = "127.0.0.1";

    /// Read GRPC_ZIG_BIND_ADDR via libc getenv (same rationale as
    /// `maxConnsFromEnv`); falls back to DEFAULT_BIND_ADDRESS. The
    /// returned slice is libc-owned (env path) or a static string
    /// (default) — callers must NOT free it.
    pub fn bindAddressFromEnv() []const u8 {
        const raw_ptr = std.c.getenv("GRPC_ZIG_BIND_ADDR") orelse return DEFAULT_BIND_ADDRESS;
        const raw = std.mem.span(raw_ptr);
        if (raw.len == 0) return DEFAULT_BIND_ADDRESS;
        return raw;
    }

    /// Read GRPC_ZIG_MAX_CONNS via libc `getenv`; return
    /// DEFAULT_MAX_CONNS when missing, or propagate
    /// `error.InvalidMaxConns` for malformed values.
    /// Public so `init` and unit tests can both reach it.
    ///
    /// We use `std.c.getenv` directly rather than going through
    /// `std.process.Environ`. The Environ-based API in Zig 0.16
    /// requires access to a process-level Environ instance (passed
    /// via the `Init` argument to `main`), which the existing
    /// `GrpcServer.init` signature doesn't have a path to. Since
    /// the gRPC server module already links libc transitively for
    /// zlib, libc's `getenv` is available everywhere we ship.
    pub fn maxConnsFromEnv(allocator: std.mem.Allocator) !usize {
        _ = allocator; // libc owns the returned buffer
        const raw_ptr = std.c.getenv("GRPC_ZIG_MAX_CONNS") orelse return DEFAULT_MAX_CONNS;
        const raw = std.mem.span(raw_ptr);
        return parseMaxConnsValue(raw);
    }

    /// Test-only alias.
    pub fn maxConnsFromEnvForTest(allocator: std.mem.Allocator) !usize {
        return maxConnsFromEnv(allocator);
    }

    /// Parse a GRPC_ZIG_MAX_CONNS value into a usable cap. Rejects 0
    /// (would deadlock the accept loop) and any non-digit input.
    pub fn parseMaxConnsValue(raw: []const u8) !usize {
        if (raw.len == 0) return error.InvalidMaxConns;
        const n = std.fmt.parseInt(usize, raw, 10) catch return error.InvalidMaxConns;
        if (n == 0) return error.InvalidMaxConns;
        return n;
    }

    /// Read GRPC_ZIG_FLOW_CREDIT_TIMEOUT_MS via libc `getenv`; return
    /// the default when missing. `0` is a valid value here (disables
    /// the timeout entirely). Malformed values fall back to the
    /// default rather than refusing to boot. Closes GAP-FU-002.
    pub fn flowCreditTimeoutNsFromEnv() u64 {
        const raw_ptr = std.c.getenv("GRPC_ZIG_FLOW_CREDIT_TIMEOUT_MS") orelse
            return DEFAULT_FLOW_CREDIT_TIMEOUT_MS * std.time.ns_per_ms;
        const raw = std.mem.span(raw_ptr);
        const ms = parseFlowCreditTimeoutMs(raw) catch
            return DEFAULT_FLOW_CREDIT_TIMEOUT_MS * std.time.ns_per_ms;
        return ms * std.time.ns_per_ms;
    }

    /// Parse a GRPC_ZIG_FLOW_CREDIT_TIMEOUT_MS value. Unlike
    /// `parseMaxConnsValue`, `0` IS a valid input (disables the
    /// timeout). Empty or non-digit input is rejected. Public for
    /// unit tests.
    pub fn parseFlowCreditTimeoutMs(raw: []const u8) !u64 {
        if (raw.len == 0) return error.InvalidFlowCreditTimeout;
        return std.fmt.parseInt(u64, raw, 10) catch error.InvalidFlowCreditTimeout;
    }

    /// Read GRPC_ZIG_CONN_STACK_SIZE (bytes) via libc `getenv`; return
    /// `DEFAULT_CONN_STACK_SIZE` when missing. Malformed or out-of-range
    /// values fall back to the default rather than refusing to boot — the
    /// safe default is always recoverable, and silently shrinking the
    /// stack on a typo would reintroduce the GAP-0018 crash class. Closes
    /// GAP-0018.
    pub fn connStackSizeFromEnv() usize {
        const raw_ptr = std.c.getenv("GRPC_ZIG_CONN_STACK_SIZE") orelse
            return DEFAULT_CONN_STACK_SIZE;
        const raw = std.mem.span(raw_ptr);
        return parseConnStackSize(raw) catch DEFAULT_CONN_STACK_SIZE;
    }

    /// Parse a GRPC_ZIG_CONN_STACK_SIZE value (bytes). Rejects 0,
    /// non-digit input, and anything below `MIN_CONN_STACK_SIZE` (64 KiB)
    /// so an operator can't reintroduce the GAP-0018 crash class with an
    /// absurdly small stack. Public for unit tests. Mirrors
    /// `parseMaxConnsValue`'s shape with an added lower-bound floor.
    pub fn parseConnStackSize(raw: []const u8) !usize {
        if (raw.len == 0) return error.InvalidConnStackSize;
        const n = std.fmt.parseInt(usize, raw, 10) catch return error.InvalidConnStackSize;
        if (n == 0) return error.InvalidConnStackSize;
        if (n < MIN_CONN_STACK_SIZE) return error.InvalidConnStackSize;
        return n;
    }

    /// Read a positive integer from the environment. Missing, malformed and
    /// zero values give `default`.
    fn positiveFromEnv(name: [*:0]const u8, default: usize) usize {
        const raw = std.c.getenv(name) orelse return default;
        const n = std.fmt.parseInt(usize, std.mem.span(raw), 10) catch return default;
        return if (n == 0) default else n;
    }

    /// Like `positiveFromEnv`, but 0 is a value: it turns the limit off.
    fn limitFromEnv(name: [*:0]const u8, default: usize) usize {
        const raw = std.c.getenv(name) orelse return default;
        return std.fmt.parseInt(usize, std.mem.span(raw), 10) catch default;
    }

    fn deadlinesFromEnv() connections.Deadlines {
        const default: connections.Deadlines = .{};
        return .{
            .handshake_ms = limitFromEnv("GRPC_ZIG_HANDSHAKE_TIMEOUT_MS", default.handshake_ms),
            .first_call_ms = limitFromEnv("GRPC_ZIG_FIRST_CALL_TIMEOUT_MS", default.first_call_ms),
            .receive_ms = limitFromEnv("GRPC_ZIG_RECEIVE_TIMEOUT_MS", default.receive_ms),
            .idle_ms = limitFromEnv("GRPC_ZIG_IDLE_TIMEOUT_MS", default.idle_ms),
            .request_ms = limitFromEnv("GRPC_ZIG_REQUEST_TIMEOUT_MS", default.request_ms),
            .write_ms = limitFromEnv("GRPC_ZIG_WRITE_TIMEOUT_MS", default.write_ms),
        };
    }

    pub fn init(allocator: std.mem.Allocator, io: std.Io, port: u16, secret_key: []const u8) !GrpcServer {
        return initWithBind(allocator, io, bindAddressFromEnv(), port, secret_key);
    }

    /// Like `init` but binds the given interface (e.g. "0.0.0.0" for a
    /// deliberate public bind). Closes O1 (#53).
    /// An empty `secret_key` is `error.EmptySecret`.
    pub fn initWithBind(allocator: std.mem.Allocator, io: std.Io, bind_address: []const u8, port: u16, secret_key: []const u8) !GrpcServer {
        if (secret_key.len == 0) return error.EmptySecret;
        const address = try net.IpAddress.parse(bind_address, port);
        var server = try address.listen(io, .{ .reuse_address = true });
        errdefer server.deinit(io);
        // Resolve the admission cap. Fall back silently to the default
        // on any malformed env value rather than refusing to boot.
        const max_conns = maxConnsFromEnv(allocator) catch DEFAULT_MAX_CONNS;
        return GrpcServer{
            .allocator = allocator,
            .io = io,
            .address = address,
            .server = server,
            .handlers = try std.ArrayList(Handler).initCapacity(allocator, 1),
            .compression = compression.Compression.init(allocator),
            .auth = auth.Auth.init(allocator, secret_key),
            .health_check = health.HealthCheck.init(allocator),
            .conn_sem = .{ .permits = max_conns },
            .flow_credit_timeout_ns = flowCreditTimeoutNsFromEnv(),
            .conn_stack_size = connStackSizeFromEnv(),
            .deadlines = deadlinesFromEnv(),
            .max_conns_per_addr = limitFromEnv("GRPC_ZIG_MAX_CONNS_PER_ADDR", defaultPerAddress(max_conns)),
            .max_conn_buffered_bytes = positiveFromEnv("GRPC_ZIG_MAX_CONN_BUFFERED_BYTES", DEFAULT_MAX_CONN_BUFFERED_BYTES),
        };
    }

    /// Half of all connections, so that no address can take every place.
    fn defaultPerAddress(max_conns: usize) usize {
        return @max(1, max_conns / 2);
    }

    /// Nobody has said whether calls without a token are intended.
    pub fn lacksAuthDecision(self: *const GrpcServer) bool {
        return !self.require_auth and !self.allow_unauthenticated;
    }

    /// Read the connection-error counter (R3 / #58).
    pub fn connErrorCount(self: *const GrpcServer) u64 {
        return self.conn_error_count.load(.monotonic);
    }

    /// Stop accepting: `start` returns. Connections that are open stay open.
    /// Safe to call from any thread, and more than once.
    pub fn stop(self: *GrpcServer) void {
        if (self.stopping.swap(true, .acq_rel)) return;
        // Wakes the blocked `accept` on Linux.
        _ = std.c.shutdown(self.server.socket.handle, 2);
        if (@import("builtin").os.tag != .linux) {
            // Elsewhere a connection wakes it.
            if (self.server.socket.address.connect(self.io, .{ .mode = .stream })) |c| c.close(self.io) else |_| {}
        }
    }

    /// Stop accepting, end the open connections and wait for their threads,
    /// then release everything. A handler that is running is waited for, so
    /// what handlers use must stay valid until this returns; calls that wait
    /// for their connection's handler are not started.
    pub fn deinit(self: *GrpcServer) void {
        self.stop();
        while (self.accepting.load(.acquire) != 0)
            self.io.futexWaitUncancelable(u32, &self.accepting.raw, 1);
        self.connections.closeAll(self.io);
        self.handlers.deinit(self.allocator);
        self.server.deinit(self.io);
        self.health_check.deinit();
    }

    /// Pause after an accept error that repeats until a resource is free.
    const ACCEPT_RETRY_PAUSE_MS = 50;
    /// Accept errors without a name in a row that end `start`.
    const MAX_UNEXPECTED_ACCEPT_ERRORS = 20;

    /// Accept errors since the last connection.
    const AcceptErrors = struct {
        total: u32 = 0,
        /// Those without a name, in a row.
        unexpected: u32 = 0,

        /// See `acceptRetryPauseMs`.
        fn next(self: *AcceptErrors, err: net.Server.AcceptError) ?u32 {
            self.total +|= 1;
            if (err != error.Unexpected) {
                self.unexpected = 0;
            } else self.unexpected += 1;
            return acceptRetryPauseMs(err, self.unexpected);
        }
    };

    /// What to do about an accept error: null ends `start` with the error,
    /// otherwise retry after that many milliseconds.
    fn acceptRetryPauseMs(err: net.Server.AcceptError, unexpected_in_a_row: u32) ?u32 {
        return switch (err) {
            // One incoming connection failed; the listener is fine.
            error.ConnectionAborted, error.ProtocolFailure, error.BlockedByFirewall => 0,
            error.ProcessFdQuotaExceeded,
            error.SystemFdQuotaExceeded,
            error.SystemResources,
            error.NetworkDown,
            error.WouldBlock,
            => ACCEPT_RETRY_PAUSE_MS,
            // Network errors of the new connection end up here on Linux, but
            // so does a listener that somebody closed.
            error.Unexpected => if (unexpected_in_a_row <= MAX_UNEXPECTED_ACCEPT_ERRORS) ACCEPT_RETRY_PAUSE_MS else null,
            error.SocketNotListening, error.Canceled => null,
        };
    }

    /// Accept connections until `stop` is called (returns normally) or the
    /// listener fails for good (returns the error).
    ///
    /// `deinit` waits for a `start` that is running, but cannot know of one
    /// that is about to begin: when `start` has a thread of its own, call
    /// `stop` and join that thread before `deinit`.
    pub fn start(self: *GrpcServer) !void {
        const io = self.io;
        const accepting = &self.accepting;
        accepting.store(1, .release);
        defer {
            // `deinit` may return from here on: nothing of `self` is read.
            accepting.store(0, .release);
            io.futexWake(u32, &accepting.raw, std.math.maxInt(u32));
        }
        try self.health_check.setStatus("grpc.health.v1.Health", .SERVING);
        if (self.lacksAuthDecision()) std.log.warn(
            "the server takes calls without a token although it has a secret; set require_auth, or allow_unauthenticated if this is intended",
            .{},
        );

        var watching: std.atomic.Value(u32) = .init(1);
        const watchdog = try std.Thread.spawn(.{}, watchConnections, .{ self, &watching });
        defer {
            watching.store(0, .release);
            self.io.futexWake(u32, &watching.raw, 1);
            watchdog.join();
        }

        var refused: usize = 0;
        var errors: AcceptErrors = .{};
        while (!self.stopping.load(.acquire)) {
            const stream_ = self.server.accept(self.io) catch |err| {
                if (self.stopping.load(.acquire)) return;
                if (errors.total % 100 == 0) std.log.warn("accept failed: {}", .{err});
                const pause_ms = errors.next(err) orelse return err;
                _ = self.accept_error_count.fetchAdd(1, .monotonic);
                if (pause_ms > 0) try self.io.sleep(.fromMilliseconds(pause_ms), .awake);
                continue;
            };
            errors = .{};
            self.connections.reap(self.io);
            if (self.max_conns_per_addr > 0 and
                self.connections.countFrom(self.io, stream_.socket.address) >= self.max_conns_per_addr)
            {
                if (refused % 100 == 0) std.log.warn("refusing connection: {d} open from the same address", .{self.max_conns_per_addr});
                refused +%= 1;
                stream_.close(self.io);
                continue;
            }
            transport.setRpcSocketOptions(stream_.socket.handle);
            // CC-1 + MW-4 — bound concurrent connections. Acquire a
            // semaphore permit BEFORE spawning so a hostile or buggy
            // client cannot exhaust system memory by opening 100k
            // sockets. The accept loop blocks here until a thread
            // exits and posts a permit, applying back-pressure all the
            // way up to the kernel listen queue.
            // Connections without a call make room for new ones.
            if (!self.takePlace()) {
                stream_.close(self.io);
                return;
            }

            // One thread per connection: handleConnection serves the
            // connection for its entire lifetime. Not a thread-pool
            // candidate — a bounded pool would starve under long-lived or
            // streaming RPCs, and a blocked read has no cooperative
            // reschedule. `connections` joins the thread.
            //
            // CC-4 — size the per-connection pthread stack from
            // `self.conn_stack_size` (env: `GRPC_ZIG_CONN_STACK_SIZE`,
            // default `DEFAULT_CONN_STACK_SIZE` = 8 MiB).
            //
            // The handler stack frames in this codebase are small (one
            // allocator, a couple ArrayLists, and HPACK fixed-size
            // buffers), so the ORIGINAL CC-4 optimization capped this at
            // 512 KiB to cut idle-connection memory ~16x. That value is
            // unsafe when the embedder uses a stack-trace-capturing
            // allocator: the connection thread's FIRST allocation
            // (`Transport.initServer` -> `allocStreamWindows`) runs the
            // DWARF self-unwinder, which materializes large CFI
            // register-rule state on the stack and overflowed 512 KiB into
            // the guard page -> SIGSEGV on the first unauthenticated
            // connection (GAP-0018, remote DoS). The DEFAULT is now 8 MiB
            // (the glibc default; the measured DebugAllocator crash floor
            // is just above 512 KiB, so this is a large verified margin).
            // Operators running a non-capturing
            // allocator can reclaim that memory by lowering
            // `GRPC_ZIG_CONN_STACK_SIZE` (floor `MIN_CONN_STACK_SIZE`,
            // 64 KiB). The memory optimization is preserved — just no
            // longer the unsafe default.
            self.connections.spawn(self.io, stream_, self.conn_stack_size, self, connectionThread) catch |err| {
                std.log.err("Failed to spawn connection thread: {}", .{err});
                stream_.close(self.io);
                // Spawn failed — return the permit we reserved.
                self.conn_sem.post(self.io);
            };
        }
    }

    /// Get a permit for one more connection. False when the server stops.
    fn takePlace(self: *GrpcServer) bool {
        while (!self.stopping.load(.acquire)) {
            {
                self.conn_sem.mutex.lockUncancelable(self.io);
                defer self.conn_sem.mutex.unlock(self.io);
                if (self.conn_sem.permits > 0) {
                    self.conn_sem.permits -= 1;
                    return true;
                }
            }
            if (self.connections.makeRoom(self.io, self.require_auth)) {
                if (self.evictions % 100 == 0) std.log.warn("every connection is taken; closing unused ones", .{});
                self.evictions +%= 1;
            }
            self.io.sleep(.fromMilliseconds(FULL_PAUSE_MS), .awake) catch {};
        }
        return false;
    }

    /// How often to look for a free place while there is none.
    const FULL_PAUSE_MS = 20;

    /// Enforces `deadlines` while `start` runs.
    fn watchConnections(self: *GrpcServer, watching: *std.atomic.Value(u32)) void {
        const interval: std.Io.Clock.Duration = .{
            .clock = .awake,
            .raw = .fromMilliseconds(@intCast(self.deadlines.intervalMs())),
        };
        while (watching.load(.acquire) != 0) {
            self.io.futexWaitTimeout(u32, &watching.raw, 1, .{ .duration = interval }) catch return;
            self.connections.enforce(self.io, self.deadlines);
            self.connections.reap(self.io);
        }
    }

    fn connectionThread(self: *GrpcServer, connection: *connections.Connection) void {
        // Always release the admission permit on thread exit, no
        // matter how handleConnection returned.
        defer self.conn_sem.post(self.io);
        self.handleConnection(connection) catch |err| {
            // The client left during the handshakes.
            if (isDisconnect(err)) return;
            _ = self.conn_error_count.fetchAdd(1, .monotonic);
            // Logged when it was closed.
            if (connection.expired.load(.acquire)) return;
            std.log.err("Connection handling failed: {}", .{err});
        };
    }

    fn isDisconnect(err: anyerror) bool {
        return switch (err) {
            error.ConnectionClosed, error.ConnectionResetByPeer, error.EndOfStream, error.BrokenPipe, error.SocketUnconnected => true,
            else => false,
        };
    }

    /// Close a socket that never got a `Transport`.
    fn closeSocket(self: *GrpcServer, connection: *connections.Connection) void {
        self.connections.disown(self.io, connection);
        connection.stream.close(self.io);
    }

    fn handleConnection(self: *GrpcServer, connection: *connections.Connection) !void {
        const stream_ = connection.stream;
        var trans = if (self.on_tls_accept) |accept_fn| blk: {
            const tls_io = accept_fn(stream_) catch |err| {
                // TLS accept failed — close the stream before returning
                self.closeSocket(connection);
                return err;
            };
            break :blk transport.Transport.initServerTls(self.allocator, self.io, stream_, tls_io) catch |err| {
                // initServerTls already cleans up tls_io via errdefer —
                // only close the underlying stream here to avoid double-free.
                self.closeSocket(connection);
                return err;
            };
        } else transport.Transport.initServer(self.allocator, self.io, stream_) catch |err| {
            self.closeSocket(connection);
            return err;
        };
        defer trans.deinit();
        defer self.connections.disown(self.io, connection);
        trans.write_since_ms = &connection.write_since_ms;
        connection.handshakeDone();

        // Propagate the server-level flow-control credit timeout to the
        // per-connection transport. Closes GAP-FU-002.
        trans.flow_credit_timeout_ns = self.flow_credit_timeout_ns;

        // Setup streaming
        var message_stream = streaming.MessageStream.init(self.allocator, 1024);
        defer message_stream.deinit();

        // SONNY-1560: hand inbound frame parsing to a dedicated reader
        // thread so connection-level control frames (above all
        // WINDOW_UPDATE) keep being processed while a handler is writing
        // a response. See the `GrpcServer` doc comment for the model.
        var queue = RequestQueue{ .allocator = self.allocator, .io = self.io };
        defer queue.deinit();

        var reader_ctx = ConnReader{ .server = self, .trans = &trans, .queue = &queue, .connection = connection };
        trans.before_goaway = .{ .ctx = &reader_ctx, .run = ConnReader.beforeGoaway };
        // Same stack sizing rationale as the connection thread (GAP-0018):
        // the reader is the thread that allocates frame payloads, so it is
        // the one that runs a capturing allocator's DWARF self-unwinder.
        const reader_thread = std.Thread.spawn(
            .{ .stack_size = self.conn_stack_size },
            connectionReader,
            .{&reader_ctx},
        ) catch |err| {
            std.log.err("Failed to spawn connection reader thread: {}", .{err});
            return err;
        };
        // Deterministic teardown: unblock the reader's in-flight read and
        // JOIN it before `trans.deinit()` (declared earlier, so it runs
        // later) closes the socket. Nothing may touch `trans` afterwards.
        defer {
            reader_ctx.shutdown.store(true, .release);
            // POSIX `close()` on one thread does not wake another blocked in
            // `read()` on the same fd; `shutdown(SHUT_RDWR)` does. Mirrors
            // `ClientMux.deinit`. Best-effort — the fd is closed next anyway.
            //
            // SONNY-1568: done UNCONDITIONALLY, including for TLS. The old
            // `if (trans.tls_io == null)` guard meant that when the handler
            // loop left early on a TLS connection (a fatal dispatch error,
            // say) while the reader was blocked inside a TLS read, nothing
            // unblocked it and `join()` hung forever. `shutdown()` acts on
            // the underlying fd, which the TLS layer reads through, so it
            // wakes the reader for TLS exactly as it does for plaintext;
            // the TLS read then surfaces as a TLS/EOF error the reader
            // already classifies as a clean disconnect.
            _ = std.c.shutdown(trans.stream.socket.handle, 2);
            reader_thread.join();
        }

        while (queue.pop()) |request| {
            // After the release.
            defer reader_ctx.wakeIfDrained();
            defer reader_ctx.release(request);

            // Route to handler by matching the request `:path` against the
            // registered handler's `name`. Closes GAP-0003 (#4): the legacy
            // path unconditionally invoked `handlers.items[0]`, which made
            // multi-method services impossible (every method got the first
            // handler). On no match we send an UNIMPLEMENTED (12) trailer
            // so the client gets a definitive answer instead of hanging.
            //
            // `method` / `stream_id` come from the queued request rather
            // than `trans.lastMethod()` / `trans.last_stream_id`: the reader
            // thread may already have parsed a LATER request's HEADERS.
            const method = request.method();
            const stream_id = request.stream_id;
            // The handler thread is the only writer of `last_stream_id`, so
            // `writeMessage` / `writeStreamMessage` / `endStream` (which all
            // default to it) keep targeting the stream we are serving.
            trans.last_stream_id = stream_id;

            // SONNY-1838: the peer may have RST this stream while it sat in
            // the queue (the reader flags it and keeps going). Skip it rather
            // than run a handler and write to a stream the peer has abandoned
            // — no trailer, the stream is gone — and move to the next RPC.
            if (trans.isStreamReset(stream_id)) {
                std.log.info("skipping queued RPC on reset stream {d}", .{stream_id});
                continue;
            }

            // Observability seam (Task 1.5). One server span per inbound
            // request iteration. Status updates flow from the dispatch
            // outcome below: 0 (OK) on handler success, gRPC UNKNOWN (2)
            // on handler error (the reader ends the span of a call that
            // fails authorization), UNIMPLEMENTED (12) on no-match. Comptime no-op when
            // `-Dwith_otel=false`.
            var __obs_span = observability.startServerSpan(.{
                .method = "POST",
                .route = method,
                .url = method,
            });
            // Default to gRPC INTERNAL (13); the success/error sites below
            // overwrite via `endServerSpan` before the defer fires.
            // `defer span.end(null)` is the lifecycle close; callers may
            // attach the gRPC status via `endServerSpan` BEFORE the defer
            // — when the seam is enabled the second `end` is idempotent.
            defer __obs_span.end(null);
            // I-1 fix: make lifecycle symmetric with the client. If any
            // `try` between here and the explicit grpc-status sites below
            // (lines for OK/UNKNOWN/UNIMPLEMENTED/UNAUTHENTICATED) bails
            // out, the span ends with status 13 (gRPC INTERNAL) instead
            // of silently with no status attached.
            errdefer observability.endServerSpan(__obs_span, 13);

            var matched: ?Handler = null;
            for (self.handlers.items) |h| {
                if (std.mem.eql(u8, h.name, method)) {
                    matched = h;
                    break;
                }
            }
            if (matched) |handler| {
                const message = request.unpack(self.allocator, trans.max_recv_message_bytes) catch |err| {
                    const refusal = message_encoding.refusal(err);
                    std.log.warn("cannot unpack the request on stream {d}: {}", .{ stream_id, err });
                    trans.endStreamWithStatus(stream_id, refusal.status, refusal.message) catch |trailer_err| {
                        std.log.err("Failed to emit error trailer: {}", .{trailer_err});
                    };
                    observability.endServerSpan(__obs_span, refusal.status);
                    continue;
                };
                defer self.allocator.free(message);
                handler.handler_fn(message, method, &trans, self.allocator) catch |err| {
                    // SONNY-1838: the peer RST this stream mid-RPC, so the
                    // handler unwound stream-scoped. The stream is gone — do
                    // NOT emit a trailer (there is nothing to carry it and the
                    // write would only fail) — just record CANCELLED and move
                    // on to the next queued RPC. The connection is healthy.
                    // The same when we reset it, for want of credit, or when
                    // the whole connection has ended.
                    if (err == error.PeerGone or trans.isStreamReset(stream_id)) {
                        std.log.info("stream {d} ended mid-RPC ({}); abandoning it", .{ stream_id, err });
                        observability.endServerSpan(__obs_span, 1); // gRPC CANCELLED
                        continue;
                    }
                    // The client has gone; nobody reads a trailer.
                    if (err == error.PeerGone or isDisconnect(err)) {
                        std.log.info("client left during stream {d}", .{stream_id});
                        observability.endServerSpan(__obs_span, 1); // gRPC CANCELLED
                        continue;
                    }
                    // R1: surface handler errors to the client as a
                    // grpc-status: 2 (UNKNOWN) trailer. The legacy code
                    // logged the error and silently continued; clients
                    // hung indefinitely waiting for trailers that never
                    // came. Now we emit a proper trailer-only HEADERS
                    // frame with the error name so the client sees a
                    // definite end-of-stream and a meaningful status.
                    std.log.err("Handler error: {}", .{err});
                    trans.endStreamWithStatus(stream_id, 2, @errorName(err)) catch |trailer_err| {
                        std.log.err("Failed to emit error trailer: {}", .{trailer_err});
                    };
                    observability.endServerSpan(__obs_span, 2); // gRPC UNKNOWN
                    continue;
                };
                observability.endServerSpan(__obs_span, 0); // gRPC OK
            } else {
                warnCall(self, "No handler for method '{f}' (stream {d})", .{ printable(method), stream_id });
                trans.endStreamWithStatus(stream_id, 12, "method not found") catch |err| {
                    std.log.err("Failed to emit UNIMPLEMENTED trailer: {}", .{err});
                };
                observability.endServerSpan(__obs_span, 12); // gRPC UNIMPLEMENTED
                continue;
            }
        }

        // The reader closed the queue. Its GOAWAY may still be on the way, so
        // the socket stays open until it has ended (`fatalError` waits). A fatal (non peer-disconnect) frame
        // error is propagated exactly as the pre-split `readMessage` loop
        // propagated it, so `connectionThread` still counts it in
        // `conn_error_count`.
        if (queue.fatalError()) |err| return err;
    }
};

/// Upper bound on fully-assembled inbound requests a single connection may
/// have waiting for its handler thread (SONNY-1560).
///
/// The reader thread must NEVER block on the handler — if it did, a handler
/// parked in `reserveSendCredit` could not be rescued by the WINDOW_UPDATE
/// the reader is supposed to deliver, which is exactly the deadlock this
/// change removes. So the queue is bounded and overflow is rejected rather
/// than waited on: a peer that pipelines more than this many requests
/// without letting the server drain gets `grpc-status: 8`
/// (RESOURCE_EXHAUSTED) on the overflowing stream and the connection stays
/// healthy. 64 is far above anything a well-behaved client produces against
/// a server that serves one request at a time per connection.
pub const MAX_PENDING_REQUESTS: usize = 64;

/// gRPC status 4 — DEADLINE_EXCEEDED.
const GRPC_STATUS_DEADLINE_EXCEEDED: u8 = 4;
/// gRPC status 8 — RESOURCE_EXHAUSTED.
const GRPC_STATUS_RESOURCE_EXHAUSTED: u8 = 8;
/// gRPC status 12 — UNIMPLEMENTED.
const GRPC_STATUS_UNIMPLEMENTED: u8 = 12;
/// gRPC status 13 — INTERNAL.
const GRPC_STATUS_INTERNAL: u8 = 13;
/// gRPC status 16 — UNAUTHENTICATED.
const GRPC_STATUS_UNAUTHENTICATED: u8 = 16;

/// Longest `:path` a call can be dispatched by.
const MAX_METHOD_BYTES = 256;

/// One fully-assembled inbound request, handed from a connection's reader
/// thread to its handler thread.
///
/// `method` is snapshotted (by value) at HEADERS-parse
/// time rather than read back from the `Transport` at dispatch time: the
/// reader may already have parsed a later request's HEADERS by then, which
/// would make `Transport.lastMethod()` describe the wrong request.
const PendingRequest = struct {
    stream_id: u31,
    method_buf: [MAX_METHOD_BYTES]u8 = .{0} ** MAX_METHOD_BYTES,
    method_len: usize = 0,
    /// The stream's body: exactly one gRPC message with its 5-byte prefix.
    /// Whoever takes the request off the queue gives it back with
    /// `ConnReader.release`.
    buffer: []u8,
    /// What `grpc-encoding` says.
    encoding: message_encoding.Encoding = .identity,

    /// The message as the client had it, at most `max_len` octets. The
    /// caller owns it.
    fn unpack(self: *const PendingRequest, allocator: std.mem.Allocator, max_len: usize) message_encoding.UnpackError![]u8 {
        return message_encoding.unpack(allocator, self.buffer[5..], self.buffer[0] == 1, self.encoding, max_len);
    }

    fn method(self: *const PendingRequest) []const u8 {
        return self.method_buf[0..self.method_len];
    }
};

/// Bounded FIFO handoff between a connection's reader thread (single
/// producer) and its handler thread (single consumer).
///
/// `mutex` guards everything but `allocator`; `cond` wakes the consumer.
/// `close` is idempotent and always broadcasts, so the consumer can never
/// be left parked after the reader exits.
const RequestQueue = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    mutex: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    items: std.ArrayList(PendingRequest) = .empty,
    closed: bool = false,
    fatal: ?anyerror = null,
    /// The producer has ended; `fatal` is final.
    ended: bool = false,
    /// Highest stream id the consumer was given.
    last_taken: u31 = 0,

    /// Free anything still queued. Call only after the reader thread has
    /// been joined.
    fn deinit(self: *RequestQueue) void {
        for (self.items.items) |item| self.allocator.free(item.buffer);
        self.items.deinit(self.allocator);
    }

    /// Producer side. Returns false when the queue is closed or already at
    /// `MAX_PENDING_REQUESTS`; the caller still owns `request.buffer` then.
    /// Never blocks.
    fn push(self: *RequestQueue, request: PendingRequest) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.closed) return false;
        if (self.items.items.len >= MAX_PENDING_REQUESTS) return false;
        self.items.append(self.allocator, request) catch return false;
        self.cond.signal(self.io);
        return true;
    }

    /// Consumer side. Blocks until a request is available; returns null once
    /// the queue is closed. The caller owns `buffer`.
    fn pop(self: *RequestQueue) ?PendingRequest {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        while (true) {
            if (self.closed) return null;
            if (self.items.items.len > 0) {
                const request = self.items.orderedRemove(0);
                self.last_taken = @max(self.last_taken, request.stream_id);
                return request;
            }
            self.cond.waitUncancelable(self.io, &self.mutex);
        }
    }

    /// Close the queue: `pop` hands out nothing from now on. `last_taken` is
    /// final then, and the requests that were waiting are never run; the
    /// caller gives them back. Idempotent.
    fn close(self: *RequestQueue) struct { last_taken: u31, dropped: std.ArrayList(PendingRequest) } {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.closed = true;
        const dropped = self.items;
        self.items = .empty;
        self.cond.broadcast(self.io);
        return .{ .last_taken = self.last_taken, .dropped = dropped };
    }

    /// The producer ends, with an optional error for the consumer.
    fn end(self: *RequestQueue, err: ?anyerror) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.ended = true;
        self.fatal = err;
        self.cond.broadcast(self.io);
    }

    /// The producer's error. Waits for its end, which follows `close`: until
    /// then it may be writing the GOAWAY.
    fn fatalError(self: *RequestQueue) ?anyerror {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        while (!self.ended) self.cond.waitUncancelable(self.io, &self.mutex);
        return self.fatal;
    }
};

/// Everything the per-connection reader thread needs. Lives on the handler
/// thread's stack for the lifetime of the connection; the handler joins the
/// reader before this goes out of scope.
const ConnReader = struct {
    server: *GrpcServer,
    trans: *transport.Transport,
    queue: *RequestQueue,
    /// Set by the handler thread to ask the reader to stop. The reader also
    /// stops on EOF/error, which is the usual path.
    shutdown: std.atomic.Value(bool) = .init(false),
    connection: *connections.Connection,
    /// The client has said GOAWAY: the connection ends with its last call.
    draining: std.atomic.Value(bool) = .init(false),
    /// Request bytes held for this connection, bounded by
    /// `GrpcServer.max_conn_buffered_bytes`. Added to by the reader, given
    /// back by whoever drops the bytes.
    buffered: std.atomic.Value(usize) = .init(0),

    /// A call is finished: free its body and give back its bytes and its
    /// stream. Called from either thread.
    fn release(self: *ConnReader, request: PendingRequest) void {
        _ = self.buffered.fetchSub(request.buffer.len, .release);
        self.server.allocator.free(request.buffer);
        self.streamEnded(request.stream_id);
    }

    /// Give back the stream's flow-control state and active-stream slot.
    fn streamEnded(self: *ConnReader, stream_id: u31) void {
        self.trans.untrackStream(stream_id);
        self.connection.streamEnded();
    }

    /// No call is left on a connection the client is done with. Whoever ends
    /// the last call sees it, because all these accesses are ordered.
    fn isDrained(self: *ConnReader) bool {
        return self.draining.load(.seq_cst) and self.connection.active_streams.load(.seq_cst) == 0;
    }

    /// The handler has finished a call; the reader may be waiting for a frame.
    fn wakeIfDrained(self: *ConnReader) void {
        // SHUT_RD == 0: the end of the last answer may still be on its way.
        if (self.isDrained()) _ = std.c.shutdown(self.trans.stream.socket.handle, 0);
    }

    /// Start no more calls and drop those that wait. Returns the highest
    /// stream id a handler was given. Reader thread only.
    fn endCalls(self: *ConnReader) u31 {
        var end = self.queue.close();
        defer end.dropped.deinit(self.queue.allocator);
        for (end.dropped.items) |request| self.release(request);
        return end.last_taken;
    }

    /// `Transport.before_goaway`: a client may repeat the calls above the id
    /// that a GOAWAY names, so none of them may start any more.
    fn beforeGoaway(ctx: *anyopaque) u31 {
        const self: *ConnReader = @ptrCast(@alignCast(ctx));
        return self.endCalls();
    }
};

/// Reader-thread entry point. Runs `readFrames` and translates its exit
/// into a queue close, using exactly the error classification the pre-split
/// `handleConnection` read loop applied to `Transport.readMessage`.
fn connectionReader(ctx: *ConnReader) void {
    var fatal: ?anyerror = null;
    readFrames(ctx) catch |err| switch (err) {
        // Treat all "client went away" signals as a clean shutdown.
        // The kernel surfaces a peer-side close as ConnectionClosed
        // when the read returns 0 bytes, but it can also surface as
        // ConnectionResetByPeer or EndOfStream depending on whether
        // the peer sent FIN cleanly or RST. Logging these as errors
        // produces noise on every legitimate disconnect.
        error.ConnectionClosed,
        error.ConnectionResetByPeer,
        error.EndOfStream,
        error.BrokenPipe,
        => {},
        // TLS errors indicate the connection is gone — treat like
        // ConnectionClosed to avoid propagating the error which could
        // cause cleanup issues (double-free on aarch64).
        error.TlsReadFailed,
        error.TlsWriteFailed,
        error.TlsHandshakeFailed,
        error.TlsNotInitialized,
        => std.log.warn("TLS connection error; closing: {}", .{err}),
        error.ProtocolError, error.HeaderBlockTooLarge => std.log.warn(
            "closing connection: HTTP/2 protocol violation",
            .{},
        ),
        else => fatal = err,
    };
    // Nobody is left to answer: calls that wait are not started. This comes
    // before `markPeerGone`, which lets a parked handler go on to the next.
    _ = ctx.endCalls();
    ctx.queue.end(fatal);
    // SONNY-1568: the reader owns the read side of the socket, so its exit
    // is this connection's death certificate. Publish that as well.
    //
    // Closing the queue only wakes a handler blocked in `RequestQueue.pop`.
    // A handler that is mid-response is instead parked in
    // `Transport.reserveSendCredit` (a futex on `flow_epoch`) waiting for a
    // WINDOW_UPDATE that can never arrive now — it would sleep out the full
    // `flow_credit_timeout_ns` (30 s by default) still holding its
    // admission-control permit, and `handleConnection` could not join us
    // until it did. `markPeerGone` sets the flag under `flow_mutex` and
    // wakes every credit waiter, which returns `error.PeerGone` at once.
    ctx.trans.markPeerGone();
}

/// Per-stream reader state for a stream the client has opened and not yet
/// half-closed (RFC 7540 §5.1 "open"). A stream leaves the map when the
/// client sends END_STREAM, resets it, or we answer it with a stream error.
const OpenStream = struct {
    /// Request metadata, snapshotted from the stream's HEADERS.
    req: PendingRequest,
    /// The body received so far. Only this stream's DATA goes in here.
    body: std.ArrayList(u8) = .empty,
    opened_ms: i64,
    /// `content-length` request header, if present (§8.1.2.6).
    content_length: ?u64 = null,
    /// DATA payload bytes received so far (padding excluded).
    data_len: u64 = 0,
    /// `content-type` is application/grpc[+...]; only those DATA frames
    /// are assembled into gRPC messages.
    is_grpc: bool = false,
    is_head: bool = false,
};

/// Reader-side connection/stream error. `code` is the HTTP/2 error code.
const H2Fault = struct {
    code: u32,
    /// Connection error (GOAWAY + close) vs stream error (RST_STREAM).
    connection: bool,
};

/// Result of checking a request header list against RFC 7540 §8.1.2.
const RequestInfo = struct {
    path: []const u8 = "",
    authorization: []const u8 = "",
    content_length: ?u64 = null,
    is_grpc: bool = false,
    is_head: bool = false,
    encoding: message_encoding.Encoding = .identity,
};

/// RFC 7540 §8.1.2 checks for a request's header list. Any failure makes
/// the request malformed, which is a stream error of type PROTOCOL_ERROR.
fn validateRequestHeaders(fields: []const hpack.Field) error{Malformed}!RequestInfo {
    var info: RequestInfo = .{};
    var method: ?[]const u8 = null;
    var scheme: ?[]const u8 = null;
    var path: ?[]const u8 = null;
    var authority_seen = false;
    var regular_seen = false;
    var content_type_seen = false;
    var authorization_seen = false;
    var encoding_seen = false;
    for (fields) |f| {
        // §8.1.2: header field names MUST be lowercase.
        for (f.name) |c| if (c >= 'A' and c <= 'Z') return error.Malformed;
        if (f.name.len > 0 and f.name[0] == ':') {
            // §8.1.2.1: pseudo-headers precede regular ones, are defined
            // for requests, and appear at most once.
            if (regular_seen) return error.Malformed;
            const slot: *?[]const u8 = if (std.mem.eql(u8, f.name, ":method"))
                &method
            else if (std.mem.eql(u8, f.name, ":scheme"))
                &scheme
            else if (std.mem.eql(u8, f.name, ":path"))
                &path
            else if (std.mem.eql(u8, f.name, ":authority")) {
                if (authority_seen) return error.Malformed;
                authority_seen = true;
                continue;
            } else return error.Malformed;
            if (slot.* != null) return error.Malformed;
            slot.* = f.value;
            continue;
        }
        regular_seen = true;
        // §8.1.2.2: no connection-specific header fields; TE may only
        // carry "trailers".
        const connection_specific = [_][]const u8{ "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade" };
        for (connection_specific) |name| if (std.mem.eql(u8, f.name, name)) return error.Malformed;
        if (std.mem.eql(u8, f.name, "te") and !std.mem.eql(u8, f.value, "trailers")) return error.Malformed;
        // Fields with one value: with two, peers could disagree on which
        // one counts.
        if (std.mem.eql(u8, f.name, "content-length")) {
            if (info.content_length != null) return error.Malformed;
            info.content_length = try parseContentLength(f.value);
        } else if (std.mem.eql(u8, f.name, "content-type")) {
            if (content_type_seen) return error.Malformed;
            content_type_seen = true;
            info.is_grpc = isGrpcContentType(f.value);
        } else if (std.mem.eql(u8, f.name, "authorization")) {
            if (authorization_seen) return error.Malformed;
            authorization_seen = true;
            info.authorization = f.value;
        } else if (std.mem.eql(u8, f.name, message_encoding.header_name)) {
            if (encoding_seen) return error.Malformed;
            encoding_seen = true;
            info.encoding = .fromHeader(f.value);
        }
    }
    // §8.1.2.3: :method, :scheme and a non-empty :path are mandatory
    // (CONNECT is not supported by a gRPC server).
    const m = method orelse return error.Malformed;
    if (scheme == null) return error.Malformed;
    const p = path orelse return error.Malformed;
    if (p.len == 0) return error.Malformed;
    info.path = p;
    info.is_head = std.mem.eql(u8, m, "HEAD");
    return info;
}

/// Digits only (RFC 9110 §8.6); `parseInt` alone takes a sign and `_`.
fn parseContentLength(value: []const u8) error{Malformed}!u64 {
    for (value) |c| if (!std.ascii.isDigit(c)) return error.Malformed;
    return std.fmt.parseInt(u64, value, 10) catch error.Malformed;
}

/// application/grpc, also with a "+proto" suffix or parameters.
fn isGrpcContentType(value: []const u8) bool {
    const prefix = "application/grpc";
    if (!std.mem.startsWith(u8, value, prefix)) return false;
    return value.len == prefix.len or value[prefix.len] == '+' or value[prefix.len] == ';';
}

/// RFC 7540 §8.1: trailers carry no pseudo-header fields.
fn validateTrailers(fields: []const hpack.Field) error{Malformed}!void {
    for (fields) |f| {
        if (f.name.len > 0 and f.name[0] == ':') return error.Malformed;
        for (f.name) |c| if (c >= 'A' and c <= 'Z') return error.Malformed;
    }
}

fn priorityDependency(p: [5]u8) u31 {
    return @intCast(std.mem.readInt(u32, p[0..4], .big) & 0x7FFF_FFFF);
}

/// The connection's inbound frame loop. This is the ONLY caller of
/// `Transport.readFrame` for a server connection, and it keeps running
/// while handlers write — that is the whole point of SONNY-1560.
///
/// It enforces the RFC 7540 frame, stream-state and request rules (the
/// h2spec gate in CI): connection errors send GOAWAY and close the
/// connection, stream errors send RST_STREAM and keep it alive. Requests
/// that end without a gRPC message are still answered (415 for non-gRPC
/// requests, INTERNAL for an empty gRPC call) instead of hanging.
///
/// The reader can be stalled by a peer that stops reading TCP (SONNY-1568):
/// the control-frame writes this loop makes (SETTINGS and PING ACKs,
/// receive-window refills, RST_STREAM/GOAWAY, refusals) take
/// `Transport.write_mutex`, which a handler may hold inside a blocked write.
/// `Deadlines.write_ms` ends such a connection. WINDOW_UPDATE processing needs
/// only `flow_mutex`, so credit keeps flowing meanwhile.
///
/// REQUEST ASSEMBLY: every stream has its own body buffer (`OpenStream.body`)
/// next to the path and token of its HEADERS, so DATA frames of different
/// streams may interleave freely. Handlers take exactly one request message,
/// so a request is dispatched when the client ends the stream; a call that
/// carries a second message is refused with UNIMPLEMENTED. Bodies are bounded
/// per stream (`Transport.max_recv_message_bytes`) and per connection
/// (`GrpcServer.max_conn_buffered_bytes`).
fn readFrames(ctx: *ConnReader) !void {
    const self = ctx.server;
    const trans = ctx.trans;
    const allocator = self.allocator;

    var decoder = hpack.Decoder.init(allocator);
    defer decoder.deinit();
    decoder.max_list_bytes = transport.ADVERTISED_MAX_HEADER_LIST_SIZE;

    var open = std.AutoHashMap(u31, OpenStream).init(allocator);
    defer {
        var it = open.valueIterator();
        while (it.next()) |st| st.body.deinit(allocator);
        open.deinit();
    }

    // 415 answers whose body is waiting for send-window credit: stream id ->
    // bytes of `UNSUPPORTED_MEDIA_TYPE_BODY` already sent. Flushed by the
    // reader whenever credit arrives, so it never parks on flow control.
    var pending_bodies = std.AutoHashMap(u31, usize).init(allocator);
    defer pending_bodies.deinit();
    var closed_by_us = std.AutoHashMap(u31, void).init(allocator);
    defer closed_by_us.deinit();
    var state: ReaderState = .{ .open = &open, .pending_bodies = &pending_bodies, .closed_by_us = &closed_by_us };

    // SONNY-1838: highest client-initiated stream id this connection has ever
    // opened. Client stream ids increase monotonically (§5.1.1), so an id
    // above this is "idle" and an id at or below it that is not in `open`
    // is closed (or half-closed remote).
    var max_opened_sid: u31 = 0;

    while (!ctx.shutdown.load(.acquire)) {
        const frame = try trans.readFrame();
        defer allocator.free(frame.payload);
        const highest_before = max_opened_sid;
        const fault = try handleFrame(ctx, frame, &decoder, &state, &max_opened_sid);
        const reset = fault != null or frame.frame_type == @intFromEnum(http2.frame.FrameType.RST_STREAM);
        if (reset and state.resets.exceeds(compat.nanoTimestamp())) {
            std.log.warn("closing connection: more than {d} stream resets in a short time", .{state.resets.max});
            trans.emitGoaway(transport.HTTP2_ERROR_ENHANCE_YOUR_CALM);
            return transport.TransportError.ProtocolError;
        }
        if (fault) |f| {
            if (f.connection) {
                std.log.warn("HTTP/2 connection error 0x{x} on frame type {d} stream {d}", .{ f.code, frame.frame_type, frame.stream_id });
                trans.emitGoaway(f.code);
                return transport.TransportError.ProtocolError;
            }
            // Stream error: reset the stream, forget it, keep the connection.
            const client_may_send = !endsStream(frame) and
                (open.contains(frame.stream_id) or frame.stream_id > highest_before);
            try closeStream(ctx, &state, frame.stream_id, f.code, client_may_send);
        }
        try refuseSlowRequests(ctx, &state);
        const carries_request = frame.frame_type == @intFromEnum(http2.frame.FrameType.DATA) or
            frame.frame_type == @intFromEnum(http2.frame.FrameType.HEADERS);
        ctx.connection.frameHandled(carries_request, open.count() + pending_bodies.count());
        if (ctx.isDrained()) return transport.TransportError.ConnectionClosed;
    }
}

const ReaderState = struct {
    open: *std.AutoHashMap(u31, OpenStream),
    pending_bodies: *std.AutoHashMap(u31, usize),
    /// Streams we reset while the client was still sending. Frames that were
    /// on their way are ignored (§5.1), except that they count for flow
    /// control and header compression. An entry goes when the client ends or
    /// resets the stream. Streams the client reset are not in here: a frame
    /// on one of those is an error.
    closed_by_us: *std.AutoHashMap(u31, void),
    /// Highest stream dropped from `closed_by_us` to make room. Frames on
    /// streams up to here that are not open are ignored as well: nobody knows
    /// any more who closed them.
    forgotten: u31 = 0,
    /// When `refuseSlowRequests` last looked.
    looked_ms: i64 = 0,
    /// Streams that ended by a reset, from either side.
    resets: Budget = .{ .max = 1000 },
    /// Calls refused at their HEADERS.
    refusals: Budget = .{ .max = 2000 },
    /// The connection has had a call that was not refused at its HEADERS.
    had_call: bool = false,

    /// A request frame on this stream comes too late to matter.
    fn isLate(self: *const ReaderState, sid: u31) bool {
        return self.closed_by_us.contains(sid) or (sid <= self.forgotten and !self.open.contains(sid));
    }

    fn rememberClosed(self: *ReaderState, sid: u31) !void {
        if (self.closed_by_us.count() >= MAX_CLOSED_BY_US) {
            var oldest: u31 = std.math.maxInt(u31);
            var it = self.closed_by_us.keyIterator();
            while (it.next()) |id| oldest = @min(oldest, id.*);
            _ = self.closed_by_us.remove(oldest);
            self.forgotten = @max(self.forgotten, oldest);
        }
        try self.closed_by_us.put(sid, {});
    }
};

/// Limits how often something happens on a connection that costs work without
/// leading to a call.
const Budget = struct {
    const PERIOD_NS = 10 * std.time.ns_per_s;

    max: u32,
    count: u32 = 0,
    period_start: i128 = 0,

    /// Count one; true when there are too many.
    fn exceeds(self: *Budget, now: i128) bool {
        if (now - self.period_start >= PERIOD_NS) self.* = .{ .max = self.max, .period_start = now };
        self.count +|= 1;
        return self.count > self.max;
    }
};

/// Bound on `ReaderState.closed_by_us`.
const MAX_CLOSED_BY_US = 1024;

fn endsStream(frame: transport.Transport.RawFrame) bool {
    const FT = http2.frame.FrameType;
    if (frame.frame_type != @intFromEnum(FT.DATA) and frame.frame_type != @intFromEnum(FT.HEADERS)) return false;
    return frame.flags & http2.frame.FrameFlags.END_STREAM != 0;
}

/// Reset a stream and forget it; the connection stays.
fn closeStream(ctx: *ConnReader, state: *ReaderState, sid: u31, code: u32, client_may_send: bool) !void {
    ctx.trans.resetStream(sid, code);
    dropStream(ctx, state, sid);
    if (client_may_send) try state.rememberClosed(sid);
}

/// Forget an open stream and give back what it held.
fn dropStream(ctx: *ConnReader, state: *ReaderState, sid: u31) void {
    if (state.pending_bodies.remove(sid)) ctx.streamEnded(sid);
    const kv = state.open.fetchRemove(sid) orelse return;
    var st = kv.value;
    discardBody(ctx, &st);
    ctx.streamEnded(sid);
}

fn discardBody(ctx: *ConnReader, st: *OpenStream) void {
    _ = ctx.buffered.fetchSub(st.body.items.len, .release);
    st.body.clearAndFree(ctx.server.allocator);
}

/// Why a call is answered before its request is complete.
const Refusal = struct { status: u8, message: []const u8 };

/// Answer an open call with a non-OK status. `ended`: the client has sent
/// everything; otherwise it is told to stop (§8.1).
fn refuse(ctx: *ConnReader, state: *ReaderState, sid: u31, refusal: Refusal, ended: bool) !void {
    ctx.trans.endStreamWithStatus(sid, refusal.status, refusal.message) catch {};
    if (ended) return dropStream(ctx, state, sid);
    try closeStream(ctx, state, sid, transport.HTTP2_ERROR_NO_ERROR, true);
}

/// Refuse the requests that have not arrived within `Deadlines.receive_ms`.
/// Looks once in a quarter of that time, at most once a second.
fn refuseSlowRequests(ctx: *ConnReader, state: *ReaderState) !void {
    const limit = std.math.cast(i64, ctx.server.deadlines.receive_ms) orelse return;
    const now = connections.nowMs();
    if (limit == 0 or now - state.looked_ms < @min(1000, @divTrunc(limit, 4))) return;
    state.looked_ms = now;
    while (slowRequest(state, now - limit)) |st| {
        const sid = st.req.stream_id;
        if (st.is_grpc) {
            try refuse(ctx, state, sid, .{ .status = GRPC_STATUS_DEADLINE_EXCEEDED, .message = "the request took too long to arrive" }, false);
        } else try closeStream(ctx, state, sid, transport.HTTP2_ERROR_ENHANCE_YOUR_CALM, true);
    }
}

/// An open request from before `oldest_ms`.
fn slowRequest(state: *ReaderState, oldest_ms: i64) ?*const OpenStream {
    var it = state.open.valueIterator();
    while (it.next()) |st| if (st.opened_ms < oldest_ms) return st;
    return null;
}

/// Text from the peer for the log: control characters and the like come out
/// as \xNN, so that it stays within its line.
///
/// Only the first `MAX_METHOD_BYTES` appear; no method has a longer path.
fn printable(text: []const u8) @TypeOf(std.ascii.hexEscape("", .lower)) {
    return std.ascii.hexEscape(text[0..@min(text.len, MAX_METHOD_BYTES)], .lower);
}

/// Log a call that is not served. A client can cause many of these with
/// little effort, so only some are written.
fn warnCall(server: *GrpcServer, comptime format: []const u8, args: anytype) void {
    const left_out = server.call_log.take(connections.nowMs()) orelse return;
    if (left_out > 0) std.log.warn("{d} messages about calls were left out", .{left_out});
    std.log.warn(format, args);
}

/// The auth gate (GAP-0001 / #2): why the call's token does not authorize it,
/// or null when it does.
fn rejectToken(server: *GrpcServer, info: RequestInfo) ?[]const u8 {
    if (info.authorization.len == 0) {
        warnCall(server, "auth gate: missing 'authorization' for {f}", .{printable(info.path)});
        return "missing authorization";
    }
    const claims = server.auth.verifyToken(info.authorization) catch |err| {
        warnCall(server, "auth gate: rejected {f}: {s}", .{ printable(info.path), @errorName(err) });
        return @errorName(err);
    };
    // The subject is not passed to handlers.
    server.allocator.free(claims.sub);
    return null;
}

/// Check a new call before any of its body is taken.
fn refuseAtHeaders(server: *GrpcServer, info: RequestInfo) ?Refusal {
    if (!info.is_grpc) return null;
    if (server.require_auth) {
        if (rejectToken(server, info)) |why| {
            const route = info.path[0..@min(info.path.len, MAX_METHOD_BYTES)];
            const span = observability.startServerSpan(.{ .method = "POST", .route = route, .url = route });
            defer span.end(null);
            observability.endServerSpan(span, GRPC_STATUS_UNAUTHENTICATED);
            return .{ .status = GRPC_STATUS_UNAUTHENTICATED, .message = why };
        }
    }
    if (info.path.len > MAX_METHOD_BYTES)
        return .{ .status = GRPC_STATUS_UNIMPLEMENTED, .message = "method not found" };
    return null;
}

/// Add DATA to its stream's body. The call is refused when it brings a second
/// message, when its message is too large or cannot be read, or when the
/// connection holds too many bytes already.
fn receiveBody(ctx: *ConnReader, st: *OpenStream, data: []const u8) !?Refusal {
    const sid = st.req.stream_id;
    if (ctx.buffered.load(.acquire) + data.len > ctx.server.max_conn_buffered_bytes) {
        warnCall(ctx.server, "connection holds too many request bytes; refusing stream {d}", .{sid});
        return .{ .status = GRPC_STATUS_RESOURCE_EXHAUSTED, .message = "too many request bytes in flight" };
    }
    try st.body.appendSlice(ctx.server.allocator, data);
    _ = ctx.buffered.fetchAdd(data.len, .acq_rel);
    if (st.body.items.len < 5) return null;

    const prefix = transport.decodeGrpcPrefix(st.body.items) catch
        return .{ .status = GRPC_STATUS_INTERNAL, .message = "invalid message flags" };
    // NEW-1 (#43): the declared length bounds the buffer, so check it before
    // taking any more of the message.
    transport.Transport.checkRecvMessageSize(prefix.msg_len, ctx.trans.max_recv_message_bytes) catch
        return .{ .status = GRPC_STATUS_RESOURCE_EXHAUSTED, .message = "message too large" };
    if (st.body.items.len > 5 + @as(usize, prefix.msg_len))
        return .{ .status = GRPC_STATUS_UNIMPLEMENTED, .message = "a call takes one request message" };
    return null;
}

fn connFault(code: u32) ?H2Fault {
    return .{ .code = code, .connection = true };
}

fn streamFault(code: u32) ?H2Fault {
    return .{ .code = code, .connection = false };
}

/// Handle one inbound frame. Returns a fault for the caller to act on, or
/// null when the frame was processed. `frame.payload` is freed by the
/// caller.
fn handleFrame(
    ctx: *ConnReader,
    frame: transport.Transport.RawFrame,
    decoder: *hpack.Decoder,
    state: *ReaderState,
    max_opened_sid: *u31,
) !?H2Fault {
    const open = state.open;
    const self = ctx.server;
    const trans = ctx.trans;
    const allocator = self.allocator;
    const FT = http2.frame.FrameType;
    const FF = http2.frame.FrameFlags;
    const payload = frame.payload;
    const sid = frame.stream_id;

    switch (frame.frame_type) {
        @intFromEnum(FT.DATA) => {
            if (sid == 0) return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            if (state.isLate(sid)) {
                trans.maybeRefillRecvWindow(0, @intCast(payload.len));
                if (endsStream(frame)) _ = state.closed_by_us.remove(sid);
                return null;
            }
            // SONNY-1838 / §5.1: DATA on a stream the peer already reset.
            if (trans.isStreamReset(sid)) return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            if (sid > max_opened_sid.*) return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            const stripped = http2.frame.stripPadding(payload, frame.flags, false) catch
                return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            // Flow control counts the whole frame, padding included (§6.9.1).
            trans.maybeRefillRecvWindow(sid, @intCast(payload.len));
            const st = open.getPtr(sid) orelse return connFault(transport.HTTP2_ERROR_STREAM_CLOSED);
            const data = stripped.body;
            st.data_len += data.len;

            if (st.is_grpc and data.len > 0) {
                if (try receiveBody(ctx, st, data)) |refusal| {
                    try refuse(ctx, state, sid, refusal, endsStream(frame));
                    return null;
                }
            }
            if (frame.flags & FF.END_STREAM != 0) return finishStream(ctx, state, sid);
            return null;
        },
        @intFromEnum(FT.HEADERS) => {
            if (sid == 0 or sid % 2 == 0) return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            // SONNY-1838 / §5.1: HEADERS on a stream the peer already reset.
            const ignored = state.isLate(sid);
            if (!ignored and trans.isStreamReset(sid)) return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            const stripped = http2.frame.stripPadding(payload, frame.flags, frame.flags & FF.PRIORITY != 0) catch
                return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);

            // Assemble the complete header block (I5 / #48).
            var owned_block: ?[]u8 = null;
            defer if (owned_block) |b| allocator.free(b);
            const block: []const u8 = if (frame.flags & FF.END_HEADERS != 0)
                stripped.body
            else blk: {
                owned_block = try trans.collectContinuations(sid, stripped.body);
                break :blk owned_block.?;
            };

            // Decode it even if the stream turns out to be in error, so the
            // HPACK dynamic table stays in sync (RFC 7540 §4.3).
            var arena_state = std.heap.ArenaAllocator.init(allocator);
            defer arena_state.deinit();
            var fields: std.ArrayList(hpack.Field) = .empty;
            const list_too_large = if (decoder.decode(block, arena_state.allocator(), &fields)) |_| false else |err| switch (err) {
                error.CompressionError => return connFault(transport.HTTP2_ERROR_COMPRESSION_ERROR),
                error.OutOfMemory => return error.OutOfMemory,
                error.HeaderListTooLarge => true,
            };
            const end_stream = frame.flags & FF.END_STREAM != 0;
            if (ignored) {
                max_opened_sid.* = @max(max_opened_sid.*, sid);
                if (end_stream) _ = state.closed_by_us.remove(sid);
                return null;
            }

            if (open.getPtr(sid)) |_| {
                // A second HEADERS on an open stream is the trailer block: it
                // must end the stream and carry no pseudo-headers (§8.1).
                if (!end_stream) return streamFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
                if (list_too_large) return streamFault(transport.HTTP2_ERROR_ENHANCE_YOUR_CALM);
                validateTrailers(fields.items) catch return streamFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
                return finishStream(ctx, state, sid);
            }
            if (sid <= max_opened_sid.*) {
                // Half-closed (remote) or closed stream, or an id lower than
                // one already used (§5.1, §5.1.1).
                return connFault(transport.HTTP2_ERROR_STREAM_CLOSED);
            }

            // A new stream.
            max_opened_sid.* = sid;
            if (stripped.priority) |p| {
                if (priorityDependency(p) == sid) return streamFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            }
            if (list_too_large) {
                // Answered rather than reset (RFC 9113 §10.5.1). It still
                // counts against the reset budget.
                if (state.resets.exceeds(compat.nanoTimestamp()))
                    return connFault(transport.HTTP2_ERROR_ENHANCE_YOUR_CALM);
                ctx.trans.writeHeaderListTooLarge(sid) catch {};
                if (!end_stream) try closeStream(ctx, state, sid, transport.HTTP2_ERROR_NO_ERROR, true);
                return null;
            }
            const info = validateRequestHeaders(fields.items) catch
                return streamFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            // §5.1.2: enforce the SETTINGS_MAX_CONCURRENT_STREAMS we advertise.
            if (ctx.draining.load(.monotonic) or
                ctx.connection.active_streams.load(.acquire) >= transport.ADVERTISED_MAX_CONCURRENT_STREAMS)
                return streamFault(transport.HTTP2_ERROR_REFUSED_STREAM);

            if (refuseAtHeaders(self, info)) |refusal| {
                // Where calls have been accepted, other users of the
                // connection would suffer from its end.
                if (state.refusals.exceeds(compat.nanoTimestamp()) and !state.had_call)
                    return connFault(transport.HTTP2_ERROR_ENHANCE_YOUR_CALM);
                try refuse(ctx, state, sid, refusal, end_stream);
                return null;
            }
            state.had_call = state.had_call or info.is_grpc;
            if (info.is_grpc and self.require_auth) ctx.connection.called.store(true, .release);

            var st: OpenStream = .{
                .req = .{ .stream_id = sid, .buffer = &.{}, .encoding = info.encoding },
                .content_length = info.content_length,
                .opened_ms = connections.nowMs(),
                .is_grpc = info.is_grpc,
                .is_head = info.is_head,
            };
            // `refuseAtHeaders` checked a call's path; another request's is
            // not used.
            st.req.method_len = @min(info.path.len, st.req.method_buf.len);
            @memcpy(st.req.method_buf[0..st.req.method_len], info.path[0..st.req.method_len]);
            try trans.trackStream(sid);
            open.put(sid, st) catch |err| {
                trans.untrackStream(sid);
                return err;
            };
            _ = ctx.connection.active_streams.fetchAdd(1, .acq_rel);
            if (end_stream) return finishStream(ctx, state, sid);
            return null;
        },
        @intFromEnum(FT.PRIORITY) => {
            if (sid == 0) return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            if (payload.len != 5) return streamFault(transport.HTTP2_ERROR_FRAME_SIZE_ERROR);
            if (priorityDependency(payload[0..5].*) == sid) return streamFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            // We do not prioritise; PRIORITY never opens a stream (§5.1).
            return null;
        },
        @intFromEnum(FT.SETTINGS) => {
            if (sid != 0) return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            if (frame.flags & 0x1 != 0) {
                if (payload.len != 0) return connFault(transport.HTTP2_ERROR_FRAME_SIZE_ERROR);
                return null;
            }
            trans.applyPeerSettingsChecked(payload) catch |err| return connFault(switch (err) {
                error.ProtocolError => transport.HTTP2_ERROR_PROTOCOL_ERROR,
                error.FlowControlError => transport.HTTP2_ERROR_FLOW_CONTROL_ERROR,
                error.FrameSizeError => transport.HTTP2_ERROR_FRAME_SIZE_ERROR,
            });
            try trans.writeFrame(.SETTINGS, 0x1, 0, &.{});
            flushPendingBodies(ctx, state);
            return null;
        },
        @intFromEnum(FT.WINDOW_UPDATE) => {
            if (payload.len != 4) return connFault(transport.HTTP2_ERROR_FRAME_SIZE_ERROR);
            if (state.closed_by_us.contains(sid)) return null;
            if (sid > max_opened_sid.*) return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            // THE fix (SONNY-1560): this runs even while a handler is parked
            // in `reserveSendCredit` writing a response.
            trans.processWindowUpdateChecked(sid, payload) catch |err| {
                const code = switch (err) {
                    error.ProtocolError => transport.HTTP2_ERROR_PROTOCOL_ERROR,
                    error.FlowControlError => transport.HTTP2_ERROR_FLOW_CONTROL_ERROR,
                };
                return if (sid == 0) connFault(code) else streamFault(code);
            };
            flushPendingBodies(ctx, state);
            return null;
        },
        @intFromEnum(FT.PING) => {
            if (sid != 0) return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            if (payload.len != 8) return connFault(transport.HTTP2_ERROR_FRAME_SIZE_ERROR);
            if (frame.flags & 0x1 == 0) try trans.writeFrame(.PING, 0x1, 0, payload);
            return null;
        },
        @intFromEnum(FT.GOAWAY) => {
            if (sid != 0) return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            // The client is done with the connection, but not with its open
            // calls (§6.8): finish them and take no new ones.
            ctx.draining.store(true, .seq_cst);
            return null;
        },
        @intFromEnum(FT.RST_STREAM) => {
            // SONNY-1838 / §5.4.2: a well-formed RST_STREAM ends ONE stream;
            // a malformed one is a connection error (§6.4):
            //   * stream id 0x0          -> PROTOCOL_ERROR
            //   * length other than 4    -> FRAME_SIZE_ERROR
            //   * idle (never-opened) id -> PROTOCOL_ERROR (§5.1)
            if (sid == 0) return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            if (payload.len != 4) return connFault(transport.HTTP2_ERROR_FRAME_SIZE_ERROR);
            if (sid > max_opened_sid.*) return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
            // Flag the stream so a handler parked on its send credit unwinds
            // with `error.StreamReset` and a still-queued RPC is skipped.
            trans.markStreamReset(sid);
            dropStream(ctx, state, sid);
            _ = state.closed_by_us.remove(sid);
            return null;
        },
        @intFromEnum(FT.PUSH_PROMISE) => {
            // §8.2: clients cannot push.
            return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
        },
        @intFromEnum(FT.CONTINUATION) => {
            // §6.10: a CONTINUATION with no preceding open header block.
            return connFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
        },
        else => return null, // Unknown frame types are ignored (§4.1).
    }
}

/// The client half-closed `sid` (END_STREAM). Check content-length, make
/// sure the request gets an answer, and drop the stream from `open`.
fn finishStream(ctx: *ConnReader, state: *ReaderState, sid: u31) !?H2Fault {
    const st = state.open.getPtr(sid) orelse return null;
    // §8.1.2.6: DATA length must match a declared content-length.
    if (st.content_length) |cl| {
        if (cl != st.data_len) return streamFault(transport.HTTP2_ERROR_PROTOCOL_ERROR);
    }
    var done = state.open.fetchRemove(sid).?.value;
    if (done.is_grpc and isOneMessage(done.body.items)) {
        errdefer {
            discardBody(ctx, &done);
            ctx.streamEnded(sid);
        }
        done.req.buffer = try done.body.toOwnedSlice(ctx.server.allocator);
        ctx.connection.called.store(true, .release);
        enqueue(ctx, done.req);
        return null;
    }
    const had_bytes = done.body.items.len > 0;
    discardBody(ctx, &done);

    // The request ended without a complete gRPC message. Every request
    // gets a response (§8.1), so answer it here; none of these writes waits
    // for flow-control credit, so the reader stays responsive.
    if (done.is_grpc) {
        const why = if (had_bytes) "request ended inside a message" else "request ended without a message";
        ctx.trans.endStreamWithStatus(sid, GRPC_STATUS_INTERNAL, why) catch {};
    } else if (done.is_head) {
        ctx.trans.writeUnsupportedMediaTypeHeaders(sid, true) catch {};
    } else {
        ctx.trans.writeUnsupportedMediaTypeHeaders(sid, false) catch {};
        try state.pending_bodies.put(sid, 0);
        flushPendingBodies(ctx, state);
        return null;
    }
    ctx.streamEnded(sid);
    return null;
}

/// The body is one complete gRPC message and nothing else.
fn isOneMessage(body: []const u8) bool {
    const prefix = transport.decodeGrpcPrefix(body) catch return false;
    return body.len == 5 + @as(usize, prefix.msg_len);
}

/// Send as much of each pending 415 body as the send windows allow.
fn flushPendingBodies(ctx: *ConnReader, state: *ReaderState) void {
    while (flushSomeBodies(ctx, state)) {}
}

/// Returns true when more of them may be finished than were removed.
fn flushSomeBodies(ctx: *ConnReader, state: *ReaderState) bool {
    const body = transport.Transport.UNSUPPORTED_MEDIA_TYPE_BODY;
    var finished: [16]u31 = undefined;
    var n_finished: usize = 0;
    var it = state.pending_bodies.iterator();
    while (it.next()) |entry| {
        const sid = entry.key_ptr.*;
        var offset = entry.value_ptr.*;
        while (offset < body.len) {
            const want: u32 = @intCast(@min(body.len - offset, ctx.trans.peer_max_frame_size));
            const grant = ctx.trans.tryReserveSendCredit(sid, want);
            if (grant == 0) break;
            const end = offset + grant;
            const flags: u8 = if (end == body.len) http2.frame.FrameFlags.END_STREAM else 0;
            ctx.trans.writeFrame(.DATA, flags, sid, body[offset..end]) catch {
                offset = body.len;
                break;
            };
            offset = end;
        }
        entry.value_ptr.* = offset;
        if (offset >= body.len and n_finished < finished.len) {
            finished[n_finished] = sid;
            n_finished += 1;
        }
    }
    for (finished[0..n_finished]) |sid| {
        _ = state.pending_bodies.remove(sid);
        ctx.streamEnded(sid);
    }
    return n_finished == finished.len;
}

/// Hand a request to the handler thread. Never blocks: when the queue is
/// full the stream is refused with RESOURCE_EXHAUSTED (MAX_PENDING_REQUESTS).
fn enqueue(ctx: *ConnReader, request: PendingRequest) void {
    if (ctx.queue.push(request)) return;
    warnCall(
        ctx.server,
        "connection request queue full ({d}); refusing stream {d}",
        .{ MAX_PENDING_REQUESTS, request.stream_id },
    );
    ctx.trans.endStreamWithStatus(
        request.stream_id,
        GRPC_STATUS_RESOURCE_EXHAUSTED,
        "server request queue full",
    ) catch {};
    ctx.release(request);
}

test "only unexpected accept errors in a row end the accept loop" {
    const max = GrpcServer.MAX_UNEXPECTED_ACCEPT_ERRORS;
    var errors: GrpcServer.AcceptErrors = .{};
    for (0..max) |_| try std.testing.expect(errors.next(error.ProcessFdQuotaExceeded) != null);
    for (0..max) |_| try std.testing.expect(errors.next(error.Unexpected) != null);
    // Another error in between starts the count again.
    try std.testing.expect(errors.next(error.ConnectionAborted) != null);
    for (0..max) |_| try std.testing.expect(errors.next(error.Unexpected) != null);
    try std.testing.expectEqual(null, errors.next(error.Unexpected));
}

test "text from a peer takes a bounded place in the log" {
    var out: [8192]u8 = undefined;
    const long: [3900]u8 = @splat(0xff);
    const text = try std.fmt.bufPrint(&out, "{f}", .{printable(&long)});
    try std.testing.expect(text.len <= 4 * MAX_METHOD_BYTES);
    try std.testing.expectEqualStrings("/a\\x0ab", try std.fmt.bufPrint(&out, "{f}", .{printable("/a\nb")}));
}

test "no address may take every connection by default" {
    for ([_][2]usize{ .{ 1024, 512 }, .{ 16, 8 }, .{ 3, 1 }, .{ 1, 1 } }) |case|
        try std.testing.expectEqual(case[1], GrpcServer.defaultPerAddress(case[0]));
}
