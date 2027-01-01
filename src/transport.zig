const std = @import("std");
const client_flow = @import("client_flow.zig");
const connections = @import("connections.zig");
const SendLimit = @import("send_limit.zig").SendLimit;
const compat = @import("compat.zig");
const net = std.Io.net;
const http2 = struct {
    pub const frame = @import("http2/frame.zig");
};

const request_body = @import("request_body.zig");

/// HTTP/2 client connection preface (RFC 7540 §3.5).
pub const HTTP2_PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub const TransportError = error{
    ConnectionClosed,
    InvalidHeader,
    PayloadTooLarge,
    CompressionNotSupported,
    Http2Error,
    MethodPathTooLong,
    AuthorityTooLong,
    /// Peer announced a DATA/HEADERS/etc. frame whose length exceeds the
    /// negotiated SETTINGS_MAX_FRAME_SIZE (RFC 7540 §6.5.2 / §4.2). The
    /// reader rejects the frame BEFORE allocating its payload buffer to
    /// avoid an unauthenticated memory amplification (closes I3).
    FrameSizeError,
    /// Peer declared (or streamed) a gRPC message larger than
    /// `max_recv_message_bytes`. Rejected BEFORE buffering the payload
    /// to prevent an unauthenticated memory-exhaustion DoS (closes
    /// NEW-1 / #43).
    MessageTooLarge,
    /// A header block (HEADERS + CONTINUATION fragments) exceeded
    /// MAX_HEADER_BLOCK_BYTES, or CONTINUATION sequencing violated
    /// RFC 7540 §6.10. Closes I5 (#48).
    HeaderBlockTooLarge,
    /// Huffman-coded HPACK string contained the EOS symbol, an unmapped
    /// code, invalid trailing padding, or overflowed the output buffer
    /// (RFC 7541 §5.2). Decoding fails closed. Closes I2 (#47).
    HuffmanDecodeError,
    ProtocolError,
    /// The peer ended the stream with a trailer-only HEADERS frame
    /// (END_STREAM, no DATA) before any gRPC message — e.g. a gRPC error
    /// status (UNIMPLEMENTED / UNAUTHENTICATED / handler error). The
    /// single-call client surfaces this instead of blocking forever.
    StreamEndedWithoutMessage,
};

/// Default SETTINGS_MAX_FRAME_SIZE per RFC 7540 §6.5.2 — every HTTP/2
/// implementation MUST accept frames at least this large; we apply it as
/// the inbound cap until the peer negotiates a larger value via SETTINGS.
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16384;

/// Default cap on a single inbound gRPC message (the de-facto gRPC
/// default, e.g. grpc-go's MaxRecvMsgSize). Closes NEW-1 (#43).
pub const DEFAULT_MAX_RECV_MESSAGE_BYTES: u32 = 4 * 1024 * 1024;

/// Cap on a reassembled header block (HEADERS + CONTINUATIONs). Matches
/// the SETTINGS_MAX_HEADER_LIST_SIZE we advertise (8192) — peers that
/// honour our SETTINGS never hit this. Closes I5 (#48).
pub const MAX_HEADER_BLOCK_BYTES: usize = 8192;

/// SETTINGS_MAX_HEADER_LIST_SIZE we advertise, and the largest decoded header
/// list we accept.
pub const ADVERTISED_MAX_HEADER_LIST_SIZE: u32 = 8192;

/// Max consecutive DATA/HEADERS frames the stream-id-filtered client
/// read paths will SKIP (frames belonging to other/completed streams)
/// before declaring the peer abusive. A single unary call legitimately
/// skips at most ~1 stale trailer; this generous cap bounds an
/// otherwise-unbounded skip loop where a malicious server streams frames
/// on a non-expected stream id forever (NEW-A / CWE-835 liveness DoS).
pub const MAX_SKIPPED_FRAMES: usize = 256;

/// HTTP/2 SETTINGS parameter ids (RFC 7540 §6.5.2).
pub const SETTINGS_HEADER_TABLE_SIZE: u16 = 0x01;
/// RFC 7540 §6.5.2.
const DEFAULT_HEADER_TABLE_SIZE: u32 = 4096;
pub const SETTINGS_ENABLE_PUSH: u16 = 0x02;
pub const SETTINGS_MAX_CONCURRENT_STREAMS: u16 = 0x03;
pub const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x04;
pub const SETTINGS_MAX_FRAME_SIZE: u16 = 0x05;
pub const SETTINGS_MAX_HEADER_LIST_SIZE: u16 = 0x06;

/// HTTP/2 connection error codes (RFC 7540 §7).
pub const HTTP2_ERROR_NO_ERROR: u32 = 0x00;
pub const HTTP2_ERROR_PROTOCOL_ERROR: u32 = 0x01;
pub const HTTP2_ERROR_FRAME_SIZE_ERROR: u32 = 0x06;
pub const HTTP2_ERROR_FLOW_CONTROL_ERROR: u32 = 0x03;
pub const HTTP2_ERROR_STREAM_CLOSED: u32 = 0x05;
pub const HTTP2_ERROR_REFUSED_STREAM: u32 = 0x07;
pub const HTTP2_ERROR_CANCEL: u32 = 0x08;
pub const HTTP2_ERROR_COMPRESSION_ERROR: u32 = 0x09;
pub const HTTP2_ERROR_ENHANCE_YOUR_CALM: u32 = 0x0b;

/// RFC 7540 §6.9.2 default initial window size for both connection and
/// new streams. Until the peer sends SETTINGS we assume this value.
pub const INITIAL_WINDOW_SIZE_DEFAULT: i32 = 65535;

/// What we ourselves advertise as SETTINGS_INITIAL_WINDOW_SIZE on
/// startup — gives streams a 1 MiB receive credit by default so a
/// well-behaved peer doesn't have to wait every 64 KiB for a
/// WINDOW_UPDATE round-trip.
pub const ADVERTISED_INITIAL_WINDOW_SIZE: i32 = 1024 * 1024;

/// Cap on the per-Transport flow-control table size. Stream ids above
/// this fall through to connection-window-only accounting; in practice
/// no real gRPC client opens >1024 concurrent streams on one TCP
/// connection.
pub const MAX_TRACKED_STREAMS: usize = 1024;

/// SETTINGS_MAX_CONCURRENT_STREAMS we advertise (and the server enforces,
/// RFC 7540 §5.1.2).
pub const ADVERTISED_MAX_CONCURRENT_STREAMS: u32 = 100;

/// Build the HPACK-encoded HEADERS payload for a CLIENT request. The
/// caller owns the returned slice and must free it with `allocator`.
///
/// Header order (RFC 7541 + gRPC over HTTP/2):
///   :method POST                  -> indexed static idx 3      (0x83)
///   :scheme http                  -> indexed static idx 6      (0x86)
///   :path <method_path>           -> LIE name idx 4 (0x44) + literal
///   :authority <authority>        -> LIE name idx 1 (0x41) + literal
///   content-type application/grpc -> LIE name idx 31 (0x5f) + literal
///   te trailers                   -> LIE literal name (0x40) + "te" + "trailers"
///
/// Phase 1: paths and authorities are short, so we only encode 7-bit-prefix
/// varints (length < 128). Longer values yield error.MethodPathTooLong /
/// error.AuthorityTooLong rather than silently mis-encoding.
pub fn writeRequestHeaders(
    allocator: std.mem.Allocator,
    method_path: []const u8,
    authority: []const u8,
) ![]u8 {
    return writeRequestHeadersWithMetadata(allocator, method_path, authority, null);
}

/// Number of bytes needed to encode `value` as an HPACK 7-bit-prefix
/// integer (RFC 7541 §5.1) starting at the prefix byte. Used to size
/// length fields for HPACK string literals (the prefix is the H-bit +
/// 7-bit length form).
fn hpackInt7Len(value: usize) usize {
    if (value < 127) return 1;
    var n = value - 127;
    var bytes: usize = 2; // prefix byte + at least one continuation
    while (n >= 128) : (n >>= 7) bytes += 1;
    return bytes;
}

/// Encode `value` as an HPACK 7-bit-prefix integer into `out`. Returns
/// the number of bytes written. Caller must pass `prefix_high_bits`
/// (the bits ORed into the first byte's top, e.g. 0x00 for plain string
/// length, since the H-bit-clear form is the only one we emit).
fn hpackInt7Encode(out: []u8, prefix_high_bits: u8, value: usize) usize {
    if (value < 127) {
        out[0] = prefix_high_bits | @as(u8, @intCast(value));
        return 1;
    }
    out[0] = prefix_high_bits | 0x7F; // 7-bit prefix saturated
    var n = value - 127;
    var i: usize = 1;
    while (n >= 128) : (n >>= 7) {
        out[i] = @as(u8, @intCast((n & 0x7F) | 0x80));
        i += 1;
    }
    out[i] = @as(u8, @intCast(n));
    i += 1;
    return i;
}

/// Like `writeRequestHeaders` but also encodes per-RPC metadata after the
/// canonical request headers. Each metadata entry is emitted as an HPACK
/// Literal-with-Incremental-Indexing header with a literal name (0x40
/// prefix, length-prefixed name, length-prefixed value), `authorization`
/// as a never-indexed one (0x10 prefix).
///
/// Closes GAP-0002: prior to this helper the legacy `GrpcClient.call`
/// constructed a `headers` map but threw it away — `authorization` and
/// any other client-supplied metadata never reached the wire.
///
/// Names and values longer than 126 bytes are encoded with multi-byte
/// HPACK 7-bit-prefix varints (RFC 7541 §5.1). This is required for JWT
/// authorization values, which are typically ~150+ bytes.
///
/// Caller owns the returned slice.
pub fn writeRequestHeadersWithMetadata(
    allocator: std.mem.Allocator,
    method_path: []const u8,
    authority: []const u8,
    metadata: ?*const std.StringHashMapUnmanaged([]const u8),
) ![]u8 {
    if (method_path.len > 126) return TransportError.MethodPathTooLong;
    if (authority.len > 126) return TransportError.AuthorityTooLong;

    const ctype_value = "application/grpc";

    // Compute final size up-front to allocate exactly once.
    //   2 (indexed :method, :scheme) + 2 (LIE :path header byte + len) + path
    //   + 2 (:authority) + authority + 2 (content-type) + ctype
    //   + 13 (te trailers fixed bytes)
    var total: usize = 2 + (2 + method_path.len) + (2 + authority.len) + (2 + ctype_value.len) + 13;
    if (metadata) |m| {
        var it = m.iterator();
        while (it.next()) |entry| {
            const name = entry.key_ptr.*;
            const value = entry.value_ptr.*;
            total += 1 // 0x40 prefix
                + hpackInt7Len(name.len) + name.len + hpackInt7Len(value.len) + value.len;
        }
    }

    var out = try allocator.alloc(u8, total);
    errdefer allocator.free(out);

    var i: usize = 0;

    // :method POST -> indexed static index 3 (0x80 | 3)
    out[i] = 0x83;
    i += 1;
    // :scheme http -> indexed static index 6 (0x80 | 6)
    out[i] = 0x86;
    i += 1;

    // :path -> LIE name idx 4 (0x40 | 4)
    out[i] = 0x44;
    i += 1;
    out[i] = @intCast(method_path.len);
    i += 1;
    @memcpy(out[i .. i + method_path.len], method_path);
    i += method_path.len;

    // :authority -> LIE name idx 1 (0x40 | 1)
    out[i] = 0x41;
    i += 1;
    out[i] = @intCast(authority.len);
    i += 1;
    @memcpy(out[i .. i + authority.len], authority);
    i += authority.len;

    // content-type -> LIE name idx 31 (0x40 | 31)
    out[i] = 0x5f;
    i += 1;
    out[i] = @intCast(ctype_value.len);
    i += 1;
    @memcpy(out[i .. i + ctype_value.len], ctype_value);
    i += ctype_value.len;

    // te trailers -> LIE literal name (0x40), name "te", value "trailers"
    out[i] = 0x40;
    i += 1;
    out[i] = 0x02;
    i += 1;
    out[i] = 't';
    out[i + 1] = 'e';
    i += 2;
    out[i] = 0x08;
    i += 1;
    @memcpy(out[i .. i + 8], "trailers");
    i += 8;

    // Append per-RPC metadata as LIE literal-name headers.
    if (metadata) |m| {
        var it = m.iterator();
        while (it.next()) |entry| {
            const name = entry.key_ptr.*;
            const value = entry.value_ptr.*;
            // Literal name (name index 0), with indexing. A token must not
            // enter anybody's table (RFC 7541 §7.1.3): never indexed.
            out[i] = if (std.mem.eql(u8, name, "authorization")) 0x10 else 0x40;
            i += 1;
            i += hpackInt7Encode(out[i..], 0x00, name.len);
            @memcpy(out[i .. i + name.len], name);
            i += name.len;
            i += hpackInt7Encode(out[i..], 0x00, value.len);
            @memcpy(out[i .. i + value.len], value);
            i += value.len;
        }
    }

    std.debug.assert(i == total);
    return out;
}

/// HPACK dynamic table entry for tracking :path values across requests.
const HpackDynEntry = struct {
    is_path: bool = false,
    path: [128]u8 = .{0} ** 128,
    path_len: usize = 0,
};

const HPACK_DYN_MAX = 128;

/// I/O abstraction for TLS-wrapped connections.
/// The caller provides opaque context and function pointers for read/write/close.
pub const TlsIo = struct {
    ctx: *anyopaque,
    read_fn: *const fn (*anyopaque, []u8) anyerror!usize,
    write_fn: *const fn (*anyopaque, []const u8) anyerror!usize,
    close_fn: *const fn (*anyopaque) void,
};

/// Best-effort socket tuning for RPC traffic: disable Nagle
/// (TCP_NODELAY) for latency and enable TCP keepalive so dead peers
/// are eventually reaped. Failures are ignored — these are
/// optimizations, not correctness requirements, and not every
/// platform/socket supports them. Closes NW-5 (#32).
pub fn setRpcSocketOptions(handle: std.posix.socket_t) void {
    if (@import("builtin").os.tag == .windows) return;
    const one = std.mem.toBytes(@as(c_int, 1));
    std.posix.setsockopt(handle, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, &one) catch {};
    std.posix.setsockopt(handle, std.posix.SOL.SOCKET, std.posix.SO.KEEPALIVE, &one) catch {};
}

/// Pre-encoded HPACK payload for the gRPC server response HEADERS:
///   :status: 200                           (static index 8 -> 0x88)
///   content-type: application/grpc         (LIE name index 31 -> 0x5f, len 16)
///
/// Hoisted out of the duplicated literals previously embedded in
/// `writeStreamMessage` and `writeMessageOnStream` (closes M1 partially —
/// see GAP_ANALYSIS.md). Both call sites now reference this constant so a
/// future change to the response header set has exactly one site to update.
pub const RESPONSE_HEADERS_BYTES = [_]u8{
    0x88, // :status: 200
    0x40 | 31, // content-type LIE name index 31
    16, // value length
    'a',
    'p',
    'p',
    'l',
    'i',
    'c',
    'a',
    't',
    'i',
    'o',
    'n',
    '/',
    'g',
    'r',
    'p',
    'c',
};

/// Pre-encoded HPACK trailer payload for a successful gRPC response:
///   grpc-status: 0   (LIE literal-name 0x40, name "grpc-status", value "0")
/// Hoisted from the duplicated literals in `endStream` and
/// `writeMessageOnStream` (closes quality M2).
pub const OK_TRAILERS_BYTES = [_]u8{
    0x40, 11, 'g', 'r', 'p', 'c', '-', 's', 't', 'a', 't', 'u', 's', 1, '0',
};

/// Decoded gRPC 5-byte message prefix (compression flag + u32 length).
pub const GrpcPrefix = struct { compressed: bool, msg_len: u32 };

/// Encode the gRPC length prefix (flag byte 0 = uncompressed) into
/// `out[0..5]`. Single definition for the three write paths (closes M3).
pub fn encodeGrpcPrefix(out: *[5]u8, msg_len: u32) void {
    out[0] = 0;
    out[1] = @intCast((msg_len >> 24) & 0xFF);
    out[2] = @intCast((msg_len >> 16) & 0xFF);
    out[3] = @intCast((msg_len >> 8) & 0xFF);
    out[4] = @intCast(msg_len & 0xFF);
}

/// Decode and validate a gRPC 5-byte message prefix. The compression
/// flag byte MUST be 0 or 1 (gRPC over HTTP/2 spec); anything else is
/// a framing error (closes I6 / #49). Closes M4: single definition for
/// the three read paths.
pub fn decodeGrpcPrefix(buf: []const u8) error{InvalidGrpcPrefix}!GrpcPrefix {
    if (buf.len < 5) return error.InvalidGrpcPrefix;
    if (buf[0] > 1) return error.InvalidGrpcPrefix;
    const msg_len = (@as(u32, buf[1]) << 24) |
        (@as(u32, buf[2]) << 16) |
        (@as(u32, buf[3]) << 8) |
        @as(u32, buf[4]);
    return .{ .compressed = buf[0] == 1, .msg_len = msg_len };
}

/// Default time limit of a client for the server's part of the handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT_NS: u64 = 30 * std.time.ns_per_s;

/// See `Transport.before_goaway`. `run` is called by the thread that sends
/// the GOAWAY, once for each.
pub const BeforeGoaway = struct {
    ctx: *anyopaque,
    run: *const fn (ctx: *anyopaque) u31,
};

pub const Transport = struct {
    stream: net.Stream,
    io: std.Io,
    tls_io: ?TlsIo = null,
    allocator: std.mem.Allocator,
    /// Track the stream ID from the client's HEADERS frame for responses
    last_stream_id: u31,
    /// Stream on which response HEADERS went out last, and whose trailers are
    /// still to come. A connection has one handler, which answers one stream
    /// at a time. Guarded by `write_mutex`.
    answering_sid: u31 = 0,
    /// The peer's header table is smaller than the default. The next header
    /// block must begin with the size this side uses (RFC 7541 §4.2).
    announce_table_size: std.atomic.Value(bool) = .init(false),
    /// Asked for the last stream id of a GOAWAY before it is sent. A server
    /// sets it: it must name the highest call that may have been processed,
    /// and start none after that. Without it `last_stream_id` is sent.
    before_goaway: ?BeforeGoaway = null,
    /// HTTP/2 `:authority` header value used by client write paths.
    /// Heap-allocated via `allocator.dupe`; freed in `deinit`. For server
    /// transports this is an empty slice and unused.
    authority: []const u8 = "",
    /// The gRPC method path extracted from the last HEADERS frame (e.g. "/geode.GeodeService/Handshake")
    last_method: [256]u8 = .{0} ** 256,
    last_method_len: usize = 0,
    /// The `authorization` header value extracted from the last HEADERS
    /// frame. Empty when absent. Bounded buffer — values longer than
    /// `last_authorization.len` are truncated; the auth gate then rejects
    /// the truncated form on signature mismatch (still safe). Closes
    /// GAP-0001 when consumed by the server's auth gate.
    last_authorization: [1024]u8 = .{0} ** 1024,
    last_authorization_len: usize = 0,
    /// HPACK dynamic table (ring buffer, newest entry at hpack_dyn_head)
    hpack_dyn: [HPACK_DYN_MAX]HpackDynEntry = [_]HpackDynEntry{.{}} ** HPACK_DYN_MAX,
    hpack_dyn_count: usize = 0,
    hpack_dyn_head: usize = 0,
    /// Serializes byte-level writes to the socket. Multi-frame sequences
    /// (HEADERS+DATA+TRAILERS) acquire this once for the whole sequence so
    /// frames from different threads cannot interleave on the wire. The
    /// reader-thread side of `ClientMux` also acquires this briefly when
    /// sending control-frame ACKs (SETTINGS, PING).
    ///
    /// Uses `std.Io.Mutex` (Zig 0.16's IO-aware primitive) and the
    /// `*Uncancelable` variants because cancelling a half-written frame on
    /// the wire would desynchronize the peer.
    write_mutex: std.Io.Mutex = .init,
    /// Largest frame length WE accept from the peer on inbound reads.
    /// This is OUR advertised SETTINGS_MAX_FRAME_SIZE and is never
    /// modified by peer SETTINGS — per RFC 7540 §6.5.2 the peer's value
    /// governs what the PEER accepts, not what we must accept.
    /// Closes NEW-2 (#44): previously the peer could raise this to
    /// 16 MiB and amplify per-frame allocations ~1000x. (Also closes I3.)
    max_frame_size: u32 = DEFAULT_MAX_FRAME_SIZE,
    /// Largest frame length the PEER accepts (their advertised
    /// SETTINGS_MAX_FRAME_SIZE). Used only to size outbound DATA
    /// fragmentation in `writeDataFragmentedLocked`.
    peer_max_frame_size: u32 = DEFAULT_MAX_FRAME_SIZE,
    /// Largest single gRPC message we will assemble from inbound DATA
    /// frames. Embedders may raise this per-transport before serving.
    /// Closes NEW-1 (#43).
    max_recv_message_bytes: u32 = DEFAULT_MAX_RECV_MESSAGE_BYTES,
    /// Connection-level send window. Decremented when we transmit DATA;
    /// incremented when peer sends WINDOW_UPDATE on stream 0 (§6.9).
    conn_send_window: i32 = INITIAL_WINDOW_SIZE_DEFAULT,
    /// Connection-level receive window. Decremented as we consume
    /// inbound DATA; we restore credit by emitting WINDOW_UPDATE on
    /// stream 0 once it falls below threshold.
    conn_recv_window: i32 = INITIAL_WINDOW_SIZE_DEFAULT,
    /// Currently advertised initial window size for new streams. We
    /// announce ADVERTISED_INITIAL_WINDOW_SIZE in our SETTINGS so peers
    /// know they can send us up to that many octets per stream before a
    /// WINDOW_UPDATE.
    our_initial_window_size: i32 = ADVERTISED_INITIAL_WINDOW_SIZE,
    /// The peer-advertised SETTINGS_INITIAL_WINDOW_SIZE value last seen.
    /// Used to compute the §6.9.2 delta when peer sends a fresh SETTINGS.
    peer_initial_window_size: i32 = INITIAL_WINDOW_SIZE_DEFAULT,
    /// Per-stream send and receive windows. Tracked here (rather than on
    /// the legacy stream.Stream) so flow-control state is reachable from
    /// the Transport's read/write loops without a parallel hash map per
    /// connection. Heap-allocated to keep the Transport struct itself
    /// small enough for a 512 KiB pthread stack (CC-4). Indexed by stream
    /// id up to MAX_TRACKED_STREAMS; `high_streams` holds the state of the
    /// streams with higher ids.
    stream_send_windows: []i32 = &[_]i32{},
    stream_recv_windows: []i32 = &[_]i32{},
    /// SONNY-1838: per-stream "this stream was reset" flags, by the peer or
    /// by us, parallel to the window arrays. Set under
    /// `flow_mutex` by the connection's reader thread via `markStreamReset`
    /// and read under the same lock inside `reserveSendCredit`, so a handler
    /// parked on that stream's send credit is released with the stream-scoped
    /// `error.StreamReset` (NOT the connection-scoped `error.PeerGone`) the
    /// instant its stream is reset. HTTP/2 stream ids are monotonic and never
    /// reused on a connection, so a flag once set stays valid for that id.
    stream_reset: []bool = &[_]bool{},
    /// Flow-control state of the live streams whose id is past the arrays
    /// above. An entry lives from `trackStream` to `untrackStream`; for a
    /// request of ours, until both sides have ended the stream. Guarded by
    /// `flow_mutex`.
    high_streams: std.AutoHashMapUnmanaged(u31, HighStream) = .empty,
    /// Coordinates blocking writers waiting for additional send-window
    /// credit (peer sent WINDOW_UPDATE) without busy-spinning.
    ///
    /// Implemented as a futex over `flow_epoch` (incremented on every
    /// credit) rather than `std.Io.Condition` because Zig 0.16's
    /// Condition does not expose a timed-wait variant, and we need a
    /// bounded wait to mitigate a slow-loris peer that opens streams
    /// but never advertises credit (closes GAP-FU-002). The writer
    /// side reads `flow_epoch` under `flow_mutex`, releases the mutex,
    /// then `futexWaitTimeout`s on `flow_epoch` for the configured
    /// timeout (`flow_credit_timeout_ns`). The credit side bumps
    /// `flow_epoch` (under the same mutex) and `futexWake`s every
    /// blocked writer.
    flow_mutex: std.Io.Mutex = .init,
    flow_epoch: std.atomic.Value(u32) = .init(0),
    /// Maximum time a writer thread will park in `reserveSendCredit`
    /// waiting for the peer to advertise send-window credit before
    /// giving up with `error.FlowControlTimeout`. On timeout the writer
    /// emits `RST_STREAM (FLOW_CONTROL_ERROR)` for the offending
    /// stream and propagates the error to its caller. A value of `0`
    /// disables the timeout entirely (legacy behaviour: park forever).
    /// A message sent in portions may wait this long for each, within the
    /// limit for the whole message (`send_limit.zig`).
    /// Default 30s -- long enough that legitimate large unary calls
    /// and server-streaming responses on a healthy peer complete
    /// without false positives, short enough that a deliberate slow-
    /// loris peer can't pin a writer thread for the lifetime of the
    /// process. Closes GAP-FU-002.
    flow_credit_timeout_ns: u64 = 30 * std.time.ns_per_s,
    /// SONNY-1568: set once, under `flow_mutex`, by whoever owns the
    /// connection's read side when the peer is known to be gone (for the
    /// server that is the per-connection reader thread on its way out; see
    /// `markPeerGone`). Guarded by `flow_mutex` so it participates in the
    /// same lost-wakeup-free protocol as the send windows: the flag is set
    /// and `flow_epoch` bumped under one lock, and `reserveSendCredit`
    /// re-reads it under that lock on entry and after every wake.
    ///
    /// Without it a handler parked on send credit is invisible to the
    /// reader's exit (the reader only closes the request queue, which the
    /// writer is not waiting on) and sleeps out the whole
    /// `flow_credit_timeout_ns` -- up to 30 s of a held admission-control
    /// permit and an unjoinable connection thread.
    peer_gone: bool = false,
    /// When set: holds the monotonic milliseconds at which the socket write
    /// that is running now began, or 0. The server watches it.
    write_since_ms: ?*std.atomic.Value(i64) = null,

    /// Monotonic nanoseconds (`compat.nanoTimestamp`) after which a read
    /// fails with `error.DeadlineExceeded`. For plaintext connections read by
    /// one thread.
    read_deadline_ns: ?i128 = null,

    /// Frames of responses that arrived while a request was being sent by the
    /// thread that also reads (`request_body.zig`). `readFrame` returns them
    /// first. `pending_next` is the index of the oldest one.
    pending: std.ArrayList(RawFrame) = .empty,
    pending_next: usize = 0,
    pending_bytes: usize = 0,
    /// A GOAWAY arrived while a request was being sent by that thread. No
    /// other stream may be opened.
    goaway_received: bool = false,

    /// Most bytes given to the socket at once, so that `write_since_ms` tells
    /// a slow peer from one that has stopped reading.
    pub const WRITE_CHUNK_BYTES = 64 * 1024;

    const HighStream = struct {
        send: i32,
        recv: i32 = ADVERTISED_INITIAL_WINDOW_SIZE,
        reset: bool = false,
        /// Set for a request of ours: which side has ended the stream. The
        /// entry goes when both have.
        ends: ?struct { sent: bool = false, received: bool = false } = null,
    };

    /// Set up flow control for a stream that is being opened. Pair it with
    /// `untrackStream`.
    pub fn trackStream(self: *Transport, stream_id: u31) std.mem.Allocator.Error!void {
        if (stream_id < self.stream_send_windows.len) return;
        self.flow_mutex.lockUncancelable(self.io);
        defer self.flow_mutex.unlock(self.io);
        try self.high_streams.put(self.allocator, stream_id, .{ .send = self.peer_initial_window_size });
    }

    /// `trackStream` for a request of ours, whose entry goes by itself.
    fn trackRequest(self: *Transport, stream_id: u31) std.mem.Allocator.Error!void {
        try self.trackStream(stream_id);
        self.flow_mutex.lockUncancelable(self.io);
        defer self.flow_mutex.unlock(self.io);
        if (self.high_streams.getPtr(stream_id)) |s| s.ends = .{};
    }

    fn noteStreamEnd(self: *Transport, stream_id: u31, side: enum { sent, received }) void {
        if (stream_id < self.stream_send_windows.len) return;
        self.flow_mutex.lockUncancelable(self.io);
        defer self.flow_mutex.unlock(self.io);
        const stream = self.high_streams.getPtr(stream_id) orelse return;
        if (stream.ends) |*ends| {
            switch (side) {
                .sent => ends.sent = true,
                .received => ends.received = true,
            }
            if (ends.sent and ends.received) _ = self.high_streams.remove(stream_id);
        }
    }

    /// The stream is finished; nothing is sent on it any more.
    pub fn untrackStream(self: *Transport, stream_id: u31) void {
        self.flow_mutex.lockUncancelable(self.io);
        defer self.flow_mutex.unlock(self.io);
        _ = self.high_streams.remove(stream_id);
    }

    /// The stream's window, or null when the stream has none (any more).
    /// Caller holds `flow_mutex`, also for the two below.
    fn sendWindowLocked(self: *Transport, stream_id: u31) ?*i32 {
        if (stream_id == 0) return null;
        if (stream_id < self.stream_send_windows.len) return &self.stream_send_windows[stream_id];
        return if (self.high_streams.getPtr(stream_id)) |s| &s.send else null;
    }

    fn recvWindowLocked(self: *Transport, stream_id: u31) ?*i32 {
        if (stream_id == 0) return &self.conn_recv_window;
        if (stream_id < self.stream_recv_windows.len) return &self.stream_recv_windows[stream_id];
        return if (self.high_streams.getPtr(stream_id)) |s| &s.recv else null;
    }

    fn resetFlagLocked(self: *Transport, stream_id: u31) ?*bool {
        if (stream_id == 0) return null;
        if (stream_id < self.stream_reset.len) return &self.stream_reset[stream_id];
        return if (self.high_streams.getPtr(stream_id)) |s| &s.reset else null;
    }

    fn isResetLocked(self: *Transport, stream_id: u31) bool {
        return if (self.resetFlagLocked(stream_id)) |flag| flag.* else false;
    }

    /// Allocate the per-stream flow-control arrays on the heap. Used by
    /// every init path so the embedded slices are non-empty and indexable.
    fn allocStreamWindows(allocator: std.mem.Allocator) !struct { send: []i32, recv: []i32, reset: []bool } {
        const send = try allocator.alloc(i32, MAX_TRACKED_STREAMS);
        errdefer allocator.free(send);
        const recv = try allocator.alloc(i32, MAX_TRACKED_STREAMS);
        errdefer allocator.free(recv);
        const reset = try allocator.alloc(bool, MAX_TRACKED_STREAMS);
        errdefer allocator.free(reset);
        @memset(send, INITIAL_WINDOW_SIZE_DEFAULT);
        @memset(recv, INITIAL_WINDOW_SIZE_DEFAULT);
        @memset(reset, false);
        return .{ .send = send, .recv = recv, .reset = reset };
    }

    pub fn initClient(allocator: std.mem.Allocator, io: std.Io, stream_: net.Stream, authority: []const u8) !Transport {
        return initClientWithTimeout(allocator, io, stream_, authority, DEFAULT_HANDSHAKE_TIMEOUT_NS);
    }

    /// `handshake_timeout_ns`: how long the server may take for its part of
    /// the handshake; then `error.DeadlineExceeded`. 0: no limit.
    pub fn initClientWithTimeout(allocator: std.mem.Allocator, io: std.Io, stream_: net.Stream, authority: []const u8, handshake_timeout_ns: u64) !Transport {
        const authority_owned = try allocator.dupe(u8, authority);
        errdefer allocator.free(authority_owned);
        const windows = try allocStreamWindows(allocator);
        errdefer allocator.free(windows.send);
        errdefer allocator.free(windows.recv);
        errdefer allocator.free(windows.reset);

        var trans = Transport{
            .stream = stream_,
            .io = io,
            .allocator = allocator,
            .last_stream_id = 1,
            .authority = authority_owned,
            .stream_send_windows = windows.send,
            .stream_recv_windows = windows.recv,
            .stream_reset = windows.reset,
        };

        if (handshake_timeout_ns > 0)
            trans.read_deadline_ns = compat.nanoTimestamp() + handshake_timeout_ns;
        try trans.setupHttp2Client();
        trans.read_deadline_ns = null;

        return trans;
    }

    pub fn initServer(allocator: std.mem.Allocator, io: std.Io, stream_: net.Stream) !Transport {
        const authority_owned = try allocator.dupe(u8, "");
        errdefer allocator.free(authority_owned);
        const windows = try allocStreamWindows(allocator);
        errdefer allocator.free(windows.send);
        errdefer allocator.free(windows.recv);
        errdefer allocator.free(windows.reset);

        var trans = Transport{
            .stream = stream_,
            .io = io,
            .allocator = allocator,
            .last_stream_id = 1,
            .authority = authority_owned,
            .stream_send_windows = windows.send,
            .stream_recv_windows = windows.recv,
            .stream_reset = windows.reset,
        };

        try trans.setupHttp2Server();

        return trans;
    }

    pub fn initServerTls(allocator: std.mem.Allocator, io: std.Io, stream_: net.Stream, tls_io_: TlsIo) !Transport {
        const authority_owned = try allocator.dupe(u8, "");
        errdefer allocator.free(authority_owned);
        const windows = try allocStreamWindows(allocator);
        errdefer allocator.free(windows.send);
        errdefer allocator.free(windows.recv);
        errdefer allocator.free(windows.reset);

        var trans = Transport{
            .stream = stream_,
            .io = io,
            .tls_io = tls_io_,
            .allocator = allocator,
            .last_stream_id = 1,
            .authority = authority_owned,
            .stream_send_windows = windows.send,
            .stream_recv_windows = windows.recv,
            .stream_reset = windows.reset,
        };
        // If setup fails, close the TLS connection to avoid leaking the
        // SSL object and SslConn allocation.
        errdefer tls_io_.close_fn(tls_io_.ctx);

        try trans.setupHttp2Server();

        return trans;
    }

    fn ioRead(self: *Transport, buf: []u8) !usize {
        if (self.tls_io) |tio| return tio.read_fn(tio.ctx, buf);
        var bufs = [_][]u8{buf};
        return self.io.vtable.netRead(self.io.userdata, self.stream.socket.handle, &bufs);
    }

    /// Write all of `data`; a socket may take less than it is offered.
    /// Caller MUST hold `write_mutex`.
    fn ioWriteLocked(self: *Transport, data: []const u8) !void {
        var rest = data;
        defer if (self.write_since_ms) |since| since.store(0, .release);
        while (rest.len > 0) {
            if (self.write_since_ms) |since| since.store(connections.nowMs(), .release);
            const n = try self.ioWriteSome(rest[0..@min(rest.len, WRITE_CHUNK_BYTES)]);
            if (n == 0) return TransportError.ConnectionClosed;
            rest = rest[n..];
        }
    }

    fn ioWriteSome(self: *Transport, data: []const u8) !usize {
        if (self.tls_io) |tio| return tio.write_fn(tio.ctx, data);
        // `std.Io.Threaded.netWritePosix` indexes `data[data.len - 1]`
        // unconditionally, so passing `&.{}` as the additional-buffers
        // slice triggers an integer underflow panic. Pass `data` itself
        // as the trailing pattern with splat=1; the function then writes
        // the empty header followed by `data` exactly once, which is the
        // semantics this method needs.
        const trailing = [_][]const u8{data};
        return self.io.vtable.netWrite(self.io.userdata, self.stream.socket.handle, "", &trailing, 1);
    }

    /// Socket write that takes the write_mutex internally. Used by
    /// callers that emit a single self-contained chunk (the HTTP/2 preface,
    /// for example) where atomicity with surrounding frames isn't required.
    fn ioWrite(self: *Transport, data: []const u8) !void {
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        return self.ioWriteLocked(data);
    }

    fn ioClose(self: *Transport) void {
        if (self.tls_io) |tio| tio.close_fn(tio.ctx);
        self.stream.close(self.io);
    }

    pub fn deinit(self: *Transport) void {
        self.allocator.free(self.authority);
        if (self.stream_send_windows.len > 0) self.allocator.free(self.stream_send_windows);
        if (self.stream_recv_windows.len > 0) self.allocator.free(self.stream_recv_windows);
        if (self.stream_reset.len > 0) self.allocator.free(self.stream_reset);
        for (self.pending.items[self.pending_next..]) |frame| self.allocator.free(frame.payload);
        self.pending.deinit(self.allocator);
        self.high_streams.deinit(self.allocator);
        self.ioClose();
    }

    /// Allocate the next CLIENT-initiated stream id (odd, monotonically
    /// increasing per RFC 7540 §5.1.1) for the single-call client path,
    /// advancing `last_stream_id`. Returns error.StreamIdExhausted rather
    /// than wrapping (a wrap would collide with a live/closed stream).
    pub fn nextClientStreamId(self: *Transport) error{StreamIdExhausted}!u31 {
        const sid = self.last_stream_id;
        if (sid > std.math.maxInt(u31) - 2) return error.StreamIdExhausted;
        self.last_stream_id = sid + 2;
        return sid;
    }

    fn setupHttp2Client(self: *Transport) !void {
        // Client sends HTTP/2 connection preface
        try self.ioWrite(HTTP2_PREFACE);

        // Send initial SETTINGS frame advertising our non-default values
        // (INITIAL_WINDOW_SIZE, MAX_FRAME_SIZE, MAX_CONCURRENT_STREAMS,
        // MAX_HEADER_LIST_SIZE) — closes GAP-0004 / NW-1.
        const body = try buildInitialSettingsBody(self.allocator);
        defer self.allocator.free(body);
        try self.writeFrame(.SETTINGS, 0, 0, body);

        // Immediately credit the connection-level recv window from the
        // RFC default (65535) up to ADVERTISED_INITIAL_WINDOW_SIZE so a
        // single big request doesn't have to interleave WINDOW_UPDATE
        // round-trips with the application's write→read pattern. This
        // is what mainline implementations (grpc-go, h2load, nghttp2)
        // do at startup.
        try self.bumpConnectionRecvWindow();

        // Drain server's initial control frames (SETTINGS, ACK,
        // WINDOW_UPDATE) before returning. The single-threaded
        // GrpcClient writes the entire request before reading any
        // response, so we MUST seed conn_send_window from the server's
        // bump WINDOW_UPDATE before the first DATA write blocks. The
        // legacy multiplexed ClientMux already runs a reader thread
        // and would have processed these asynchronously.
        try self.consumeInitialServerFrames();
    }

    /// Best-effort drain of the server's initial control frames after
    /// the SETTINGS exchange. We need to consume:
    ///   * server SETTINGS (non-ACK)  — applies INITIAL_WINDOW_SIZE etc.
    ///   * SETTINGS ACK                — for our SETTINGS
    ///   * server WINDOW_UPDATE        — credits our conn_send_window
    ///
    /// The relative ordering of ACK vs. the server's own non-ACK
    /// SETTINGS / WINDOW_UPDATE isn't guaranteed: a server might emit
    /// its SETTINGS, then ACK ours, then send WINDOW_UPDATE — so we
    /// can't stop on the ACK or we lose the credit. But the
    /// WINDOW_UPDATE is OPTIONAL: grpc-go (and any peer that keeps the
    /// RFC 7540 default 65535-octet connection window) never sends one,
    /// and waiting for it hung every call against a Go server (interop
    /// go×zig). So once SETTINGS + ACK are in, we only take what has already
    /// arrived. Whoever reads during a request takes in the rest. A frame
    /// that does not belong here is kept for `readFrame`.
    fn consumeInitialServerFrames(self: *Transport) !void {
        var got_ack = false;
        var got_settings = false;
        var got_window_update = false;
        var max_frames: u8 = 16;
        while (max_frames > 0 and !(got_ack and got_settings and got_window_update)) : (max_frames -= 1) {
            if (got_ack and got_settings and !self.peerBytesPending(0)) break;
            const frame = try self.readFrame();
            var keep = false;
            defer if (!keep) self.allocator.free(frame.payload);
            switch (frame.frame_type) {
                @intFromEnum(http2.frame.FrameType.SETTINGS) => {
                    const is_ack = (frame.flags & 0x1) != 0;
                    if (is_ack) {
                        got_ack = true;
                    } else {
                        got_settings = true;
                        try client_flow.settings(self, frame.payload);
                        // ACK the server's SETTINGS.
                        try self.writeFrame(.SETTINGS, 0x1, 0, &.{});
                    }
                },
                @intFromEnum(http2.frame.FrameType.WINDOW_UPDATE) => {
                    got_window_update = true;
                    _ = try client_flow.windowUpdate(self, frame);
                },
                @intFromEnum(http2.frame.FrameType.PING) => {
                    const is_ack = (frame.flags & 0x1) != 0;
                    if (!is_ack) {
                        var ping_data: [8]u8 = .{0} ** 8;
                        const copy_len = @min(frame.payload.len, 8);
                        @memcpy(ping_data[0..copy_len], frame.payload[0..copy_len]);
                        try self.writeFrame(.PING, 0x1, 0, ping_data[0..copy_len]);
                    }
                },
                // The server takes no call on this connection.
                @intFromEnum(http2.frame.FrameType.GOAWAY) => return error.GoAway,
                else => {
                    // Unexpected frame this early; let the application
                    // handle it on the next read.
                    try self.keepForReader(frame);
                    keep = true;
                    break;
                },
            }
        }
    }

    /// True when the peer has bytes ready to read within `timeout_ms`.
    /// TLS transports buffer internally, so they conservatively report
    /// false (no extra read) rather than risk blocking on the raw socket.
    pub fn peerBytesPending(self: *Transport, timeout_ms: i32) bool {
        if (self.tls_io != null) return false;
        if (@import("builtin").os.tag == .windows) {
            // Zig 0.16 does not expose WSAPoll; mirror winsock2.h's ABI.
            const WinsockPoll = struct {
                const PollFd = extern struct {
                    fd: std.Io.net.Socket.Handle,
                    events: i16,
                    revents: i16,
                };
                extern "ws2_32" fn WSAPoll(fds: [*]PollFd, count: u32, timeout: i32) callconv(.winapi) i32;
            };
            const readable: i16 = 0x0100; // POLLRDNORM
            var fds = [_]WinsockPoll.PollFd{.{
                .fd = self.stream.socket.handle,
                .events = readable,
                .revents = 0,
            }};
            const n = WinsockPoll.WSAPoll(&fds, 1, timeout_ms);
            return n > 0;
        }
        var fds = [_]std.posix.pollfd{.{
            .fd = self.stream.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const n = std.posix.poll(&fds, timeout_ms) catch return false;
        // Also when the connection has ended: the read reports it.
        return n > 0;
    }

    /// Read exactly `buf.len` bytes from the stream, handling partial reads.
    fn readExact(self: *Transport, buf: []u8) !void {
        var total: usize = 0;
        while (total < buf.len) {
            if (self.read_deadline_ns) |deadline| try self.awaitReadable(deadline);
            const n = try self.ioRead(buf[total..]);
            if (n == 0) return TransportError.ConnectionClosed;
            total += n;
        }
    }

    pub fn awaitReadable(self: *Transport, deadline: i128) error{DeadlineExceeded}!void {
        if (self.tls_io != null) return;
        while (true) {
            const left_ns = deadline - compat.nanoTimestamp();
            if (left_ns <= 0) return error.DeadlineExceeded;
            const left_ms = @divTrunc(left_ns, std.time.ns_per_ms) + 1;
            if (self.peerBytesPending(@intCast(@min(left_ms, 60_000)))) return;
        }
    }

    /// Decoded HTTP/2 frame header + owned payload. The `payload` slice is
    /// allocated via the Transport's allocator and the caller is responsible
    /// for freeing it when finished.
    pub const RawFrame = struct {
        frame_type: u8,
        flags: u8,
        stream_id: u31,
        payload: []u8,
    };

    /// Pure size-check used by `readFrame` before allocating the payload
    /// buffer. Public for unit tests (`transport_max_frame_size_test.zig`).
    /// Returns `error.FrameSizeError` when the peer-declared length exceeds
    /// the negotiated max — closes I3.
    pub fn checkFrameSize(length: u32, max: u32) TransportError!void {
        if (length > max) return TransportError.FrameSizeError;
    }

    /// Test-only aliases for the private HPACK dynamic-table internals
    /// (T1 / #63). Not for production use.
    pub const HpackDynEntryForTest = HpackDynEntry;
    pub fn hpackDynPushForTest(self: *Transport, is_path: bool) void {
        self.hpackDynPush(is_path);
    }
    pub fn hpackDynGetForTest(self: *Transport, dyn_idx: usize) ?*const HpackDynEntry {
        return self.hpackDynGet(dyn_idx);
    }

    /// Pure check: declared gRPC message length vs the configured cap.
    /// Public for unit tests (`transport_recv_limit_test.zig`). Closes NEW-1.
    pub fn checkRecvMessageSize(msg_len: u32, max: u32) TransportError!void {
        if (msg_len > max) return TransportError.MessageTooLarge;
    }

    /// Pure check: cumulative assembly-buffer length (message + 5-byte
    /// prefix) vs the configured cap. Guards the case where a peer
    /// streams unbounded DATA without ever completing a message.
    pub fn checkRecvBufferSize(buf_len: usize, max: u32) TransportError!void {
        if (buf_len > @as(usize, max) + 5) return TransportError.MessageTooLarge;
    }

    /// Append one HEADERS/CONTINUATION fragment to a reassembly buffer,
    /// enforcing MAX_HEADER_BLOCK_BYTES (or a caller-supplied bound for
    /// tests). Public for unit tests. Closes I5 (#48).
    pub fn appendHeaderFragment(
        buf: *std.ArrayList(u8),
        allocator: std.mem.Allocator,
        fragment: []const u8,
        max_len: usize,
    ) (TransportError || error{OutOfMemory})!void {
        if (buf.items.len + fragment.len > max_len) return TransportError.HeaderBlockTooLarge;
        try buf.appendSlice(allocator, fragment);
    }

    /// Reassemble a complete header block starting from a HEADERS frame
    /// that did NOT carry END_HEADERS: read CONTINUATION frames (which
    /// MUST be contiguous and on the same stream — RFC 7540 §6.10) until
    /// one carries END_HEADERS. Returns the owned, assembled block
    /// (caller frees). `first_payload` is appended but NOT freed (caller
    /// still owns/frees it).
    pub fn collectContinuations(self: *Transport, stream_id: u31, first_payload: []const u8) ![]u8 {
        var block: std.ArrayList(u8) = .empty;
        errdefer block.deinit(self.allocator);
        try appendHeaderFragment(&block, self.allocator, first_payload, MAX_HEADER_BLOCK_BYTES);
        while (true) {
            const cont = try self.readFrame();
            const is_continuation = cont.frame_type == @intFromEnum(http2.frame.FrameType.CONTINUATION);
            const same_stream = cont.stream_id == stream_id;
            if (!is_continuation or !same_stream) {
                self.allocator.free(cont.payload);
                self.emitGoawayProtocolError();
                return TransportError.ProtocolError;
            }
            const end_headers = (cont.flags & http2.frame.FrameFlags.END_HEADERS) != 0;
            appendHeaderFragment(&block, self.allocator, cont.payload, MAX_HEADER_BLOCK_BYTES) catch |err| {
                self.allocator.free(cont.payload);
                self.emitGoawayProtocolError();
                return err;
            };
            self.allocator.free(cont.payload);
            if (end_headers) break;
        }
        return block.toOwnedSlice(self.allocator);
    }

    /// Initialize the flow-control fields of an arbitrary Transport
    /// pointer in-place. Used only by unit tests that don't want to
    /// stand up a full Transport (no socket / allocator). Sets exactly
    /// the fields the flow-control unit tests inspect.
    pub fn initFlowControlForTest(t: *Transport) void {
        t.conn_send_window = INITIAL_WINDOW_SIZE_DEFAULT;
        t.conn_recv_window = INITIAL_WINDOW_SIZE_DEFAULT;
        t.our_initial_window_size = ADVERTISED_INITIAL_WINDOW_SIZE;
        t.peer_initial_window_size = INITIAL_WINDOW_SIZE_DEFAULT;
        // Tests don't allocate the per-stream arrays — leave them empty
        // and rely on per-stream code paths' MAX_TRACKED_STREAMS bounds
        // check (idx >= MAX_TRACKED_STREAMS short-circuits).
        t.stream_send_windows = &[_]i32{};
        t.stream_recv_windows = &[_]i32{};
        t.stream_reset = &[_]bool{};
        t.high_streams = .empty;
        t.peer_gone = false;
    }

    /// Apply a WINDOW_UPDATE increment to a flow-control window pointer.
    /// RFC 7540 §6.9.1:
    ///   * Increment of 0 is a PROTOCOL_ERROR.
    ///   * Resulting window must not exceed 2^31-1; otherwise
    ///     FLOW_CONTROL_ERROR.
    pub fn applyWindowUpdate(window: *i32, increment: u32) error{ ProtocolError, FlowControlError }!void {
        if (increment == 0) return error.ProtocolError;
        // The increment is a 31-bit unsigned per spec (top bit reserved),
        // so it fits in i64 without truncation.
        const new_val: i64 = @as(i64, window.*) + @as(i64, @intCast(increment));
        if (new_val > std.math.maxInt(i32)) return error.FlowControlError;
        window.* = @intCast(new_val);
    }

    /// Should we proactively emit a WINDOW_UPDATE for this side? We do
    /// so once `current` falls below half of the advertised initial
    /// window — strikes a balance between credit-restore round-trips
    /// and giving the peer enough headroom to keep streaming.
    pub fn shouldEmitWindowUpdate(current: i32, initial: i32) bool {
        return current < @divFloor(initial, 2);
    }

    /// §6.9.2 stream window adjustment when peer changes
    /// SETTINGS_INITIAL_WINDOW_SIZE: each existing stream's send window
    /// is shifted by `new - old`. May leave the window negative.
    pub fn applyInitialWindowSizeDelta(send_window: *i32, old_initial: i32, new_initial: i32) void {
        const delta: i64 = @as(i64, new_initial) - @as(i64, old_initial);
        const new_val: i64 = @as(i64, send_window.*) + delta;
        // Clamp at i32 bounds (callers that need to reject overflow use
        // applyInitialWindowSizeDeltaChecked instead).
        if (new_val > std.math.maxInt(i32)) {
            send_window.* = std.math.maxInt(i32);
        } else if (new_val < std.math.minInt(i32)) {
            send_window.* = std.math.minInt(i32);
        } else {
            send_window.* = @intCast(new_val);
        }
    }

    /// Same as `applyInitialWindowSizeDelta` but rejects overflow with
    /// FLOW_CONTROL_ERROR per §6.9.2.
    pub fn applyInitialWindowSizeDeltaChecked(
        send_window: *i32,
        old_initial: i32,
        new_initial: u32,
    ) error{FlowControlError}!void {
        if (new_initial > @as(u32, std.math.maxInt(i32))) return error.FlowControlError;
        const new_signed: i32 = @intCast(new_initial);
        const delta: i64 = @as(i64, new_signed) - @as(i64, old_initial);
        const new_val: i64 = @as(i64, send_window.*) + delta;
        if (new_val > std.math.maxInt(i32)) return error.FlowControlError;
        if (new_val < std.math.minInt(i32)) return error.FlowControlError;
        send_window.* = @intCast(new_val);
    }

    /// Build the body (no frame header) of our initial SETTINGS frame.
    /// We advertise four non-default values:
    ///   INITIAL_WINDOW_SIZE        = 1 MiB
    ///   MAX_FRAME_SIZE             = 16384  (RFC default; explicit for
    ///                                        peers that don't assume
    ///                                        the default)
    ///   MAX_CONCURRENT_STREAMS     = 100
    ///   MAX_HEADER_LIST_SIZE       = 8192
    pub fn buildInitialSettingsBody(allocator: std.mem.Allocator) ![]u8 {
        const entries = [_]struct { id: u16, value: u32 }{
            .{ .id = SETTINGS_INITIAL_WINDOW_SIZE, .value = @intCast(ADVERTISED_INITIAL_WINDOW_SIZE) },
            .{ .id = SETTINGS_MAX_FRAME_SIZE, .value = DEFAULT_MAX_FRAME_SIZE },
            .{ .id = SETTINGS_MAX_CONCURRENT_STREAMS, .value = ADVERTISED_MAX_CONCURRENT_STREAMS },
            .{ .id = SETTINGS_MAX_HEADER_LIST_SIZE, .value = ADVERTISED_MAX_HEADER_LIST_SIZE },
        };
        var bytes = try allocator.alloc(u8, entries.len * 6);
        errdefer allocator.free(bytes);
        var i: usize = 0;
        for (entries) |e| {
            bytes[i] = @intCast((e.id >> 8) & 0xFF);
            bytes[i + 1] = @intCast(e.id & 0xFF);
            bytes[i + 2] = @intCast((e.value >> 24) & 0xFF);
            bytes[i + 3] = @intCast((e.value >> 16) & 0xFF);
            bytes[i + 4] = @intCast((e.value >> 8) & 0xFF);
            bytes[i + 5] = @intCast(e.value & 0xFF);
            i += 6;
        }
        return bytes;
    }

    /// Build a complete WINDOW_UPDATE frame (header + 4-byte payload).
    /// `stream_id` of 0 credits the connection-level window; non-zero
    /// credits a specific stream.
    pub fn buildWindowUpdateFrame(allocator: std.mem.Allocator, stream_id: u31, increment: u32) ![]u8 {
        var bytes = try allocator.alloc(u8, 13);
        errdefer allocator.free(bytes);
        // Header
        bytes[0] = 0;
        bytes[1] = 0;
        bytes[2] = 4; // payload length
        bytes[3] = @intFromEnum(http2.frame.FrameType.WINDOW_UPDATE);
        bytes[4] = 0; // flags
        const sid: u32 = @intCast(stream_id);
        bytes[5] = @intCast((sid >> 24) & 0x7F);
        bytes[6] = @intCast((sid >> 16) & 0xFF);
        bytes[7] = @intCast((sid >> 8) & 0xFF);
        bytes[8] = @intCast(sid & 0xFF);
        // Payload: 31-bit increment, top bit reserved (R) = 0
        bytes[9] = @intCast((increment >> 24) & 0x7F);
        bytes[10] = @intCast((increment >> 16) & 0xFF);
        bytes[11] = @intCast((increment >> 8) & 0xFF);
        bytes[12] = @intCast(increment & 0xFF);
        return bytes;
    }

    /// Build the bytes for a connection-level GOAWAY frame with the
    /// given HTTP/2 error code. Caller owns the returned slice.
    pub fn buildGoawayFrame(allocator: std.mem.Allocator, last_stream_id: u31, error_code: u32) ![]u8 {
        const payload_len: u32 = 8;
        var bytes = try allocator.alloc(u8, 9 + payload_len);
        errdefer allocator.free(bytes);
        bytes[0] = @intCast((payload_len >> 16) & 0xFF);
        bytes[1] = @intCast((payload_len >> 8) & 0xFF);
        bytes[2] = @intCast(payload_len & 0xFF);
        bytes[3] = @intFromEnum(http2.frame.FrameType.GOAWAY);
        bytes[4] = 0;
        bytes[5] = 0;
        bytes[6] = 0;
        bytes[7] = 0;
        bytes[8] = 0;
        const lsid: u32 = @intCast(last_stream_id);
        bytes[9] = @intCast((lsid >> 24) & 0x7F);
        bytes[10] = @intCast((lsid >> 16) & 0xFF);
        bytes[11] = @intCast((lsid >> 8) & 0xFF);
        bytes[12] = @intCast(lsid & 0xFF);
        bytes[13] = @intCast((error_code >> 24) & 0xFF);
        bytes[14] = @intCast((error_code >> 16) & 0xFF);
        bytes[15] = @intCast((error_code >> 8) & 0xFF);
        bytes[16] = @intCast(error_code & 0xFF);
        return bytes;
    }

    /// Back-compat wrapper used by `transport_max_frame_size_test.zig`.
    pub fn buildGoawayFrameSizeError(allocator: std.mem.Allocator, last_stream_id: u31) ![]u8 {
        return buildGoawayFrame(allocator, last_stream_id, HTTP2_ERROR_FRAME_SIZE_ERROR);
    }

    /// Process a peer WINDOW_UPDATE frame. The 4-byte payload is a
    /// 31-bit increment (top bit reserved). Stream id 0 credits the
    /// connection-level send window; non-zero credits a specific stream.
    /// On any decoding / overflow error we log and drop the increment
    /// rather than tearing the connection down — strict-mode peers can
    /// always observe the missing credit and recover.
    pub fn processWindowUpdate(self: *Transport, stream_id: u31, payload: []const u8) void {
        if (payload.len != 4) return;
        const increment: u32 = ((@as(u32, payload[0]) & 0x7F) << 24) |
            (@as(u32, payload[1]) << 16) |
            (@as(u32, payload[2]) << 8) |
            @as(u32, payload[3]);
        // Hold flow_mutex while updating the window AND bumping the
        // epoch: a writer that observed the predicate as false and is
        // about to read `flow_epoch` (still under the same lock) must
        // see either (a) the new credit, in which case it skips the
        // wait, or (b) the old credit but a new epoch, in which case
        // its futex wait returns immediately. Doing the bump under
        // the lock closes the lost-wakeup race.
        self.flow_mutex.lockUncancelable(self.io);
        defer self.flow_mutex.unlock(self.io);
        if (stream_id == 0) {
            applyWindowUpdate(&self.conn_send_window, increment) catch return;
        } else {
            const window = self.sendWindowLocked(stream_id) orelse return;
            applyWindowUpdate(window, increment) catch return;
        }
        // Wake any writers blocked on send credit.
        self.wakeFlowWaiters();
    }

    /// Strict §6.9 variant of `processWindowUpdate` for the server reader:
    /// the caller has already checked the 4-byte length. A zero increment
    /// is `error.ProtocolError` and a window pushed past 2^31-1 is
    /// `error.FlowControlError`; the caller decides whether that is a
    /// stream or a connection error from `stream_id`.
    pub fn processWindowUpdateChecked(self: *Transport, stream_id: u31, payload: []const u8) error{ ProtocolError, FlowControlError }!void {
        std.debug.assert(payload.len == 4);
        const increment: u32 = ((@as(u32, payload[0]) & 0x7F) << 24) |
            (@as(u32, payload[1]) << 16) |
            (@as(u32, payload[2]) << 8) |
            @as(u32, payload[3]);
        if (increment == 0) return error.ProtocolError;
        self.flow_mutex.lockUncancelable(self.io);
        defer self.flow_mutex.unlock(self.io);
        if (stream_id == 0) {
            try applyWindowUpdate(&self.conn_send_window, increment);
        } else {
            const window = self.sendWindowLocked(stream_id) orelse return;
            try applyWindowUpdate(window, increment);
        }
        self.wakeFlowWaiters();
    }

    /// Credit our connection-level receive window (and optionally a
    /// stream's window) by emitting WINDOW_UPDATE frame(s) when below
    /// threshold. Used after we consume an inbound DATA frame.
    pub fn maybeRefillRecvWindow(self: *Transport, stream_id: u31, consumed: u32) void {
        self.grantRecvCredit(0, consumed);
        if (stream_id != 0) self.grantRecvCredit(stream_id, consumed);
    }

    /// Take `consumed` off the receive window and restore the window with a
    /// WINDOW_UPDATE once it is low.
    fn grantRecvCredit(self: *Transport, stream_id: u31, consumed: u32) void {
        const credit: u32 = blk: {
            self.flow_mutex.lockUncancelable(self.io);
            defer self.flow_mutex.unlock(self.io);
            const window = self.recvWindowLocked(stream_id) orelse return;
            window.* -|= @intCast(consumed);
            if (!shouldEmitWindowUpdate(window.*, ADVERTISED_INITIAL_WINDOW_SIZE)) return;
            const missing = @as(i64, ADVERTISED_INITIAL_WINDOW_SIZE) - @as(i64, window.*);
            window.* = ADVERTISED_INITIAL_WINDOW_SIZE;
            break :blk @intCast(missing);
        };
        var payload: [4]u8 = undefined;
        std.mem.writeInt(u32, &payload, credit, .big);
        // A failed write means the connection is gone; the next read says so.
        self.writeFrame(.WINDOW_UPDATE, 0, stream_id, &payload) catch {};
    }

    /// Wake every writer thread blocked in `reserveSendCredit`. Called
    /// after the caller has updated send-window state under
    /// `flow_mutex`. The epoch bump (release order) plus the
    /// `futexWake` together close the lost-wakeup race: a waiter that
    /// observed the old epoch will see the bump (and wake), and a
    /// waiter that hasn't yet entered the futex will skip the wait
    /// because its `epoch` argument no longer matches the current
    /// value (futex returns `EAGAIN`).
    pub fn wakeFlowWaiters(self: *Transport) void {
        _ = self.flow_epoch.fetchAdd(1, .release);
        self.io.futexWake(u32, &self.flow_epoch.raw, std.math.maxInt(u32));
    }

    /// SONNY-1568: publish "the peer is gone" to every writer parked in
    /// `reserveSendCredit` and release them immediately with
    /// `error.PeerGone`.
    ///
    /// Called by the owner of the connection's read side as it exits (the
    /// server's per-connection reader thread), i.e. on EOF / socket error /
    /// GOAWAY / RST_STREAM. The flag is set under `flow_mutex` and the epoch
    /// bumped inside the same critical section, which is exactly the
    /// protocol `processWindowUpdate` uses: a writer that has read the flag
    /// as false and is about to sleep either sees the new epoch (and its
    /// futex wait returns `EAGAIN` at once) or is woken by the `futexWake`.
    /// Idempotent and safe to call after the writer has already left.
    pub fn markPeerGone(self: *Transport) void {
        self.flow_mutex.lockUncancelable(self.io);
        defer self.flow_mutex.unlock(self.io);
        self.peer_gone = true;
        self.wakeFlowWaiters();
    }

    /// SONNY-1838: record that the peer sent RST_STREAM for `stream_id` and
    /// wake every writer parked in `reserveSendCredit` so a handler blocked on
    /// THIS stream's send credit is released at once with `error.StreamReset`
    /// (siblings re-check their own state and simply keep waiting). Called by
    /// the connection's reader thread when it reads an RST_STREAM — unlike
    /// GOAWAY / connection loss it does NOT set `peer_gone`, so the connection
    /// and every other stream on it stay alive (HTTP/2 §5.4.2). Set under
    /// `flow_mutex`, the same lock `reserveSendCredit` re-reads on entry and
    /// after every wake, closing the lost-wakeup race.
    pub fn markStreamReset(self: *Transport, stream_id: u31) void {
        self.flow_mutex.lockUncancelable(self.io);
        defer self.flow_mutex.unlock(self.io);
        if (self.resetFlagLocked(stream_id)) |flag| flag.* = true;
        self.wakeFlowWaiters();
    }

    /// SONNY-1838: synchronized read of a stream's reset flag, for the server
    /// dispatch loop to skip an RPC whose stream the peer reset while it was
    /// still queued (never dispatched). Takes `flow_mutex` for a single read,
    /// the same synchronization `markStreamReset` uses.
    pub fn isStreamReset(self: *Transport, stream_id: u31) bool {
        self.flow_mutex.lockUncancelable(self.io);
        defer self.flow_mutex.unlock(self.io);
        return self.isResetLocked(stream_id);
    }

    /// SONNY-1568c: synchronized read of `peer_gone`, for write paths that
    /// want to skip a doomed write rather than fail loudly. `endStream` /
    /// `endStreamWithStatus` use this to avoid emitting a trailer to a
    /// socket the reader has already declared dead after a `PeerGone`
    /// unwind — that write always fails (`error.SocketUnconnected`) and
    /// only produces "Failed to emit error trailer" log noise for a peer
    /// that will never read it. Takes `flow_mutex` for a single read, the
    /// same synchronization `reserveSendCredit` and `markPeerGone` use.
    fn isPeerGone(self: *Transport) bool {
        self.flow_mutex.lockUncancelable(self.io);
        defer self.flow_mutex.unlock(self.io);
        return self.peer_gone;
    }

    /// Reserve `n` octets of send-window credit, blocking until both
    /// the connection and per-stream send windows have enough headroom
    /// or the configured `flow_credit_timeout_ns` elapses (whichever
    /// comes first). On success decrements both windows by `n` and
    /// returns. On timeout returns `error.FlowControlTimeout` without
    /// touching the windows. Caller must NOT hold flow_mutex.
    ///
    /// SONNY-1568: returns `error.PeerGone` the moment `peer_gone` is
    /// observed (on entry, and after every wake) so a handler parked
    /// mid-write is released as soon as the reader thread notices the peer
    /// vanished, instead of sleeping out the full `flow_credit_timeout_ns`
    /// while holding its admission-control permit.
    ///
    /// The bounded wait closes GAP-FU-002: a slow-loris peer that
    /// opens streams but never advertises credit can no longer pin
    /// `MAX_CONNS` writer threads forever. When `flow_credit_timeout_ns`
    /// is `0` the wait is unbounded (legacy behaviour).
    pub fn reserveSendCredit(self: *Transport, stream_id: u31, n: u32) error{ FlowControlTimeout, PeerGone, StreamReset }!void {
        return self.reserveSendCreditWithin(stream_id, n, self.flow_credit_timeout_ns);
    }

    /// `reserveSendCredit` with another limit for the wait; 0: none.
    fn reserveSendCreditWithin(self: *Transport, stream_id: u31, n: u32, timeout_ns: u64) error{ FlowControlTimeout, PeerGone, StreamReset }!void {
        if (n == 0) return;

        // Compute the deadline once, before entering the loop, so
        // spurious wake-ups + partial-credit advances cannot extend
        // the cumulative wait past `timeout_ns`.
        const deadline: ?std.Io.Clock.Timestamp = blk: {
            if (timeout_ns == 0) break :blk null;
            const dur = std.Io.Clock.Duration{
                .clock = .awake,
                .raw = std.Io.Duration.fromNanoseconds(@as(i96, @intCast(timeout_ns))),
            };
            break :blk std.Io.Clock.Timestamp.fromNow(self.io, dur);
        };

        self.flow_mutex.lockUncancelable(self.io);
        defer self.flow_mutex.unlock(self.io);

        while (true) {
            // SONNY-1568: checked here rather than only after the futex
            // returns, so this also covers the writer that parks *after*
            // the reader has already exited. `peer_gone` is only ever set
            // (never cleared) under `flow_mutex`, which we hold.
            if (self.peer_gone) return error.PeerGone;

            // SONNY-1838: the peer reset THIS stream (RST_STREAM). Release
            // only this writer, stream-scoped — the connection and every
            // sibling stream stay alive. Checked under `flow_mutex` here (and
            // after every wake), same protocol as `peer_gone`, so a writer
            // that parks after the reader flags the stream still observes it.
            if (self.isResetLocked(stream_id)) return error.StreamReset;

            if (self.takeSendCreditLocked(stream_id, n, n) > 0) return;

            // Past the deadline? `std.Io.futexWaitTimeout` does NOT
            // return `error.Timeout` -- it surfaces a deadline
            // expiry as a successful (spurious-style) wake-up. We
            // therefore check the deadline ourselves before sleeping
            // again, and bail with `error.FlowControlTimeout` if it
            // has elapsed.
            if (deadline) |d| {
                const remaining = d.durationFromNow(self.io);
                if (remaining.raw.nanoseconds <= 0) return error.FlowControlTimeout;
            }

            // Snapshot the epoch BEFORE releasing the mutex. The
            // credit side bumps the epoch under `flow_mutex`, so any
            // bump that happens after this load will produce
            // `EAGAIN` on the futex (epoch mismatch) and the wait
            // returns immediately; any bump that happens before this
            // load already implies an updated window, which we just
            // failed to find -- so the writer side must have changed
            // it in between, which is fine: we'll loop, observe the
            // new credit, and proceed.
            const epoch = self.flow_epoch.load(.acquire);
            self.flow_mutex.unlock(self.io);

            const wait_result = if (deadline) |d|
                self.io.futexWaitTimeout(u32, &self.flow_epoch.raw, epoch, .{ .deadline = d })
            else
                self.io.futexWaitTimeout(u32, &self.flow_epoch.raw, epoch, .none);

            self.flow_mutex.lockUncancelable(self.io);

            wait_result catch |err| switch (err) {
                // grpc-zig's connection threads are detached and not
                // wired to the cancelation surface; treat a cancel
                // signal as equivalent to a timeout so callers still
                // emit RST_STREAM and tear the stream down cleanly.
                error.Canceled => return error.FlowControlTimeout,
            };
            // Successful return from the futex covers all of: real
            // wakeup, spurious wakeup, AND deadline expiry. Loop back
            // to the top: the predicate-then-deadline checks above
            // will decide whether we proceed, retry, or time out.
        }
    }

    /// Take up to `max` octets off both send windows; 0 when they have less
    /// than `min`. Caller holds `flow_mutex`.
    fn takeSendCreditLocked(self: *Transport, stream_id: u31, min: u32, max: u32) u32 {
        const window = self.sendWindowLocked(stream_id);
        const avail = @min(self.conn_send_window, if (window) |w| w.* else std.math.maxInt(i32));
        if (avail < @as(i64, min) or avail <= 0) return 0;
        const grant = @min(max, @as(u32, @intCast(avail)));
        self.conn_send_window -= @intCast(grant);
        if (window) |w| w.* -= @intCast(grant);
        return grant;
    }

    /// Wrapper around `reserveSendCredit` that, on timeout, emits an
    /// HTTP/2 `RST_STREAM` frame with `FLOW_CONTROL_ERROR` (0x03) for
    /// the offending stream and propagates the error. Used by every
    /// outbound DATA write path. Closes GAP-FU-002.
    pub fn reserveSendCreditOrRst(self: *Transport, stream_id: u31, n: u32) error{ FlowControlTimeout, PeerGone, StreamReset }!void {
        return self.reserveOrRst(stream_id, n, self.flow_credit_timeout_ns);
    }

    /// Wait for credit to send some of a message, and take as much as there
    /// is, at most `wanted`. The stream is reset once `limit` is reached.
    pub fn reservePortionOrRst(self: *Transport, stream_id: u31, wanted: u32, limit: SendLimit) error{ FlowControlTimeout, PeerGone, StreamReset }!u32 {
        const wait_ns = limit.next(self.io);
        if (wait_ns == 0) return self.giveUpWaitingForCredit(stream_id);
        try self.reserveOrRst(stream_id, 1, wait_ns orelse 0);
        return 1 + self.tryReserveSendCredit(stream_id, wanted - 1);
    }

    fn reserveOrRst(self: *Transport, stream_id: u31, n: u32, timeout_ns: u64) error{ FlowControlTimeout, PeerGone, StreamReset }!void {
        self.reserveSendCreditWithin(stream_id, n, timeout_ns) catch |err| switch (err) {
            // SONNY-1568: the peer is gone, so there is nobody to receive
            // an RST_STREAM (and the write would only fail on a dead
            // socket). Propagate so the handler unwinds immediately.
            error.PeerGone => return err,
            // SONNY-1838: the peer already RST this stream, so it is gone and
            // we must NOT emit our own RST for it. Propagate stream-scoped so
            // the handler unwinds and the dispatch loop moves to the next RPC
            // without touching the (healthy) connection.
            error.StreamReset => return err,
            error.FlowControlTimeout => return self.giveUpWaitingForCredit(stream_id),
        };
    }

    /// Reset a stream that got no send credit in time.
    pub fn giveUpWaitingForCredit(self: *Transport, stream_id: u31) error{FlowControlTimeout} {
        std.log.warn(
            "flow-control credit timeout on stream {d}; sending RST_STREAM(FLOW_CONTROL_ERROR)",
            .{stream_id},
        );
        self.resetStream(stream_id, HTTP2_ERROR_FLOW_CONTROL_ERROR);
        return error.FlowControlTimeout;
    }

    /// Best-effort RST_STREAM emit. The 4-byte payload is the HTTP/2
    /// error code (RFC 7540 §7) in big-endian. Ignores any write
    /// error: callers reach this on an already-failing path and a
    /// failed RST simply means the connection is gone, which the next
    /// read will surface anyway.
    pub fn writeRstStream(self: *Transport, stream_id: u31, error_code: u32) void {
        var payload: [4]u8 = undefined;
        std.mem.writeInt(u32, &payload, error_code, .big);
        self.writeFrame(.RST_STREAM, 0, stream_id, &payload) catch {};
    }

    /// Send a GOAWAY frame with FRAME_SIZE_ERROR. Best-effort: ignores
    /// any write failure since we are about to tear the connection down.
    pub fn emitGoawayFrameSizeError(self: *Transport) void {
        self.emitGoaway(HTTP2_ERROR_FRAME_SIZE_ERROR);
    }

    /// Send a GOAWAY carrying `error_code`. Best-effort (see
    /// emitGoawayFrameSizeError).
    pub fn emitGoaway(self: *Transport, error_code: u32) void {
        const last = if (self.before_goaway) |before| before.run(before.ctx) else self.last_stream_id;
        const bytes = buildGoawayFrame(self.allocator, last, error_code) catch return;
        defer self.allocator.free(bytes);
        self.ioWrite(bytes) catch {};
    }

    /// Send a GOAWAY with PROTOCOL_ERROR. Best-effort (see
    /// emitGoawayFrameSizeError).
    pub fn emitGoawayProtocolError(self: *Transport) void {
        self.emitGoaway(HTTP2_ERROR_PROTOCOL_ERROR);
    }

    /// Apply the parameters in a peer SETTINGS frame payload. Each entry
    /// is a 6-byte big-endian (id:u16, value:u32) tuple per RFC 7540
    /// §6.5.1. Unknown ids are ignored. We honour:
    ///   * SETTINGS_MAX_FRAME_SIZE (0x05): clamp to spec range and apply
    ///     to `peer_max_frame_size` (our OUTBOUND fragmentation cap). Our
    ///     inbound acceptance cap `max_frame_size` is never moved by the
    ///     peer — RFC 7540 §6.5.2 governs only what the PEER accepts.
    ///   * SETTINGS_INITIAL_WINDOW_SIZE (0x04): §6.9.2 — adjust every
    ///     existing stream's send window by `new - old`, clamping at
    ///     i32 bounds (a strict implementation would emit
    ///     FLOW_CONTROL_ERROR on overflow; we clamp for resilience).
    pub fn applyPeerSettings(self: *Transport, payload: []const u8) void {
        var i: usize = 0;
        while (i + 6 <= payload.len) : (i += 6) {
            const id: u16 = (@as(u16, payload[i]) << 8) | @as(u16, payload[i + 1]);
            const value: u32 = (@as(u32, payload[i + 2]) << 24) |
                (@as(u32, payload[i + 3]) << 16) |
                (@as(u32, payload[i + 4]) << 8) |
                @as(u32, payload[i + 5]);
            switch (id) {
                SETTINGS_MAX_FRAME_SIZE => {
                    // RFC 7540 §6.5.2: this advertises what the PEER accepts,
                    // so it updates `peer_max_frame_size` (our OUTBOUND DATA
                    // fragmentation cap), NOT our inbound acceptance cap
                    // `max_frame_size`. Peer values <16384 are invalid; we
                    // clamp to the default. The spec maximum is
                    // 2^24-1 = 16,777,215.
                    if (value < DEFAULT_MAX_FRAME_SIZE) {
                        self.peer_max_frame_size = DEFAULT_MAX_FRAME_SIZE;
                    } else if (value > 0xFFFFFF) {
                        self.peer_max_frame_size = 0xFFFFFF;
                    } else {
                        self.peer_max_frame_size = value;
                    }
                },
                SETTINGS_INITIAL_WINDOW_SIZE => {
                    // §6.9.2: clamp to i32 range (top bit reserved). Apply
                    // delta to every existing stream's send window.
                    const new_initial: i32 = if (value > @as(u32, std.math.maxInt(i32)))
                        std.math.maxInt(i32)
                    else
                        @intCast(value);
                    const old_initial = self.peer_initial_window_size;
                    if (new_initial != old_initial) {
                        // See processWindowUpdate: hold flow_mutex while
                        // updating + bumping flow_epoch to avoid the
                        // lost-wakeup race with reserveSendCredit.
                        self.flow_mutex.lockUncancelable(self.io);
                        defer self.flow_mutex.unlock(self.io);
                        for (self.stream_send_windows) |*sw| {
                            applyInitialWindowSizeDelta(sw, old_initial, new_initial);
                        }
                        var high = self.high_streams.valueIterator();
                        while (high.next()) |s| applyInitialWindowSizeDelta(&s.send, old_initial, new_initial);
                        self.peer_initial_window_size = new_initial;
                        self.wakeFlowWaiters();
                    }
                },
                // Our header blocks never refer to the table, so its size can
                // be 0 for good, whatever the peer says later.
                SETTINGS_HEADER_TABLE_SIZE => if (value < DEFAULT_HEADER_TABLE_SIZE)
                    self.announce_table_size.store(true, .release),
                else => {},
            }
        }
    }

    /// Validate a peer SETTINGS payload (RFC 7540 §6.5) and apply it.
    /// Nothing is applied when any entry is invalid:
    ///   * length not a multiple of 6            -> FrameSizeError
    ///   * ENABLE_PUSH other than 0 or 1         -> ProtocolError
    ///   * INITIAL_WINDOW_SIZE above 2^31-1      -> FlowControlError
    ///   * MAX_FRAME_SIZE outside [2^14, 2^24-1] -> ProtocolError
    ///   * a stream window pushed past 2^31-1    -> FlowControlError (§6.9.2)
    pub fn applyPeerSettingsChecked(self: *Transport, payload: []const u8) error{ ProtocolError, FlowControlError, FrameSizeError }!void {
        if (payload.len % 6 != 0) return error.FrameSizeError;
        var final_initial: i64 = self.peer_initial_window_size;
        var i: usize = 0;
        while (i + 6 <= payload.len) : (i += 6) {
            const id: u16 = (@as(u16, payload[i]) << 8) | @as(u16, payload[i + 1]);
            const value: u32 = std.mem.readInt(u32, payload[i + 2 ..][0..4], .big);
            switch (id) {
                SETTINGS_ENABLE_PUSH => if (value > 1) return error.ProtocolError,
                SETTINGS_INITIAL_WINDOW_SIZE => {
                    if (value > @as(u32, std.math.maxInt(i32))) return error.FlowControlError;
                    final_initial = value;
                },
                SETTINGS_MAX_FRAME_SIZE => if (value < DEFAULT_MAX_FRAME_SIZE or value > 0xFFFFFF) return error.ProtocolError,
                else => {},
            }
        }
        if (final_initial != self.peer_initial_window_size) {
            const delta: i64 = final_initial - @as(i64, self.peer_initial_window_size);
            self.flow_mutex.lockUncancelable(self.io);
            defer self.flow_mutex.unlock(self.io);
            for (self.stream_send_windows) |sw| {
                if (@as(i64, sw) + delta > std.math.maxInt(i32)) return error.FlowControlError;
            }
            var high = self.high_streams.valueIterator();
            while (high.next()) |s| {
                if (@as(i64, s.send) + delta > std.math.maxInt(i32)) return error.FlowControlError;
            }
        }
        self.applyPeerSettings(payload);
    }

    /// The next HTTP/2 frame: one that was kept by `keepForReader`, or else
    /// one from the peer. Public so a multiplexing reader (`ClientMux`) can
    /// drive its own dispatch loop.
    pub fn readFrame(self: *Transport) !RawFrame {
        if (self.pending_next == self.pending.items.len) return self.readFrameFromPeer();
        const frame = self.pending.items[self.pending_next];
        self.pending_next += 1;
        self.pending_bytes -= pendingCost(frame);
        if (self.pending_next == self.pending.items.len) {
            self.pending.clearRetainingCapacity();
            self.pending_next = 0;
        }
        return frame;
    }

    /// Keep `frame`, with its payload, for the next `readFrame`. The peer
    /// must not fill the memory with more than one message may have.
    pub fn keepForReader(self: *Transport, frame: RawFrame) !void {
        if (self.pending_bytes + pendingCost(frame) > self.max_recv_message_bytes) return TransportError.MessageTooLarge;
        try self.pending.append(self.allocator, frame);
        self.pending_bytes += pendingCost(frame);
    }

    fn pendingCost(frame: RawFrame) usize {
        return frame.payload.len + @sizeOf(RawFrame);
    }

    /// Read a single HTTP/2 frame header and payload from the connection.
    ///
    /// I3 — closes the SETTINGS_MAX_FRAME_SIZE enforcement gap: we now
    /// reject frames whose declared length exceeds `max_frame_size` BEFORE
    /// allocating the payload buffer, and emit a GOAWAY with
    /// FRAME_SIZE_ERROR (0x06) so the peer learns why we are closing.
    pub fn readFrameFromPeer(self: *Transport) !RawFrame {
        var header: [9]u8 = undefined;
        try self.readExact(&header);

        const length: u24 = (@as(u24, header[0]) << 16) | (@as(u24, header[1]) << 8) | @as(u24, header[2]);
        const frame_type = header[3];
        const flags = header[4];
        const stream_id: u31 = @intCast(
            (@as(u32, header[5] & 0x7F) << 24) |
                (@as(u32, header[6]) << 16) |
                (@as(u32, header[7]) << 8) |
                @as(u32, header[8]),
        );

        // I3: enforce SETTINGS_MAX_FRAME_SIZE before allocating. A
        // malicious or buggy peer must never be able to force the server
        // to allocate up to 16 MiB based on a 24-bit length field.
        checkFrameSize(@intCast(length), self.max_frame_size) catch |err| {
            self.emitGoawayFrameSizeError();
            return err;
        };

        const payload = try self.allocator.alloc(u8, length);
        errdefer self.allocator.free(payload);

        if (length > 0) {
            try self.readExact(payload);
        }

        const may_end = frame_type == @intFromEnum(http2.frame.FrameType.DATA) or frame_type == @intFromEnum(http2.frame.FrameType.HEADERS);
        if (frame_type == @intFromEnum(http2.frame.FrameType.RST_STREAM) or (may_end and flags & http2.frame.FrameFlags.END_STREAM != 0))
            self.noteStreamEnd(stream_id, .received);

        return .{ .frame_type = frame_type, .flags = flags, .stream_id = stream_id, .payload = payload };
    }

    /// Write an HTTP/2 frame; takes `write_mutex` for the header+payload
    /// pair so they can't interleave with another writer. Public so the
    /// `ClientMux` reader thread can send connection-level ACKs.
    pub fn writeFrame(self: *Transport, frame_type: http2.frame.FrameType, flags: u8, stream_id: u31, payload: []const u8) !void {
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        try self.writeFrameLocked(frame_type, flags, stream_id, payload);
    }

    /// Write an HTTP/2 frame; caller MUST hold `write_mutex`. Used inside
    /// multi-frame sequences (e.g. HEADERS+DATA+TRAILERS in `writeMessage`)
    /// so the whole sequence is atomic on the wire.
    fn writeFrameLocked(self: *Transport, frame_type: http2.frame.FrameType, flags: u8, stream_id: u31, payload: []const u8) !void {
        // HPACK "dynamic table size update" to 0.
        const size_update: []const u8 = if (frame_type == .HEADERS and self.announce_table_size.swap(false, .acq_rel)) &.{0x20} else "";
        if (frame_type == .HEADERS)
            self.answering_sid = if (flags & http2.frame.FrameFlags.END_STREAM == 0) stream_id else 0;
        const length: u24 = @intCast(size_update.len + payload.len);
        var header: [9]u8 = undefined;
        header[0] = @intCast((length >> 16) & 0xFF);
        header[1] = @intCast((length >> 8) & 0xFF);
        header[2] = @intCast(length & 0xFF);
        header[3] = @intFromEnum(frame_type);
        header[4] = flags;
        header[5] = @intCast((@as(u32, stream_id) >> 24) & 0x7F);
        header[6] = @intCast((@as(u32, stream_id) >> 16) & 0xFF);
        header[7] = @intCast((@as(u32, stream_id) >> 8) & 0xFF);
        header[8] = @intCast(@as(u32, stream_id) & 0xFF);

        try self.ioWriteLocked(&header);
        if (size_update.len > 0) try self.ioWriteLocked(size_update);
        if (payload.len > 0) {
            try self.ioWriteLocked(payload);
        }
    }

    /// Reset a stream that this side may still be sending on: nothing of it
    /// follows the RST_STREAM (RFC 7540 §5.1).
    pub fn resetStream(self: *Transport, stream_id: u31, error_code: u32) void {
        // In this order, because a sender looks at the flag under
        // `write_mutex`: it writes either before the RST_STREAM or not at all.
        self.markStreamReset(stream_id);
        self.writeRstStream(stream_id, error_code);
    }

    /// Give back credit for DATA that was not sent.
    fn returnSendCredit(self: *Transport, stream_id: u31, n: u32) void {
        self.flow_mutex.lockUncancelable(self.io);
        defer self.flow_mutex.unlock(self.io);
        self.conn_send_window +|= @intCast(n);
        if (self.sendWindowLocked(stream_id)) |window| window.* +|= @intCast(n);
        self.wakeFlowWaiters();
    }

    /// Write DATA for which credit was reserved, unless its stream was reset
    /// meanwhile. The credit then goes back.
    pub fn writeReserved(self: *Transport, flags: u8, stream_id: u31, bytes: []const u8) !void {
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        if (self.isStreamReset(stream_id)) {
            self.returnSendCredit(stream_id, @intCast(bytes.len));
            return error.StreamReset;
        }
        try self.writeFrameLocked(.DATA, flags, stream_id, bytes);
    }

    /// Write HEADERS of a response unless its stream was reset.
    fn writeResponseHeaders(self: *Transport, flags: u8, stream_id: u31, block: []const u8) !void {
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        if (self.isStreamReset(stream_id)) return error.StreamReset;
        try self.writeFrameLocked(.HEADERS, http2.frame.FrameFlags.END_HEADERS | flags, stream_id, block);
    }

    /// Send one gRPC response message as DATA, in portions of the send credit
    /// there is, so that a message may be larger than the client's window.
    /// `SendLimit` says how long that may take. `headers` go out together
    /// with the first portion. The response's header blocks are single
    /// frames, so other streams may get their turn between any two frames.
    fn writeMessageData(self: *Transport, stream_id: u31, headers: ?[]const u8, message: []const u8) !void {
        const grpc_frame = try self.allocator.alloc(u8, 5 + message.len);
        defer self.allocator.free(grpc_frame);
        encodeGrpcPrefix(grpc_frame[0..5], @intCast(message.len));
        @memcpy(grpc_frame[5..], message);

        const limit: SendLimit = .start(self.io, self.flow_credit_timeout_ns, grpc_frame.len);
        var rest: []const u8 = grpc_frame;
        while (rest.len > 0) {
            // Reserve credit BEFORE acquiring write_mutex so we never wait
            // for the peer's WINDOW_UPDATE while holding it. On a timeout
            // this has already emitted RST_STREAM(FLOW_CONTROL_ERROR).
            const n = try self.reservePortionOrRst(stream_id, @intCast(@min(rest.len, MAX_PORTION_BYTES)), limit);

            self.write_mutex.lockUncancelable(self.io);
            defer self.write_mutex.unlock(self.io);
            if (self.isStreamReset(stream_id)) {
                self.returnSendCredit(stream_id, n);
                return error.StreamReset;
            }
            if (headers) |h| {
                if (rest.len == grpc_frame.len)
                    try self.writeFrameLocked(.HEADERS, http2.frame.FrameFlags.END_HEADERS, stream_id, h);
            }
            try self.writeDataFragmentedLocked(stream_id, 0, rest[0..n]);
            rest = rest[n..];
        }
    }

    /// Other writers get their turn after this many bytes of a message.
    const MAX_PORTION_BYTES = 1024 * 1024;

    /// Write a DATA frame, fragmenting across multiple HTTP/2 DATA frames
    /// when `payload` exceeds `max_frame_size`. The caller-supplied
    /// flags are applied to the LAST fragment; intermediate fragments
    /// carry no flags. Caller MUST hold `write_mutex` AND have already
    /// reserved enough send-window credit via `reserveSendCredit` (or
    /// equivalent) for the entire payload — this fn does NOT block.
    fn writeDataFragmentedLocked(
        self: *Transport,
        stream_id: u31,
        flags: u8,
        payload: []const u8,
    ) !void {
        const max: usize = @intCast(self.peer_max_frame_size);
        if (payload.len == 0) {
            try self.writeFrameLocked(.DATA, flags, stream_id, payload);
            return;
        }
        var offset: usize = 0;
        while (offset < payload.len) {
            const remaining = payload.len - offset;
            const chunk_len = @min(remaining, max);
            const is_last = (offset + chunk_len == payload.len);
            const chunk_flags: u8 = if (is_last) flags else 0;
            try self.writeFrameLocked(.DATA, chunk_flags, stream_id, payload[offset .. offset + chunk_len]);
            offset += chunk_len;
        }
    }

    fn setupHttp2Server(self: *Transport) !void {
        // Server receives and validates HTTP/2 connection preface
        var preface_buf: [24]u8 = undefined;
        try self.readExact(&preface_buf);

        // Validate preface
        // RFC 7540 §3.5: an invalid preface is a connection error of type
        // PROTOCOL_ERROR. Say so with a GOAWAY before closing, rather than
        // just dropping the socket (which the peer sees as a reset).
        if (!std.mem.eql(u8, &preface_buf, HTTP2_PREFACE)) {
            self.emitGoaway(HTTP2_ERROR_PROTOCOL_ERROR);
            return TransportError.Http2Error;
        }

        // Read client's initial SETTINGS frame
        const frame = try self.readFrame();
        defer self.allocator.free(frame.payload);

        if (frame.frame_type != @intFromEnum(http2.frame.FrameType.SETTINGS) or
            (frame.flags & 0x1) != 0 or frame.stream_id != 0)
        {
            self.emitGoaway(HTTP2_ERROR_PROTOCOL_ERROR);
            return TransportError.Http2Error;
        }

        // Validate and apply peer settings (e.g. SETTINGS_MAX_FRAME_SIZE) so
        // subsequent readFrame() calls honour the negotiated cap.
        self.applyPeerSettingsChecked(frame.payload) catch |err| {
            self.emitGoaway(switch (err) {
                error.ProtocolError => HTTP2_ERROR_PROTOCOL_ERROR,
                error.FlowControlError => HTTP2_ERROR_FLOW_CONTROL_ERROR,
                error.FrameSizeError => HTTP2_ERROR_FRAME_SIZE_ERROR,
            });
            return TransportError.Http2Error;
        };

        // Send server's SETTINGS frame advertising our non-default values
        // (INITIAL_WINDOW_SIZE = 1 MiB, MAX_FRAME_SIZE = 16384, etc.) —
        // closes GAP-0004 / NW-1.
        const body = try buildInitialSettingsBody(self.allocator);
        defer self.allocator.free(body);
        try self.writeFrame(.SETTINGS, 0, 0, body);

        // Immediately credit our connection-level recv window from the
        // RFC default (65535) up to ADVERTISED_INITIAL_WINDOW_SIZE — see
        // setupHttp2Client comment. Before the ACK, because a client is
        // connected once it has that.
        try self.bumpConnectionRecvWindow();

        // Send SETTINGS ACK for client's settings
        try self.writeFrame(.SETTINGS, 0x1, 0, &.{});
    }

    /// Emit a WINDOW_UPDATE on stream 0 to credit our connection-level
    /// receive window from the RFC default (65535) up to
    /// ADVERTISED_INITIAL_WINDOW_SIZE. Called once during HTTP/2 setup.
    fn bumpConnectionRecvWindow(self: *Transport) !void {
        const credit_i64: i64 = @as(i64, ADVERTISED_INITIAL_WINDOW_SIZE) - @as(i64, INITIAL_WINDOW_SIZE_DEFAULT);
        if (credit_i64 <= 0) return;
        const credit: u32 = @intCast(credit_i64);
        const bytes = try buildWindowUpdateFrame(self.allocator, 0, credit);
        defer self.allocator.free(bytes);
        try self.ioWrite(bytes);
        self.conn_recv_window = ADVERTISED_INITIAL_WINDOW_SIZE;
    }

    /// Read the next gRPC message from the connection, accepting frames
    /// from ANY stream (the SERVER's behavior — it learns the stream id
    /// from the inbound request HEADERS and never sees a trailer-only
    /// client request). Thin wrapper over `readMessageCore(null)`;
    /// observable behavior is byte-for-byte identical to the pre-Iter2
    /// `readMessage`.
    pub fn readMessage(self: *Transport) ![]const u8 {
        return self.readMessageCore(null);
    }

    /// Read a single unary gRPC message, FILTERED to `expected_sid` — the
    /// CLIENT single-call path. Skips stale frames left in the buffer by a
    /// previously-completed stream (e.g. the unread trailer of call N-1),
    /// and surfaces a trailer-only close (a lone `HEADERS(END_STREAM)` for
    /// the expected stream, with no DATA) as
    /// `TransportError.StreamEndedWithoutMessage` instead of blocking
    /// forever. Control frames (SETTINGS / WINDOW_UPDATE / PING / etc.) are
    /// handled regardless of stream, exactly as `readMessage`.
    pub fn readMessageOnStream(self: *Transport, expected_sid: u31) ![]const u8 {
        return self.readMessageCore(expected_sid);
    }

    /// Shared core for `readMessage` (expected_sid == null, server/legacy
    /// behavior) and `readMessageOnStream` (expected_sid != null, client
    /// stream-id filter). When `expected_sid` is null this is byte-for-byte
    /// the historical `readMessage`: HEADERS always `continue`, no
    /// END_STREAM inspection, DATA from any stream assembled. When
    /// `expected_sid` is set: HEADERS/DATA from other streams are skipped,
    /// and a trailer-only HEADERS(END_STREAM) on the expected stream yields
    /// `StreamEndedWithoutMessage`.
    ///
    /// Handles standard gRPC framing: skips HEADERS, SETTINGS,
    /// WINDOW_UPDATE, PING frames, and extracts the protobuf payload from
    /// DATA frames by stripping the 5-byte gRPC length-prefixed message
    /// header.
    ///
    /// I3 — a single gRPC message may span multiple HTTP/2 DATA frames
    /// because we honour SETTINGS_MAX_FRAME_SIZE on outbound (and so do
    /// well-behaved peers). We accumulate DATA frames into a per-call
    /// buffer until we have the full gRPC message indicated by the
    /// length-prefix in the first 5 bytes.
    fn readMessageCore(self: *Transport, expected_sid: ?u31) ![]const u8 {
        var grpc_buf: std.ArrayList(u8) = .empty;
        defer grpc_buf.deinit(self.allocator);
        // NEW-A (CWE-835): bound consecutive non-expected DATA/HEADERS
        // frames skipped by the stream-id filter so a malicious server
        // cannot hang this call forever by streaming frames on a stream
        // id we never read. Reset to 0 on any expected-stream progress.
        var skipped: usize = 0;
        while (true) {
            const frame = try self.readFrame();
            const frame_type = frame.frame_type;
            const payload = frame.payload;

            switch (frame_type) {
                @intFromEnum(http2.frame.FrameType.DATA) => {
                    // Client filter: skip DATA from a stale/other stream,
                    // but still refill the receive window so flow control
                    // stays balanced.
                    if (expected_sid) |sid| {
                        if (frame.stream_id != sid) {
                            const skip_len: u32 = @intCast(payload.len);
                            self.allocator.free(payload);
                            self.maybeRefillRecvWindow(frame.stream_id, skip_len);
                            skipped += 1;
                            if (skipped > MAX_SKIPPED_FRAMES) return TransportError.ProtocolError;
                            continue;
                        }
                    }
                    // Real progress for the expected stream: reset the
                    // stale-skip counter (NEW-A).
                    skipped = 0;
                    // Append this fragment; the gRPC message may have
                    // been split across multiple HTTP/2 DATA frames.
                    const data_len: u32 = @intCast(payload.len);
                    grpc_buf.appendSlice(self.allocator, payload) catch {
                        self.allocator.free(payload);
                        return error.OutOfMemory;
                    };
                    self.allocator.free(payload);
                    // Refill receive windows now that the bytes have
                    // been consumed (NW-2: emit WINDOW_UPDATE when
                    // either window dips below half its initial size).
                    self.maybeRefillRecvWindow(frame.stream_id, data_len);

                    // NEW-1 (#43): bound the assembly buffer BEFORE
                    // attempting to parse/continue — a peer that streams
                    // DATA without ever completing a message must not
                    // grow grpc_buf without limit. RST the stream and
                    // tear the connection down.
                    Transport.checkRecvBufferSize(grpc_buf.items.len, self.max_recv_message_bytes) catch |err| {
                        self.writeRstStream(frame.stream_id, HTTP2_ERROR_FLOW_CONTROL_ERROR);
                        return err;
                    };

                    // Try to parse a complete gRPC message from the
                    // accumulated bytes.
                    if (grpc_buf.items.len < 5) continue;
                    const prefix = decodeGrpcPrefix(grpc_buf.items) catch
                        return TransportError.Http2Error;
                    const msg_len = prefix.msg_len;
                    Transport.checkRecvMessageSize(msg_len, self.max_recv_message_bytes) catch |err| {
                        self.writeRstStream(frame.stream_id, HTTP2_ERROR_FLOW_CONTROL_ERROR);
                        return err;
                    };
                    // Widen to usize so 5 + msg_len cannot overflow u32 if
                    // an embedder sets max_recv_message_bytes near maxInt(u32)
                    // (Iter3 overflow guard). msg_len is already bounded by
                    // checkRecvMessageSize above.
                    const need: usize = 5 + @as(usize, msg_len);
                    if (grpc_buf.items.len < need) continue;

                    const result = self.allocator.alloc(u8, msg_len) catch
                        return error.OutOfMemory;
                    @memcpy(result, grpc_buf.items[5..need]);
                    return result;
                },
                @intFromEnum(http2.frame.FrameType.HEADERS) => {
                    // Client filter: skip a HEADERS frame (stale trailer or
                    // response headers) belonging to a completed/other
                    // stream WITHOUT inspecting END_STREAM — that close
                    // belongs to a different call. The header block is freed
                    // (and any CONTINUATION fragments drained) so no bytes
                    // are left mid-stream.
                    if (expected_sid) |sid| {
                        if (frame.stream_id != sid) {
                            const end_headers = (frame.flags & http2.frame.FrameFlags.END_HEADERS) != 0;
                            if (end_headers) {
                                self.allocator.free(payload);
                            } else {
                                const block = self.collectContinuations(frame.stream_id, payload) catch |err| {
                                    self.allocator.free(payload);
                                    return err;
                                };
                                self.allocator.free(payload);
                                self.allocator.free(block);
                            }
                            skipped += 1;
                            if (skipped > MAX_SKIPPED_FRAMES) return TransportError.ProtocolError;
                            continue;
                        }
                    }
                    // SERVER path (expected_sid == null) learns the stream
                    // id from the inbound request HEADERS. The CLIENT
                    // filtered path must NOT touch `last_stream_id` — that
                    // field is the client's monotonic allocation counter
                    // (advanced only by `nextClientStreamId`). Overwriting
                    // it with the response stream id would make the NEXT
                    // call reuse this id, re-introducing the stream-id-reuse
                    // bug this method exists to fix.
                    if (expected_sid == null) self.last_stream_id = frame.stream_id;
                    // Real progress for the expected stream: reset the
                    // stale-skip counter (NEW-A).
                    skipped = 0;
                    const end_headers = (frame.flags & http2.frame.FrameFlags.END_HEADERS) != 0;
                    if (end_headers) {
                        self.extractPathFromHpack(payload);
                        self.allocator.free(payload);
                    } else {
                        // I5 (#48): reassemble CONTINUATION fragments.
                        const block = self.collectContinuations(frame.stream_id, payload) catch |err| {
                            self.allocator.free(payload);
                            return err;
                        };
                        self.allocator.free(payload);
                        self.extractPathFromHpack(block);
                        self.allocator.free(block);
                    }
                    // Client filter only: a trailer-only close on the
                    // expected stream (HEADERS with END_STREAM and no DATA)
                    // is a gRPC error status. Surface it rather than looping
                    // forever waiting for a DATA frame that never comes. The
                    // server path (expected_sid == null) keeps the old
                    // `continue` — its observable behavior is unchanged.
                    if (expected_sid != null) {
                        const end_stream = (frame.flags & http2.frame.FrameFlags.END_STREAM) != 0;
                        if (end_stream) return TransportError.StreamEndedWithoutMessage;
                    }
                    continue;
                },
                @intFromEnum(http2.frame.FrameType.SETTINGS) => {
                    // Could be client's SETTINGS ACK or new SETTINGS
                    const is_ack = (frame.flags & 0x1) != 0;
                    if (!is_ack) {
                        // Apply peer settings (e.g. SETTINGS_MAX_FRAME_SIZE)
                        // before ACKing so subsequent reads honour the
                        // negotiated cap.
                        self.applyPeerSettings(payload);
                        // ACK the client's settings -- free payload before try
                        // to avoid leak if writeFrame fails
                        self.allocator.free(payload);
                        try self.writeFrame(.SETTINGS, 0x1, 0, &.{});
                    } else {
                        self.allocator.free(payload);
                    }
                    continue;
                },
                @intFromEnum(http2.frame.FrameType.WINDOW_UPDATE) => {
                    // Credit the relevant send-window so blocked writers
                    // can wake up and emit DATA (NW-3).
                    self.processWindowUpdate(frame.stream_id, payload);
                    self.allocator.free(payload);
                    continue;
                },
                @intFromEnum(http2.frame.FrameType.PING) => {
                    // Respond with PONG (PING with ACK flag)
                    // Copy payload data before freeing, since writeFrame
                    // needs the data and payload must be freed to avoid leaks
                    const is_ack = (frame.flags & 0x1) != 0;
                    if (!is_ack) {
                        var ping_data: [8]u8 = .{0} ** 8;
                        const copy_len = @min(payload.len, 8);
                        @memcpy(ping_data[0..copy_len], payload[0..copy_len]);
                        self.allocator.free(payload);
                        try self.writeFrame(.PING, 0x1, 0, ping_data[0..copy_len]);
                    } else {
                        self.allocator.free(payload);
                    }
                    continue;
                },
                @intFromEnum(http2.frame.FrameType.RST_STREAM) => {
                    self.allocator.free(payload);
                    // An earlier stream that the peer refused.
                    if (expected_sid != null and frame.stream_id != expected_sid.?) {
                        skipped += 1;
                        if (skipped > MAX_SKIPPED_FRAMES) return TransportError.ProtocolError;
                        continue;
                    }
                    return TransportError.ConnectionClosed;
                },
                @intFromEnum(http2.frame.FrameType.GOAWAY) => {
                    self.allocator.free(payload);
                    return TransportError.ConnectionClosed;
                },
                @intFromEnum(http2.frame.FrameType.CONTINUATION) => {
                    // §6.10: a CONTINUATION with no preceding open header
                    // block is a connection error (PROTOCOL_ERROR). The
                    // in-block case is consumed by collectContinuations.
                    self.allocator.free(payload);
                    self.emitGoawayProtocolError();
                    return TransportError.ProtocolError;
                },
                else => {
                    // Unknown frame type — skip
                    self.allocator.free(payload);
                    continue;
                },
            }
        }
    }

    /// One frame in a server-streaming response sequence.
    /// `data` is non-null for DATA frames carrying a gRPC message (caller
    /// owns and must free). `end_stream` is true when the peer has signaled
    /// that no further frames will arrive on this stream — either via a
    /// DATA frame with the END_STREAM flag, or via a trailing HEADERS
    /// frame with END_STREAM (the standard gRPC trailers form).
    pub const StreamFrame = struct {
        data: ?[]u8,
        end_stream: bool,
    };

    /// Read the next gRPC message in a server-streaming response, with an
    /// explicit end-of-stream signal. Has the same connection-level frame
    /// handling as `readMessage` (SETTINGS, PING, WINDOW_UPDATE, etc.) but
    /// surfaces END_STREAM to the caller so it knows when the server is
    /// done sending. Returns `{ data: null, end_stream: true }` for the
    /// trailers frame that ends a streaming response with no payload.
    ///
    /// Thin wrapper over `readStreamFrameCore(null)`; observable behavior is
    /// byte-for-byte identical to the pre-Iter2-D `readStreamFrame` for the
    /// server / existing null-path callers.
    pub fn readStreamFrame(self: *Transport) !StreamFrame {
        return self.readStreamFrameCore(null);
    }

    /// Read the next streaming frame, FILTERED to `expected_sid` — the
    /// CLIENT server-streaming path. Mirrors `readMessageOnStream`: DATA /
    /// HEADERS frames from a stale or otherwise unrelated stream (e.g. the
    /// unread trailer of a prior unary `call` on the same client) are
    /// skipped — their receive-window credit is refilled and their header
    /// blocks drained — rather than being misread as THIS stream's
    /// end-of-stream. DATA / HEADERS on `expected_sid` behave exactly as
    /// `readStreamFrame`. Control frames (SETTINGS / WINDOW_UPDATE / PING /
    /// etc.) are handled regardless of stream.
    pub fn readStreamFrameOnStream(self: *Transport, expected_sid: u31) !StreamFrame {
        return self.readStreamFrameCore(expected_sid);
    }

    /// Shared core for `readStreamFrame` (expected_sid == null, server /
    /// legacy behavior) and `readStreamFrameOnStream` (expected_sid != null,
    /// client stream-id filter). When `expected_sid` is null this is
    /// byte-for-byte the historical `readStreamFrame`: HEADERS always set
    /// `last_stream_id`, DATA/HEADERS from any stream are assembled, and a
    /// HEADERS(END_STREAM) on any stream ends the read. When `expected_sid`
    /// is set: DATA / HEADERS from other streams are skipped (window refilled
    /// for DATA, header block drained for HEADERS), `last_stream_id` is left
    /// untouched (it is the client's monotonic allocation counter), and only
    /// the expected stream's END_STREAM ends the read.
    fn readStreamFrameCore(self: *Transport, expected_sid: ?u31) !StreamFrame {
        var grpc_buf: std.ArrayList(u8) = .empty;
        defer grpc_buf.deinit(self.allocator);
        var saw_end: bool = false;
        // NEW-A (CWE-835): bound consecutive non-expected DATA/HEADERS
        // frames skipped by the stream-id filter so a malicious server
        // cannot hang this call forever by streaming frames on a stream
        // id we never read. Reset to 0 on any expected-stream progress.
        var skipped: usize = 0;
        while (true) {
            const frame = try self.readFrame();
            const frame_type = frame.frame_type;
            const flags = frame.flags;
            const payload = frame.payload;

            switch (frame_type) {
                @intFromEnum(http2.frame.FrameType.DATA) => {
                    // Client filter: skip DATA from a stale/other stream,
                    // but still refill the receive window so flow control
                    // stays balanced.
                    if (expected_sid) |sid| {
                        if (frame.stream_id != sid) {
                            const skip_len: u32 = @intCast(payload.len);
                            self.allocator.free(payload);
                            self.maybeRefillRecvWindow(frame.stream_id, skip_len);
                            skipped += 1;
                            if (skipped > MAX_SKIPPED_FRAMES) return TransportError.ProtocolError;
                            continue;
                        }
                    }
                    // Real progress for the expected stream: reset the
                    // stale-skip counter (NEW-A).
                    skipped = 0;
                    const end = (flags & http2.frame.FrameFlags.END_STREAM) != 0;
                    if (end) saw_end = true;
                    const data_len: u32 = @intCast(payload.len);
                    grpc_buf.appendSlice(self.allocator, payload) catch {
                        self.allocator.free(payload);
                        return error.OutOfMemory;
                    };
                    self.allocator.free(payload);
                    self.maybeRefillRecvWindow(frame.stream_id, data_len);

                    // NEW-1 (#43): bound the assembly buffer BEFORE
                    // attempting to parse/continue — a peer that streams
                    // DATA without ever completing a message must not
                    // grow grpc_buf without limit. RST the stream and
                    // tear the connection down.
                    Transport.checkRecvBufferSize(grpc_buf.items.len, self.max_recv_message_bytes) catch |err| {
                        self.writeRstStream(frame.stream_id, HTTP2_ERROR_FLOW_CONTROL_ERROR);
                        return err;
                    };

                    if (grpc_buf.items.len < 5) {
                        if (saw_end) return .{ .data = null, .end_stream = true };
                        continue;
                    }
                    const prefix = decodeGrpcPrefix(grpc_buf.items) catch
                        return TransportError.Http2Error;
                    const msg_len = prefix.msg_len;
                    Transport.checkRecvMessageSize(msg_len, self.max_recv_message_bytes) catch |err| {
                        self.writeRstStream(frame.stream_id, HTTP2_ERROR_FLOW_CONTROL_ERROR);
                        return err;
                    };
                    // Widen to usize so 5 + msg_len cannot overflow u32 if
                    // an embedder sets max_recv_message_bytes near maxInt(u32)
                    // (Iter3 overflow guard). msg_len is already bounded by
                    // checkRecvMessageSize above.
                    const need: usize = 5 + @as(usize, msg_len);
                    if (grpc_buf.items.len < need) {
                        if (saw_end) return .{ .data = null, .end_stream = true };
                        continue;
                    }
                    const result = self.allocator.alloc(u8, msg_len) catch
                        return error.OutOfMemory;
                    @memcpy(result, grpc_buf.items[5..need]);
                    return .{ .data = result, .end_stream = saw_end };
                },
                @intFromEnum(http2.frame.FrameType.HEADERS) => {
                    // Client filter: skip a HEADERS frame (stale trailer or
                    // response headers) belonging to a completed/other
                    // stream WITHOUT inspecting END_STREAM — that close
                    // belongs to a different call. The header block is freed
                    // (and any CONTINUATION fragments drained) so no bytes
                    // are left mid-stream, and `last_stream_id` is left
                    // untouched (it is the client's allocation counter).
                    if (expected_sid) |sid| {
                        if (frame.stream_id != sid) {
                            const end_headers = (flags & http2.frame.FrameFlags.END_HEADERS) != 0;
                            if (end_headers) {
                                self.allocator.free(payload);
                            } else {
                                const block = self.collectContinuations(frame.stream_id, payload) catch |err| {
                                    self.allocator.free(payload);
                                    return err;
                                };
                                self.allocator.free(payload);
                                self.allocator.free(block);
                            }
                            skipped += 1;
                            if (skipped > MAX_SKIPPED_FRAMES) return TransportError.ProtocolError;
                            continue;
                        }
                    }
                    const end = (flags & http2.frame.FrameFlags.END_STREAM) != 0;
                    // SERVER / legacy null path learns the stream id from the
                    // inbound HEADERS. The CLIENT filtered path must NOT touch
                    // `last_stream_id` — it is the client's monotonic
                    // allocation counter (advanced only by
                    // `nextClientStreamId`); clobbering it would make the next
                    // call reuse this id.
                    if (expected_sid == null) self.last_stream_id = frame.stream_id;
                    // Real progress for the expected stream: reset the
                    // stale-skip counter (NEW-A).
                    skipped = 0;
                    const end_headers = (flags & http2.frame.FrameFlags.END_HEADERS) != 0;
                    if (end_headers) {
                        self.extractPathFromHpack(payload);
                        self.allocator.free(payload);
                    } else {
                        const block = self.collectContinuations(frame.stream_id, payload) catch |err| {
                            self.allocator.free(payload);
                            return err;
                        };
                        self.allocator.free(payload);
                        self.extractPathFromHpack(block);
                        self.allocator.free(block);
                    }
                    if (end) return .{ .data = null, .end_stream = true };
                    continue;
                },
                @intFromEnum(http2.frame.FrameType.SETTINGS) => {
                    const is_ack = (flags & 0x1) != 0;
                    if (!is_ack) {
                        self.applyPeerSettings(payload);
                        self.allocator.free(payload);
                        try self.writeFrame(.SETTINGS, 0x1, 0, &.{});
                    } else {
                        self.allocator.free(payload);
                    }
                    continue;
                },
                @intFromEnum(http2.frame.FrameType.WINDOW_UPDATE) => {
                    self.processWindowUpdate(frame.stream_id, payload);
                    self.allocator.free(payload);
                    continue;
                },
                @intFromEnum(http2.frame.FrameType.PING) => {
                    const is_ack = (flags & 0x1) != 0;
                    if (!is_ack) {
                        var ping_data: [8]u8 = .{0} ** 8;
                        const copy_len = @min(payload.len, 8);
                        @memcpy(ping_data[0..copy_len], payload[0..copy_len]);
                        self.allocator.free(payload);
                        try self.writeFrame(.PING, 0x1, 0, ping_data[0..copy_len]);
                    } else {
                        self.allocator.free(payload);
                    }
                    continue;
                },
                @intFromEnum(http2.frame.FrameType.RST_STREAM) => {
                    self.allocator.free(payload);
                    // An earlier stream that the peer refused.
                    if (expected_sid != null and frame.stream_id != expected_sid.?) {
                        skipped += 1;
                        if (skipped > MAX_SKIPPED_FRAMES) return TransportError.ProtocolError;
                        continue;
                    }
                    return TransportError.ConnectionClosed;
                },
                @intFromEnum(http2.frame.FrameType.GOAWAY) => {
                    self.allocator.free(payload);
                    return TransportError.ConnectionClosed;
                },
                @intFromEnum(http2.frame.FrameType.CONTINUATION) => {
                    // §6.10: a CONTINUATION with no preceding open header
                    // block is a connection error (PROTOCOL_ERROR). The
                    // in-block case is consumed by collectContinuations.
                    self.allocator.free(payload);
                    self.emitGoawayProtocolError();
                    return TransportError.ProtocolError;
                },
                else => {
                    self.allocator.free(payload);
                    continue;
                },
            }
        }
    }

    /// Return the gRPC method path extracted from the last HEADERS frame.
    pub fn lastMethod(self: *Transport) []const u8 {
        return self.last_method[0..self.last_method_len];
    }

    /// Push a new entry to the front of the HPACK dynamic table.
    fn hpackDynPush(self: *Transport, is_path: bool) void {
        // Move head backward (ring buffer)
        if (self.hpack_dyn_count == 0) {
            self.hpack_dyn_head = 0;
        } else {
            self.hpack_dyn_head = if (self.hpack_dyn_head == 0) HPACK_DYN_MAX - 1 else self.hpack_dyn_head - 1;
        }
        self.hpack_dyn[self.hpack_dyn_head] = .{};
        if (is_path) {
            const len = @min(self.last_method_len, 128);
            @memcpy(self.hpack_dyn[self.hpack_dyn_head].path[0..len], self.last_method[0..len]);
            self.hpack_dyn[self.hpack_dyn_head].path_len = len;
            self.hpack_dyn[self.hpack_dyn_head].is_path = true;
        }
        if (self.hpack_dyn_count < HPACK_DYN_MAX) {
            self.hpack_dyn_count += 1;
        }
    }

    /// Look up a dynamic table entry by index (0 = newest).
    fn hpackDynGet(self: *Transport, dyn_idx: usize) ?*const HpackDynEntry {
        if (dyn_idx >= self.hpack_dyn_count) return null;
        const actual = (self.hpack_dyn_head + dyn_idx) % HPACK_DYN_MAX;
        return &self.hpack_dyn[actual];
    }

    /// Look up an HPACK indexed reference and set last_method if it's a :path entry.
    fn hpackLookupIndex(self: *Transport, index: usize) void {
        if (index <= 61) return; // Static table — :path entries 4,5 are "/" and "/index.html"
        const dyn_idx = index - 62;
        if (self.hpackDynGet(dyn_idx)) |entry| {
            if (entry.is_path) {
                const len = @min(entry.path_len, self.last_method.len);
                @memcpy(self.last_method[0..len], entry.path[0..len]);
                self.last_method_len = len;
            }
        }
    }

    // RFC 7541 Appendix B Huffman decode table, organized by code bit-length.
    // Each group: codes [first_code .. first_code+syms.len) map to syms[] in order.
    // Symbols are sorted by value within each group (canonical Huffman assignment).
    const HuffGroup = struct { bits: u8, first_code: u32, syms: []const u8 };
    const huff_groups = [_]HuffGroup{
        .{ .bits = 5, .first_code = 0x0, .syms = &[_]u8{ '0', '1', '2', 'a', 'c', 'e', 'i', 'o', 's', 't' } },
        .{ .bits = 6, .first_code = 0x14, .syms = &[_]u8{ ' ', '%', '-', '.', '/', '3', '4', '5', '6', '7', '8', '9', '=', 'A', '_', 'b', 'd', 'f', 'g', 'h', 'l', 'm', 'n', 'p', 'r', 'u' } },
        .{ .bits = 7, .first_code = 0x5c, .syms = &[_]u8{ ':', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'Y', 'j', 'k', 'q', 'v', 'w', 'x', 'y', 'z' } },
        .{ .bits = 8, .first_code = 0xf8, .syms = &[_]u8{ '&', '*', ',', ';', 'X', 'Z' } },
        .{ .bits = 10, .first_code = 0x3f8, .syms = &[_]u8{ '!', '"', '(', ')', '?' } },
        .{ .bits = 11, .first_code = 0x7fa, .syms = &[_]u8{ '\'', '+', '|' } },
        .{ .bits = 12, .first_code = 0xffa, .syms = &[_]u8{ '#', '>' } },
        .{ .bits = 13, .first_code = 0x1ff8, .syms = &[_]u8{ 0, '$', '@', '[', ']', '~' } },
        .{ .bits = 14, .first_code = 0x3ffc, .syms = &[_]u8{ '^', '}' } },
        .{ .bits = 15, .first_code = 0x7ffc, .syms = &[_]u8{ '<', '`', '{' } },
        .{ .bits = 19, .first_code = 0x7fff0, .syms = &[_]u8{ '\\', 195, 208 } },
        .{ .bits = 20, .first_code = 0xfffe6, .syms = &[_]u8{ 128, 130, 131, 162, 184, 194, 224, 226 } },
        .{ .bits = 21, .first_code = 0x1fffdc, .syms = &[_]u8{ 153, 161, 167, 172, 176, 177, 179, 209, 216, 217, 227, 229, 230 } },
        .{ .bits = 22, .first_code = 0x3fffd2, .syms = &[_]u8{ 129, 132, 133, 134, 136, 146, 154, 156, 160, 163, 164, 169, 170, 173, 178, 181, 185, 186, 187, 189, 190, 196, 198, 228, 232, 233 } },
        .{ .bits = 23, .first_code = 0x7fffd8, .syms = &[_]u8{ 1, 135, 137, 138, 139, 140, 141, 143, 147, 149, 150, 151, 152, 155, 157, 158, 165, 166, 168, 174, 175, 180, 182, 183, 188, 191, 197, 231, 239 } },
        .{ .bits = 24, .first_code = 0xffffea, .syms = &[_]u8{ 9, 142, 144, 145, 148, 159, 171, 206, 215, 225, 236, 237 } },
        .{ .bits = 25, .first_code = 0x1ffffec, .syms = &[_]u8{ 199, 207, 234, 235 } },
        .{ .bits = 26, .first_code = 0x3ffffe0, .syms = &[_]u8{ 192, 193, 200, 201, 202, 205, 210, 213, 218, 219, 238, 240, 242, 243, 255 } },
        .{ .bits = 27, .first_code = 0x7ffffde, .syms = &[_]u8{ 203, 204, 211, 212, 214, 221, 222, 223, 241, 244, 245, 246, 247, 248, 250, 251, 252, 253, 254 } },
        .{ .bits = 28, .first_code = 0xfffffe2, .syms = &[_]u8{ 2, 3, 4, 5, 6, 7, 8, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24, 25, 26, 27, 28, 29, 30, 31, 127, 220, 249 } },
        .{ .bits = 30, .first_code = 0x3ffffffc, .syms = &[_]u8{ 10, 13, 22 } },
    };

    /// Decode an RFC 7541 Huffman-coded byte string. Returns the number
    /// of decoded bytes written to `out`. Fails closed with
    /// HuffmanDecodeError on: the EOS symbol in the body, invalid
    /// trailing padding, or output-buffer overflow. Public for tests.
    /// Closes I2 (#47).
    pub fn huffmanDecodeChecked(encoded: []const u8, out: []u8) TransportError!usize {
        var out_pos: usize = 0;
        var acc: u32 = 0;
        var acc_bits: u8 = 0;
        for (encoded) |byte| {
            var b: u8 = byte;
            var bit_i: u4 = 0;
            while (bit_i < 8) : (bit_i += 1) {
                acc = (acc << 1) | ((b >> 7) & 1);
                acc_bits += 1;
                b <<= 1;
                for (huff_groups) |grp| {
                    if (acc_bits == grp.bits and acc >= grp.first_code and acc < grp.first_code + grp.syms.len) {
                        if (out_pos >= out.len) return TransportError.HuffmanDecodeError;
                        out[out_pos] = grp.syms[acc - grp.first_code];
                        out_pos += 1;
                        acc = 0;
                        acc_bits = 0;
                        break;
                    }
                }
                // The longest code has 30 bits; the only one of that length
                // without an octet is EOS (§5.2).
                if (acc_bits == 30) return TransportError.HuffmanDecodeError;
            }
        }
        // RFC 7541 §5.2: any leftover bits must be fewer than 8 and must
        // be the most-significant bits of the EOS code (all ones). A
        // full EOS is already rejected above.
        if (acc_bits >= 8) return TransportError.HuffmanDecodeError;
        if (acc_bits > 0) {
            const ones: u32 = (@as(u32, 1) << @as(u5, @intCast(acc_bits))) - 1;
            if (acc != ones) return TransportError.HuffmanDecodeError;
        }
        return out_pos;
    }

    /// Decode an HPACK integer with the given prefix size (RFC 7541 §5.1).
    ///
    /// I1 (closes GitLab #6 / security GAP):
    ///   The legacy implementation kept a `std.math.Log2Int(usize)` shift
    ///   counter (u6 on 64-bit targets) and unconditionally added 7 each
    ///   continuation byte. A peer feeding HEADERS with 10+ continuation
    ///   bytes (each with the high bit set) drove that counter past 63 and
    ///   panicked the connection thread on integer overflow. We now:
    ///     * widen the shift counter to u32 so the addition itself is safe,
    ///     * reject before-the-shift if `m + 7 > @bitSizeOf(usize)`, and
    ///     * cap continuation bytes at MAX_HPACK_VARINT_CONTINUATIONS (5),
    ///       enough for any 32-bit value field RFC 7541 admits.
    /// On overflow we return `error.HpackIntegerOverflow` instead of
    /// panicking; the connection thread surfaces this as a protocol error.
    const MAX_HPACK_VARINT_CONTINUATIONS: u32 = 5;

    /// Result of decoding an HPACK varint. `value` holds the decoded
    /// integer; `consumed` is the number of input bytes read.
    pub const HpackVarint = struct { value: usize, consumed: usize };

    fn hpackDecodeInt(
        data: []const u8,
        comptime prefix_bits: u4,
    ) error{HpackIntegerOverflow}!HpackVarint {
        if (data.len == 0) return .{ .value = 0, .consumed = 0 };
        const mask: u8 = (@as(u8, 1) << @as(u3, @intCast(prefix_bits))) - 1;
        var value: usize = data[0] & mask;
        if (value < mask) return .{ .value = value, .consumed = 1 };
        // Multi-byte integer.
        var pos: usize = 1;
        var m: u32 = 0;
        var continuations: u32 = 0;
        while (pos < data.len) {
            // RFC 7541 admits values up to 2^N-1 + 127*2^N for prefix N,
            // but 32-bit is more than enough for any sane HPACK field; cap
            // continuations to MAX_HPACK_VARINT_CONTINUATIONS to defang
            // peers attempting overflow-driven panics.
            if (continuations >= MAX_HPACK_VARINT_CONTINUATIONS) {
                return error.HpackIntegerOverflow;
            }
            // Pre-check the shift width: the next addend is `(b & 0x7F) << m`,
            // which Zig will panic on if m >= @bitSizeOf(usize).
            if (m >= @bitSizeOf(usize)) {
                return error.HpackIntegerOverflow;
            }
            const b = data[pos];
            value += @as(usize, b & 0x7F) << @as(std.math.Log2Int(usize), @intCast(m));
            pos += 1;
            if (b & 0x80 == 0) break;
            // Guard the next iteration's shift: m is about to become m+7.
            if (m + 7 > @bitSizeOf(usize)) {
                return error.HpackIntegerOverflow;
            }
            m += 7;
            continuations += 1;
        }
        return .{ .value = value, .consumed = pos };
    }

    /// Public test entry: returns the same struct as `hpackDecodeInt` but
    /// panics on overflow (only used for valid-input regression tests).
    pub fn hpackDecodeIntForTest(
        data: []const u8,
        comptime prefix_bits: u4,
    ) HpackVarint {
        return hpackDecodeInt(data, prefix_bits) catch unreachable;
    }

    /// Public test entry: returns the error union directly so overflow
    /// tests can assert `error.HpackIntegerOverflow`.
    pub fn hpackDecodeIntChecked(
        data: []const u8,
        comptime prefix_bits: u4,
    ) error{HpackIntegerOverflow}!HpackVarint {
        return hpackDecodeInt(data, prefix_bits);
    }

    /// Skip an HPACK string (returns bytes consumed). Returns 0 on overflow
    /// of the embedded length varint; callers in the bounded-loop parser
    /// treat 0 as "give up" which is safer than propagating up an error
    /// path that would still need to discard the rest of the payload.
    fn hpackSkipString(data: []const u8) usize {
        if (data.len == 0) return 0;
        const int_result = hpackDecodeInt(data, 7) catch return 0;
        return int_result.consumed + int_result.value;
    }

    /// Check if an HPACK string (plain-text, not Huffman) matches `expected`.
    fn hpackStringIs(data: []const u8, expected: []const u8) bool {
        if (data.len == 0) return false;
        const is_huffman = (data[0] & 0x80) != 0;
        if (is_huffman) return false; // only match plain-text names
        const r = hpackDecodeInt(data, 7) catch return false;
        if (r.value != expected.len) return false;
        if (r.consumed + r.value > data.len) return false;
        return std.mem.eql(u8, data[r.consumed .. r.consumed + r.value], expected);
    }

    /// Extract the :path and `authorization` headers from an HPACK-encoded
    /// HEADERS payload.
    ///
    /// `:path` is stored in `last_method` / `last_method_len`.
    /// `authorization` is stored in `last_authorization` / `last_authorization_len`.
    /// `last_authorization_len` is reset to 0 every time a new HEADERS
    /// frame is parsed, so a request without `authorization` produces an
    /// empty value (the auth gate then rejects it as MalformedToken).
    ///
    /// Tracks the HPACK dynamic table so indexed references to :path work
    /// across requests on the same connection.
    pub fn extractPathFromHpack(self: *Transport, payload: []const u8) void {
        // Reset authorization on every request so a previous request's
        // value can't leak into a new one on the same connection.
        self.last_authorization_len = 0;

        var pos: usize = 0;
        var found_path = false;
        while (pos < payload.len) {
            const byte = payload[pos];

            if (byte & 0x80 != 0) {
                // Indexed header field (1xxxxxxx) — look up in dynamic table
                const r = hpackDecodeInt(payload[pos..], 7) catch return;
                pos += r.consumed;
                if (!found_path) {
                    self.hpackLookupIndex(r.value);
                    if (r.value > 61) {
                        // Check if we found a :path entry
                        const dyn_idx = r.value - 62;
                        if (self.hpackDynGet(dyn_idx)) |entry| {
                            if (entry.is_path) found_path = true;
                        }
                    }
                }
            } else if (byte & 0xC0 == 0x40) {
                // Literal with incremental indexing (01xxxxxx) — adds to dynamic table
                const r = hpackDecodeInt(payload[pos..], 6) catch return;
                pos += r.consumed;
                const name_idx = r.value;
                var is_path_header = (name_idx == 4 or name_idx == 5);
                // HPACK static table index 23 is `authorization` (RFC 7541
                // Appendix A). We also recognise the LIE-literal-name form.
                var is_auth_header = (name_idx == 23);
                if (name_idx == 0) {
                    // Literal name — check if it's ":path" or "authorization" before skipping
                    if (!is_path_header and !is_auth_header) {
                        is_path_header = hpackStringIs(payload[pos..], ":path");
                        is_auth_header = hpackStringIs(payload[pos..], "authorization");
                    }
                    pos += hpackSkipString(payload[pos..]);
                }
                // Read value
                if (pos >= payload.len) {
                    // Still add a non-path entry to keep table in sync
                    self.hpackDynPush(false);
                    break;
                }
                if (is_path_header) {
                    // This is :path — decode and add to dynamic table
                    self.setPathFromHpackString(payload[pos..]);
                    pos += hpackSkipString(payload[pos..]);
                    self.hpackDynPush(true);
                    found_path = true;
                } else if (is_auth_header) {
                    self.setAuthorizationFromHpackString(payload[pos..]);
                    pos += hpackSkipString(payload[pos..]);
                    self.hpackDynPush(false);
                } else {
                    pos += hpackSkipString(payload[pos..]);
                    self.hpackDynPush(false);
                }
            } else if (byte & 0xF0 == 0x00 or byte & 0xF0 == 0x10) {
                // Literal without indexing (0000xxxx) or never indexed (0001xxxx)
                // Does NOT add to dynamic table
                const r = hpackDecodeInt(payload[pos..], 4) catch return;
                pos += r.consumed;
                const name_idx = r.value;
                var is_path_hdr = (name_idx == 4 or name_idx == 5);
                var is_auth_hdr = (name_idx == 23);
                if (name_idx == 0) {
                    if (!is_path_hdr and !is_auth_hdr) {
                        is_path_hdr = hpackStringIs(payload[pos..], ":path");
                        is_auth_hdr = hpackStringIs(payload[pos..], "authorization");
                    }
                    pos += hpackSkipString(payload[pos..]);
                }
                if (pos >= payload.len) break;
                if (is_path_hdr) {
                    self.setPathFromHpackString(payload[pos..]);
                    found_path = true;
                } else if (is_auth_hdr) {
                    self.setAuthorizationFromHpackString(payload[pos..]);
                }
                pos += hpackSkipString(payload[pos..]);
            } else if (byte & 0xE0 == 0x20) {
                // Dynamic table size update (001xxxxx) — skip
                const r = hpackDecodeInt(payload[pos..], 5) catch return;
                pos += r.consumed;
            } else {
                pos += 1; // unknown — skip byte
            }
        }
    }

    /// Read an HPACK string at position and set last_method from it.
    /// Handles both Huffman and non-Huffman encoded strings.
    fn setPathFromHpackString(self: *Transport, data: []const u8) void {
        if (data.len == 0) return;
        const is_huffman = (data[0] & 0x80) != 0;
        const r = hpackDecodeInt(data, 7) catch return;
        const str_start = r.consumed;
        const str_len = r.value;
        if (str_start + str_len > data.len) return;
        const str_bytes = data[str_start .. str_start + str_len];

        if (!is_huffman) {
            // Plain text — copy directly
            const copy_len = @min(str_len, self.last_method.len);
            @memcpy(self.last_method[0..copy_len], str_bytes[0..copy_len]);
            self.last_method_len = copy_len;
        } else {
            // Huffman-encoded. On any decode error leave the method empty
            // (fail closed): the dispatcher then returns UNIMPLEMENTED
            // rather than routing on a truncated path. Closes I2.
            self.last_method_len = huffmanDecodeChecked(str_bytes, &self.last_method) catch 0;
        }
    }

    /// Read an HPACK string at position and copy it into `last_authorization`.
    /// Mirror of setPathFromHpackString — used by the GAP-0001 auth gate.
    fn setAuthorizationFromHpackString(self: *Transport, data: []const u8) void {
        if (data.len == 0) return;
        const is_huffman = (data[0] & 0x80) != 0;
        const r = hpackDecodeInt(data, 7) catch return;
        const str_start = r.consumed;
        const str_len = r.value;
        if (str_start + str_len > data.len) return;
        const str_bytes = data[str_start .. str_start + str_len];

        if (!is_huffman) {
            const copy_len = @min(str_len, self.last_authorization.len);
            @memcpy(self.last_authorization[0..copy_len], str_bytes[0..copy_len]);
            self.last_authorization_len = copy_len;
        } else {
            // Fail closed: an undecodable authorization is treated as
            // absent and rejected by the auth gate. Closes I2.
            self.last_authorization_len = huffmanDecodeChecked(str_bytes, &self.last_authorization) catch 0;
        }
    }

    /// Return the `authorization` header value extracted from the last
    /// HEADERS frame, or an empty slice if none was present.
    pub fn lastAuthorization(self: *Transport) []const u8 {
        return self.last_authorization[0..self.last_authorization_len];
    }

    /// Write a single gRPC response message in a server stream.
    /// Sends HEADERS (if first message) + DATA, but no TRAILERS — the stream stays open.
    pub fn writeStreamMessage(self: *Transport, message: []const u8, is_first: bool) !void {
        const headers: ?[]const u8 = if (is_first) &RESPONSE_HEADERS_BYTES else null;
        try self.writeMessageData(self.last_stream_id, headers, message);
    }

    /// End a gRPC server stream by sending TRAILERS with grpc-status: 0.
    pub fn endStream(self: *Transport) !void {
        // SONNY-1568c: peer already gone (reader exited, `markPeerGone`
        // fired) — the socket is dead, so skip the write instead of
        // failing on it. See `isPeerGone`.
        if (self.isPeerGone()) return;
        try self.writeEnd(self.last_stream_id, &OK_TRAILERS_BYTES, &(RESPONSE_HEADERS_BYTES ++ OK_TRAILERS_BYTES));
    }

    /// End a stream with `trailers`, or with `whole` when no response HEADERS
    /// went out on it: then the block is the whole response and needs
    /// `:status` and `content-type` too.
    fn writeEnd(self: *Transport, stream_id: u31, trailers: []const u8, whole: []const u8) !void {
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        if (self.isStreamReset(stream_id)) return error.StreamReset;
        const block = if (self.answering_sid == stream_id) trailers else whole;
        const answering = self.answering_sid;
        try self.writeFrameLocked(.HEADERS, http2.frame.FrameFlags.END_STREAM | http2.frame.FrameFlags.END_HEADERS, stream_id, block);
        // The reader ends other streams while a handler answers one.
        if (answering != stream_id) self.answering_sid = answering;
    }

    /// End a gRPC stream with a non-zero (or zero) status code and an
    /// optional `grpc-message`. Emits a single HEADERS frame
    /// with END_STREAM | END_HEADERS, which begins with `:status` and
    /// `content-type` when it is the only one of the stream, encoding `grpc-status` as decimal-ASCII
    /// and (if provided) `grpc-message` as a literal value.
    ///
    /// Status codes per the gRPC core spec
    /// (https://grpc.io/docs/guides/status-codes/):
    ///   0  OK              2  UNKNOWN          12 UNIMPLEMENTED
    ///   16 UNAUTHENTICATED 7  PERMISSION_DENIED ...
    ///
    /// Used by error paths (handler errors, missing/invalid auth, unknown
    /// method) to give the client a definitive trailer instead of a closed
    /// connection. `message` MUST fit in a 7-bit-prefix HPACK length (<128
    /// bytes after any necessary truncation by the caller); longer messages
    /// are truncated to 127 bytes to stay within that prefix.
    pub fn endStreamWithStatus(self: *Transport, stream_id: u31, code: u8, message: ?[]const u8) !void {
        // SONNY-1568c: peer already gone (reader exited, `markPeerGone`
        // fired) — the socket is dead, so skip the write instead of
        // failing on it. See `isPeerGone`.
        if (self.isPeerGone()) return;

        // grpc-status decimal-ASCII (max 3 chars: 0..255).
        var code_buf: [3]u8 = undefined;
        const code_str = std.fmt.bufPrint(&code_buf, "{d}", .{code}) catch unreachable;

        // Compute payload size up-front so we can allocate a single buffer
        // and emit one frame.
        // Layout, after RESPONSE_HEADERS_BYTES:
        //   0x40, 11, "grpc-status",  <code_len>, <code_bytes>
        //   [optional] 0x40, 12, "grpc-message", <msg_len>, <msg_bytes>
        const status_overhead: usize = 1 + 1 + 11 + 1; // type + name_len + name + value_len
        var msg_slice: ?[]const u8 = null;
        if (message) |m| {
            // Truncate to 127 to fit a 7-bit varint length prefix.
            msg_slice = if (m.len > 127) m[0..127] else m;
        }
        const prefix = RESPONSE_HEADERS_BYTES.len;
        var total: usize = prefix + status_overhead + code_str.len;
        if (msg_slice) |m| {
            total += 1 + 1 + 12 + 1 + m.len; // type + name_len + name + value_len + value
        }

        const payload = try self.allocator.alloc(u8, total);
        defer self.allocator.free(payload);

        @memcpy(payload[0..prefix], &RESPONSE_HEADERS_BYTES);
        var i: usize = prefix;
        payload[i] = 0x40; // LIE literal-name
        i += 1;
        payload[i] = 11; // "grpc-status".len
        i += 1;
        @memcpy(payload[i .. i + 11], "grpc-status");
        i += 11;
        payload[i] = @intCast(code_str.len);
        i += 1;
        @memcpy(payload[i .. i + code_str.len], code_str);
        i += code_str.len;

        if (msg_slice) |m| {
            payload[i] = 0x40;
            i += 1;
            payload[i] = 12; // "grpc-message".len
            i += 1;
            @memcpy(payload[i .. i + 12], "grpc-message");
            i += 12;
            payload[i] = @intCast(m.len);
            i += 1;
            @memcpy(payload[i .. i + m.len], m);
            i += m.len;
        }

        std.debug.assert(i == total);

        try self.writeEnd(stream_id, payload[prefix..], payload);
    }

    /// Body of the `415 Unsupported Media Type` answer to a non-gRPC request.
    pub const UNSUPPORTED_MEDIA_TYPE_BODY = "grpc: this endpoint only serves application/grpc requests\n";

    /// HEADERS of the `415 Unsupported Media Type` answer the gRPC-over-HTTP/2
    /// spec asks for when a request's content-type is not application/grpc.
    /// The body (`UNSUPPORTED_MEDIA_TYPE_BODY`) follows in DATA frames unless
    /// `end_stream` is set (a HEAD request).
    pub fn writeUnsupportedMediaTypeHeaders(self: *Transport, stream_id: u31, end_stream: bool) !void {
        if (self.isPeerGone()) return;
        // :status 415 (literal without indexing, indexed name 8) and
        // content-type text/plain (literal without indexing, indexed name 31).
        const headers = [_]u8{ 0x08, 0x03 } ++ "415".* ++ [_]u8{ 0x0f, 0x10, 0x0a } ++ "text/plain".*;
        const flags: u8 = http2.frame.FrameFlags.END_HEADERS |
            (if (end_stream) http2.frame.FrameFlags.END_STREAM else @as(u8, 0));
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        const answering = self.answering_sid;
        defer self.answering_sid = answering;
        try self.writeFrameLocked(.HEADERS, flags, stream_id, &headers);
    }

    /// The whole `431 Request Header Fields Too Large` answer to a request
    /// whose header list is past `ADVERTISED_MAX_HEADER_LIST_SIZE`.
    pub fn writeHeaderListTooLarge(self: *Transport, stream_id: u31) !void {
        if (self.isPeerGone()) return;
        // :status 431 (literal without indexing, indexed name 8).
        const headers = [_]u8{ 0x08, 0x03 } ++ "431".*;
        const flags: u8 = http2.frame.FrameFlags.END_HEADERS | http2.frame.FrameFlags.END_STREAM;
        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);
        const answering = self.answering_sid;
        defer self.answering_sid = answering;
        try self.writeFrameLocked(.HEADERS, flags, stream_id, &headers);
    }

    /// Reserve up to `n` bytes of send credit WITHOUT waiting: returns the
    /// amount reserved, 0 when the window is exhausted or the stream/peer is
    /// gone. For the server reader, which must never park on credit.
    pub fn tryReserveSendCredit(self: *Transport, stream_id: u31, n: u32) u32 {
        if (n == 0) return 0;
        self.flow_mutex.lockUncancelable(self.io);
        defer self.flow_mutex.unlock(self.io);
        if (self.peer_gone) return 0;
        if (self.isResetLocked(stream_id)) return 0;
        return self.takeSendCreditLocked(stream_id, 1, n);
    }

    /// Write a gRPC response message.
    /// Sends proper gRPC framing: HEADERS frame, then DATA frame with
    /// 5-byte gRPC prefix, then TRAILERS with grpc-status: 0.
    pub fn writeMessage(self: *Transport, message: []const u8) !void {
        return self.writeMessageOnStream(self.last_stream_id, message);
    }

    /// Write a complete gRPC response (HEADERS, DATA, TRAILERS) on a specific
    /// HTTP/2 stream id. Frames of other streams may come in between.
    pub fn writeMessageOnStream(self: *Transport, stream_id: u31, message: []const u8) !void {
        try self.writeMessageData(stream_id, &RESPONSE_HEADERS_BYTES, message);
        try self.writeResponseHeaders(http2.frame.FrameFlags.END_STREAM, stream_id, &OK_TRAILERS_BYTES);
    }

    /// Write a CLIENT request: HEADERS (request-shaped) + DATA with
    /// END_STREAM. Uses `self.last_stream_id` for the legacy single-call
    /// path. Holds `write_mutex` for the whole sequence.
    pub fn writeRequest(self: *Transport, message: []const u8, method_path: []const u8) !void {
        return self.writeRequestOnStream(self.last_stream_id, message, method_path);
    }

    /// Variant of `writeRequest` that includes per-RPC metadata in the
    /// HPACK HEADERS payload (e.g. `authorization: Bearer ...`).
    /// Closes GAP-0002.
    pub fn writeRequestWithMetadata(
        self: *Transport,
        message: []const u8,
        method_path: []const u8,
        metadata: ?*const std.StringHashMapUnmanaged([]const u8),
    ) !void {
        return self.writeRequestOnStreamWithMetadata(
            self.last_stream_id,
            message,
            method_path,
            metadata,
        );
    }

    /// Write a CLIENT request on the given stream id. Emits request-shaped
    /// HPACK HEADERS (`:method POST`, `:scheme http`, `:path`, `:authority`,
    /// `content-type`, `te trailers`) followed by the gRPC-framed message in
    /// DATA frames, as the peer's windows allow. Frames of other streams may
    /// come between them. Another thread has to read from the connection if
    /// the message is larger than the windows.
    pub fn writeRequestOnStream(self: *Transport, stream_id: u31, message: []const u8, method_path: []const u8) !void {
        return self.writeRequestOnStreamWithMetadata(stream_id, message, method_path, null);
    }

    /// Variant of `writeRequestOnStream` that emits per-RPC metadata as
    /// trailing HPACK headers in the HEADERS frame. Closes GAP-0002.
    pub fn writeRequestOnStreamWithMetadata(
        self: *Transport,
        stream_id: u31,
        message: []const u8,
        method_path: []const u8,
        metadata: ?*const std.StringHashMapUnmanaged([]const u8),
    ) !void {
        return self.writeRequestWithOptions(stream_id, message, method_path, .{ .metadata = metadata });
    }

    pub const RequestOptions = struct {
        /// Sent as headers after those of gRPC.
        metadata: ?*const std.StringHashMapUnmanaged([]const u8) = null,
        /// Mark the message as compressed. The caller has compressed it and
        /// names the format in the metadata as `grpc-encoding`.
        compressed: bool = false,
        /// Who reads from the connection while the request is being sent.
        reader: request_body.Reader = .other_thread,
    };

    /// Write a CLIENT request. With `.reader = .caller`, frames of responses
    /// that arrive meanwhile are kept for `readFrame`, and a peer that ends
    /// the stream early ends the sending without an error.
    pub fn writeRequestWithOptions(
        self: *Transport,
        stream_id: u31,
        message: []const u8,
        method_path: []const u8,
        options: RequestOptions,
    ) !void {
        const request = try self.prepareRequest(message, method_path, options);
        defer request.deinit(self.allocator);
        try self.openRequest(stream_id, request);
        try self.finishRequest(stream_id, request, options.reader);
    }

    /// The octets of a request, made before its stream is opened.
    pub const PreparedRequest = struct {
        headers: []u8,
        body: []u8,

        pub fn deinit(self: PreparedRequest, allocator: std.mem.Allocator) void {
            allocator.free(self.headers);
            allocator.free(self.body);
        }
    };

    pub fn prepareRequest(self: *Transport, message: []const u8, method_path: []const u8, options: RequestOptions) !PreparedRequest {
        const headers = try writeRequestHeadersWithMetadata(self.allocator, method_path, self.authority, options.metadata);
        errdefer self.allocator.free(headers);
        const body = try self.allocator.alloc(u8, 5 + message.len);
        encodeGrpcPrefix(body[0..5], @intCast(message.len));
        body[0] = @intFromBool(options.compressed);
        @memcpy(body[5..], message);
        return .{ .headers = headers, .body = body };
    }

    /// Send the HEADERS. Streams have to be opened in the order of their ids.
    pub fn openRequest(self: *Transport, stream_id: u31, request: PreparedRequest) !void {
        try self.trackRequest(stream_id);
        errdefer self.untrackStream(stream_id);
        try self.writeFrame(.HEADERS, http2.frame.FrameFlags.END_HEADERS, stream_id, request.headers);
    }

    /// Send the DATA after `openRequest`.
    pub fn finishRequest(self: *Transport, stream_id: u31, request: PreparedRequest, reader: request_body.Reader) !void {
        errdefer self.untrackStream(stream_id);
        try request_body.send(self, stream_id, request.body, reader);
        self.noteStreamEnd(stream_id, .sent);
    }
};
