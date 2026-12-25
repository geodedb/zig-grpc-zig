//! Sends the DATA frames of a request in pieces, as the flow-control windows
//! of the peer allow (RFC 7540 §6.9).
//!
//! A peer that keeps the default window of 65535 octets gives more credit
//! only once it has received something. So credit is reserved for one frame at
//! a time, never for the whole message, which may exceed any window.
//!
//! Somebody has to read the WINDOW_UPDATE frames meanwhile. `ClientMux` has a
//! thread for that; `GrpcClient` has none and reads here (`Reader.caller`).
//! HEADERS and DATA frames that arrive are kept for the caller, who reads the
//! response later (`Transport.pending`).

const std = @import("std");
const client_flow = @import("client_flow.zig");
const compat = @import("compat.zig");
const FrameType = @import("http2/frame.zig").FrameType;
const FrameFlags = @import("http2/frame.zig").FrameFlags;
const transport_mod = @import("transport.zig");
const Transport = transport_mod.Transport;
const TransportError = transport_mod.TransportError;
const SendLimit = @import("send_limit.zig").SendLimit;

/// Who reads from the connection while a request is being sent.
pub const Reader = enum {
    /// Another thread, which passes on credit, resets and the end of the
    /// connection to the transport.
    other_thread,
    /// The thread that sends. No other thread may read.
    caller,
};

/// Send `bytes`, the last of them with END_STREAM. Returns early, without an
/// error, if the peer ended the stream before it had the whole request: its
/// response is then ready to be read.
///
/// `SendLimit` says how long it waits for credit, without a limit if
/// `Transport.flow_credit_timeout_ns` is 0. With `.caller`,
/// `Transport.read_deadline_ns` holds as well; and `error.DeadlineExceeded`
/// means that the connection is lost. Over TLS that reader cannot wait with a
/// limit and gets `error.DeadlineUnsupported` once it would have to.
pub fn send(transport: *Transport, stream_id: u31, bytes: []const u8, reader: Reader) !void {
    const limit: SendLimit = .start(transport.io, transport.flow_credit_timeout_ns, bytes.len);
    var rest = bytes;
    while (rest.len > 0) {
        const wanted: u32 = @intCast(@min(rest.len, transport.peer_max_frame_size));
        const granted = switch (reader) {
            .other_thread => try transport.reservePortionOrRst(stream_id, wanted, limit),
            .caller => try reserveReading(transport, stream_id, wanted, limit) orelse return,
        };
        const flags: u8 = if (granted == rest.len) FrameFlags.END_STREAM else 0;
        try transport.writeReserved(flags, stream_id, rest[0..granted]);
        rest = rest[granted..];
    }
}

/// Null if the peer has ended the stream.
fn reserveReading(transport: *Transport, stream_id: u31, wanted: u32, limit: SendLimit) !?u32 {
    const wait_ns = limit.next(transport.io);
    if (wait_ns == 0) return transport.giveUpWaitingForCredit(stream_id);
    // The limit of the call, which also holds for reading the response.
    const call_deadline = transport.read_deadline_ns;
    defer transport.read_deadline_ns = call_deadline;
    const never = std.math.maxInt(i128);
    if (wait_ns) |ns| transport.read_deadline_ns = @min(call_deadline orelse never, compat.nanoTimestamp() + ns);
    while (true) {
        const granted = transport.tryReserveSendCredit(stream_id, wanted);
        if (granted > 0) return granted;
        waitForFrame(transport) catch |err| switch (err) {
            error.DeadlineExceeded => {
                if (compat.nanoTimestamp() >= call_deadline orelse never) return err;
                // Between two frames, so the connection stays usable. Within
                // one, in `takeFrame`, it would not.
                return transport.giveUpWaitingForCredit(stream_id);
            },
            error.DeadlineUnsupported => {
                transport.writeRstStream(stream_id, transport_mod.HTTP2_ERROR_CANCEL);
                return err;
            },
        };
        if (try takeFrame(transport, stream_id)) {
            // The peer does not want the rest, and the stream has to end.
            transport.writeRstStream(stream_id, transport_mod.HTTP2_ERROR_CANCEL);
            return null;
        }
    }
}

/// Wait until a frame begins to arrive, or until `read_deadline_ns`.
fn waitForFrame(transport: *Transport) error{ DeadlineExceeded, DeadlineUnsupported }!void {
    const deadline = transport.read_deadline_ns orelse return;
    if (transport.tls_io != null) return error.DeadlineUnsupported;
    try transport.awaitReadable(deadline);
}

/// Read one frame and act on it. Returns whether the peer ended the stream.
fn takeFrame(transport: *Transport, stream_id: u31) !bool {
    const frame = try transport.readFrameFromPeer();
    var keep = false;
    defer if (!keep) transport.allocator.free(frame.payload);
    const is_ack = frame.flags & 0x1 != 0;
    switch (frame.frame_type) {
        @intFromEnum(FrameType.WINDOW_UPDATE) => if (try client_flow.windowUpdate(transport, frame)) |fault| {
            if (frame.stream_id != stream_id) return false;
            client_flow.resetFor(transport, stream_id, fault);
            return error.StreamReset;
        },
        @intFromEnum(FrameType.SETTINGS) => if (!is_ack) {
            try client_flow.settings(transport, frame.payload);
            try transport.writeFrame(.SETTINGS, 0x1, 0, &.{});
        },
        @intFromEnum(FrameType.PING) => if (!is_ack) try transport.writeFrame(.PING, 0x1, 0, frame.payload[0..@min(frame.payload.len, 8)]),
        @intFromEnum(FrameType.RST_STREAM) => if (frame.stream_id == stream_id) return error.StreamReset,
        @intFromEnum(FrameType.GOAWAY) => if (!survivesGoaway(stream_id, frame.payload)) return TransportError.ConnectionClosed,
        @intFromEnum(FrameType.DATA), @intFromEnum(FrameType.HEADERS), @intFromEnum(FrameType.CONTINUATION) => {
            try transport.keepForReader(frame);
            keep = true;
            return frame.stream_id == stream_id and
                frame.frame_type != @intFromEnum(FrameType.CONTINUATION) and
                frame.flags & FrameFlags.END_STREAM != 0;
        },
        else => {},
    }
    return false;
}

/// After a graceful GOAWAY the peer still answers the streams up to the one
/// that it names (§6.8).
fn survivesGoaway(stream_id: u31, payload: []const u8) bool {
    if (payload.len < 8) return false;
    const last_stream_id = std.mem.readInt(u32, payload[0..4], .big) & 0x7fff_ffff;
    const error_code = std.mem.readInt(u32, payload[4..8], .big);
    return error_code == transport_mod.HTTP2_ERROR_NO_ERROR and stream_id <= last_stream_id;
}
