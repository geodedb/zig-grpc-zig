//! What a client does with the flow-control frames of the server. Forbidden
//! values end the stream or the connection, and the server is told why (RFC
//! 7540 §5.4, §6.5.2, §6.9).

const std = @import("std");
const transport_mod = @import("transport.zig");
const Transport = transport_mod.Transport;

pub const Fault = error{ ProtocolError, FlowControlError, FrameSizeError };

/// Take in a WINDOW_UPDATE. An error ends the connection. A fault that is
/// returned concerns the stream, which the caller has to end with `resetFor`.
pub fn windowUpdate(transport: *Transport, frame: Transport.RawFrame) Fault!?Fault {
    if (frame.payload.len != 4) return connectionFault(transport, error.FrameSizeError);
    transport.processWindowUpdateChecked(frame.stream_id, frame.payload) catch |err| {
        if (frame.stream_id == 0) return connectionFault(transport, err);
        // Plain `return err` would make it an error of the connection.
        return @as(?Fault, err);
    };
    return null;
}

/// Take in SETTINGS that are not an ACK. An error ends the connection.
pub fn settings(transport: *Transport, payload: []const u8) Fault!void {
    transport.applyPeerSettingsChecked(payload) catch |err| return connectionFault(transport, err);
}

/// Reset the stream because of `fault`.
pub fn resetFor(transport: *Transport, stream_id: u31, fault: Fault) void {
    std.log.warn("resetting stream {d}: {} in a WINDOW_UPDATE of the server", .{ stream_id, fault });
    transport.resetStream(stream_id, codeOf(fault));
}

fn connectionFault(transport: *Transport, fault: Fault) Fault {
    // No stream of the server was processed, because it cannot open any.
    var payload = [_]u8{0} ** 8;
    std.mem.writeInt(u32, payload[4..8], codeOf(fault), .big);
    transport.writeFrame(.GOAWAY, 0, 0, &payload) catch {};
    return fault;
}

fn codeOf(fault: Fault) u32 {
    return switch (fault) {
        error.ProtocolError => transport_mod.HTTP2_ERROR_PROTOCOL_ERROR,
        error.FlowControlError => transport_mod.HTTP2_ERROR_FLOW_CONTROL_ERROR,
        error.FrameSizeError => transport_mod.HTTP2_ERROR_FRAME_SIZE_ERROR,
    };
}
