//! How long the sending of one message may take.

const std = @import("std");

/// A message is sent in portions, each of which may wait
/// `Transport.flow_credit_timeout_ns` for credit. A peer that gives credit
/// octet by octet would never let such a wait time out, so the whole message
/// has a limit, too: the time for one wait plus one second for every
/// `bytes_per_second` of the message.
pub const SendLimit = struct {
    /// Slower peers are given up.
    pub const bytes_per_second = 64 * 1024;

    started: std.Io.Timestamp,
    /// 0: no limit.
    wait_ns: u64,
    total_ns: u64,

    pub fn start(io: std.Io, wait_ns: u64, message_bytes: usize) SendLimit {
        const extra = @as(u64, message_bytes) *| std.time.ns_per_s / bytes_per_second;
        return .{ .started = .now(io, .awake), .wait_ns = wait_ns, .total_ns = wait_ns +| extra };
    }

    /// How long the next wait for credit may take; null: without limit, 0:
    /// the time for the message is up.
    pub fn next(self: SendLimit, io: std.Io) ?u64 {
        return self.nextAfter(self.started.durationTo(.now(io, .awake)).nanoseconds);
    }

    fn nextAfter(self: SendLimit, elapsed_ns: i96) ?u64 {
        if (self.wait_ns == 0) return null;
        return @min(self.wait_ns, self.total_ns -| std.math.lossyCast(u64, elapsed_ns));
    }
};

test "a wait has its limit, all of them together have another" {
    const s = std.time.ns_per_s;
    const limit: SendLimit = .start(std.testing.io, 30 * s, 128 * 1024);
    try std.testing.expectEqual(30 * s, limit.nextAfter(0));
    try std.testing.expectEqual(30 * s, limit.nextAfter(2 * s));
    try std.testing.expectEqual(1 * s, limit.nextAfter(31 * s));
    try std.testing.expectEqual(0, limit.nextAfter(33 * s));
    const none: SendLimit = .start(std.testing.io, 0, 128 * 1024);
    try std.testing.expectEqual(null, none.nextAfter(1000 * s));
}
