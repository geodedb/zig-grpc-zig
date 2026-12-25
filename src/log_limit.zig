//! A limit for log messages that a peer can cause with one small frame.

const std = @import("std");

/// At most `MAX` messages per `PERIOD_MS`. Used by all connection threads.
pub const LogLimit = struct {
    pub const MAX = 10;
    pub const PERIOD_MS = 1000;

    period_start: std.atomic.Value(i64) = .init(0),
    count: std.atomic.Value(u32) = .init(0),

    /// Null when the message at `now_ms` must be left out, otherwise how many
    /// were left out in the last period that had any.
    pub fn take(self: *LogLimit, now_ms: i64) ?u32 {
        const start = self.period_start.load(.monotonic);
        if (start == 0 or now_ms - start >= PERIOD_MS) {
            // One thread begins the new period; the others count in it.
            if (self.period_start.cmpxchgStrong(start, now_ms, .monotonic, .monotonic) == null)
                return self.count.swap(1, .monotonic) -| MAX;
        }
        return if (self.count.fetchAdd(1, .monotonic) < MAX) 0 else null;
    }
};

test "LogLimit" {
    var limit: LogLimit = .{};
    for (0..LogLimit.MAX) |_| try std.testing.expectEqual(0, limit.take(5000));
    for (0..7) |_| try std.testing.expectEqual(null, limit.take(5999));
    try std.testing.expectEqual(7, limit.take(6000));
    try std.testing.expectEqual(0, limit.take(6001));
}
