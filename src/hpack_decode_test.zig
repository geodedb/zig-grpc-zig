const std = @import("std");
const testing = std.testing;
const transport = @import("transport.zig");

// RFC 7541 §C.4 / §C.6 Huffman-coded literal values. The existing
// printable-ASCII group table must decode all of these exactly.

test "RFC 7541 C.4.1: huffman 'www.example.com'" {
    const encoded = [_]u8{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };
    var out: [64]u8 = undefined;
    const n = try transport.Transport.huffmanDecodeChecked(&encoded, &out);
    try testing.expectEqualSlices(u8, "www.example.com", out[0..n]);
}

test "RFC 7541 C.4.2: huffman 'no-cache'" {
    const encoded = [_]u8{ 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf };
    var out: [64]u8 = undefined;
    const n = try transport.Transport.huffmanDecodeChecked(&encoded, &out);
    try testing.expectEqualSlices(u8, "no-cache", out[0..n]);
}

test "RFC 7541 C.6.1: huffman date 'Mon, 21 Oct 2013 20:13:21 GMT'" {
    const encoded = [_]u8{
        0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20, 0x05, 0x95,
        0x04, 0x0b, 0x81, 0x66, 0xe0, 0x82, 0xa6, 0x2d, 0x1b, 0xff,
    };
    var out: [64]u8 = undefined;
    const n = try transport.Transport.huffmanDecodeChecked(&encoded, &out);
    try testing.expectEqualSlices(u8, "Mon, 21 Oct 2013 20:13:21 GMT", out[0..n]);
}

test "RFC 7541 C.6.1: huffman 'https://www.example.com'" {
    const encoded = [_]u8{
        0x9d, 0x29, 0xad, 0x17, 0x18, 0x63, 0xc7, 0x8f, 0x0b, 0x97, 0xc8, 0xe9,
        0xae, 0x82, 0xae, 0x43, 0xd3,
    };
    var out: [64]u8 = undefined;
    const n = try transport.Transport.huffmanDecodeChecked(&encoded, &out);
    try testing.expectEqualSlices(u8, "https://www.example.com", out[0..n]);
}

test "I2: EOS symbol / all-ones run in body is a decode error" {
    const encoded = [_]u8{ 0xff, 0xff, 0xff, 0xff };
    var out: [16]u8 = undefined;
    try testing.expectError(
        transport.TransportError.HuffmanDecodeError,
        transport.Transport.huffmanDecodeChecked(&encoded, &out),
    );
}

test "I2: valid trailing padding (all-ones partial byte) is accepted" {
    // 'o' = code 0x07 @ 5 bits -> 0b00111 then 3 padding one-bits = 0x3f.
    const encoded = [_]u8{0x3f};
    var out: [4]u8 = undefined;
    const n = try transport.Transport.huffmanDecodeChecked(&encoded, &out);
    try testing.expectEqualSlices(u8, "o", out[0..n]);
}

test "I2: output-buffer overflow is a decode error, not silent truncation" {
    // 'www.example.com' needs 15 bytes; give a 4-byte out buffer.
    const encoded = [_]u8{ 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };
    var out: [4]u8 = undefined;
    try testing.expectError(
        transport.TransportError.HuffmanDecodeError,
        transport.Transport.huffmanDecodeChecked(&encoded, &out),
    );
}

test "T1: hpack dynamic table push/get roundtrip" {
    var t: transport.Transport = undefined;
    t.hpack_dyn_count = 0;
    t.hpack_dyn_head = 0;
    t.hpack_dyn = [_]transport.Transport.HpackDynEntryForTest{.{}} ** 128;
    t.last_method = .{0} ** 256;
    @memcpy(t.last_method[0..5], "/a.B/");
    t.last_method_len = 5;
    t.hpackDynPushForTest(true);
    const e = t.hpackDynGetForTest(0).?;
    try testing.expect(e.is_path);
    try testing.expectEqualSlices(u8, "/a.B/", e.path[0..e.path_len]);
}

test "decode stops storing fields past max_list_bytes and keeps the table" {
    const hpack = @import("hpack_decoder.zig");
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var dec = hpack.Decoder.init(std.testing.allocator);
    defer dec.deinit();
    dec.max_list_bytes = 100;
    var f: std.ArrayList(hpack.Field) = .empty;
    // Two fields of 1 + 1 + 32 bytes fit, the third does not.
    const ab = [_]u8{ 0x40, 1, 'a', 1, 'b' };
    try std.testing.expectError(error.HeaderListTooLarge, dec.decode(&(ab ++ ab ++ ab ++ [_]u8{ 0x40, 1, 'c', 1, 'd' }), arena_state.allocator(), &f));
    try std.testing.expectEqual(@as(usize, 2), f.items.len);
    f.clearRetainingCapacity();
    try dec.decode(&.{ 0xbe, 0xbf }, arena_state.allocator(), &f);
    try std.testing.expectEqualStrings("c", f.items[0].name);
    try std.testing.expectEqualStrings("a", f.items[1].name);
    // A name taken from an entry that is evicted by the same insertion.
    f.clearRetainingCapacity();
    const big = [_]u8{ 0x7e, 0x7f, 0xbf, 0x1e } ++ [_]u8{'x'} ** 4030; // name of entry 62, value 4030
    try std.testing.expectError(error.HeaderListTooLarge, dec.decode(&big, arena_state.allocator(), &f));
    dec.max_list_bytes = 8192;
    f.clearRetainingCapacity();
    try dec.decode(&.{0xbe}, arena_state.allocator(), &f);
    try std.testing.expectEqualStrings("c", f.items[0].name);
}

test "every octet has a huffman code" {
    // The octets 0 to 255 in order, then padding.
    const hex =
        "ffc7fffd8fffffe2fffffe3fffffe4fffffe5fffffe6fffffe7fffffe8ffffeafffffff3fffffa7fffffabffffffdfffffeb" ++
        "fffffecfffffedfffffeefffffefffffff0ffffff1ffffff2fffffffbfffffcffffffd3fffffd7fffffdbfffffdffffffe3f" ++
        "ffffe7fffffebfffffed4fe3f9ffaffcabf1febfafefe7fdfd2cbb00089969b71d79fb9f7fff20ffbff3ff50ddbd7f061c58" ++
        "f265cd9f469d5af66dddbf871e5f9cff7ff7fffc3ff9ffe45fff4719242cb34e6e9d68a6a3d7dac426defe3cfaf7fffbfe7f" ++
        "fbffdffffffcfffe6ffff4bfff9ffffa3fffd3ffff53fffd5ffffb3fffeb7fffdaffffb7ffff73fffeeffffdeffffebffffb" ++
        "fffffd9ffffdbfffebffffe0ffffeeffffc3ffff8bffff1ffffe4fffee7fffb1ffff97fffd9ffffcdffff9fffffbffffdaff" ++
        "feeffff4ffffb7fffee7fffe8ffffd3fffdeffffd5fffeeffffbdffffe1fffdfffff7fffff5ffffecffff07fff87fffe0fff" ++
        "f17fffedffff87ffff77fffeffffeaffff8bfffe3ffff93ffff87fffcbffff37ffff1fffff83ffffe1fffebfffe3ffff3fff" ++
        "ff2ffffa3ffffd9fffff17ffffc7fffff27ffffdefffffbffffff2fffff8fffffb7fff97fff8fffffe6fffffc1fffff87fff" ++
        "fe7fffffc5ffffe5fffe4ffff2fffffd1fffff4ffffffefffffe3fffffc9fffff97fffb3ffffcffffb7fffcdffff4ffff9ff" ++
        "ffd1ffffcffffeaffffafffffddffffeffffff4fffff5fffffabffffa7ffffd7fffff9bffffecfffffb7fffff3fffffe8fff" ++
        "ffd3fffffabfffff5fffffff7ffffecfffffdbfffffbbfffff7ffffff0fffffbbf";
    var encoded: [hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&encoded, hex);
    var out: [256]u8 = undefined;
    try testing.expectEqual(@as(usize, 256), try transport.Transport.huffmanDecodeChecked(&encoded, &out));
    for (out, 0..) |octet, i| try testing.expectEqual(i, octet);
}
