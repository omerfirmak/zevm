// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");
const build_options = @import("build_options");
const zkvm = @import("zkvm");

pub fn hash(out: [][32]u8, in: []const [32]u8) !void {
    if (in.len != 2 * out.len) return error.InvalidInput;
    for (out, 0..) |*o, i| {
        const pair: *const [64]u8 = @ptrCast(in[2 * i ..][0..2]);
        if (build_options.platform == .zkvm) {
            var buf: [64]u8 align(8) = pair.*;
            var h: [32]u8 align(8) = undefined;
            if (zkvm.zkvm_sha256(&buf, buf.len, @ptrCast(&h)) != zkvm.ZKVM_EOK) return error.HashFailed;
            o.* = h;
        } else std.crypto.hash.sha2.Sha256.hash(pair, o, .{});
    }
}
