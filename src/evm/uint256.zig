// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

// Based on Knuth, TAOCP vol. 2 4.3.1 (Algorithm D) and Warren, Hacker's Delight 9-2 (divmnu64).

pub inline fn div(a: u256, b: u256) u256 {
    return if (b == 0) 0 else divRem(u256, a, b).q;
}

pub inline fn rem(a: u256, b: u256) u256 {
    return if (b == 0) 0 else divRem(u256, a, b).r;
}

pub fn mulmod(a: u256, b: u256, m: u256) u256 {
    if (m == 0) return 0;
    if (m >> 64 == 0) {
        // Reduce first so the product stays within two limbs.
        const ar: u64 = @intCast(rem(a, m));
        const br: u64 = @intCast(rem(b, m));
        return (@as(u128, ar) * br) % @as(u64, @intCast(m));
    }
    return divRem(u512, @as(u512, a) * b, m).r;
}

pub fn addmod(a: u256, b: u256, m: u256) u256 {
    if (m == 0) return 0;
    return divRem(u320, @as(u320, a) + b, m).r;
}

fn toLimbs(comptime n: usize, x: anytype) [n]u64 {
    var l: [n]u64 = undefined;
    inline for (0..n) |i| l[i] = @truncate(x >> (64 * i));
    return l;
}

/// Knuth's algorithm D (TAOCP 4.3.1) on 64-bit limbs. `m` must be non-zero.
fn divRem(comptime T: type, x: T, m: u256) struct { q: T, r: u256 } {
    const len = @bitSizeOf(T) / 64;
    const ml = toLimbs(4, m);
    const n: usize = if (ml[3] != 0) 4 else if (ml[2] != 0) 3 else if (ml[1] != 0) 2 else 1;
    if (x < m) return .{ .q = 0, .r = @intCast(x) };
    var q: T = 0; // quotient digits are produced most significant first

    if (n == 1) {
        if (x >> 128 == 0) {
            const x128: u128 = @truncate(x);
            return .{ .q = x128 / ml[0], .r = x128 % ml[0] };
        }
        const xl = toLimbs(len, x);
        var r: u64 = 0;
        inline for (0..len) |ii| {
            const num = (@as(u128, r) << 64) | xl[len - 1 - ii];
            q = (q << 64) | (num / ml[0]);
            r = @truncate(num % ml[0]);
        }
        return .{ .q = q, .r = r };
    }

    // Small quotients: a few shift-and-subtract steps beat a 128-bit divide.
    const y = x - m;
    if (y < m) return .{ .q = 1, .r = @intCast(y) };
    const k = @clz(@as(T, m)) - @clz(y);
    if (k < 8) {
        var r = y;
        var d = @as(T, m) << @intCast(k);
        var qs: u16 = 0;
        for (0..k + 1) |_| {
            qs <<= 1;
            if (r >= d) {
                r -= d;
                qs |= 1;
            }
            d >>= 1;
        }
        return .{ .q = qs + 1, .r = @intCast(r) };
    }
    const xn = (@bitSizeOf(T) - @clz(x) + 63) / 64; // significant limbs of x

    // Normalize so the divisor's top limb has its high bit set.
    const s: u6 = @intCast(@clz(ml[n - 1]));
    const v = toLimbs(4, m << s);
    var u = toLimbs(len + 1, @as(@Int(.unsigned, @bitSizeOf(T) + 64), x) << s);

    const v_hi: u128 = v[n - 1];
    const v_lo: u128 = v[n - 2];
    var j = xn + 1 - n;
    while (j > 0) {
        j -= 1;

        // Estimate the quotient digit from the top two limbs, then correct it. The top limb
        // never exceeds v_hi, and when equal the digit is capped at the largest limb.
        const num = (@as(u128, u[j + n]) << 64) | u[j + n - 1];
        var q_hat: u128, var r_hat: u128 = if (u[j + n] < v_hi)
            .{ num / v_hi, num % v_hi }
        else
            .{ ~@as(u64, 0), @as(u128, u[j + n - 1]) + v_hi };
        while (r_hat >> 64 == 0 and q_hat * v_lo > ((r_hat << 64) | u[j + n - 2])) {
            q_hat -= 1;
            r_hat += v_hi;
        }

        // u[j..j + n] -= q_hat * v
        var borrow: i128 = 0;
        for (0..n) |i| {
            const p = q_hat * v[i];
            const t = @as(i128, u[i + j]) - borrow - @as(u64, @truncate(p));
            u[i + j] = @truncate(@as(u128, @bitCast(t)));
            borrow = @as(i128, @intCast(p >> 64)) - (t >> 64);
        }
        const t = @as(i128, u[j + n]) - borrow;
        u[j + n] = @truncate(@as(u128, @bitCast(t)));

        // q_hat was one too large: add the divisor back.
        if (t < 0) {
            q_hat -= 1;
            var carry: u128 = 0;
            for (0..n) |i| {
                const sum = @as(u128, u[i + j]) + v[i] + carry;
                u[i + j] = @truncate(sum);
                carry = sum >> 64;
            }
            u[j + n] +%= @truncate(carry);
        }
        q = (q << 64) | q_hat;
    }

    var r: u256 = 0;
    for (0..n) |i| r |= @as(u256, u[i]) << @intCast(64 * i);
    return .{ .q = q, .r = r >> s };
}
