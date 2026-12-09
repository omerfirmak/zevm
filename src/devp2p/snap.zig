// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");
const rlp = @import("rlp");
const rlpx = @import("rlpx.zig");
const proto = @import("proto.zig");

pub const MessageId = enum(u8) {
    get_account_range = 0,
    account_range = 1,
    get_storage_ranges = 2,
    storage_ranges = 3,
    get_byte_codes = 4,
    byte_codes = 5,
    get_block_access_lists = 8,
    block_access_lists = 9,
};

pub const GetAccountRange = struct {
    id: u64 = 0,
    root: [32]u8,
    origin: [32]u8,
    limit: [32]u8,
    bytes: u64 = 2_000_000,
};

pub const SlimAccount = struct {
    nonce: u64,
    balance: u256,
    root: []const u8,
    code_hash: []const u8,
};

pub const AccountRange = struct {
    id: u64,
    accounts: []struct { hash: [32]u8, account: rlp.RawValue },
    proof: [][]const u8,
};

pub const GetByteCodes = struct {
    id: u64 = 0,
    hashes: [][32]u8,
    bytes: u64 = 2_000_000,
};

pub const ByteCodes = struct {
    id: u64,
    bytecodes: [][]const u8,
};

pub const GetStorageRanges = struct {
    id: u64 = 0,
    root_hash: [32]u8,
    account_hashes: [][32]u8,
    starting_hash: [32]u8 = @splat(0),
    limit_hash: [32]u8 = @splat(0xff),
    response_bytes: u64 = 2_000_000,
};

pub const StorageRanges = struct {
    id: u64,
    slots: [][]struct { hash: [32]u8, data: []const u8 },
    proof: [][]const u8,
};

pub const GetBlockAccessLists = struct {
    id: u64 = 0,
    hashes: [][32]u8,
    bytes: u64 = 2_000_000,
};

pub const BlockAccessLists = struct {
    id: u64,
    rlps: []rlp.RawValue,
};

pub const Message = union(MessageId) {
    get_account_range: GetAccountRange,
    account_range: AccountRange,
    get_storage_ranges: GetStorageRanges,
    storage_ranges: StorageRanges,
    get_byte_codes: GetByteCodes,
    byte_codes: ByteCodes,
    get_block_access_lists: GetBlockAccessLists,
    block_access_lists: BlockAccessLists,

    pub fn lessThan(_: void, left: Message, right: Message) bool {
        switch (left) {
            .get_account_range => |left_range| if (right == .get_account_range)
                return std.mem.order(u8, &left_range.origin, &right.get_account_range.origin) == .lt,
            .get_storage_ranges => |left_ranges| if (right == .get_storage_ranges) {
                const right_ranges = right.get_storage_ranges;
                return switch (std.mem.order(u8, &left_ranges.account_hashes[0], &right_ranges.account_hashes[0])) {
                    .lt => true,
                    .gt => false,
                    .eq => std.mem.order(u8, &left_ranges.starting_hash, &right_ranges.starting_hash) == .lt,
                };
            },
            else => {},
        }
        return false;
    }
};

pub const Config: proto.Config = .{
    .name = "snap",
    .version = 2,
    .message_count = 10,
    .required = false,
    .Message = Message,
    .default_rtt = .fromSeconds(5),
    .min_timeout = .fromSeconds(10),
    .max_rtt = .fromSeconds(20),
};

pub const Provider = proto.Provider(Config);
