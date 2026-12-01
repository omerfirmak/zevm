// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");
const types = @import("../types.zig");
const crypto = @import("../evm/crypto/hash.zig");
const trie = @import("../trie/trie.zig");
const trie_db = @import("../db/trie.zig");
const kv = @import("../db/kv.zig");

const EthDb = @import("../db/eth.zig").Eth;
const Forkchoice = @import("engine.zig").Forkchoice;
const DbState = @import("../db/state.zig").CommittedState;
const AccountTrie = @import("../trie/account_trie.zig").AccountTrie;
const StorageTrie = @import("../trie/storage_trie.zig").StorageTrie;

pub const Errors = @import("../db/state.zig").Errors || error{StaleState};

pub const View = struct {
    forkchoice: *Forkchoice,
    generation: u64,
    txn_head: u64,
    head: ?*const Forkchoice.Head,
    eth_db: *EthDb,
    txn: kv.Transaction,

    pub fn deinit(self: *View) void {
        self.txn.abort() catch {};
    }

    pub fn clone(self: *const View) !View {
        var v = self.*;
        v.txn = try self.txn.clone(null);
        return v;
    }

    pub fn state(self: *const View) !CommittedState {
        return CommittedState.init(try DbState.init(self.eth_db, self.txn), self);
    }

    pub fn accountTrieResolver(self: *const View) !AccountTrieResolver {
        try self.enter();
        errdefer self.exit();
        return .{ .view = self, .db = try .init(self.eth_db, self.txn) };
    }

    pub fn storageTrieResolver(self: *const View) !StorageTrieResolver {
        try self.enter();
        errdefer self.exit();
        return .{ .view = self, .db = try .init(self.eth_db, self.txn) };
    }

    pub fn enter(self: *const View) !void {
        _ = self.forkchoice.readers[self.generation % 3].fetchAdd(1, .seq_cst);
        errdefer self.exit();
        if (self.forkchoice.generation.load(.seq_cst) > self.generation + 1) return error.StaleState;
    }

    pub fn exit(self: *const View) void {
        _ = self.forkchoice.readers[self.generation % 3].fetchSub(1, .release);
    }

    pub fn account(self: *const View, addr: u160) !?types.Account {
        try self.enter();
        defer self.exit();
        var it = self.head;
        while (it) |head| : (it = head.parent) {
            if (head.block.header.number <= self.txn_head) break;
            const entry = head.block.state_diff.accounts.getPtr(addr) orelse continue;
            if (entry.changes.readOnly()) continue;
            const diff = try entry.changes.accountDiff();

            var acc = entry.pre_block;
            if (diff.nonce) |nonce| acc.nonce = nonce;
            if (diff.balance) |balance| acc.balance = balance;
            if (diff.code) |c| acc.code_hash = crypto.keccak256(c); // todo: avoid
            if (entry.post_storage_root) |storage_root| acc.storage_hash = storage_root;
            return acc;
        }
        return null;
    }

    pub fn storage(self: *const View, key: types.StorageLookup) !?u256 {
        try self.enter();
        defer self.exit();
        var it = self.head;
        while (it) |head| : (it = head.parent) {
            if (head.block.header.number <= self.txn_head) break;
            const entry = head.block.state_diff.slots.getPtr(key) orelse continue;
            if (entry.slot_changes.changes.len > 0) return entry.slot_changes.lastValue();
        }
        return null;
    }

    pub fn code(self: *const View, hash: [32]u8) !?[]const u8 {
        try self.enter();
        defer self.exit();
        var it = self.head;
        while (it) |head| : (it = head.parent) {
            if (head.block.header.number <= self.txn_head) break;
            var accounts = head.block.state_diff.accounts.valueIterator();
            while (accounts.next()) |entry| {
                for (entry.changes.code_changes) |c| {
                    if (std.mem.eql(u8, &crypto.keccak256(c.code), &hash)) return c.code; // todo avoid
                }
            }
        }
        return null;
    }

    pub fn blockHash(self: *const View, number: u64) !?u256 {
        try self.enter();
        defer self.exit();
        var it = self.head;
        while (it) |head| : (it = head.parent) {
            if (head.block.header.number <= self.txn_head) break;
            if (head.block.header.number == number) return std.mem.readInt(u256, &head.block.header.hash(), .big);
            if (head.block.header.number < number) break;
        }
        return null;
    }

    // Only for the trie resolvers, which keep the view entered.
    fn trieNode(self: *const View, addr: ?u160, hash: [32]u8) ?[]const u8 {
        var it = self.head;
        while (it) |head| : (it = head.parent) {
            if (head.block.header.number <= self.txn_head) break;
            const collector: *const trie.NodeCollector = if (addr) |a|
                (head.block.state_diff.accounts.getPtr(a) orelse continue).storage_trie_collector orelse continue
            else
                &head.block.account_collector;
            if (collector.hash_map.?.get(hash)) |encoded| return encoded;
        }
        return null;
    }
};

pub const AccountTrieResolver = struct {
    view: *const View,
    db: trie_db.AccountTrieResolver,

    pub fn deinit(self: *AccountTrieResolver) void {
        self.db.deinit();
        self.view.exit();
    }

    pub fn openTrie(self: *AccountTrieResolver, allocator: std.mem.Allocator, root: [32]u8) AccountTrie {
        var t = self.db.openTrie(allocator, root);
        t.inner.resolver = .{ .ptr = self, .resolveFn = resolve };
        return t;
    }

    fn resolve(ptr: *anyopaque, allocator: std.mem.Allocator, path: []const u8, node_hash: [32]u8) anyerror!?trie.Trie.NodeResolver.Resolved {
        const self: *AccountTrieResolver = @ptrCast(@alignCast(ptr));
        if (self.view.trieNode(null, node_hash)) |encoded| return .{ .rlp = encoded };
        const db = self.db.resolver();
        return db.resolveFn(db.ptr, allocator, path, node_hash);
    }
};

pub const StorageTrieResolver = struct {
    view: *const View,
    db: trie_db.StorageTrieResolver,
    addr: u160 = undefined,

    pub fn deinit(self: *StorageTrieResolver) void {
        self.db.deinit();
        self.view.exit();
    }

    pub fn openTrie(self: *StorageTrieResolver, allocator: std.mem.Allocator, addr: u160, account_hash: [32]u8, root: [32]u8) StorageTrie {
        self.addr = addr;
        var t = self.db.openTrie(allocator, account_hash, root);
        t.inner.resolver = .{ .ptr = self, .resolveFn = resolve };
        return t;
    }

    fn resolve(ptr: *anyopaque, allocator: std.mem.Allocator, path: []const u8, node_hash: [32]u8) anyerror!?trie.Trie.NodeResolver.Resolved {
        const self: *StorageTrieResolver = @ptrCast(@alignCast(ptr));
        if (self.view.trieNode(self.addr, node_hash)) |encoded| return .{ .rlp = encoded };
        const db = self.db.resolver();
        return db.resolveFn(db.ptr, allocator, path, node_hash);
    }
};

pub const CommittedState = struct {
    const Self = @This();

    db: DbState,
    view: *const View,

    pub fn init(db: DbState, view: *const View) Self {
        return .{ .db = db, .view = view };
    }

    pub fn deinit(self: *Self) void {
        self.db.deinit();
    }

    pub fn account(self: *const Self, addr: u160) Errors!types.Account {
        return try self.view.account(addr) orelse self.db.account(addr);
    }

    pub fn storage(self: *const Self, key: types.StorageLookup) Errors!u256 {
        return try self.view.storage(key) orelse self.db.storage(key);
    }

    pub fn code(self: *const Self, hash: [32]u8) Errors![]const u8 {
        return try self.view.code(hash) orelse self.db.code(hash);
    }

    pub fn blockHash(self: *const Self, number: u64) Errors!u256 {
        return try self.view.blockHash(number) orelse self.db.blockHash(number);
    }
};
