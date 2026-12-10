// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");
const types = @import("../types.zig");
const bal = @import("../processor/bal.zig");
const processor = @import("../processor/processor.zig");
const trie = @import("../trie/trie.zig");
const task = @import("task.zig");

const EthDb = @import("../db/eth.zig").Eth;
const DiffMaps = @import("../processor/bal.zig").DiffMaps;
const State = @import("../evm/state.zig").State;
const View = @import("view.zig").View;
const Metrics = @import("engine.zig").Metrics;

pub const ValidatedBlock = struct {
    header: types.BlockHeader,
    state_diff: DiffMaps,
    hashed_bal: types.HashedBlockAccessLists,
    storage_collectors: []?trie.NodeCollector,
    account_collector: trie.NodeCollector,
};

pub const Validator = struct {
    const Self = @This();

    gpa: std.mem.Allocator,
    eth_db: *EthDb,
    metrics: *Metrics,

    pub fn init(gpa: std.mem.Allocator, eth_db: *EthDb, metrics: *Metrics) Self {
        return .{ .gpa = gpa, .eth_db = eth_db, .metrics = metrics };
    }

    pub fn validate(
        self: *const Self,
        io: std.Io,
        output_arena: std.mem.Allocator,
        block: processor.PreprocessedBlock,
        parent: *const types.BlockHeader,
        view: *const View,
    ) !ValidatedBlock {
        var scratch_arena = std.heap.ArenaAllocator.init(self.gpa);
        defer scratch_arena.deinit();
        const scratch = scratch_arena.allocator();

        var committed = try view.state();
        defer committed.deinit();
        var state = try State.init(scratch, scratch, &committed, .{});
        var p_block = block;

        var validated: ValidatedBlock = .{
            .header = block.block.header,
            .state_diff = undefined,
            .hashed_bal = undefined,
            .storage_collectors = undefined,
            .account_collector = undefined,
        };

        var root_view = try view.clone();
        defer root_view.deinit();
        var state_root = io.async(Validator.validateStateRoot, .{ self, io, output_arena, &p_block, parent, &root_view, &validated });
        defer state_root.cancel(io) catch {};
        if (state_root.any_future == null) self.metrics.state_root_inline.incr();

        const execute_start = std.Io.Timestamp.now(io, .awake);
        try processor.processBlock(scratch, comptime processor.Spec.fromFork(.Amsterdam), &p_block, parent, &state);
        const execute_done = std.Io.Timestamp.now(io, .awake);
        self.metrics.execute_ns.observe(@intCast(execute_start.durationTo(execute_done).toNanoseconds()));

        try state_root.await(io);
        self.metrics.state_root_wait_ns.observe(@intCast(execute_done.untilNow(io, .awake).toNanoseconds()));
        validated.state_diff = try p_block.bal.?.toDiffMaps(output_arena);
        return validated;
    }

    pub fn validateStateRoot(
        self: *const Self,
        io: std.Io,
        output_arena: std.mem.Allocator,
        block: *processor.PreprocessedBlock,
        parent: *const types.BlockHeader,
        view: *const View,
        validated: *ValidatedBlock,
    ) !void {
        const started_at = std.Io.Timestamp.now(io, .awake);
        var scratch_arena = std.heap.ArenaAllocator.init(self.gpa);
        defer scratch_arena.deinit();
        const scratch = scratch_arena.allocator();

        var total_work: usize = 0;
        var filtered_bal = try output_arena.alloc(types.AccountChanges, block.bal.?.original.len);
        filtered_bal.len = 0;
        for (block.bal.?.original) |changes| {
            if (changes.readOnly()) continue;
            filtered_bal.len += 1;
            filtered_bal[filtered_bal.len - 1] = changes;
            total_work += 1 + changes.storage_changes.len;
        }

        const hashed_bal = try types.HashedBlockAccessLists.init(output_arena, filtered_bal);

        const storage_collectors = try output_arena.alloc(?trie.NodeCollector, filtered_bal.len);
        @memset(storage_collectors, null);
        const account_keys = try scratch.alloc([32]u8, filtered_bal.len);
        const accounts = try scratch.alloc(?types.Account, filtered_bal.len);

        const workers = std.Thread.getCpuCount() catch 1;
        const work_per_worker = @max(1, @divCeil(total_work, workers));

        const storage_start = std.Io.Timestamp.now(io, .awake);
        var work_group = std.Io.Group.init;
        var start: usize = 0;
        var current_work: usize = 0;

        for (hashed_bal.changes, 0..) |*changes, index| {
            current_work += 1 + changes.storage_changes.len;

            if (current_work >= work_per_worker or index == hashed_bal.changes.len - 1) {
                const bal_shard = hashed_bal.slice(start, index + 1);
                task.spawnCancelOnErr(&work_group, io, Validator.updateAccountsShard, .{
                    self,                                   view,
                    bal_shard,                              output_arena,
                    account_keys[start .. index + 1],       accounts[start .. index + 1],
                    storage_collectors[start .. index + 1], &block.bal.?,
                });
                start = index + 1;
                current_work = 0;
            }
        }

        try work_group.await(io);
        const storage_done = std.Io.Timestamp.now(io, .awake);
        self.metrics.state_root_storage_ns.observe(@intCast(storage_start.durationTo(storage_done).toNanoseconds()));

        var account_collector = try trie.NodeCollector.initWithHashMap(output_arena, filtered_bal.len * 66 + filtered_bal.len * 2);
        if (filtered_bal.len > 0) {
            var account_resolver = try view.accountTrieResolver();
            defer account_resolver.deinit();
            var account_trie = account_resolver.openTrie(scratch, parent.state_root).withCollector(&account_collector);
            try account_trie.update(account_keys, accounts);
            if (!std.meta.eql(try account_trie.rootHash(), block.block.header.state_root)) return error.StateRootMismatch;
        } else if (!std.meta.eql(parent.state_root, block.block.header.state_root)) return error.StateRootMismatch;
        self.metrics.state_root_account_ns.observe(@intCast(storage_done.untilNow(io, .awake).toNanoseconds()));

        validated.hashed_bal = hashed_bal;
        validated.storage_collectors = storage_collectors;
        validated.account_collector = account_collector;
        self.metrics.state_root_ns.observe(@intCast(started_at.untilNow(io, .awake).toNanoseconds()));
    }

    fn updateAccountsShard(
        self: *const Self,
        parent_view: *const View,
        bal_shard: types.HashedBlockAccessLists,
        arena: std.mem.Allocator,

        // outputs
        account_keys: [][32]u8,
        accounts: []?types.Account,
        storage_collectors: []?trie.NodeCollector,
        prepared_bal: *bal.Prepared,
    ) !void {
        const io = parent_view.forkchoice.io;
        const started_at = std.Io.Timestamp.now(io, .awake);
        var scratch_arena = std.heap.ArenaAllocator.init(self.gpa);
        defer scratch_arena.deinit();
        const scratch = scratch_arena.allocator();

        var view = try parent_view.clone();
        defer view.deinit();

        const accounts_cursor = try self.eth_db.kv_store.table(view.txn, .accounts).cursor();
        defer accounts_cursor.deinit();
        var storage_resolver = try view.storageTrieResolver();
        defer storage_resolver.deinit();

        for (bal_shard.changes, bal_shard.account_hashes, bal_shard.slot_hashes, account_keys, accounts, storage_collectors) |
            changes,
            account_hash,
            slot_hashes,
            *account_key,
            *updated_account,
            *collector,
        | {
            const account_diff = try changes.accountDiff();

            var account = types.EmptyAccount;
            if (try view.account(changes.addr)) |unpersisted| {
                account = unpersisted;
            } else if (try self.eth_db.seekAccount(accounts_cursor, account_hash)) |entry| {
                if (std.mem.eql(u8, &entry.hash, &account_hash)) account = entry.account;
            }

            if (account_diff.balance) |balance| account.balance = balance;
            if (account_diff.nonce) |nonce| account.nonce = nonce;
            if (account_diff.code) |code| {
                std.crypto.hash.sha3.Keccak256.hash(code, &account.code_hash, .{});
                const bal_entry = prepared_bal.map.getPtr(changes.addr).?;
                bal_entry.post_code_hash = account.code_hash;
            }

            if (slot_hashes.len > 0) {
                const values = try scratch.alloc(u256, slot_hashes.len);
                for (changes.storage_changes, values) |slot, *value| value.* = slot.lastValue();

                collector.* = try trie.NodeCollector.initWithHashMap(arena, slot_hashes.len * 66 + slot_hashes.len * 2);
                var storage_trie = storage_resolver.openTrie(
                    scratch,
                    changes.addr,
                    account_hash,
                    account.storage_hash,
                ).withCollector(&collector.*.?);
                try storage_trie.update(slot_hashes, values);
                account.storage_hash = try storage_trie.rootHash();

                const bal_entry = prepared_bal.map.getPtr(changes.addr).?;
                bal_entry.post_storage_root = account.storage_hash;
                bal_entry.storage_trie_collector = &collector.*.?;
            }

            account_key.* = account_hash;
            updated_account.* = if (account.isEmpty()) null else account;
        }
        self.metrics.state_root_shard_ns.observe(@intCast(started_at.untilNow(io, .awake).toNanoseconds()));
    }
};
