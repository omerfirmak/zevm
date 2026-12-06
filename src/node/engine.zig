// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");
const types = @import("../types.zig");
const rlp = @import("rlp");
const processor = @import("../processor/processor.zig");
const bal = @import("../processor/bal.zig");
const crypto = @import("../evm/crypto/hash.zig");
const validator = @import("validator.zig");

const Config = @import("config.zig").Config;
const EthDb = @import("../db/eth.zig").Eth;
const List = @import("../free_list.zig").List;
const View = @import("view.zig").View;
const Downloader = @import("downloader.zig").Downloader;

const log = std.log.scoped(.engine);
const epoch_blocks = 32;
const persistance_lag_epochs = 2;

pub const Engine = struct {
    const Self = @This();

    const Epoch = struct {
        arena: std.heap.ArenaAllocator,
        blocks: std.AutoHashMapUnmanaged([32]u8, *Block),
        head: ?*Block,

        pub fn init(allocator: std.mem.Allocator) Epoch {
            return .{ .arena = .init(allocator), .blocks = .empty, .head = null };
        }

        pub fn reset(self: *Epoch) void {
            const arena_retain_limit = (1 << 25) - 64; // 32MiB
            _ = self.arena.reset(.{ .retain_with_limit = arena_retain_limit });
            self.blocks = .empty;
            self.head = null;
        }
    };

    pub const Block = struct {
        post: validator.ValidatedBlock,
        parent: ?*const Block,
    };

    const Persistance = struct {
        last_persisted_epoch: ?u64,
        task: ?std.Io.Future(anyerror!void),
    };

    cfg: *const Config,
    io: std.Io,
    allocator: std.mem.Allocator,
    eth_db: *EthDb,
    downloader: *Downloader,

    lock: std.Io.Mutex,
    latest_new_payload: struct { hash: [32]u8, number: u64 }, // todo: get rid of
    generation: std.atomic.Value(u64),
    readers: []std.atomic.Value(u64),
    progress: []Epoch,
    persistance: Persistance,

    pub fn init(io: std.Io, allocator: std.mem.Allocator, cfg: *const Config, eth_db: *EthDb, downloader: *Downloader) !Self {
        const readers = try allocator.alloc(std.atomic.Value(u64), 3);
        @memset(readers, .init(0));
        // filling, reorg window, being persisted, persisted but still readable
        const progress = try allocator.alloc(Epoch, persistance_lag_epochs + 2);
        @memset(progress, .init(allocator));

        return .{
            .io = io,
            .allocator = allocator,
            .eth_db = eth_db,
            .cfg = cfg,
            .downloader = downloader,

            .lock = .init,
            .latest_new_payload = .{ .hash = @splat(0), .number = 0 },
            .generation = .init(2),
            .readers = readers,
            .progress = progress,
            .persistance = .{ .last_persisted_epoch = null, .task = null },
        };
    }

    pub fn deinit(self: *Self) void {
        if (self.persistance.task) |*task| task.await(self.io) catch {};
        for (self.progress) |*epoch| epoch.arena.deinit();
        self.allocator.free(self.progress);
        self.allocator.free(self.readers);
    }

    pub fn newPayload(
        self: *Self,
        payload: *const ExecutionPayload,
        versioned_hashes: []const [32]u8,
        parent_beacon_block_root: [32]u8,
        execution_requests: []const []const u8,
    ) !PayloadStatus {
        self.lock.lockUncancelable(self.io);
        self.latest_new_payload = .{ .hash = payload.block_hash, .number = payload.block_number };
        const known = self.findHead(payload.block_hash) != null;
        self.lock.unlock(self.io);
        if (known) return .valid(payload.block_hash);

        var view = self.openView(
            payload.parent_hash,
        ) catch |err| switch (err) {
            error.UnknownBlock, error.MissingStateHead => {
                log.debug("block {} 0x{x}: parent unknown, syncing", .{ payload.block_number, &payload.block_hash });
                return .syncing;
            },
            else => return err,
        };
        try view.enter();
        defer {
            view.exit();
            view.deinit();
        }

        const parent_header = if (view.head) |h|
            h.post.header
        else
            try self.eth_db.readHeader(view.txn_head) orelse return .syncing;

        const epoch_number, const new_epoch = payload.epoch();
        if (new_epoch and epoch_number >= persistance_lag_epochs)
            try self.startPersistance(epoch_number - persistance_lag_epochs);

        const epoch_index = epoch_number % self.progress.len;
        const epoch_arena = self.progress[epoch_index].arena.allocator();
        const block = payload.toBlock(
            comptime processor.Spec.fromFork(.Amsterdam),
            epoch_arena,
            versioned_hashes,
            parent_beacon_block_root,
            execution_requests,
            self.cfg.chain_id,
        ) catch |err| switch (err) {
            error.OutOfMemory => return err,
            error.InvalidExecutionRequests => return error.InvalidParams,
            else => {
                log.warn("invalid block {} 0x{x}: {t}", .{ payload.block_number, &payload.block_hash, err });
                return .invalid(err);
            },
        };

        const head = try epoch_arena.create(Block);
        head.* = .{
            .post = validator.Validator.init(self.allocator, self.eth_db).validate(
                self.io,
                epoch_arena,
                block,
                &parent_header,
                &view,
            ) catch |err| {
                if (err == error.OutOfMemory) return err;
                log.warn("invalid block {} 0x{x}: {t}", .{ payload.block_number, &payload.block_hash, err });
                return .invalid(err);
            },
            .parent = view.head,
        };

        {
            self.lock.lockUncancelable(self.io);
            defer self.lock.unlock(self.io);
            try self.progress[epoch_index].blocks.put(epoch_arena, payload.block_hash, head);
        }

        log.info("block {} 0x{x}, txs {}, gas {}", .{
            payload.block_number,
            &payload.block_hash,
            payload.transactions.len,
            payload.gas_used,
        });
        return .valid(payload.block_hash);
    }

    pub fn forkchoiceUpdated(
        self: *Self,
        state: ForkchoiceState,
    ) !PayloadStatus {
        self.lock.lockUncancelable(self.io);
        if (self.findHead(state.head_block_hash)) |head| {
            head.epoch.head = head.block;
            self.lock.unlock(self.io);
            log.info("fcu head {} 0x{x}", .{ head.block.post.header.number, &state.head_block_hash });
            return .valid(state.head_block_hash);
        }
        const latest_newpayload = self.latest_new_payload;
        self.lock.unlock(self.io);

        const txn = try self.eth_db.kv_store.transaction_ro();
        defer txn.abort() catch {};

        var need_catchup: bool = false;

        if (try self.eth_db.readStateHead(txn)) |state_head| {
            need_catchup = !std.mem.eql(u8, &state_head.hash, &state.head_block_hash);
        } else {
            need_catchup = true;
        }
        if (need_catchup) {
            if (std.meta.eql(latest_newpayload.hash, state.head_block_hash))
                _ = self.downloader.setTarget(latest_newpayload.number, latest_newpayload.hash) catch |e|
                    std.log.warn("failed to update the sync target: {}", .{e});
            return .syncing;
        } else return .valid(state.head_block_hash);
    }

    pub fn openView(self: *Self, hash: [32]u8) !View {
        self.lock.lockUncancelable(self.io);
        const head = self.findHead(hash);
        const generation = self.generation.load(.monotonic);
        self.lock.unlock(self.io);

        const txn = try self.eth_db.kv_store.transaction_ro();
        errdefer txn.abort() catch {};
        const state_head = try self.eth_db.readStateHead(txn) orelse return error.MissingStateHead;
        const v: View = .{
            .forkchoice = self,
            .generation = generation,
            .txn_head = state_head.number,
            .head = if (head) |h|
                if (h.block.post.header.number > state_head.number) h.block else null
            else
                null,
            .eth_db = self.eth_db,
            .txn = txn,
        };

        try v.enter();
        var it: ?*const Block = if (head) |h| h.block else null;
        const connected = while (it) |h| : (it = h.parent) {
            if (h.post.header.number == state_head.number + 1) break std.mem.eql(u8, &h.post.header.parent_hash, &state_head.hash);
            if (h.post.header.number <= state_head.number) break std.mem.eql(u8, &hash, &state_head.hash);
        } else std.mem.eql(u8, &hash, &state_head.hash);
        v.exit();

        return if (!connected) error.UnknownBlock else v;
    }

    pub fn findHead(self: *Self, hash: [32]u8) ?struct { block: *Block, epoch: *Epoch } {
        return for (self.progress) |*node| {
            if (node.blocks.get(hash)) |head| break .{ .block = head, .epoch = node };
        } else null;
    }

    pub fn startPersistance(self: *Self, number: u64) !void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (self.persistance.last_persisted_epoch) |last| {
            if (last >= number) return;
        }
        self.persistance.last_persisted_epoch = number;

        if (self.persistance.task) |task| {
            var previous = task;
            self.persistance.task = null;
            try previous.await(self.io);

            const generation = self.generation.fetchAdd(1, .acq_rel) + 1;
            const draining = &self.readers[(generation - 2) % self.readers.len];
            while (draining.load(.acquire) != 0) std.atomic.spinLoopHint();
            if (number >= 2) self.progress[(number - 2) % self.progress.len].reset();
        }
        // persistEpoch must not take the lock, it may run inline here
        self.persistance.task = self.io.async(Engine.persistEpoch, .{ self, number });
    }

    pub fn persistEpoch(self: *Self, number: u64) anyerror!void {
        const txn = try self.eth_db.kv_store.transaction_rw();
        errdefer txn.abort() catch {};

        var scratch_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer scratch_arena.deinit();
        const scratch = scratch_arena.allocator();

        const state_head = try self.eth_db.readStateHead(txn) orelse return error.MissingStateHead;
        const epoch_index = number % self.progress.len;
        const epoch = &self.progress[epoch_index];

        var blocks: [epoch_blocks]*const validator.ValidatedBlock = @splat(undefined);
        var blocks_start_index: usize = blocks.len;

        var it: ?*const Block = epoch.head;
        while (it) |block| : (it = block.parent) {
            const slot_number = block.post.header.slot_number.?;
            if (slot_number / epoch_blocks != number) break;

            blocks_start_index -= 1;
            blocks[blocks_start_index] = &block.post;

            if (slot_number % epoch_blocks == 0) break;
        }
        if (blocks_start_index == blocks.len) {
            log.warn("epoch {}: no blocks to persist", .{number});
            return txn.abort() catch {};
        }

        if (!std.meta.eql(
            state_head.hash,
            blocks[blocks_start_index].header.parent_hash,
        )) return error.PersistanceGap;

        var headers: [epoch_blocks]types.BlockHeader = @splat(undefined);
        for (
            blocks[blocks_start_index..],
            headers[blocks_start_index..],
        ) |block, *header| {
            header.* = block.header;

            const storage_roots = try scratch.alloc(?[32]u8, block.hashed_bal.changes.len);
            for (block.hashed_bal.changes, storage_roots) |changes, *root| {
                root.* = if (block.state_diff.accounts.getPtr(changes.addr)) |entry| entry.post_storage_root else null;
            }
            try self.eth_db.applyBal(txn, block.hashed_bal, storage_roots);
            for (block.storage_collectors, block.hashed_bal.account_hashes) |maybe_collector, account_hash| {
                var collector = maybe_collector orelse continue;
                try self.eth_db.commitStorageTrieNodes(txn, account_hash, &collector);
            }
            var account_collector = block.account_collector;
            try self.eth_db.commitAccountTrieNodes(txn, &account_collector);
        }

        try self.eth_db.appendHeaders(headers[blocks_start_index..]);
        try self.eth_db.writeStateHead(txn, .{
            .number = headers[headers.len - 1].number,
            .hash = headers[headers.len - 1].hash(),
        });
        try txn.commit();
        log.info("persisted epoch {}: blocks {}..{}", .{
            number,
            headers[blocks_start_index].number,
            headers[headers.len - 1].number,
        });
    }
};

pub const PayloadStatus = struct {
    pub const Status = enum { valid, invalid, syncing, accepted };

    status: Status,
    latest_valid_hash: ?[32]u8 = null,
    validation_error: ?anyerror = null,

    pub const syncing: PayloadStatus = .{ .status = .syncing };

    pub fn valid(latest_valid_hash: [32]u8) PayloadStatus {
        return .{ .status = .valid, .latest_valid_hash = latest_valid_hash };
    }

    pub fn invalid(validation_error: anyerror) PayloadStatus {
        return .{ .status = .invalid, .validation_error = validation_error };
    }
};

pub const ForkchoiceState = struct {
    head_block_hash: [32]u8,
    safe_block_hash: [32]u8,
    finalized_block_hash: [32]u8,
};

pub const ExecutionPayload = struct {
    parent_hash: [32]u8,
    fee_recipient: [20]u8,
    state_root: [32]u8,
    receipts_root: [32]u8,
    logs_bloom: [256]u8,
    prev_randao: [32]u8,
    block_number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    extra_data: []const u8,
    base_fee_per_gas: u256,
    block_hash: [32]u8,
    transactions: []const []const u8,
    withdrawals: []const types.Withdrawal,
    blob_gas_used: u64,
    excess_blob_gas: u64,
    block_access_list: []const u8,
    slot_number: u64,

    pub fn toBlock(
        payload: *const ExecutionPayload,
        comptime spec: processor.Spec,
        allocator: std.mem.Allocator,
        versioned_hashes: []const [32]u8,
        parent_beacon_block_root: [32]u8,
        execution_requests: []const []const u8,
        chain_id: u64,
    ) !processor.PreprocessedBlock {
        if (payload.extra_data.len > 32) return error.ExtraDataTooLong;
        if (payload.base_fee_per_gas > std.math.maxInt(u64)) return error.BaseFeeTooLarge;

        const txs = try allocator.alloc(types.Transaction, payload.transactions.len);
        const raw_txs = try allocator.alloc(rlp.RawValue, payload.transactions.len);
        defer allocator.free(raw_txs);
        const body_txs = try allocator.alloc(rlp.RawValue, payload.transactions.len);
        defer allocator.free(body_txs);
        var n_body_txs: usize = 0;
        defer for (body_txs[0..n_body_txs], raw_txs[0..n_body_txs]) |body, raw| {
            if (body.value.ptr != raw.value.ptr) allocator.free(body.value);
        };
        for (payload.transactions, 0..) |bytes, i| {
            _ = try txs[i].decodeFromRLP(allocator, bytes);
            raw_txs[i] = .{ .value = bytes };
            if (bytes.len > 0 and bytes[0] <= 0x7f) {
                var wrapped = std.array_list.Managed(u8).init(allocator);
                errdefer wrapped.deinit();
                try rlp.serialize([]const u8, allocator, bytes, &wrapped);
                body_txs[i] = .{ .value = try wrapped.toOwnedSlice() };
            } else {
                body_txs[i] = .{ .value = bytes };
            }
            n_body_txs = i + 1;
        }

        const senders = try allocator.alloc(u160, payload.transactions.len);
        for (txs, senders) |*tx, *sender| sender.* = try processor.recoverTxSender(allocator, tx, chain_id);

        const withdrawals = try allocator.dupe(types.Withdrawal, payload.withdrawals);

        var raw_bal: types.BlockAccessLists = undefined;
        _ = try rlp.deserialize(types.BlockAccessLists, allocator, payload.block_access_list, &raw_bal);
        const bal_hash = crypto.keccak256(payload.block_access_list);
        var extra_data: types.ExtraData = undefined;
        @memcpy(extra_data.buf[0..payload.extra_data.len], payload.extra_data);
        extra_data.len = payload.extra_data.len;

        const header = types.BlockHeader{
            .parent_hash = payload.parent_hash,
            .ommers_hash = types.empty_ommers_hash,
            .beneficiary = payload.fee_recipient,
            .state_root = payload.state_root,
            .transactions_root = try processor.computeRoot(rlp.RawValue, allocator, raw_txs),
            .receipts_root = payload.receipts_root,
            .logs_bloom = payload.logs_bloom,
            .difficulty = 0, // post-merge: always 0
            .number = payload.block_number,
            .gas_limit = payload.gas_limit,
            .gas_used = payload.gas_used,
            .timestamp = payload.timestamp,
            .extra_data = extra_data,
            .mix_hash = payload.prev_randao,
            .nonce = @splat(0), // post-merge: always zero
            .base_fee_per_gas = @intCast(payload.base_fee_per_gas),
            .withdrawals_root = try processor.computeRoot(types.Withdrawal, allocator, withdrawals),
            .blob_gas_used = payload.blob_gas_used,
            .excess_blob_gas = payload.excess_blob_gas,
            .parent_beacon_block_root = parent_beacon_block_root,
            .requests_hash = try requestsHash(execution_requests),
            .block_access_list_hash = bal_hash,
            .slot_number = payload.slot_number,
        };

        if (!std.mem.eql(u8, &header.hash(), &payload.block_hash)) return error.InvalidBlockHash;

        const evm_spec = comptime spec.evmSpec();
        const prepared_bal: ?bal.Prepared = if (evm_spec.isEnabled(.Amsterdam))
            try bal.Prepared.init(allocator, raw_bal, payload.gas_limit, evm_spec.bal_item_cost) orelse return error.InvalidBal
        else
            null;

        var encoded = std.array_list.Managed(u8).init(allocator);
        defer encoded.deinit();
        try rlp.serialize(struct {
            header: types.BlockHeader,
            transactions: []rlp.RawValue,
            uncles: []types.BlockHeader,
            withdrawals: []types.Withdrawal,
        }, allocator, .{
            .header = header,
            .transactions = body_txs,
            .uncles = &.{},
            .withdrawals = withdrawals,
        }, &encoded);

        const block = processor.PreprocessedBlock{
            .block = .{
                .header = header,
                .transactions = txs,
                .uncles = &.{},
                .withdrawals = withdrawals,
            },
            .rlp_size = encoded.items.len,
            .bal = prepared_bal,
            .senders = senders,
            .chain_id = chain_id,
        };
        try validateVersionedHashes(&block, versioned_hashes);
        return block;
    }

    pub fn epoch(self: *const ExecutionPayload) struct { u64, bool } {
        return .{ self.slot_number / epoch_blocks, self.slot_number % epoch_blocks == 0 };
    }
};

pub fn validateVersionedHashes(
    block: *const processor.PreprocessedBlock,
    declared: []const [32]u8,
) !void {
    var i: usize = 0;
    for (block.block.transactions) |*tx| {
        const hashes = switch (tx.*) {
            .blob => |*t| t.blob_hashes,
            else => continue,
        };
        for (hashes) |*h| {
            if (i >= declared.len or !std.mem.eql(u8, h[0..], declared[i][0..])) {
                return error.InvalidVersionedHashes;
            }
            i += 1;
        }
    }
    if (i != declared.len) return error.InvalidVersionedHashes;
}

pub fn requestsHash(requests: []const []const u8) ![32]u8 {
    var hashes: [256 * 32]u8 = undefined;
    var prev_type: ?u8 = null;
    for (requests, 0..) |r, i| {
        if (r.len <= 1) return error.InvalidExecutionRequests;
        if (prev_type) |p| if (r[0] <= p) return error.InvalidExecutionRequests;
        prev_type = r[0];
        hashes[i * 32 ..][0..32].* = crypto.sha256(r);
    }
    return crypto.sha256(hashes[0 .. requests.len * 32]);
}
