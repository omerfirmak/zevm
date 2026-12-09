// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");
const types = @import("../types.zig");
const rlp = @import("rlp");
const prom = @import("metrics");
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
const bucket_blocks = 32;
const persistance_lag_buckets = 2;

pub const Engine = struct {
    const Self = @This();

    const Bucket = struct {
        arena: std.heap.ArenaAllocator,
        blocks: std.AutoHashMapUnmanaged([32]u8, *Block),

        pub fn init(allocator: std.mem.Allocator) Bucket {
            return .{ .arena = .init(allocator), .blocks = .empty };
        }

        pub fn reset(self: *Bucket) void {
            const arena_retain_limit = (1 << 25) - 64; // 32MiB
            _ = self.arena.reset(.{ .retain_with_limit = arena_retain_limit });
            self.blocks = .empty;
        }
    };

    pub const Block = struct {
        post: validator.ValidatedBlock,
        parent: ?*const Block,

        // bucket-wide state-diff, up to and including this block. Views read it without the engine lock.
        bucket_diff: std.atomic.Value(?*const bal.DiffMaps) = .init(null),
        bucket_parent: ?*const Block = null,

        fn buildBucketDiff(self: *Block, allocator: std.mem.Allocator) !void {
            if (self.bucket_diff.raw != null) return;
            if (self.post.header.number % bucket_blocks == 0 or self.parent == null) {
                self.bucket_parent = self.parent;
                self.bucket_diff.store(&self.post.state_diff, .release);
                return;
            }

            const parent = self.parent.?;
            if (parent.bucket_diff.load(.acquire)) |bucket_diff| {
                const merged = try allocator.create(bal.DiffMaps);
                merged.* = try mergeDiffs(allocator, bucket_diff, &self.post.state_diff);
                self.bucket_parent = parent.bucket_parent;
                self.bucket_diff.store(merged, .release);
            }
        }

        fn mergeDiffs(allocator: std.mem.Allocator, older: *const bal.DiffMaps, newer: *const bal.DiffMaps) !bal.DiffMaps {
            var merged: bal.DiffMaps = .{ .accounts = .empty, .slots = .empty, .codes = .empty };
            errdefer {
                merged.accounts.deinit(allocator);
                merged.slots.deinit(allocator);
                merged.codes.deinit(allocator);
            }
            try merged.accounts.ensureTotalCapacity(allocator, older.accounts.count() + newer.accounts.count());
            try merged.slots.ensureTotalCapacity(allocator, older.slots.count() + newer.slots.count());
            try merged.codes.ensureTotalCapacity(allocator, older.codes.count() + newer.codes.count());

            putWrites(&merged, older);
            putWrites(&merged, newer);
            return merged;
        }

        fn putWrites(dst: *bal.DiffMaps, src: *const bal.DiffMaps) void {
            var accounts = src.accounts.iterator();
            while (accounts.next()) |entry| {
                if (!entry.value_ptr.changes.readOnly()) dst.accounts.putAssumeCapacity(entry.key_ptr.*, entry.value_ptr.*);
            }
            var slots = src.slots.iterator();
            while (slots.next()) |entry| {
                if (entry.value_ptr.slot_changes.changes.len > 0) dst.slots.putAssumeCapacity(entry.key_ptr.*, entry.value_ptr.*);
            }
            var codes = src.codes.iterator();
            while (codes.next()) |entry| dst.codes.putAssumeCapacity(entry.key_ptr.*, entry.value_ptr.*);
        }
    };

    const Persistance = struct {
        // buckets below this one are on disk, while a task runs it's writing this one
        persisted_below: u64,
        task: ?std.Io.Future(anyerror!void),
    };

    cfg: *const Config,
    io: std.Io,
    allocator: std.mem.Allocator,
    eth_db: *EthDb,
    downloader: *Downloader,

    lock: std.Io.Mutex,
    head: [32]u8,
    latest_new_payload: struct { hash: [32]u8, number: u64 }, // todo: get rid of
    generation: std.atomic.Value(u64),
    readers: []std.atomic.Value(u64),
    progress: []Bucket,
    persistance: Persistance,
    metrics: Metrics,

    pub fn init(io: std.Io, allocator: std.mem.Allocator, cfg: *const Config, eth_db: *EthDb, downloader: *Downloader) !Self {
        const readers = try allocator.alloc(std.atomic.Value(u64), 3);
        @memset(readers, .init(0));
        // filling, reorg window, being persisted, persisted but still readable
        const progress = try allocator.alloc(Bucket, persistance_lag_buckets + 2);
        @memset(progress, .init(allocator));
        var metrics: Metrics = try .init(allocator, io);
        errdefer metrics.deinit();

        return .{
            .io = io,
            .allocator = allocator,
            .eth_db = eth_db,
            .cfg = cfg,
            .downloader = downloader,

            .lock = .init,
            .head = @splat(0),
            .latest_new_payload = .{ .hash = @splat(0), .number = 0 },
            .generation = .init(2),
            .readers = readers,
            .progress = progress,
            .persistance = .{ .persisted_below = 0, .task = null },
            .metrics = metrics,
        };
    }

    pub fn deinit(self: *Self) void {
        if (self.persistance.task) |*task| task.await(self.io) catch {};
        for (self.progress) |*b| b.arena.deinit();
        self.allocator.free(self.progress);
        self.allocator.free(self.readers);
        self.metrics.deinit();
    }

    pub fn writeMetrics(self: *Self, writer: *std.Io.Writer) !void {
        return prom.write(&self.metrics, writer);
    }

    pub fn newPayload(
        self: *Self,
        payload: *const ExecutionPayload,
        versioned_hashes: []const [32]u8,
        parent_beacon_block_root: [32]u8,
        execution_requests: []const []const u8,
    ) !PayloadStatus {
        const start = std.Io.Timestamp.now(self.io, .awake);
        const result = self.processPayload(payload, versioned_hashes, parent_beacon_block_root, execution_requests);
        const status = if (result) |s| @tagName(s.status) else |_| "error";
        self.metrics.new_payload_ns.observe(.{ .status = status }, @intCast(start.untilNow(self.io, .awake).toNanoseconds())) catch {};
        self.metrics.latest_payload.set(payload.block_number);
        return result;
    }

    fn processPayload(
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

        const bucket_number = bucket(payload.block_number);
        // don't let new buckets overwrite ones that failed to persist
        if (bucket_number >= persistance_lag_buckets and !try self.startPersistance(bucket_number - persistance_lag_buckets, view.txn_head))
            return .syncing;

        const bucket_index = bucket_number % self.progress.len;
        const bucket_arena = self.progress[bucket_index].arena.allocator();
        const decode_start = std.Io.Timestamp.now(self.io, .awake);
        const block = payload.toBlock(
            comptime processor.Spec.fromFork(.Amsterdam),
            bucket_arena,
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
        self.metrics.decode_ns.observe(@intCast(decode_start.untilNow(self.io, .awake).toNanoseconds()));

        const validate_start = std.Io.Timestamp.now(self.io, .awake);
        const head = try bucket_arena.create(Block);
        head.* = .{
            .post = validator.Validator.init(self.allocator, self.eth_db, &self.metrics).validate(
                self.io,
                bucket_arena,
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
        self.metrics.validate_ns.observe(@intCast(validate_start.untilNow(self.io, .awake).toNanoseconds()));

        {
            self.lock.lockUncancelable(self.io);
            defer self.lock.unlock(self.io);
            try self.progress[bucket_index].blocks.put(bucket_arena, payload.block_hash, head);
        }
        self.metrics.gas_used.incrBy(payload.gas_used);
        self.metrics.transactions.incrBy(payload.transactions.len);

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
        const result = self.processForkchoice(state);
        const status = if (result) |s| @tagName(s.status) else |_| "error";
        self.metrics.forkchoice_updated.incr(.{ .status = status }) catch {};
        return result;
    }

    fn processForkchoice(
        self: *Self,
        state: ForkchoiceState,
    ) !PayloadStatus {
        const head, const latest_hash, const latest_number = try self.setHead(state.head_block_hash);
        if (head) |h| {
            self.metrics.head.set(h.post.header.number);
            log.info("fcu head {} 0x{x}", .{ h.post.header.number, &state.head_block_hash });
            return .valid(state.head_block_hash);
        }

        const txn = try self.eth_db.kv_store.transaction_ro();
        defer txn.abort() catch {};

        var need_catchup: bool = false;

        if (try self.eth_db.readStateHead(txn)) |state_head| {
            need_catchup = !std.mem.eql(u8, &state_head.hash, &state.head_block_hash);
        } else {
            need_catchup = true;
        }
        if (need_catchup) {
            if (std.meta.eql(latest_hash, state.head_block_hash))
                _ = self.downloader.setTarget(latest_number, latest_hash) catch |e|
                    std.log.warn("failed to update the sync target: {}", .{e});
            return .syncing;
        } else return .valid(state.head_block_hash);
    }

    fn setHead(self: *Self, hash: [32]u8) !struct { ?*Block, [32]u8, u64 } {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);

        const head = self.findHead(hash) orelse
            return .{ null, self.latest_new_payload.hash, self.latest_new_payload.number };

        self.head = hash;
        const bucket_arena = self.progress[bucket(head.post.header.number) % self.progress.len].arena.allocator();
        try head.buildBucketDiff(bucket_arena);

        return .{ head, self.latest_new_payload.hash, self.latest_new_payload.number };
    }

    pub fn openView(self: *Self, hash: [32]u8) !View {
        self.lock.lockUncancelable(self.io);
        const head = self.findHead(hash);
        const head_number = if (head) |h| h.post.header.number else 0; // we can't read this without the lock
        const generation = self.generation.load(.monotonic);
        self.lock.unlock(self.io);

        const txn = try self.eth_db.kv_store.transaction_ro();
        errdefer txn.abort() catch {};
        const state_head = try self.eth_db.readStateHead(txn) orelse return error.MissingStateHead;
        const v: View = .{
            .forkchoice = self,
            .generation = generation,
            .txn_head = state_head.number,
            .head = if (head_number > state_head.number) head else null,
            .eth_db = self.eth_db,
            .txn = txn,
        };

        try v.enter();
        var it: ?*const Block = v.head;
        const connected = while (it) |h| : (it = h.parent) {
            if (h.post.header.number == state_head.number + 1) break std.mem.eql(u8, &h.post.header.parent_hash, &state_head.hash);
        } else std.mem.eql(u8, &hash, &state_head.hash);
        v.exit();

        return if (!connected) error.UnknownBlock else v;
    }

    pub fn bucket(block_number: u64) u64 {
        return block_number / bucket_blocks;
    }

    pub fn findHead(self: *Self, hash: [32]u8) ?*Block {
        return for (self.progress) |*node| {
            if (node.blocks.get(hash)) |head| break head;
        } else null;
    }

    // returns false if persistance is behind `number`
    pub fn startPersistance(self: *Self, number: u64, state_head: u64) !bool {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        // persist in order, skipping what's already on disk and retrying a bucket that failed
        const target = @max(self.persistance.persisted_below + @intFromBool(self.persistance.task != null), bucket(state_head + 1));
        if (target > number) return true;
        // only persist buckets the head has moved past, so they're written in full
        const head = self.findHead(self.head) orelse return false;
        if (bucket(head.post.header.number) <= target) return false;

        if (self.persistance.task) |*task| {
            const wait_start = std.Io.Timestamp.now(self.io, .awake);
            defer self.metrics.persist_wait_ns.incrBy(@intCast(wait_start.untilNow(self.io, .awake).toNanoseconds()));
            defer self.persistance.task = null;
            try task.await(self.io);

            const generation = self.generation.fetchAdd(1, .acq_rel) + 1;
            const draining = &self.readers[(generation - 2) % self.readers.len];
            while (draining.load(.acquire) != 0) std.atomic.spinLoopHint();
            if (target >= 2) self.progress[(target - 2) % self.progress.len].reset();
        }
        self.persistance.task = self.io.async(Engine.persistBucket, .{ self, target, head });
        self.persistance.persisted_below = target;
        return target == number;
    }

    pub fn persistBucket(self: *Self, number: u64, head: ?*const Block) anyerror!void {
        errdefer self.metrics.persist_failures.incr();
        const start = std.Io.Timestamp.now(self.io, .awake);
        const txn = try self.eth_db.kv_store.transaction_rw();
        errdefer txn.abort() catch {};

        var scratch_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer scratch_arena.deinit();
        const scratch = scratch_arena.allocator();

        const state_head = try self.eth_db.readStateHead(txn) orelse return error.MissingStateHead;
        var blocks: [bucket_blocks]*const validator.ValidatedBlock = @splat(undefined);
        var blocks_start_index: usize = blocks.len;

        var it: ?*const Block = head;
        while (it) |block| : (it = block.parent) {
            const block_number = block.post.header.number;
            if (bucket(block_number) > number) continue;
            if (bucket(block_number) < number) break;

            blocks_start_index -= 1;
            blocks[blocks_start_index] = &block.post;

            if (block_number % bucket_blocks == 0) break;
        }
        if (blocks_start_index == blocks.len) {
            return txn.abort() catch {};
        }

        if (!std.meta.eql(
            state_head.hash,
            blocks[blocks_start_index].header.parent_hash,
        )) return error.PersistanceGap;

        var headers: [bucket_blocks]types.BlockHeader = @splat(undefined);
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
        self.metrics.persist_ns.observe(@intCast(start.untilNow(self.io, .awake).toNanoseconds()));
        self.metrics.persisted_blocks.incrBy(headers.len - blocks_start_index);
        self.metrics.persisted_head.set(headers[headers.len - 1].number);
        log.info("persisted blocks {}..{}", .{
            headers[blocks_start_index].number,
            headers[headers.len - 1].number,
        });
    }
};

pub const Metrics = struct {
    const ms = std.time.ns_per_ms;
    const us = std.time.ns_per_us;
    const duration_buckets: []const u64 = &.{
        100 * us,  1 * ms,    5 * ms,     10 * ms,    25 * ms,  50 * ms,
        60 * ms,   70 * ms,   80 * ms,    90 * ms,    100 * ms, 125 * ms,
        150 * ms,  175 * ms,  200 * ms,   250 * ms,   500 * ms, 1000 * ms,
        2500 * ms, 5000 * ms, 10000 * ms, 30000 * ms,
    };
    const StatusLabels = struct { status: []const u8 };

    new_payload_ns: prom.HistogramVec(u64, StatusLabels, duration_buckets),
    forkchoice_updated: prom.CounterVec(u64, StatusLabels),
    latest_payload: prom.Gauge(u64),
    head: prom.Gauge(u64),
    gas_used: prom.Counter(u64),
    transactions: prom.Counter(u64),
    decode_ns: prom.Histogram(u64, duration_buckets),
    validate_ns: prom.Histogram(u64, duration_buckets),
    execute_ns: prom.Histogram(u64, duration_buckets),
    state_root_ns: prom.Histogram(u64, duration_buckets),
    state_root_wait_ns: prom.Histogram(u64, duration_buckets),
    state_root_inline: prom.Counter(u64),
    state_root_storage_ns: prom.Histogram(u64, duration_buckets),
    state_root_shard_ns: prom.Histogram(u64, duration_buckets),
    state_root_account_ns: prom.Histogram(u64, duration_buckets),
    persist_ns: prom.Histogram(u64, duration_buckets),
    persist_wait_ns: prom.Counter(u64),
    persist_failures: prom.Counter(u64),
    persisted_blocks: prom.Counter(u64),
    persisted_head: prom.Gauge(u64),

    fn init(allocator: std.mem.Allocator, io: std.Io) !Metrics {
        const opts: prom.RegistryOpts = .{};
        var new_payload_ns: @FieldType(Metrics, "new_payload_ns") = try .init(allocator, io, "engine_new_payload_nanoseconds", .{ .help = "engine_newPayload handling time, by returned status" }, opts);
        errdefer new_payload_ns.deinit();
        var forkchoice_updated: @FieldType(Metrics, "forkchoice_updated") = try .init(allocator, io, "engine_forkchoice_updated_total", .{ .help = "engine_forkchoiceUpdated calls, by returned status" }, opts);
        errdefer forkchoice_updated.deinit();

        return .{
            .new_payload_ns = new_payload_ns,
            .forkchoice_updated = forkchoice_updated,
            .latest_payload = .init("engine_latest_payload", .{ .help = "Block number of the latest payload received" }, opts),
            .head = .init("engine_head", .{ .help = "Block number of the latest forkchoice head the engine knows" }, opts),
            .gas_used = .init("engine_gas_used_total", .{ .help = "Gas used by the validated payloads" }, opts),
            .transactions = .init("engine_transactions_total", .{ .help = "Transactions in the validated payloads" }, opts),
            .decode_ns = .init("engine_decode_nanoseconds", .{ .help = "Time spent decoding a payload into a block, including sender recovery" }, opts),
            .execute_ns = .init("engine_execute_nanoseconds", .{ .help = "Time spent executing a block" }, opts),
            .state_root_wait_ns = .init("engine_state_root_wait_nanoseconds", .{ .help = "Time validation waited for the state root after execution finished" }, opts),
            .state_root_inline = .init("engine_state_root_inline_total", .{ .help = "State root computations that ran inline before execution, instead of concurrently" }, opts),
            .state_root_storage_ns = .init("engine_state_root_storage_nanoseconds", .{ .help = "Wall time of the state root's parallel account and storage trie phase" }, opts),
            .state_root_shard_ns = .init("engine_state_root_shard_nanoseconds", .{ .help = "Time each state root shard took, sum over the storage phase gives the effective parallelism" }, opts),
            .state_root_account_ns = .init("engine_state_root_account_nanoseconds", .{ .help = "Time spent updating and hashing the account trie" }, opts),
            .validate_ns = .init("engine_validate_nanoseconds", .{ .help = "Time spent validating a valid payload, execution and state root together" }, opts),
            .state_root_ns = .init("engine_state_root_nanoseconds", .{ .help = "Time spent computing the state root of a valid payload, concurrently with execution" }, opts),
            .persist_ns = .init("engine_persist_nanoseconds", .{ .help = "Time spent persisting a bucket" }, opts),
            .persist_wait_ns = .init("engine_persist_wait_nanoseconds_total", .{ .help = "Time newPayload spent waiting for the previous persistence" }, opts),
            .persist_failures = .init("engine_persist_failures_total", .{ .help = "Failed bucket persistences" }, opts),
            .persisted_blocks = .init("engine_persisted_blocks_total", .{ .help = "Blocks persisted to the database" }, opts),
            .persisted_head = .init("engine_persisted_head", .{ .help = "Block number of the last persisted block" }, opts),
        };
    }

    fn deinit(self: *Metrics) void {
        self.new_payload_ns.deinit();
        self.forkchoice_updated.deinit();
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
        for (payload.transactions, 0..) |payload_bytes, i| {
            const bytes = try allocator.dupe(u8, payload_bytes); //todo: avoid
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
        const bal_rlp = try allocator.dupe(u8, payload.block_access_list); // todo: avoid
        _ = try rlp.deserialize(types.BlockAccessLists, allocator, bal_rlp, &raw_bal);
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
