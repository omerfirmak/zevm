// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");
const RpcServer = @import("jsonrpc.zig").Server;
const backend = @import("../node/engine.zig");
const types = @import("../types.zig");
pub const hex = @import("hex.zig");

pub const Engine = struct {
    const Self = @This();

    engine: *backend.Engine,

    pub fn init(engine: *backend.Engine) Self {
        return .{ .engine = engine };
    }

    pub fn register(self: *Self, allocator: std.mem.Allocator, server: *RpcServer) !void {
        try server.register(allocator, "engine_exchangeCapabilities", @ptrCast(self), Engine.exchangeCapabilities);
        try server.register(allocator, "engine_newPayloadV5", @ptrCast(self), Engine.newPayloadV5);
        try server.register(allocator, "engine_forkchoiceUpdatedV4", @ptrCast(self), Engine.forkchoiceUpdatedV4);
    }

    pub fn exchangeCapabilities(_: *Self, _: std.Io, _: std.mem.Allocator, _: []const []const u8) ![]const []const u8 {
        return &.{ "engine_newPayloadV5", "engine_forkchoiceUpdatedV4" };
    }

    pub fn newPayloadV5(
        self: *Self,
        _: std.Io,
        allocator: std.mem.Allocator,
        payload: ExecutionPayload,
        versioned_hashes: []const hex.Data(32),
        parent_beacon_block_root: hex.Data(32),
        execution_requests: []const hex.Bytes,
    ) !PayloadStatusV1 {
        var arena: std.heap.ArenaAllocator = .init(allocator);
        defer arena.deinit();

        const hashes = try arena.allocator().alloc([32]u8, versioned_hashes.len);
        for (versioned_hashes, hashes) |src, *dst| dst.* = src.bytes;
        const requests = try arena.allocator().alloc([]const u8, execution_requests.len);
        for (execution_requests, requests) |src, *dst| dst.* = src.bytes;

        const status = try self.engine.newPayload(
            &try payload.toExecutionPayload(arena.allocator()),
            hashes,
            parent_beacon_block_root.bytes,
            requests,
        );
        return .from(status);
    }

    pub fn forkchoiceUpdatedV4(
        self: *Self,
        _: std.Io,
        _: std.mem.Allocator,
        state: ForkchoiceStateV1,
        _: ?std.json.Value,
        _: ?hex.Data(16),
    ) !ForkchoiceUpdatedResponse {
        const status = try self.engine.forkchoiceUpdated(.{
            .head_block_hash = state.headBlockHash.bytes,
            .safe_block_hash = state.safeBlockHash.bytes,
            .finalized_block_hash = state.finalizedBlockHash.bytes,
        });
        return .{ .payloadStatus = .from(status), .payloadId = null };
    }
};

pub const PayloadStatusV1 = struct {
    status: []const u8,
    latestValidHash: ?hex.Data(32),
    validationError: ?[]const u8,

    fn from(status: backend.PayloadStatus) PayloadStatusV1 {
        return .{
            .status = switch (status.status) {
                .valid => "VALID",
                .invalid => "INVALID",
                .syncing => "SYNCING",
                .accepted => "ACCEPTED",
            },
            .latestValidHash = if (status.latest_valid_hash) |h| .{ .bytes = h } else null,
            .validationError = if (status.validation_error) |e| @errorName(e) else null,
        };
    }
};

pub const ForkchoiceStateV1 = struct {
    headBlockHash: hex.Data(32),
    safeBlockHash: hex.Data(32),
    finalizedBlockHash: hex.Data(32),
};

pub const ForkchoiceUpdatedResponse = struct {
    payloadStatus: PayloadStatusV1,
    payloadId: ?hex.Data(8),
};

pub const WithdrawalV1 = struct {
    index: hex.Number(u64),
    validatorIndex: hex.Number(u64),
    address: hex.Data(20),
    amount: hex.Number(u64),
};

pub const ExecutionPayload = struct {
    parentHash: hex.Data(32),
    feeRecipient: hex.Data(20),
    stateRoot: hex.Data(32),
    receiptsRoot: hex.Data(32),
    logsBloom: hex.Data(256),
    prevRandao: hex.Data(32),
    blockNumber: hex.Number(u64),
    gasLimit: hex.Number(u64),
    gasUsed: hex.Number(u64),
    timestamp: hex.Number(u64),
    extraData: hex.Bytes,
    baseFeePerGas: hex.Number(u256),
    blockHash: hex.Data(32),
    transactions: []const hex.Bytes,
    withdrawals: []const WithdrawalV1,
    blobGasUsed: hex.Number(u64),
    excessBlobGas: hex.Number(u64),
    blockAccessList: hex.Bytes,
    slotNumber: hex.Number(u64),

    pub fn toExecutionPayload(self: *const ExecutionPayload, allocator: std.mem.Allocator) !backend.ExecutionPayload {
        const txs = try allocator.alloc([]const u8, self.transactions.len);
        errdefer allocator.free(txs);
        for (self.transactions, txs) |src, *dst| dst.* = src.bytes;

        const withdrawals = try allocator.alloc(types.Withdrawal, self.withdrawals.len);
        for (self.withdrawals, withdrawals) |src, *dst| dst.* = .{
            .index = src.index.number,
            .validator_index = src.validatorIndex.number,
            .address = src.address.bytes,
            .amount = src.amount.number,
        };

        return .{
            .parent_hash = self.parentHash.bytes,
            .fee_recipient = self.feeRecipient.bytes,
            .state_root = self.stateRoot.bytes,
            .receipts_root = self.receiptsRoot.bytes,
            .logs_bloom = self.logsBloom.bytes,
            .prev_randao = self.prevRandao.bytes,
            .block_number = self.blockNumber.number,
            .gas_limit = self.gasLimit.number,
            .gas_used = self.gasUsed.number,
            .timestamp = self.timestamp.number,
            .extra_data = self.extraData.bytes,
            .base_fee_per_gas = self.baseFeePerGas.number,
            .block_hash = self.blockHash.bytes,
            .transactions = txs,
            .withdrawals = withdrawals,
            .blob_gas_used = self.blobGasUsed.number,
            .excess_blob_gas = self.excessBlobGas.number,
            .block_access_list = self.blockAccessList.bytes,
            .slot_number = self.slotNumber.number,
        };
    }
};
