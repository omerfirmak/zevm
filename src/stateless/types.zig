// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const ssz = @import("ssz");

const MAX_EXTRA_DATA_BYTES = 32;
const MAX_WITNESS_HEADERS = 256;
const MAX_BYTES_PER_WITNESS_NODE = 1 << 10;
const MAX_BYTES_PER_CODE = 1 << 16;
const MAX_BYTES_PER_HEADER = 1 << 10;

pub const Withdrawal = ssz.FixedContainerType(struct {
    index: ssz.UintType(64),
    validator_index: ssz.UintType(64),
    address: ssz.ByteVectorType(20),
    amount: ssz.UintType(64),
});

pub const ExecutionPayload = ssz.VariableProgressiveContainerType(struct {
    parent_hash: ssz.ByteVectorType(32),
    fee_recipient: ssz.ByteVectorType(20),
    state_root: ssz.ByteVectorType(32),
    receipts_root: ssz.ByteVectorType(32),
    logs_bloom: ssz.ByteVectorType(256),
    prev_randao: ssz.ByteVectorType(32),
    block_number: ssz.UintType(64),
    gas_limit: ssz.UintType(64),
    gas_used: ssz.UintType(64),
    timestamp: ssz.UintType(64),
    extra_data: ssz.ByteListType(MAX_EXTRA_DATA_BYTES),
    base_fee_per_gas: ssz.UintType(256),
    block_hash: ssz.ByteVectorType(32),
    transactions: ssz.VariableProgressiveListType(ssz.ProgressiveByteListType(.{}), .{}),
    withdrawals: ssz.FixedProgressiveListType(Withdrawal, .{}),
    blob_gas_used: ssz.UintType(64),
    excess_blob_gas: ssz.UintType(64),
    block_access_list: ssz.ProgressiveByteListType(.{}),
    slot_number: ssz.UintType(64),
}, &@as([19]u1, @splat(1)));

pub const DepositRequest = ssz.FixedContainerType(struct {
    pubkey: ssz.ByteVectorType(48),
    withdrawal_credentials: ssz.ByteVectorType(32),
    amount: ssz.UintType(64),
    signature: ssz.ByteVectorType(96),
    index: ssz.UintType(64),
});

pub const WithdrawalRequest = ssz.FixedContainerType(struct {
    source_address: ssz.ByteVectorType(20),
    validator_pubkey: ssz.ByteVectorType(48),
    amount: ssz.UintType(64),
});

pub const ConsolidationRequest = ssz.FixedContainerType(struct {
    source_address: ssz.ByteVectorType(20),
    source_pubkey: ssz.ByteVectorType(48),
    target_pubkey: ssz.ByteVectorType(48),
});

pub const BuilderDepositRequest = ssz.FixedContainerType(struct {
    pubkey: ssz.ByteVectorType(48),
    withdrawal_credentials: ssz.ByteVectorType(32),
    amount: ssz.UintType(64),
    signature: ssz.ByteVectorType(96),
});

pub const BuilderExitRequest = ssz.FixedContainerType(struct {
    source_address: ssz.ByteVectorType(20),
    pubkey: ssz.ByteVectorType(48),
});

pub const ExecutionRequests = ssz.VariableProgressiveContainerType(struct {
    deposits: ssz.FixedProgressiveListType(DepositRequest, .{}),
    withdrawals: ssz.FixedProgressiveListType(WithdrawalRequest, .{}),
    consolidations: ssz.FixedProgressiveListType(ConsolidationRequest, .{}),
    builder_deposits: ssz.FixedProgressiveListType(BuilderDepositRequest, .{}),
    builder_exits: ssz.FixedProgressiveListType(BuilderExitRequest, .{}),
}, &@as([5]u1, @splat(1)));

pub const NewPayloadRequest = ssz.VariableContainerType(struct {
    execution_payload: ExecutionPayload,
    versioned_hashes: ssz.FixedProgressiveListType(ssz.ByteVectorType(32), .{}),
    parent_beacon_block_root: ssz.ByteVectorType(32),
    execution_requests: ExecutionRequests,
});

pub const WitnessNodes = ssz.VariableProgressiveListType(ssz.ByteListType(MAX_BYTES_PER_WITNESS_NODE), .{});
pub const WitnessCodes = ssz.VariableProgressiveListType(ssz.ByteListType(MAX_BYTES_PER_CODE), .{});

pub const ExecutionWitness = ssz.VariableContainerType(struct {
    state: WitnessNodes,
    codes: WitnessCodes,
    headers: ssz.VariableListType(ssz.ByteListType(MAX_BYTES_PER_HEADER), MAX_WITNESS_HEADERS),
});

pub const StatelessInput = ssz.VariableContainerType(struct {
    new_payload_request: NewPayloadRequest,
    witness: ExecutionWitness,
    chain_id: ssz.UintType(64),
});

pub const StatelessValidationResult = ssz.FixedContainerType(struct {
    new_payload_request_root: ssz.ByteVectorType(32),
    successful_validation: ssz.BoolType(),
    chain_id: ssz.UintType(64),
    schema_id: ssz.UintType(16),
});
