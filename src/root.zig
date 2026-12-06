// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

pub const evm = @import("evm/evm.zig");
pub const state = @import("evm/state.zig");
pub const spec = @import("evm/spec.zig");
pub const Bytecode = @import("evm/bytecode.zig").Bytecode;

pub const StorageTrie = @import("trie/storage_trie.zig").StorageTrie;
pub const AccountTrie = @import("trie/account_trie.zig").AccountTrie;
pub const trie = @import("trie/trie.zig");
pub const Trie = trie.Trie;
pub const range_proof = @import("trie/range_proof.zig");

pub const processor = @import("processor/processor.zig");
pub const bal = @import("processor/bal.zig");
pub const engine = @import("node/engine.zig");
pub const node_view = @import("node/view.zig");
pub const node_config = @import("node/config.zig");
pub const Downloader = @import("node/downloader.zig").Downloader;
pub const devp2p = struct {
    pub const eth = @import("devp2p/eth.zig");
    pub const snap = @import("devp2p/snap.zig");
};
pub const engine_rpc = @import("rpc/engine.zig");

pub const types = @import("types.zig");
pub const Fork = @import("forks.zig").Fork;

pub const blobBaseFee = @import("blob_fee.zig").blobBaseFee;

pub const crypto = struct {
    pub const curve = @import("evm/crypto/curve.zig");
    pub const hash = @import("evm/crypto/hash.zig");
};

pub const db = struct {
    pub const Eth = @import("db/eth.zig").Eth;
    pub const File = @import("db/file.zig").Storage;
    pub const kv = @import("db/kv.zig");
};

pub const CommittedState = @import("evm/committed_state.zig").CommittedState;
