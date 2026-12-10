// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");
const zevm = @import("zevm");

pub fn main() !void {
    var gpa_state = std.heap.DebugAllocator(.{}){};
    defer _ = gpa_state.deinit();
    const allocator = gpa_state.allocator();

    // Choose a fork and build the jump table for it.
    const fork = zevm.spec.Osaka;

    // Set up world state with enough capacity for this example.
    const committed_state = zevm.CommittedState{};
    var state = try zevm.state.State.init(
        allocator,
        allocator,
        &committed_state,
        fork.stateCapacities(30_000_000),
    );
    defer state.deinit(allocator);

    // Sender and contract are pre-funded/deployed by the custom CommittedState.
    const sender: u160 = 0xdeadbeef;
    const contract: u160 = 0xcafe;

    // Describe the block.
    var context = zevm.evm.Context{
        .chainid = 1,
        .number = 1,
        .coinbase = 0,
        .time = 1000,
        .random = 0,
        .basefee = 7,
        .gas_limit = 30_000_000,
        .max_blobs_per_block = 9,
        .blob_base_fee = 0,
        .slotnum = 0,
    };

    // Describe the transaction (legacy, CALL).
    var calldata = [_]u8{};
    const msg = zevm.evm.Message{
        .caller = sender,
        .nonce = 0,
        .target = contract,
        .gas_limit = 100_000,
        .gas_price = 7,
        .calldata = &calldata,
        .value = 0,
    };

    // Use an arena for the EVM's internal buffers (return buffer, warm sets, etc.);
    // freeing the arena at the end reclaims everything at once.
    var vm_arena = std.heap.ArenaAllocator.init(allocator);
    defer vm_arena.deinit();
    const vm_alloc = vm_arena.allocator();

    var vm: zevm.evm.EVM = undefined;
    try vm.init(vm_alloc, vm_alloc, &context, fork.evmCapacities());

    // process() returns an error only for invalid transactions (bad nonce, insufficient
    // funds, etc.). Reverts are NOT errors — check return data for revert payloads.
    _ = vm.process(.{
        .fork = fork,
        .tracing_enabled = true,
    }, &msg, &state) catch |err| {
        std.debug.print("transaction invalid: {}\n", .{err});
        return;
    };

    const result = vm.return_buffer[0..vm.return_data_size];
    const value = if (result.len >= 32) std.mem.readInt(u256, result[0..32], .big) else 0;
    std.debug.print("return data ({d} bytes): 0x", .{result.len});
    for (result) |b| std.debug.print("{x:0>2}", .{b});
    std.debug.print("\ndecoded u256: {d}\n", .{value});

    // Print emitted logs.
    std.debug.print("{d} log(s) emitted:\n", .{vm.num_logs});
    var node = vm.logs.first;
    var i: usize = 0;
    while (node) |n| : (node = n.next) {
        const ln: *zevm.evm.EVM.LogNode = @alignCast(@fieldParentPtr("node", n));
        const log = &ln.log;
        std.debug.print("  [{d}] address=0x{x:0>40} topics={d} data={d}B\n", .{
            i, log.address, log.topics.len, log.data.len,
        });
        for (log.topics, 0..) |topic, ti| {
            std.debug.print("        topic[{d}]: 0x{x:0>64}\n", .{ ti, topic });
        }
        std.debug.print("        data: 0x", .{});
        for (log.data) |b| std.debug.print("{x:0>2}", .{b});
        std.debug.print("\n", .{});
        i += 1;
    }
}
