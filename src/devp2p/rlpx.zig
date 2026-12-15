// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");
const enr = @import("enr.zig");
const secp256k1 = @import("zig-eth-secp256k1");
const rlp = @import("rlp");
const snappy = @import("snappy").raw;
const List = @import("../free_list.zig").List;
const Ecdsa = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256;
const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Keccak256 = std.crypto.hash.sha3.Keccak256;
const Aes128 = std.crypto.core.aes.Aes128;
const Aes256 = std.crypto.core.aes.Aes256;
const modes = std.crypto.core.modes;
const prom = @import("metrics");
const build_options = @import("build_options");

const p2p_version = 5;
const max_frame_size = 1 << 24;
const max_handshake_size = 2048;
const ecies_overhead = 65 + 16 + 32; // ephemeral pubkey + IV + HMAC-SHA256 tag
const max_inflight_writes_per_peer = 24;

const log = std.log.scoped(.rlpx);

const DisconnectReason = enum(u8) {
    requested = 0x00,
    tcp_error = 0x01,
    breach_of_protocol = 0x02,
    useless_peer = 0x03,
    too_many_peers = 0x04,
    already_connected = 0x05,
    incompatible_version = 0x06,
    null_identity = 0x07,
    client_quitting = 0x08,
    unexpected_identity = 0x09,
    self_identity = 0x0a,
    ping_timeout = 0x0b,
    subprotocol = 0x10,
    _,
};

const MessageId = enum(u8) {
    hello = 0,
    disconnect = 1,
    ping = 2,
    pong = 3,
};

const AuthMessage = struct {
    sig: [65]u8,
    pubkey: [64]u8,
    nonce: [32]u8,
    version: u32 = 4,
};

const AuthRespMessage = struct {
    eph_pub: [64]u8,
    nonce: [32]u8,
    version: u32,
};

const HelloMessage = struct {
    version: u64,
    client_id: []const u8,
    caps: []Capability,
    listen_port: u16,
    node_id: [64]u8,
};

const Message = union(MessageId) {
    hello: HelloMessage,
    disconnect: DisconnectReason,
    ping,
    pong,

    fn decode(allocator: std.mem.Allocator, id: u64, payload: []const u8) !Message {
        switch (id) {
            @backingInt(MessageId.hello) => {
                var hello: HelloMessage = undefined;
                _ = try rlp.deserialize(HelloMessage, allocator, payload, &hello);
                return .{ .hello = hello };
            },
            @backingInt(MessageId.disconnect) => {
                var reason: u8 = 0xff;
                _ = try rlp.deserialize(u8, undefined, payload, &reason);
                return .{ .disconnect = @fromBackingInt(@intCast(reason)) };
            },
            @backingInt(MessageId.ping) => return .ping,
            @backingInt(MessageId.pong) => return .pong,
            else => return error.UnknownMessage,
        }
    }
};

pub const Capability = struct {
    name: []const u8,
    version: u64,

    fn lessThan(_: void, left: Capability, right: Capability) bool {
        const name_order = std.mem.order(u8, left.name, right.name);
        if (name_order == .eq) return left.version < right.version;
        return name_order == .lt;
    }

    fn offeredBy(self: Capability, caps: []const Capability) bool {
        for (caps) |c| {
            if (c.version == self.version and std.mem.eql(u8, c.name, self.name)) return true;
        }
        return false;
    }
};

pub const QueuedRead = struct { peer: Server.PeerId, id: u64, payload: []u8 };
pub const RegisteredCapability = struct {
    cap: Capability,
    message_count: usize,
    required: bool,

    ctx: *anyopaque,
    onConnected: *const fn (*anyopaque, Server.PeerId, usize) void,
    onDisconnected: *const fn (*anyopaque, Server.PeerId) void,
    queue: *std.Io.Queue(QueuedRead),

    fn lessThan(_: void, left: RegisteredCapability, right: RegisteredCapability) bool {
        return Capability.lessThan({}, left.cap, right.cap);
    }
};

pub const SharedCap = struct {
    registered_cap_index: usize,
    starting_offset: usize,
};

pub const Server = struct {
    const Self = @This();
    const PeerSlot = struct {
        status: std.atomic.Value(enum(u8) {
            Empty,
            Occupied,
            Ready,
            Active,
            Exiting,
        }) = .init(.Empty),
        epoch: usize = 0,
        peer: Peer = undefined,
        disconnect_epoch: std.atomic.Value(usize) = .init(0),
        disconnect_reason: std.atomic.Value(@Int(.unsigned, @bitSizeOf(anyerror))) = .init(0),
    };
    pub const PeerId = struct {
        peer_index: usize,
        peer_epoch: usize,
    };
    const QueuedWrite = struct {
        peer_id: PeerId,
        payload: []const u8,
        payload_len: usize,
    };

    pub const max_peers = 50;

    pub const Stats = struct {
        dials: std.atomic.Value(u64) = .init(0),
        failed_dials: std.atomic.Value(u64) = .init(0),
        inbound: std.atomic.Value(u64) = .init(0),
        handshakes: std.atomic.Value(u64) = .init(0),
        disconnects: std.atomic.Value(u64) = .init(0),
    };

    allocator: std.mem.Allocator,
    io: std.Io,

    keypair: Ecdsa.KeyPair,
    hello: HelloMessage,
    secp: secp256k1.Secp256k1,
    tcp_listener: std.Io.net.Server,

    slots: []PeerSlot,
    proto_handlers: []const RegisteredCapability,

    write_queue_buf: []QueuedWrite,
    write_queue: std.Io.Queue(QueuedWrite),
    free_write_queue_slots: []std.atomic.Value(usize),

    batch_op_storage: []std.Io.Operation.Storage,
    batch: std.Io.Batch,

    stats: Stats = .{},
    metrics: Metrics,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, identity: Ecdsa.KeyPair, port: u16, proto_handlers: []RegisteredCapability) !Self {
        const slots = try allocator.alloc(PeerSlot, max_peers);
        for (slots) |*s| s.* = .{};
        std.mem.sort(RegisteredCapability, proto_handlers, {}, RegisteredCapability.lessThan);
        var caps = try allocator.alloc(Capability, proto_handlers.len);
        for (0..caps.len) |index| caps[index] = proto_handlers[index].cap;
        const write_queue_buf = try allocator.alloc(QueuedWrite, max_peers * max_inflight_writes_per_peer);
        const batch_storage = try allocator.alloc(std.Io.Operation.Storage, slots.len * 2);
        const batch = std.Io.Batch.init(batch_storage);
        const free_write_queue_slots = try allocator.alloc(std.atomic.Value(usize), max_peers);
        for (free_write_queue_slots) |*s| s.* = .init(max_inflight_writes_per_peer);
        var metrics: Metrics = try .init(allocator, io);
        errdefer metrics.deinit();

        return .{
            .allocator = allocator,
            .io = io,
            .slots = slots,
            .keypair = identity,
            .secp = try secp256k1.Secp256k1.init(),
            .tcp_listener = try serverListen(io, port),
            .proto_handlers = proto_handlers,
            .hello = .{
                .version = p2p_version,
                .client_id = build_options.client_id,
                .caps = caps,
                .listen_port = port,
                .node_id = identity.public_key.toUncompressedSec1()[1..65].*,
            },
            .write_queue_buf = write_queue_buf,
            .write_queue = .init(write_queue_buf),
            .free_write_queue_slots = free_write_queue_slots,
            .batch_op_storage = batch_storage,
            .batch = batch,
            .metrics = metrics,
        };
    }

    pub fn deinit(self: *Self) void {
        self.allocator.free(self.slots);
        self.tcp_listener.deinit(self.io);
        self.metrics.deinit();
    }

    pub fn run(self: *Self) !void {
        var peer_listener = try self.io.concurrent(Self.listenPeers, .{self});
        defer peer_listener.cancel(self.io) catch {};

        while (true) {
            const stream = self.tcp_listener.accept(self.io) catch |e| switch (e) {
                std.Io.Cancelable.Canceled, std.Io.net.Server.AcceptError.SocketNotListening => {
                    return e;
                },
                else => continue,
            };

            self.acceptPeer(stream) catch {
                stream.close(self.io);
                continue;
            };
        }
    }

    fn serverListen(io: std.Io, port: u16) !std.Io.net.Server {
        const ip6: std.Io.net.IpAddress = .{ .ip6 = .unspecified(port) };
        return ip6.listen(io, .{ .reuse_address = true }) catch |e| switch (e) {
            error.AddressFamilyUnsupported, error.AddressUnavailable => {
                log.debug("falling back to ipv4, reason: {}", .{e});
                const ip4: std.Io.net.IpAddress = .{ .ip4 = .unspecified(port) };
                return ip4.listen(io, .{ .reuse_address = true });
            },
            else => return e,
        };
    }

    fn listenPeers(self: *Self) !void {
        // cancelation is only taken while awaiting completions, the handlers swallow errors from best-effort calls
        const cancel_protection = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(cancel_protection);
        var busy_start = std.Io.Timestamp.now(self.io, .awake);
        while (true) {
            self.checkPeerStatus();
            try self.drainWriteQueue();

            const wait_start = std.Io.Timestamp.now(self.io, .awake);
            self.metrics.loop_busy_ns.incrBy(@intCast(busy_start.untilNow(self.io, .awake).toNanoseconds()));

            _ = self.io.swapCancelProtection(.unblocked);
            self.io.checkCancel() catch break;
            const awaited = self.batch.awaitConcurrent(self.io, .{ .duration = .{
                .clock = .real,
                .raw = .fromMilliseconds(250),
            } });
            _ = self.io.swapCancelProtection(.blocked);

            busy_start = std.Io.Timestamp.now(self.io, .awake);
            self.metrics.loop_wait_ns.incrBy(@intCast(wait_start.untilNow(self.io, .awake).toNanoseconds()));

            awaited catch |e| switch (e) {
                std.Io.Cancelable.Canceled => return e,
                else => continue,
            };

            while (self.batch.next()) |completed| {
                (if (completed.index < self.slots.len)
                    self.onReadCompletion(completed)
                else
                    self.onWriteCompletion(completed)) catch {};
            }
        }
    }

    fn checkPeerStatus(self: *Self) void {
        for (self.slots, 0..) |*slot, index| {
            const slot_status = slot.status.cmpxchgStrong(.Ready, .Active, .acq_rel, .acquire);
            if (slot_status) |ss| {
                if (ss == .Active and slot.disconnect_epoch.load(.acquire) == slot.epoch + 1) {
                    slot.disconnect_epoch.store(0, .monotonic);
                    const reason = @errorFromInt(slot.disconnect_reason.load(.monotonic));
                    _ = self.markPeerExiting(index, reason);
                    continue;
                }
                if (ss == .Active and slot.peer.armed_iov == null)
                    self.scheduleWrite(index, null);
            } else {
                if (slot.peer.status == .dialed) {
                    slot.peer.sendHandshake() catch |e| {
                        _ = self.markPeerExiting(index, e);
                        self.clearSlot(slot);
                        continue;
                    };
                }

                slot.peer.read_iov = .{slot.peer.readBuffer()};
                self.batch.addAt(@intCast(index), .{
                    .file_read_streaming = .{ //todo: workaround for https://codeberg.org/ziglang/zig/issues/36190
                        .file = .{
                            .handle = slot.peer.stream.socket.handle,
                            .flags = .{ .nonblocking = true },
                        },
                        .data = &slot.peer.read_iov,
                    },
                });
            }
        }
    }

    fn acceptPeer(self: *Self, stream: std.Io.net.Stream) !void {
        const slot = try self.allocateSlot();
        errdefer slot.status.store(.Empty, .release);
        slot.peer = try .init(self.allocator, stream, self);
        slot.status.store(.Ready, .release);
        _ = self.stats.inbound.fetchAdd(1, .monotonic);
        self.metrics.inbound.incr();
        self.metrics.connections.incr();
    }

    pub fn tcpAddr(self: *const Self, record: enr.Record) ?std.Io.net.IpAddress {
        if (self.tcp_listener.socket.address == .ip6) {
            if (record.tcp6Addr()) |addr| return addr;
        }
        return record.tcpAddr();
    }

    pub fn dial(self: *Self, record: enr.Record) !void {
        const remote_addr = self.tcpAddr(record).?;
        const slot = try self.allocateSlot();
        errdefer slot.status.store(.Empty, .release);

        log.debug("dialing peer {any}", .{remote_addr});
        _ = self.stats.dials.fetchAdd(1, .monotonic);
        self.metrics.dials.incr();
        errdefer {
            _ = self.stats.failed_dials.fetchAdd(1, .monotonic);
            self.metrics.failed_dials.incr();
        }

        const stream = try remote_addr.connect(self.io, .{
            .mode = .stream,
        }); //todo: add timeout when implemented by Io.Threaded
        errdefer stream.close(self.io);

        slot.peer = try .init(self.allocator, stream, self);
        slot.peer.record = record;
        slot.peer.status = .{ .dialed = {} };
        slot.status.store(.Ready, .release); // todo: notify main worker
        self.metrics.connections.incr();
    }

    // Records of active peers, not safe to run concurrently with the run and dialer
    pub fn peerRecords(self: *Self, out: *[max_peers]enr.Record) []enr.Record {
        var count: usize = 0;
        for (self.slots) |*slot| {
            if (slot.status.load(.acquire) != .Active or slot.peer.status != .active) continue;
            out[count] = slot.peer.record orelse continue;
            count += 1;
        }
        return out[0..count];
    }

    pub fn candidatePeer(self: *Self, record: enr.Record) bool {
        const new_pk = record.uncompressedPubkey() catch return false;
        for (self.slots) |*slot| {
            if (slot.status.load(.acquire) == .Active) {
                if (slot.peer.remote_pubkey) |pk| {
                    if (std.mem.eql(u8, &new_pk, &pk)) return false;
                }
            }
        }
        return true;
    }

    fn allocateSlot(self: *Self) !*PeerSlot {
        for (0..3) |_| {
            for (self.slots) |*slot| {
                if (slot.status.cmpxchgStrong(.Empty, .Occupied, .acq_rel, .acquire) == null)
                    return slot;
            }
        }
        return error.TooManyPeers;
    }

    fn peerId(self: *Self, peer: *Peer) PeerId {
        const slot: *PeerSlot = @fieldParentPtr("peer", peer);
        return .{
            .peer_index = slot - self.slots.ptr,
            .peer_epoch = slot.epoch,
        };
    }

    pub fn connectionCount(self: *Self) usize {
        var count: usize = 0;
        for (self.slots) |*slot| {
            if (slot.status.load(.acquire) == .Active) count += 1;
        }
        return count;
    }

    fn sharedCaps(self: *const Self, allocator: std.mem.Allocator, peer_caps: []const Capability) ![]SharedCap {
        const registered = self.proto_handlers;

        const shared = try allocator.alloc(SharedCap, registered.len);
        errdefer allocator.free(shared);

        var len: usize = 0;
        var offset: usize = 0x10;
        var best: ?usize = null;

        for (registered, 0..) |*r, i| {
            if (r.cap.offeredBy(peer_caps)) {
                best = i;
            } else if (r.required) {
                return error.MissingRequiredCapability;
            }

            const run_end = i + 1 == registered.len or
                !std.mem.eql(u8, registered[i + 1].cap.name, r.cap.name);
            if (!run_end) continue;

            const m = best orelse continue;
            best = null;
            shared[len] = .{
                .registered_cap_index = m,
                .starting_offset = offset,
            };
            offset += registered[m].message_count;
            len += 1;
        }

        return allocator.realloc(shared, len);
    }

    fn matchCap(self: *const Self, caps: []SharedCap, id: u64) ?struct {
        reg: *const RegisteredCapability,
        offset: u64,
    } {
        for (caps) |c| {
            const reg = &self.proto_handlers[c.registered_cap_index];
            if (id < c.starting_offset + reg.message_count) return .{ .reg = reg, .offset = c.starting_offset };
        }
        return null;
    }

    fn onReadCompletion(self: *Self, completed: std.Io.Batch.Completion) !void {
        self.processRead(completed) catch |e| {
            const slot = &self.slots[completed.index];
            _ = self.markPeerExiting(completed.index, e);
            if (slot.peer.armed_iov == null) self.clearSlot(slot);
            return e;
        };
    }

    fn processRead(self: *Self, completed: std.Io.Batch.Completion) !void {
        const peer = &self.slots[completed.index].peer;

        if (completed.result.file_read_streaming) |size| {
            if (size != 0) {
                self.metrics.bytes_received.incrBy(size);
                peer.handle(self.io, self.allocator, size) catch |e| {
                    if (e != error.NotEnoughData) return e;
                };
            } else return error.EOF;
        } else |e| {
            if (e != std.Io.Operation.FileReadStreaming.Error.WouldBlock) return e;
        }

        peer.read_iov = .{peer.readBuffer()};
        self.batch.addAt(@intCast(completed.index), .{
            .file_read_streaming = .{
                .file = .{
                    .handle = peer.stream.socket.handle,
                    .flags = .{ .nonblocking = true },
                },
                .data = &peer.read_iov,
            },
        });
    }

    pub fn queueMsg(self: *Self, peer_id: PeerId, id: u64, msg: anytype) !void {
        try self.reserveWriteQueueSlot(peer_id.peer_index, 8);
        errdefer self.releaseWriteQueueSlot(peer_id.peer_index);

        const encoded, const len = try encodeMsg(self.allocator, id, msg, true);
        const wrote = try self.write_queue.put(self.io, &[_]QueuedWrite{.{
            .peer_id = peer_id,
            .payload = encoded,
            .payload_len = len,
        }}, 0); // todo: notify main worker
        if (wrote == 0) {
            self.allocator.free(encoded);
            return error.WriteQueueFull;
        }
    }

    pub fn reserveWriteQueueSlot(self: *Self, peer_index: usize, floor: usize) !void {
        const free_slots = &self.free_write_queue_slots[peer_index];
        var free_write_slots = free_slots.load(.acquire);
        while (true) {
            if (free_write_slots <= floor) return error.TooManyInflightWrites;
            free_write_slots = free_slots.cmpxchgStrong(
                free_write_slots,
                free_write_slots - 1,
                .acq_rel,
                .acquire,
            ) orelse return;
        }
    }

    pub fn releaseWriteQueueSlot(self: *Self, peer_index: usize) void {
        _ = self.free_write_queue_slots[peer_index].fetchAdd(1, .release);
    }

    fn drainWriteQueue(self: *Self) !void {
        var queued_write: QueuedWrite = undefined;
        while (true) {
            const read = try self.write_queue.get(self.io, (&queued_write)[0..1], 0);
            if (read == 0) break;
            const peer_index = queued_write.peer_id.peer_index;
            var queued = false;
            defer {
                self.allocator.free(queued_write.payload);
                if (!queued) self.releaseWriteQueueSlot(peer_index);
            }

            const slot = &self.slots[peer_index];
            if (slot.epoch != queued_write.peer_id.peer_epoch) continue;

            const sec = slot.peer.sessionSecrets() catch continue;
            slot.peer.queueWrite(encryptFrame(
                self.allocator,
                sec,
                queued_write.payload[0..queued_write.payload_len],
            ) catch continue);
            self.metrics.frames_sent.incr();
            queued = true;
        }
    }

    fn scheduleWrite(self: *Self, index: usize, tail_length: ?usize) void {
        const slot = &self.slots[index];
        var writes = slot.peer.collectWrites() orelse {
            slot.peer.armed_iov = null;
            if (slot.status.load(.acquire) == .Exiting) self.clearSlot(slot);
            return;
        };
        if (tail_length) |tail| {
            const total = writes[0].len;
            writes[0] = writes[0][total - tail ..];
        }

        const write_index = self.slots.len + index;
        self.batch.addAt(@intCast(write_index), .{ .file_write_streaming = .{ .file = .{
            .handle = slot.peer.stream.socket.handle,
            .flags = .{ .nonblocking = true },
        }, .data = writes } });
        slot.peer.armed_iov = writes;
    }

    fn onWriteCompletion(self: *Self, completed: std.Io.Batch.Completion) !void {
        const peer_index = completed.index - self.slots.len;
        const peer_slot = &self.slots[peer_index];
        const peer = &peer_slot.peer;

        var written: usize = 0;
        if (completed.result.file_write_streaming) |size| {
            written = size;
            self.metrics.bytes_sent.incrBy(size);
        } else |e| {
            if (e != std.Io.Operation.FileWriteStreaming.Error.WouldBlock or
                peer_slot.status.load(.acquire) == .Exiting)
            {
                peer.armed_iov = null;
                if (!self.markPeerExiting(peer_index, e)) self.clearSlot(peer_slot);
                return e;
            }
        }

        var tail_length: ?usize = null;
        for (peer.armed_iov.?) |msg| {
            if (msg.len <= written) {
                peer.retireWrite();
                self.releaseWriteQueueSlot(peer_index);
                written -= msg.len;
            } else {
                tail_length = msg.len - written;
                break;
            }
        }

        self.scheduleWrite(peer_index, tail_length);
    }

    pub fn requestDisconnect(self: *Self, peer_id: PeerId, reason: anyerror) void {
        const slot = &self.slots[peer_id.peer_index];
        slot.disconnect_reason.store(@intFromError(reason), .monotonic);
        slot.disconnect_epoch.store(peer_id.peer_epoch + 1, .release);
    }

    fn markPeerExiting(self: *Self, index: usize, reason: anyerror) bool {
        const slot = &self.slots[index];
        if (slot.status.cmpxchgStrong(.Active, .Exiting, .acq_rel, .acquire) != null) return false;
        slot.peer.stream.shutdown(self.io, .both) catch {};
        self.recordDisconnect(&slot.peer, reason);
        return true;
    }

    fn recordDisconnect(self: *Self, peer: *const Peer, reason: anyerror) void {
        const stage = if (peer.status == .active) "active" else "handshake";
        const labels: Metrics.DisconnectLabels = if (peer.remote_disconnect) |r| .{
            .stage = stage,
            .side = "remote",
            .reason = std.enums.tagName(DisconnectReason, r) orelse "unknown",
        } else .{
            .stage = stage,
            .side = "local",
            .reason = @errorName(reason),
        };
        self.metrics.disconnects.incr(labels) catch {};
    }

    fn clearSlot(self: *Self, slot: *PeerSlot) void {
        self.metrics.connections.incrBy(-1);
        if (slot.peer.status == .active) {
            self.metrics.peers.incrBy(-1);
            for (slot.peer.status.active.caps) |c| {
                const handler = &self.proto_handlers[c.registered_cap_index];
                handler.onDisconnected(handler.ctx, self.peerId(&slot.peer));
            }
        }
        slot.peer.deinit(self.allocator, self.io);
        slot.peer = undefined;
        slot.epoch += 1;
        _ = self.stats.disconnects.fetchAdd(1, .monotonic);
        slot.status.store(.Empty, .release);
    }

    pub fn writeMetrics(self: *Self, writer: *std.Io.Writer) !void {
        return prom.write(&self.metrics, writer);
    }
};

const Peer = struct {
    const HandshakeState = struct {
        msg: []const u8,
        init_nonce: [32]u8,
        eph_key: Ecdsa.KeyPair,
    };
    const Session = struct {
        secrets: Secrets,
        pending_frame: ?usize = null, // header read, awaiting body of this size
    };

    server: *Server,
    stream: std.Io.net.Stream,

    rbuf: []u8,
    rbuf_head: usize = 0,
    rbuf_tail: usize = 0,
    read_iov: [1][]u8 = undefined,

    free_writes: List(Server.QueuedWrite),
    write_queue: List(Server.QueuedWrite) = .{},
    armed_iov: ?[][]const u8 = null,
    write_iov: [max_inflight_writes_per_peer][]const u8 = undefined,

    status: union(enum) {
        accepted: void,
        dialed: void,
        auth_sent: HandshakeState,
        auth_resp_length_read: struct {
            len: u16,
            handshake: HandshakeState,
        },
        auth_read: u16,
        hello: Session,
        active: struct {
            caps: []SharedCap,
            session: Session,
        },
    } = .{ .accepted = {} },

    record: ?enr.Record = null,
    remote_pubkey: ?[64]u8 = null,
    remote_disconnect: ?DisconnectReason = null,

    fn init(allocator: std.mem.Allocator, stream: std.Io.net.Stream, server: *Server) !Peer {
        return .{
            .server = server,
            .stream = stream,
            .rbuf = try allocator.alloc(u8, max_frame_size),
            .free_writes = try .init(allocator, max_inflight_writes_per_peer),
        };
    }

    fn deinit(self: *Peer, allocator: std.mem.Allocator, io: std.Io) void {
        switch (self.status) {
            .auth_sent => |s| allocator.free(s.msg),
            .auth_resp_length_read => |s| allocator.free(s.handshake.msg),
            .active => |s| allocator.free(s.caps),
            else => {},
        }
        self.stream.close(io);
        allocator.free(self.rbuf);
        const peer_index = self.server.peerId(self).peer_index;
        while (self.write_queue.pop()) |write| {
            allocator.free(write.payload);
            self.server.releaseWriteQueueSlot(peer_index);
        }
        self.free_writes.deinit(allocator);
    }

    fn sendHandshake(self: *Peer) !void {
        const record = self.record.?;
        const server = self.server;
        var init_nonce: [32]u8 = undefined;
        server.io.random(&init_nonce);

        const remote_pubkey = try record.uncompressedPubkey();
        var secret = try sharedSecret(server.keypair.secret_key.toBytes(), remote_pubkey);
        secret = xor32(secret, init_nonce);

        const eph = Ecdsa.KeyPair.generate(server.io);
        const sig = try server.secp.sign(secret, eph.secret_key.toBytes());

        const auth = AuthMessage{
            .nonce = init_nonce,
            .pubkey = server.keypair.public_key.toUncompressedSec1()[1..65].*,
            .sig = sig,
        };

        var rlp_buf: std.array_list.Managed(u8) = .init(server.allocator);
        defer rlp_buf.deinit();
        try rlp_buf.ensureTotalCapacity(2048);
        try rlp.serialize(AuthMessage, server.allocator, auth, &rlp_buf);

        var padSize: u8 = undefined;
        server.io.random((&padSize)[0..1]);

        try rlp_buf.appendNTimes(0, padSize % 100 + 100);

        const total_len = rlp_buf.items.len + ecies_overhead + 2;
        const encrypted_buf = try server.allocator.alloc(u8, total_len);
        std.mem.writeInt(u16, encrypted_buf[0..2], @intCast(total_len - 2), .big);

        _ = try eciesEncrypt(server.io, encrypted_buf[2..], remote_pubkey, rlp_buf.items, encrypted_buf[0..2]);
        const handshake: Peer.HandshakeState = .{
            .msg = encrypted_buf,
            .init_nonce = init_nonce,
            .eph_key = eph,
        };
        const msg = try server.allocator.dupe(u8, handshake.msg);
        errdefer server.allocator.free(msg);
        try self.queueRawMsg(msg);
        self.remote_pubkey = remote_pubkey;
        self.status = .{ .auth_sent = handshake };
    }

    fn recvHandshake(self: *Peer, prefix: [2]u8, blob: []const u8) !Peer.Session {
        const server = self.server;

        var plain_buf: [max_handshake_size]u8 = undefined;
        const plain = try eciesDecrypt(server.keypair.secret_key.toBytes(), &plain_buf, blob, &prefix);

        var auth: AuthMessage = undefined;
        _ = try rlp.deserialize(AuthMessage, undefined, plain, &auth);
        if (auth.version < 4) return error.IncompatibleVersion;
        if (std.mem.eql(u8, &auth.pubkey, &server.hello.node_id)) return error.SelfIdentity;

        const token = try sharedSecret(server.keypair.secret_key.toBytes(), auth.pubkey);
        const remote_eph = try server.secp.recoverPubkey(xor32(token, auth.nonce), auth.sig);

        var ack_nonce: [32]u8 = undefined;
        server.io.random(&ack_nonce);
        const eph = Ecdsa.KeyPair.generate(server.io);

        const ack_msg = AuthRespMessage{
            .eph_pub = eph.public_key.toUncompressedSec1()[1..65].*,
            .nonce = ack_nonce,
            .version = 4,
        };

        var rlp_buf: std.array_list.Managed(u8) = .init(server.allocator);
        defer rlp_buf.deinit();
        try rlp_buf.ensureTotalCapacity(max_handshake_size);
        try rlp.serialize(AuthRespMessage, server.allocator, ack_msg, &rlp_buf);

        var padSize: u8 = undefined;
        server.io.random((&padSize)[0..1]);

        try rlp_buf.appendNTimes(0, padSize % 100 + 100);

        const total_len = rlp_buf.items.len + ecies_overhead + 2;
        const ack = try server.allocator.alloc(u8, total_len);
        defer server.allocator.free(ack);
        std.mem.writeInt(u16, ack[0..2], @intCast(total_len - 2), .big);

        _ = try eciesEncrypt(server.io, ack[2..], auth.pubkey, rlp_buf.items, ack[0..2]);

        const ecdhe = try sharedSecret(eph.secret_key.toBytes(), remote_eph[1..65].*);
        var session: Peer.Session = .{ .secrets = deriveSecrets(
            ecdhe,
            auth.nonce,
            ack_nonce,
            &.{ack},
            &.{ &prefix, blob },
            .recipient,
        ) };

        const encoded, const len = try encodeMsg(server.allocator, @backingInt(MessageId.hello), server.hello, false);
        defer server.allocator.free(encoded);
        const hello_frame = try encryptFrame(server.allocator, &session.secrets, encoded[0..len]);
        defer server.allocator.free(hello_frame);
        server.metrics.frames_sent.incr();

        const out = try server.allocator.alloc(u8, ack.len + hello_frame.len);
        errdefer server.allocator.free(out);
        @memcpy(out[0..ack.len], ack);
        @memcpy(out[ack.len..], hello_frame);

        try self.queueRawMsg(out);
        self.remote_pubkey = auth.pubkey;
        return session;
    }

    fn sessionSecrets(self: *Peer) !*Secrets {
        switch (self.status) {
            .hello => |*session| return &session.secrets,
            .active => |*state| return &state.session.secrets,
            else => return error.NoActiveSession,
        }
    }

    fn handle(self: *Peer, io: std.Io, allocator: std.mem.Allocator, new_bytes_buffered: usize) !void {
        self.rbuf_tail += new_bytes_buffered;

        while (true) {
            switch (self.status) {
                .accepted => {
                    const prefix = try self.read(2);
                    const len = std.mem.readInt(u16, prefix[0..2], .big);
                    if (len < ecies_overhead or len > max_handshake_size) {
                        return error.AuthMessageTooBig;
                    }
                    self.status = .{ .auth_read = len };
                },
                .auth_read => |len| {
                    const blob = try self.read(len);

                    var s2: [2]u8 = undefined;
                    std.mem.writeInt(u16, &s2, len, .big);

                    self.status = .{ .hello = try self.recvHandshake(s2, blob) };
                },
                .dialed => return error.WrongHandshakeOrder,
                .auth_sent => |state| {
                    const prefix = try self.read(2);
                    const len = std.mem.readInt(u16, prefix[0..2], .big);
                    if (len > max_handshake_size) {
                        return error.AuthRespMessageTooBig;
                    }
                    self.status = .{ .auth_resp_length_read = .{ .len = len, .handshake = state } };
                },
                .auth_resp_length_read => |state| {
                    const blob = try self.read(state.len);

                    var s2: [2]u8 = undefined;
                    std.mem.writeInt(u16, &s2, state.len, .big);

                    var plain_buf: [max_handshake_size]u8 = undefined;
                    const plain = try eciesDecrypt(self.server.keypair.secret_key.toBytes(), &plain_buf, blob, &s2);

                    var resp: AuthRespMessage = undefined;
                    _ = try rlp.deserialize(@TypeOf(resp), undefined, plain, &resp);

                    const ecdhe = try sharedSecret(state.handshake.eph_key.secret_key.toBytes(), resp.eph_pub);
                    const sec = deriveSecrets(
                        ecdhe,
                        state.handshake.init_nonce,
                        resp.nonce,
                        &.{state.handshake.msg},
                        &.{ &s2, blob },
                        .initiator,
                    );

                    var session: Session = .{ .secrets = sec };
                    try self.queueMsg(&session.secrets, @backingInt(MessageId.hello), self.server.hello);
                    allocator.free(state.handshake.msg);
                    self.status = .{ .hello = session };
                },
                .hello => |*session| {
                    const frame = try self.readFrame(session) orelse continue;
                    switch (try Message.decode(allocator, frame.id, frame.payload)) {
                        .hello => |hello| {
                            defer allocator.free(hello.caps);
                            if (hello.version < p2p_version) return error.IncompatibleVersion;
                            const caps = try self.server.sharedCaps(allocator, hello.caps);
                            log.debug("received hello from {} id {s}", .{ self.server.peerId(self), hello.client_id });
                            _ = self.server.stats.handshakes.fetchAdd(1, .monotonic);
                            self.server.metrics.peers.incr();
                            self.server.metrics.handshakes.incr(.{ .direction = if (self.record != null) "outbound" else "inbound" }) catch {};
                            self.status = .{ .active = .{ .session = session.*, .caps = caps } };
                            for (caps) |c| {
                                const handler = &self.server.proto_handlers[c.registered_cap_index];
                                handler.onConnected(handler.ctx, self.server.peerId(self), c.starting_offset);
                            }
                        },
                        .disconnect => |e| {
                            log.debug("received disconnect from {} reason {}", .{ self.server.peerId(self), e });
                            self.remote_disconnect = e;
                            return error.Disconnected;
                        },
                        else => return error.UnexpectedBeforeHello,
                    }
                },
                .active => |*state| {
                    const f = try self.readFrame(&state.session) orelse continue;

                    const n = try snappy.uncompressedLength(f.payload);
                    if (n > max_frame_size) return error.FrameTooLarge;
                    const payload = try allocator.alloc(u8, n);
                    errdefer allocator.free(payload);
                    _ = try snappy.uncompress(f.payload, payload);

                    if (f.id < 0x10) {
                        switch (try Message.decode(allocator, f.id, payload)) {
                            .disconnect => |e| {
                                log.debug("received disconnect from {} reason {}", .{ self.server.peerId(self), e });
                                self.remote_disconnect = e;
                                return error.Disconnected;
                            },
                            .ping => try self.queueMsg(&state.session.secrets, @backingInt(MessageId.pong), struct {}{}),
                            .pong => {},
                            else => {},
                        }
                        allocator.free(payload);
                    } else {
                        const matched = self.server.matchCap(state.caps, f.id) orelse return error.UnknownMessage;
                        self.server.metrics.messages_received.incr(.{ .cap = matched.reg.cap.name }) catch {};
                        const queued = matched.reg.queue.put(io, &.{.{
                            .peer = self.server.peerId(self),
                            .id = f.id - matched.offset,
                            .payload = payload,
                        }}, 0) catch 0;
                        if (queued == 0) {
                            self.server.metrics.messages_dropped.incr(.{ .cap = matched.reg.cap.name }) catch {};
                            allocator.free(payload);
                        }
                    }
                },
            }
        }
    }

    fn read(self: *Peer, n: usize) ![]u8 {
        const space_left = self.rbuf.len - self.rbuf_tail;
        const buffer_len = self.rbuf_tail - self.rbuf_head;

        if (buffer_len + space_left < n) {
            // remaining of the rbuf doesn't have enough space to store the requested amount
            @memmove(self.rbuf[0..buffer_len], self.rbuf[self.rbuf_head..self.rbuf_tail]);
            self.rbuf_head = 0;
            self.rbuf_tail = buffer_len;
        }

        if (buffer_len < n) return error.NotEnoughData;

        const buf = self.rbuf[self.rbuf_head .. self.rbuf_head + n];
        self.rbuf_head += n;

        if (self.rbuf_head == self.rbuf_tail) {
            self.rbuf_head = 0;
            self.rbuf_tail = 0;
        }
        return buf;
    }

    fn readBuffer(self: *Peer) []u8 {
        return self.rbuf[self.rbuf_tail..];
    }

    fn readFrame(self: *Peer, s: *Session) !?struct { id: u64, payload: []u8 } {
        if (s.pending_frame == null) {
            const hdr = try self.read(32);
            if (!std.meta.eql(s.secrets.ingressHeaderMac(hdr[0..16].*), hdr[16..32].*))
                return error.BadHeaderMac;
            var plain: [16]u8 = undefined;
            s.secrets.ingressDecrypt(&plain, hdr[0..16]);
            const size = std.mem.readInt(u24, plain[0..3], .big);
            if (std.mem.alignForward(usize, size, 16) + 16 > self.rbuf.len) return error.FrameTooLarge;
            s.pending_frame = size;
            return null;
        }

        const size = s.pending_frame.?;
        const padded = std.mem.alignForward(usize, size, 16);
        const body = try self.read(padded + 16);
        if (!std.meta.eql(s.secrets.ingressFrameMac(body[0..padded]), body[padded..][0..16].*))
            return error.BadFrameMac;
        s.secrets.ingressDecrypt(body[0..padded], body[0..padded]); // in place
        s.pending_frame = null;
        self.server.metrics.frames_received.incr();

        const message = body[0..size];
        var id: u64 = undefined;
        const off = try rlp.deserialize(u64, undefined, message, &id);
        return .{ .id = id, .payload = message[off..] };
    }

    fn queueMsg(self: *Peer, sec: *Secrets, id: u64, msg: anytype) !void {
        const allocator = self.server.allocator;
        const peer_id = self.server.peerId(self);
        try self.server.reserveWriteQueueSlot(peer_id.peer_index, 0);
        errdefer self.server.releaseWriteQueueSlot(peer_id.peer_index);

        const encoded, const len = try encodeMsg(allocator, id, msg, self.status == .active);
        defer allocator.free(encoded);
        const encrypted = try encryptFrame(allocator, sec, encoded[0..len]);
        errdefer allocator.free(encrypted);

        self.queueWrite(encrypted);
        self.server.metrics.frames_sent.incr();
    }

    fn queueRawMsg(self: *Peer, raw: []const u8) !void {
        const peer_id = self.server.peerId(self);
        try self.server.reserveWriteQueueSlot(peer_id.peer_index, 0);
        self.queueWrite(raw);
    }

    fn queueWrite(self: *Peer, bytes: []const u8) void {
        const peer_id = self.server.peerId(self);
        const write = self.free_writes.pop() orelse unreachable;
        write.* = .{
            .payload = bytes,
            .payload_len = bytes.len,
            .peer_id = peer_id,
        };
        self.write_queue.push(write);
    }

    fn collectWrites(self: *Peer) ?[][]const u8 {
        var current_node = self.write_queue.inner.first;
        if (current_node == null) return null;

        var index: usize = 0;
        while (current_node) |node| {
            std.debug.assert(index < self.write_iov.len);
            const next_node = node.next;
            const write: *List(Server.QueuedWrite).Node = @alignCast(@fieldParentPtr("node", node));
            self.write_iov[index] = write.elem.payload;
            index += 1;
            current_node = next_node;
        }

        return self.write_iov[0..index];
    }

    fn retireWrite(self: *Peer) void {
        const write = self.write_queue.pop() orelse return;
        self.server.allocator.free(write.payload);
        self.free_writes.push(write);
    }
};

const Secrets = struct {
    aes: [32]u8,
    mac: [32]u8,
    egress_mac: Keccak256,
    ingress_mac: Keccak256,
    egress_ctr: [16]u8 = @splat(0),
    ingress_ctr: [16]u8 = @splat(0),

    fn ctrXor(self: *Secrets, ctr: *[16]u8, dst: []u8, src: []const u8) void {
        const ctx = Aes256.initEnc(self.aes);
        modes.ctr(@TypeOf(ctx), ctx, dst, src, ctr.*, .big);
        var v = std.mem.readInt(u128, ctr, .big);
        v +%= src.len / 16; // frames are 16-padded, so this is exact
        std.mem.writeInt(u128, ctr, v, .big);
    }

    fn peek16(h: Keccak256) [16]u8 {
        var tmp = h;
        var out: [32]u8 = undefined;
        tmp.final(&out);
        return out[0..16].*;
    }

    fn macCompute(self: *Secrets, h: *Keccak256, sum1: [16]u8, seed: [16]u8) [16]u8 {
        const ctx = Aes256.initEnc(self.mac);
        var buf: [16]u8 = undefined;
        ctx.encrypt(&buf, &sum1);
        for (0..16) |i| buf[i] ^= seed[i];
        h.update(&buf);
        return peek16(h.*);
    }

    fn ingressDecrypt(self: *Secrets, dst: []u8, src: []const u8) void {
        self.ctrXor(&self.ingress_ctr, dst, src);
    }
    fn ingressHeaderMac(self: *Secrets, header_ct: [16]u8) [16]u8 {
        return self.macCompute(&self.ingress_mac, peek16(self.ingress_mac), header_ct);
    }
    fn ingressFrameMac(self: *Secrets, frame_ct: []const u8) [16]u8 {
        self.ingress_mac.update(frame_ct);
        const seed = peek16(self.ingress_mac);
        return self.macCompute(&self.ingress_mac, seed, seed);
    }

    fn egressEncrypt(self: *Secrets, dst: []u8, src: []const u8) void {
        self.ctrXor(&self.egress_ctr, dst, src);
    }
    fn egressHeaderMac(self: *Secrets, header_ct: [16]u8) [16]u8 {
        return self.macCompute(&self.egress_mac, peek16(self.egress_mac), header_ct);
    }
    fn egressFrameMac(self: *Secrets, frame_ct: []const u8) [16]u8 {
        self.egress_mac.update(frame_ct);
        const seed = peek16(self.egress_mac);
        return self.macCompute(&self.egress_mac, seed, seed);
    }
};

const Role = enum { initiator, recipient };

fn deriveSecrets(
    ecdhe: [32]u8,
    initiator_nonce: [32]u8,
    recipient_nonce: [32]u8,
    sent: []const []const u8,
    received: []const []const u8,
    role: Role,
) Secrets {
    const nonce_hash = keccak2(&recipient_nonce, &initiator_nonce);
    const shared = keccak2(&ecdhe, &nonce_hash);
    const aes = keccak2(&ecdhe, &shared);
    const mac = keccak2(&ecdhe, &aes);

    const our_nonce, const their_nonce = switch (role) {
        .initiator => .{ initiator_nonce, recipient_nonce },
        .recipient => .{ recipient_nonce, initiator_nonce },
    };

    var egress_mac = Keccak256.init(.{});
    egress_mac.update(&xor32(mac, their_nonce));
    for (sent) |part| egress_mac.update(part);

    var ingress_mac = Keccak256.init(.{});
    ingress_mac.update(&xor32(mac, our_nonce));
    for (received) |part| ingress_mac.update(part);

    return .{ .aes = aes, .mac = mac, .egress_mac = egress_mac, .ingress_mac = ingress_mac };
}

pub fn encodeMsg(allocator: std.mem.Allocator, id: u64, msg: anytype, compressed: bool) !struct { []u8, usize } {
    var payload: std.array_list.Managed(u8) = .init(allocator);
    defer payload.deinit();
    try payload.ensureTotalCapacity(max_frame_size);
    try rlp.serialize(u64, allocator, id, &payload);
    const id_len = payload.items.len;
    try rlp.serialize(@TypeOf(msg), allocator, msg, &payload);

    if (compressed) {
        const max_size = id_len + snappy.maxCompressedLength(payload.items.len - id_len);
        const buf = try allocator.alloc(u8, max_size);
        @memcpy(buf[0..id_len], payload.items[0..id_len]);
        const compressed_len = try snappy.compress(payload.items[id_len..], buf[id_len..]);
        return .{ buf, compressed_len + id_len };
    } else return .{ try allocator.dupe(u8, payload.items), payload.items.len };
}

fn encryptFrame(allocator: std.mem.Allocator, sec: *Secrets, payload: []const u8) ![]u8 {
    const data_len = payload.len;
    const padded = std.mem.alignForward(usize, data_len, 16);

    var buf = try allocator.alloc(u8, 32 + padded + 16); //todo: get rid of this allocation and copy below

    var header: [16]u8 = @splat(0);
    std.mem.writeInt(u24, header[0..3], @intCast(data_len), .big);
    header[3] = 0xc2;
    header[4] = 0x80;
    header[5] = 0x80;
    sec.egressEncrypt(buf[0..16], &header);
    buf[16..32].* = sec.egressHeaderMac(buf[0..16].*);

    @memcpy(buf[32..][0..payload.len], payload);
    @memset(buf[32 + data_len ..][0 .. padded - data_len], 0);
    sec.egressEncrypt(buf[32..][0..padded], buf[32..][0..padded]); // in place
    buf[32 + padded ..][0..16].* = sec.egressFrameMac(buf[32..][0..padded]);

    return buf;
}

fn keccak2(a: []const u8, b: []const u8) [32]u8 {
    var h = Keccak256.init(.{});
    h.update(a);
    h.update(b);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

fn xor32(a: [32]u8, b: [32]u8) [32]u8 {
    var out: [32]u8 = undefined;
    for (0..32) |i| out[i] = a[i] ^ b[i];
    return out;
}

fn sharedSecret(prv: [32]u8, remote_pubkey: [64]u8) ![32]u8 {
    var sec1: [65]u8 = undefined;
    sec1[0] = 4;
    @memcpy(sec1[1..], &remote_pubkey);
    const shared = try (try std.crypto.ecc.Secp256k1.fromSec1(&sec1)).mul(prv, .big); // prv · remote
    return shared.toUncompressedSec1()[1..33].*;
}

fn concatKDF(z: []const u8, s1: []const u8, out: []u8) void {
    var counter: u32 = 1;
    var written: usize = 0;
    while (written < out.len) : (counter += 1) {
        var h = Sha256.init(.{});
        var cbuf: [4]u8 = undefined;
        std.mem.writeInt(u32, &cbuf, counter, .big);
        h.update(&cbuf);
        h.update(z);
        h.update(s1);
        var digest: [32]u8 = undefined;
        h.final(&digest);
        const n = @min(digest.len, out.len - written);
        @memcpy(out[written..][0..n], digest[0..n]);
        written += n;
    }
}

fn eciesEncrypt(io: std.Io, out: []u8, remote_pub: [64]u8, m: []const u8, s2: []const u8) ![]u8 {
    if (out.len < m.len + ecies_overhead) return error.NoSpaceLeft;

    const eph = Ecdsa.KeyPair.generate(io);
    const z = try sharedSecret(eph.secret_key.toBytes(), remote_pub);

    var k: [32]u8 = undefined;
    concatKDF(&z, "", &k);
    var mac_key: [32]u8 = undefined;
    Sha256.hash(k[16..32], &mac_key, .{});

    var iv: [16]u8 = undefined;
    io.random(&iv);

    @memcpy(out[0..65], &eph.public_key.toUncompressedSec1());
    @memcpy(out[65..81], &iv);
    const ct = out[81..][0..m.len];
    const ctx = Aes128.initEnc(k[0..16].*);
    modes.ctr(@TypeOf(ctx), ctx, ct, m, iv, .big);

    var mac = HmacSha256.init(&mac_key);
    mac.update(out[65 .. 81 + m.len]);
    mac.update(s2);
    mac.final(out[81 + m.len ..][0..32]);
    return out[0 .. 81 + m.len + 32];
}

fn eciesDecrypt(priv: [32]u8, out: []u8, c: []const u8, s2: []const u8) ![]u8 {
    if (c.len < ecies_overhead or c[0] != 0x04) return error.InvalidMessage;
    const eph_pub = c[1..65].*;
    const iv = c[65..81].*;
    const body = c[81 .. c.len - 32];
    const tag = c[c.len - 32 ..][0..32].*;
    if (out.len < body.len) return error.NoSpaceLeft;

    const z = try sharedSecret(priv, eph_pub);
    var k: [32]u8 = undefined;
    concatKDF(&z, "", &k);
    var mac_key: [32]u8 = undefined;
    Sha256.hash(k[16..32], &mac_key, .{});

    var mac: [32]u8 = undefined;
    var h = HmacSha256.init(&mac_key);
    h.update(c[65 .. c.len - 32]);
    h.update(s2);
    h.final(&mac);
    if (!std.meta.eql(mac, tag)) return error.InvalidMac;

    const ctx = Aes128.initEnc(k[0..16].*);
    modes.ctr(@TypeOf(ctx), ctx, out[0..body.len], body, iv, .big);
    return out[0..body.len];
}

const Metrics = struct {
    connections: prom.Gauge(i64),
    peers: prom.Gauge(i64),
    inbound: prom.Counter(u64),
    dials: prom.Counter(u64),
    failed_dials: prom.Counter(u64),
    handshakes: prom.CounterVec(u64, struct { direction: []const u8 }),
    disconnects: prom.CounterVec(u64, DisconnectLabels),
    frames_received: prom.Counter(u64),
    frames_sent: prom.Counter(u64),
    bytes_received: prom.Counter(u64),
    bytes_sent: prom.Counter(u64),
    messages_received: prom.CounterVec(u64, CapLabels),
    messages_dropped: prom.CounterVec(u64, CapLabels),
    loop_wait_ns: prom.Counter(u64),
    loop_busy_ns: prom.Counter(u64),

    const DisconnectLabels = struct { stage: []const u8, side: []const u8, reason: []const u8 };
    const CapLabels = struct { cap: []const u8 };

    fn init(allocator: std.mem.Allocator, io: std.Io) !Metrics {
        const opts: prom.RegistryOpts = .{};
        var handshakes: @FieldType(Metrics, "handshakes") = try .init(allocator, io, "rlpx_handshakes_total", .{ .help = "Completed hello exchanges" }, opts);
        errdefer handshakes.deinit();
        var disconnects: @FieldType(Metrics, "disconnects") = try .init(allocator, io, "rlpx_disconnects_total", .{ .help = "Peer disconnects by stage, initiating side and reason" }, opts);
        errdefer disconnects.deinit();
        var messages_received: @FieldType(Metrics, "messages_received") = try .init(allocator, io, "rlpx_messages_received_total", .{ .help = "Subprotocol messages received" }, opts);
        errdefer messages_received.deinit();
        const messages_dropped: @FieldType(Metrics, "messages_dropped") = try .init(allocator, io, "rlpx_messages_dropped_total", .{ .help = "Subprotocol messages dropped due to a full handler queue" }, opts);

        return .{
            .connections = .init("rlpx_connections", .{ .help = "Open RLPx connections, including ones still handshaking" }, opts),
            .peers = .init("rlpx_peers", .{ .help = "Peers that completed the hello exchange" }, opts),
            .inbound = .init("rlpx_inbound_total", .{ .help = "Accepted inbound connections" }, opts),
            .dials = .init("rlpx_dials_total", .{ .help = "Outbound dial attempts" }, opts),
            .failed_dials = .init("rlpx_failed_dials_total", .{ .help = "Outbound dials that failed before a connection was established" }, opts),
            .handshakes = handshakes,
            .disconnects = disconnects,
            .frames_received = .init("rlpx_frames_received_total", .{}, opts),
            .frames_sent = .init("rlpx_frames_sent_total", .{}, opts),
            .bytes_received = .init("rlpx_bytes_received_total", .{}, opts),
            .bytes_sent = .init("rlpx_bytes_sent_total", .{}, opts),
            .messages_received = messages_received,
            .messages_dropped = messages_dropped,
            .loop_wait_ns = .init("rlpx_loop_wait_nanoseconds_total", .{ .help = "Time the peer loop spent waiting on the IO batch" }, opts),
            .loop_busy_ns = .init("rlpx_loop_busy_nanoseconds_total", .{ .help = "Time the peer loop spent processing" }, opts),
        };
    }

    fn deinit(self: *Metrics) void {
        self.handshakes.deinit();
        self.disconnects.deinit();
        self.messages_received.deinit();
        self.messages_dropped.deinit();
    }
};

test "ecies encrypt/decrypt round-trip" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const remote = try Ecdsa.KeyPair.generateDeterministic(@as([32]u8, @splat(7)));
    const remote_pub = remote.public_key.toUncompressedSec1()[1..65].*;
    const prefix = [_]u8{ 0x00, 0x8f };
    const m = "super secret message";

    var out: [512]u8 = undefined;
    const enc = try eciesEncrypt(io, &out, remote_pub, m, &prefix);
    try std.testing.expectEqual(m.len + ecies_overhead, enc.len);
    try std.testing.expectEqual(@as(u8, 0x04), enc[0]);

    var pt: [512]u8 = undefined;
    const dec = try eciesDecrypt(remote.secret_key.toBytes(), &pt, enc, &prefix);
    try std.testing.expectEqualSlices(u8, m, dec);
}

test "ecies rejects a tampered ciphertext" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const remote = try Ecdsa.KeyPair.generateDeterministic(@as([32]u8, @splat(9)));
    const remote_pub = remote.public_key.toUncompressedSec1()[1..65].*;
    const prefix = [_]u8{ 0x00, 0x40 };

    var out: [256]u8 = undefined;
    const enc = try eciesEncrypt(io, &out, remote_pub, "hello world", &prefix);
    enc[90] ^= 0x01; // flip a ciphertext byte

    var pt: [256]u8 = undefined;
    try std.testing.expectError(error.InvalidMac, eciesDecrypt(remote.secret_key.toBytes(), &pt, enc, &prefix));
}

test "ecies authenticates the prefix (s2)" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const remote = try Ecdsa.KeyPair.generateDeterministic(@as([32]u8, @splat(3)));
    const remote_pub = remote.public_key.toUncompressedSec1()[1..65].*;

    var out: [256]u8 = undefined;
    const enc = try eciesEncrypt(io, &out, remote_pub, "payload", &[_]u8{ 0x00, 0x33 });

    // a different prefix must fail the MAC
    var pt: [256]u8 = undefined;
    try std.testing.expectError(error.InvalidMac, eciesDecrypt(remote.secret_key.toBytes(), &pt, enc, &[_]u8{ 0x00, 0x34 }));
}
