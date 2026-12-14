// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");
const rlp = @import("rlp");
const enr = @import("enr.zig");
const cache = @import("cache");
const List = @import("../free_list.zig").List;
const Enode = @import("enode.zig").Enode;
const Dialer = @import("dialer.zig").Dialer;
const IdFilter = @import("../forks.zig").IdFilter;
const Secp256k1 = std.crypto.ecc.Secp256k1;
const Ecdsa = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const Aes128Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;
const Aes128 = std.crypto.core.aes.Aes128;

const Flags = enum(u8) { Message = 0, WhoAreYou = 1, Handshake = 2 };
const Messages = enum(u8) { Ping = 1, Pong = 2, FindNode = 3, Nodes = 4 };

// message-data layouts (RLP lists following the 1-byte message type).
const Ping = struct { request_id: []const u8, enr_seq: u64 };
const Pong = struct { request_id: []const u8, enr_seq: u64, ip: []const u8, port: u16 };
const FindNode = struct { request_id: []const u8, distances: []u16 };
const Nodes = struct { request_id: []const u8, total: u64, records: []rlp.RawValue };

const StaticHeader = struct {
    protocol_id: [6]u8, // "discv5"
    version: [2]u8, // 0x0001
    flag: u8,
    nonce: [12]u8,
    authdata_size: [2]u8,
};

const max_packet_size = 1280;
const batch_size = 8;
const max_sessions = 8192;
const max_pending = 8192;
const max_challenges = 1024;
const challenge_ttl = 5;
const seen_bits = 1 << 21;
const seen_bytes = seen_bits / 8;
const seen_probes = 8;
const walk_seeds = 8;

const log = std.log.scoped(.discv5);

pub const Server = struct {
    const Self = @This();
    const Pending = struct { nonce: [12]u8, record: enr.Record, valid: bool };
    const Session = struct { read_key: [16]u8, write_key: [16]u8, table_entry: ?*Table.Entry };
    const SessionId = struct {
        node_id: [32]u8,
        addr: std.Io.net.IpAddress,

        pub fn encode(self: *const SessionId) [50]u8 {
            var buf: [50]u8 = @splat(0);

            @memcpy(buf[0..32], &self.node_id);
            std.mem.writeInt(u16, buf[32..34], self.addr.getPort(), .big);
            switch (self.addr) {
                inline else => |addr| {
                    @memcpy(buf[34 .. 34 + addr.bytes.len], &addr.bytes);
                },
            }

            return buf;
        }
    };

    allocator: std.mem.Allocator,
    io: std.Io,

    keypair: Ecdsa.KeyPair,
    pubkey: [33]u8,
    id: [32]u8,

    rx_buf: [batch_size * max_packet_size]u8 = undefined,
    rx_msgs: [batch_size]std.Io.net.IncomingMessage = undefined,
    tx_bufs: [batch_size][max_packet_size]u8 = undefined,
    tx_buf: *[max_packet_size]u8 = undefined,
    tx_addrs: [batch_size]std.Io.net.IpAddress = undefined,
    tx_msgs: [batch_size]std.Io.net.OutgoingMessage = undefined,
    tx_count: usize = 0,
    socket: std.Io.net.Socket,

    record: enr.Record,
    record_buf: [enr.max_record_len]u8 = undefined,
    record_len: usize = 0,
    nonce: u96 = 0,
    request_id: u64 = 0,

    pending: []Pending,
    seen: []u8,
    seen_salt: [32]u8 = undefined,
    learned: u4 = 0,
    sessions: cache.StringCache(Session),
    challenges: cache.StringCache([63]u8),
    table: Table,

    dialer: *Dialer,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        identity: Ecdsa.KeyPair,
        port: u16,
        tcp_addr: std.Io.net.IpAddress,
        bootnodes: []const enr.Record,
        dialer: *Dialer,
    ) !Self {
        const self_id = nodeId(identity.public_key.toUncompressedSec1()[1..65].*);
        var s = Server{
            .allocator = allocator,
            .io = io,
            .keypair = identity,
            .pubkey = identity.public_key.toCompressedSec1(),
            .id = self_id,
            .record = .{
                .seq = @intCast(std.Io.Clock.now(.real, io).toSeconds()),
                .pubkey = undefined,
                .sig = undefined,
                .udp = port,
                .tcp = tcp_addr.getPort(),
            },
            .socket = try bindSocket(io, port),
            .pending = try allocator.alloc(Pending, max_pending),
            .seen = try allocator.alloc(u8, seen_bytes),
            .sessions = try .init(io, allocator, .{ .max_size = max_sessions }),
            .challenges = try .init(io, allocator, .{ .max_size = max_challenges }),
            .table = try .init(allocator, self_id),
            .dialer = dialer,
        };
        for (s.pending) |*slot| slot.valid = false;

        switch (tcp_addr) {
            .ip4 => |a| if (!std.mem.allEqual(u8, &a.bytes, 0)) {
                s.record.ip4 = a.bytes;
            },
            .ip6 => |a| {
                s.record.ip6 = a.bytes;
                s.record.udp6 = port;
                s.record.tcp6 = a.port;
            },
        }
        s.record.eth = try s.dialer.currentForkId();
        s.record_len = (try s.record.encode(&s.record_buf, identity.secret_key.toBytes())).len;

        const now = std.Io.Clock.now(.real, io);
        for (bootnodes) |record| {
            if (s.udpAddr(record) != null)
                _ = s.table.addOrUpdate(record, now);
        }
        return s;
    }

    fn bindSocket(io: std.Io, port: u16) !std.Io.net.Socket {
        const ip6: std.Io.net.IpAddress = .{ .ip6 = .unspecified(port) };
        return ip6.bind(io, .{ .mode = .dgram }) catch |e| switch (e) {
            error.AddressFamilyUnsupported, error.AddressUnavailable => {
                log.debug("falling back to ipv4, reason: {}", .{e});
                const ip4: std.Io.net.IpAddress = .{ .ip4 = .unspecified(port) };
                return ip4.bind(io, .{ .mode = .dgram });
            },
            else => return e,
        };
    }

    fn udpAddr(self: *const Self, record: enr.Record) ?std.Io.net.IpAddress {
        if (self.socket.address == .ip6) {
            if (record.udp6Addr()) |addr| return addr;
        }
        return record.udpAddr();
    }

    pub fn deinit(self: *Self) void {
        self.allocator.free(self.pending);
        self.allocator.free(self.seen);
        self.sessions.deinit();
        self.challenges.deinit();
    }

    pub fn run(self: *Self) !void {
        log.info("starting to listen on {}", .{self.socket.address});
        const cancel_protection = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(cancel_protection);
        self.flushSends();

        var next_walk: std.Io.Clock.Timestamp = .fromNow(self.io, .{ .raw = .zero, .clock = .real });
        while (true) {
            if (next_walk.durationFromNow(self.io).raw.toNanoseconds() <= 0) {
                if (self.startWalking()) {
                    next_walk = .fromNow(self.io, .{ .raw = .fromSeconds(300), .clock = .real });
                } else |_| {
                    next_walk = .fromNow(self.io, .{ .raw = .fromSeconds(1), .clock = .real });
                }
                self.flushSends();
            }

            @memset(&self.rx_msgs, .init);
            _ = self.io.swapCancelProtection(.unblocked);
            const receive_err, const received = self.socket.receiveManyTimeout(
                self.io,
                &self.rx_msgs,
                &self.rx_buf,
                .{},
                .{ .duration = .{ .raw = .fromSeconds(3), .clock = .real } },
            );
            _ = self.io.swapCancelProtection(.blocked);
            for (self.rx_msgs[0..received]) |*msg| {
                if (msg.flags.trunc or msg.flags.ctrunc or msg.flags.errqueue) continue;

                const from: std.Io.net.IpAddress = switch (msg.from) {
                    .ip4 => msg.from,
                    .ip6 => |a| .fromIp6(a),
                };
                const res = self.handlePacket(msg.data, from) catch |e| {
                    log.debug("handlePacket errored with {} for {x} from {}", .{ e, msg.data, from });
                    continue;
                };
                if (res) |packet| self.queueSend(from, packet);
            }
            self.flushSends();

            if (receive_err) |e| {
                if (e == std.Io.Cancelable.Canceled) break;
                if (e == error.Timeout) {
                    next_walk = .fromNow(self.io, .{ .raw = .zero, .clock = .real });
                } else {
                    log.debug("receiveManyTimeout errored with {}", .{e});
                }
            }
        }
    }

    fn queueSend(self: *Self, addr: std.Io.net.IpAddress, packet: []const u8) void {
        std.debug.assert(packet.ptr == self.tx_buf);
        self.tx_addrs[self.tx_count] = switch (addr) {
            .ip4 => |a| if (self.socket.address == .ip6) .{ .ip6 = .fromIp4(a) } else addr,
            .ip6 => addr,
        };
        self.tx_msgs[self.tx_count] = .{
            .address = &self.tx_addrs[self.tx_count],
            .data_ptr = packet.ptr,
            .data_len = packet.len,
        };
        self.tx_count += 1;
        if (self.tx_count == batch_size) return self.flushSends();
        self.tx_buf = &self.tx_bufs[self.tx_count];
    }

    fn flushSends(self: *Self) void {
        defer {
            self.tx_count = 0;
            self.tx_buf = &self.tx_bufs[0];
        }
        if (self.tx_count == 0) return;
        const err, const sent = self.socket.sendManyTimeout(self.io, self.tx_msgs[0..self.tx_count], .{}, .{
            .duration = .{ .raw = .fromMilliseconds(100), .clock = .awake },
        });
        if (err) |e| log.debug("sendManyTimeout errored with {} after {}/{} packets", .{ e, sent, self.tx_count });
    }

    fn nextNonce(self: *Self) [12]u8 {
        self.nonce += 1;
        return @bitCast(self.nonce);
    }

    fn nextRequestId(self: *Self) [8]u8 {
        self.request_id += 1;
        return @bitCast(self.request_id);
    }

    fn probe(self: *Self, pubkey: [33]u8, set: bool) bool {
        var salted: [32]u8 = pubkey[1..33].*;
        for (&salted, &self.seen_salt) |*byte, salt| byte.* ^= salt;

        var all = true;
        for (0..seen_probes) |index| {
            const bit = std.mem.readInt(u32, salted[index * 4 ..][0..4], .little) & (seen_bits - 1);
            const slot = &self.seen[bit >> 3];
            const flag = @as(u8, 1) << @truncate(bit & 7);
            if (slot.* & flag == 0) {
                all = false;
                if (set) slot.* |= flag;
            }
        }
        return all;
    }

    fn seenBefore(self: *Self, pubkey: [33]u8) bool {
        return self.probe(pubkey, false);
    }

    fn visit(self: *Self, pubkey: [33]u8) bool {
        return self.probe(pubkey, true);
    }

    fn pendingSlot(self: *Self, nonce: [12]u8) *Pending {
        const index: u96 = @as(u96, @bitCast(nonce)) & (max_pending - 1);
        return &self.pending[@intCast(index)];
    }

    fn trackPending(self: *Self, nonce: [12]u8, record: enr.Record) void {
        self.pendingSlot(nonce).* = .{ .nonce = nonce, .record = record, .valid = true };
    }

    fn takePending(self: *Self, nonce: [12]u8) ?Pending {
        const slot = self.pendingSlot(nonce);
        if (!slot.valid or !std.mem.eql(u8, &slot.nonce, &nonce)) return null;
        slot.valid = false;
        return slot.*;
    }

    fn handlePacket(self: *Self, buf: []u8, from: std.Io.net.IpAddress) !?[]u8 {
        if (buf.len < 63) return error.InputTooShort;
        const enc = Aes128.initEnc(self.id[0..16].*);

        const iv = buf[0..16];
        var masked_header = buf[16..39].*;
        std.crypto.core.modes.ctr(@TypeOf(enc), enc, &masked_header, &masked_header, iv.*, .big);
        comptime std.debug.assert(@sizeOf(StaticHeader) == masked_header.len);
        comptime std.debug.assert(@alignOf(StaticHeader) == 1);
        const header: *const StaticHeader = @ptrCast(&masked_header);

        if (!std.mem.eql(u8, &header.protocol_id, "discv5")) return error.InvalidProtocolId;
        if (!std.mem.eql(u8, &header.version, &[_]u8{ 0, 1 })) return error.InvalidVersion;
        if (header.flag > 2) return error.InvalidFlag;

        const authdata_size = std.mem.readInt(u16, &header.authdata_size, .big);
        if (buf.len < 39 + authdata_size) return error.BufferTooShort;
        std.crypto.core.modes.ctr(
            @TypeOf(enc),
            enc,
            buf[16 .. 39 + authdata_size],
            buf[16 .. 39 + authdata_size],
            iv.*,
            .big,
        );
        const auth_data = buf[39 .. 39 + authdata_size];
        switch (@as(Flags, @fromBackingInt(@intCast(header.flag)))) {
            .Message => {
                if (authdata_size != 32) return error.InvalidAuthDataSize;
                if (std.mem.eql(u8, auth_data[0..32], &self.id)) return error.PacketFromSelf;
                return try self.handleMessage(
                    auth_data[0..32].*,
                    header.nonce,
                    buf[0 .. 39 + authdata_size],
                    buf[39 + authdata_size ..],
                    from,
                );
            },
            .WhoAreYou => {
                if (authdata_size != 24) return error.InvalidAuthDataSize;
                return try self.handleWhoAreYou(header.nonce, buf[0 .. 39 + authdata_size], from);
            },
            .Handshake => {
                if (authdata_size < 34) return error.InvalidAuthDataSize;
                const src_id = auth_data[0..32].*;
                if (std.mem.eql(u8, &src_id, &self.id)) return error.PacketFromSelf;
                const sig_size: usize = auth_data[32];
                const key_size: usize = auth_data[33];
                if (authdata_size < 34 + sig_size + key_size) return error.InvalidAuthDataSize;
                const id_signature = auth_data[34 .. 34 + sig_size];
                const eph_pub_key = auth_data[34 + sig_size .. 34 + sig_size + key_size];
                const record = auth_data[34 + sig_size + key_size ..];
                const msg = buf[39 + authdata_size ..];
                return try self.handleHandshake(
                    src_id,
                    header.nonce,
                    buf[0 .. 39 + authdata_size],
                    id_signature,
                    eph_pub_key,
                    record,
                    msg,
                    from,
                );
            },
        }
    }

    fn handleMessage(self: *Self, src_id: [32]u8, nonce: [12]u8, ad: []const u8, ct: []u8, from: std.Io.net.IpAddress) !?[]u8 {
        const session_id: SessionId = .{ .node_id = src_id, .addr = from };
        const session_entry = self.sessions.get(&session_id.encode()) orelse
            return try self.sendWhoAreYou(src_id, nonce, from);
        defer session_entry.release();
        const session = session_entry.value;
        if (session.table_entry) |table_entry| {
            table_entry.last_seen = std.Io.Clock.now(.real, self.io);
        }
        if (ct.len <= Aes128Gcm.tag_length) return error.MessageTooShort;

        const pt = ct[0 .. ct.len - Aes128Gcm.tag_length];
        const tag = ct[ct.len - Aes128Gcm.tag_length ..][0..Aes128Gcm.tag_length].*;
        Aes128Gcm.decrypt(pt, pt, tag, ad, nonce, session.read_key) catch
            return try self.sendWhoAreYou(src_id, nonce, from);
        return self.handlePlaintext(src_id, session.write_key, pt, from);
    }

    fn handlePlaintext(self: *Self, src_id: [32]u8, write_key: [16]u8, pt: []const u8, from: std.Io.net.IpAddress) !?[]u8 {
        const typ = pt[0];
        if (typ == 0 or typ > @backingInt(Messages.Nodes)) return error.UnknownMessage;
        const body = pt[1..];
        return switch (@as(Messages, @fromBackingInt(@intCast(typ)))) {
            .Ping => self.handlePing(src_id, write_key, from, body),
            .Pong => handlePong(body),
            .FindNode => self.handleFindNode(src_id, write_key, body),
            .Nodes => self.handleNodes(body),
        };
    }

    fn handlePing(self: *Self, dest_id: [32]u8, write_key: [16]u8, from: std.Io.net.IpAddress, body: []const u8) !?[]u8 {
        var scratch: [256]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&scratch);
        var ping: Ping = undefined;
        _ = try rlp.deserialize(Ping, fba.allocator(), body, &ping);

        // PONG reports the endpoint we observed the PING coming from.
        var ip_buf: [16]u8 = undefined;
        var ip_len: usize = undefined;
        var port: u16 = undefined;
        switch (from) {
            .ip4 => |a| {
                @memcpy(ip_buf[0..4], &a.bytes);
                ip_len = 4;
                port = a.port;
            },
            .ip6 => |a| {
                @memcpy(ip_buf[0..16], &a.bytes);
                ip_len = 16;
                port = a.port;
            },
        }

        return try self.encodePacket(dest_id, .Message, self.nextNonce(), &self.id, Pong{
            .request_id = ping.request_id,
            .enr_seq = self.record.seq,
            .ip = ip_buf[0..ip_len],
            .port = port,
        }, write_key);
    }

    fn handlePong(body: []const u8) !?[]u8 {
        _ = body;
        return null;
    }

    fn handleFindNode(self: *Self, dest_id: [32]u8, write_key: [16]u8, body: []const u8) !?[]u8 {
        var scratch: [1024]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&scratch);
        var find_node: FindNode = undefined;
        _ = try rlp.deserialize(FindNode, fba.allocator(), body, &find_node);

        // only distance 0 is served, so peers can refresh our record after a seq bump.
        var own = [_]rlp.RawValue{.{ .value = self.record_buf[0..self.record_len] }};
        const wants_own = std.mem.indexOfScalar(u16, find_node.distances, 0) != null;
        return try self.encodePacket(dest_id, .Message, self.nextNonce(), &self.id, Nodes{
            .request_id = find_node.request_id,
            .total = 1,
            .records = if (wants_own) &own else &.{},
        }, write_key);
    }

    fn handleNodes(self: *Self, body: []const u8) !?[]u8 {
        var scratch: [4096]u8 = undefined;
        var fba = std.heap.FixedBufferAllocator.init(&scratch);
        var nodes: Nodes = undefined;
        _ = try rlp.deserialize(Nodes, fba.allocator(), body, &nodes);

        for (nodes.records) |rec| {
            var res = enr.decode(rec.value) catch continue;
            if (std.mem.eql(u8, &res.record.pubkey, &self.pubkey)) continue;
            if (self.seenBefore(res.record.pubkey)) continue;

            _ = self.visit(res.record.pubkey);

            if (self.udpAddr(res.record) != null) {
                self.learned +%= 1;
                if (self.learned == 0) {
                    if (res.record.verify(res.sig_hash)) |_| {
                        self.findNodes(res.record) catch {};
                    } else |_| {}
                }
            }
            self.dialer.dial(self.io, res.record);
        }
        return null;
    }

    fn handleWhoAreYou(self: *Self, request_nonce: [12]u8, challenge_data: []const u8, from: std.Io.net.IpAddress) ![]u8 {
        const handshake = self.takePending(request_nonce) orelse return error.UnknownChallenge;

        const eph = Ecdsa.KeyPair.generate(self.io);
        const eph_pubkey = eph.public_key.toCompressedSec1();

        const keys = try deriveKeys(eph.secret_key.toBytes(), handshake.record.pubkey, self.id, handshake.record.node_id.?, challenge_data);
        const id_sig = try idSign(self.allocator, self.keypair.secret_key.toBytes(), challenge_data, eph_pubkey, handshake.record.node_id.?);

        const session_id: SessionId = .{ .node_id = handshake.record.node_id.?, .addr = from };
        try self.sessions.put(&session_id.encode(), .{
            .write_key = keys.initiator,
            .read_key = keys.recipient,
            .table_entry = self.table.addOrUpdate(
                handshake.record,
                std.Io.Clock.now(.real, self.io),
            ),
        }, .{});

        var ad: [512]u8 = undefined;
        @memcpy(ad[0..32], &self.id);
        ad[32] = id_sig.len;
        ad[33] = eph_pubkey.len;
        @memcpy(ad[34..98], &id_sig);
        @memcpy(ad[98..131], &eph_pubkey);
        @memcpy(ad[131..][0..self.record_len], self.record_buf[0..self.record_len]);
        const authdata = ad[0 .. 131 + self.record_len];

        var distances = [_]u16{ 256, 255, 254, 253 };
        return self.encodePacket(handshake.record.node_id.?, .Handshake, self.nextNonce(), authdata, FindNode{
            .request_id = &self.nextRequestId(),
            .distances = &distances,
        }, keys.initiator);
    }

    fn sendWhoAreYou(self: *Self, dest_id: [32]u8, request_nonce: [12]u8, to: std.Io.net.IpAddress) ![]u8 {
        var challenge: [63]u8 = undefined; // masking-iv || static-header || authdata, kept unmasked for key derivation
        self.io.random(challenge[0..16]);
        const hdr = challenge[16..39];
        @memcpy(hdr[0..6], "discv5");
        std.mem.writeInt(u16, hdr[6..8], 0x0001, .big);
        hdr[8] = @backingInt(Flags.WhoAreYou);
        @memcpy(hdr[9..21], &request_nonce);
        std.mem.writeInt(u16, hdr[21..23], 24, .big);
        self.io.random(challenge[39..55]); // id-nonce
        std.mem.writeInt(u64, challenge[55..63], 0, .big); // enr-seq 0

        const session_id: SessionId = .{ .node_id = dest_id, .addr = to };
        try self.challenges.put(&session_id.encode(), challenge, .{ .ttl = challenge_ttl });

        @memcpy(self.tx_buf[0..challenge.len], &challenge);
        const enc = Aes128.initEnc(dest_id[0..16].*);
        std.crypto.core.modes.ctr(
            @TypeOf(enc),
            enc,
            self.tx_buf[16..challenge.len],
            self.tx_buf[16..challenge.len],
            challenge[0..16].*,
            .big,
        );
        return self.tx_buf[0..challenge.len];
    }

    fn handleHandshake(
        self: *Self,
        src_id: [32]u8,
        nonce: [12]u8,
        ad: []const u8,
        id_signature: []u8,
        eph_pub_key: []u8,
        record: []u8,
        msg: []u8,
        from: std.Io.net.IpAddress,
    ) !?[]u8 {
        if (id_signature.len != 64) return error.InvalidSignatureSize;
        if (eph_pub_key.len != 33) return error.InvalidPubkeySize;

        const session_id: SessionId = .{ .node_id = src_id, .addr = from };
        const key = session_id.encode();
        const entry = self.challenges.get(&key) orelse return error.UnknownChallenge;
        const challenge = entry.value;
        entry.release();
        _ = self.challenges.del(&key);

        var res = try enr.decode(record);
        try res.record.verify(res.sig_hash);
        if (!std.mem.eql(u8, &res.record.node_id.?, &src_id)) return error.NodeIdMismatch;

        try idVerify(
            self.allocator,
            res.record.pubkey,
            &challenge,
            eph_pub_key[0..33].*,
            self.id,
            id_signature[0..64].*,
        );
        const keys = try deriveKeys(
            self.keypair.secret_key.toBytes(),
            eph_pub_key[0..33].*,
            src_id,
            self.id,
            &challenge,
        );

        if (msg.len <= Aes128Gcm.tag_length) return error.MessageTooShort;
        const pt = msg[0 .. msg.len - Aes128Gcm.tag_length];
        const tag = msg[msg.len - Aes128Gcm.tag_length ..][0..Aes128Gcm.tag_length].*;
        try Aes128Gcm.decrypt(pt, pt, tag, ad, nonce, keys.initiator);

        try self.sessions.put(&key, .{
            .read_key = keys.initiator,
            .write_key = keys.recipient,
            .table_entry = null,
        }, .{});
        return self.handlePlaintext(src_id, keys.recipient, pt, from);
    }

    fn findNodes(self: *Self, record: enr.Record) !void {
        const addr = self.udpAddr(record) orelse return;

        const session_id: SessionId = .{ .node_id = record.node_id.?, .addr = addr };
        const nonce = self.nextNonce();
        self.trackPending(nonce, record);

        if (self.sessions.get(&session_id.encode())) |session_entry| {
            defer session_entry.release();

            var distances = [_]u16{ 256, 255, 254, 253 };
            self.queueSend(addr, try self.encodePacket(record.node_id.?, .Message, nonce, &self.id, FindNode{
                .request_id = &self.nextRequestId(),
                .distances = &distances,
            }, session_entry.value.write_key));
        } else {
            self.queueSend(addr, try self.encodePacket(record.node_id.?, .Message, nonce, &self.id, Ping{
                .request_id = &self.nextRequestId(),
                .enr_seq = self.record.seq,
            }, undefined));
        }
    }

    fn encodePacket(
        self: *Self,
        dest_id: [32]u8,
        flag: Flags,
        nonce: [12]u8,
        authdata: []const u8,
        message: anytype,
        key: [16]u8,
    ) ![]u8 {
        std.debug.assert(authdata.len <= std.math.maxInt(u16));
        const off = 39 + authdata.len; // start of the message

        self.io.random(self.tx_buf[0..16]); // masking-iv

        const hdr = self.tx_buf[16..39];
        @memcpy(hdr[0..6], "discv5");
        std.mem.writeInt(u16, hdr[6..8], 0x0001, .big);
        hdr[8] = @backingInt(flag);
        @memcpy(hdr[9..21], &nonce);
        std.mem.writeInt(u16, hdr[21..23], @intCast(authdata.len), .big);

        @memcpy(self.tx_buf[39..off], authdata);

        var body = std.array_list.Managed(u8).init(self.allocator);
        defer body.deinit();
        try body.ensureTotalCapacity(1280);

        try body.append(@backingInt(switch (@TypeOf(message)) {
            Ping => Messages.Ping,
            Pong => Messages.Pong,
            FindNode => Messages.FindNode,
            Nodes => Messages.Nodes,
            else => unreachable,
        }));
        try rlp.serialize(@TypeOf(message), self.allocator, message, &body);

        const ct = self.tx_buf[off .. off + body.items.len];
        const tag = self.tx_buf[off + body.items.len ..][0..Aes128Gcm.tag_length];
        Aes128Gcm.encrypt(ct, tag, body.items, self.tx_buf[0..off], nonce, key);

        const enc = Aes128.initEnc(dest_id[0..16].*);
        std.crypto.core.modes.ctr(@TypeOf(enc), enc, self.tx_buf[16..off], self.tx_buf[16..off], self.tx_buf[0..16].*, .big);
        return self.tx_buf[0 .. off + body.items.len + Aes128Gcm.tag_length];
    }

    pub fn startWalking(self: *Self) !void {
        log.debug("starting to walk DHT", .{});

        // advertise the new fork id once the head crosses a fork boundary
        const fork_id = try self.dialer.currentForkId();
        if (!std.meta.eql(fork_id, self.record.eth.?)) {
            self.record.eth = fork_id;
            self.record.seq += 1;
            self.record_len = (try self.record.encode(&self.record_buf, self.keypair.secret_key.toBytes())).len;
        }

        try self.table.clearStalePeers(std.Io.Clock.now(.real, self.io));
        @memset(self.seen, 0);
        self.io.random(&self.seen_salt);

        var random_bucket: u8 = undefined;
        std.Io.random(self.io, (&random_bucket)[0..1]);

        var seeds: usize = 0;
        for ([_]struct { start: usize, end: usize }{
            .{ .start = random_bucket, .end = 256 },
            .{ .start = 0, .end = random_bucket },
        }) |range| {
            for (range.start..range.end) |dist| {
                const bucket = &self.table.buckets[dist];
                var current_node = bucket.records.inner.first;
                while (current_node) |node| {
                    const next_node = node.next;
                    const entry: *List(Table.Entry).Node = @alignCast(@fieldParentPtr("node", node));
                    if (!self.visit(entry.elem.record.pubkey)) {
                        self.findNodes(entry.elem.record) catch {};
                        seeds += 1;
                        if (seeds == walk_seeds) return;
                    }
                    current_node = next_node;
                }
            }
        }
    }
};

const Table = struct {
    const Entry = struct {
        record: enr.Record,
        last_seen: std.Io.Timestamp,
    };

    const Bucket = struct {
        frees: List(Entry),
        records: List(Entry),
    };

    buckets: [256]Bucket,
    self_id: [32]u8,

    pub fn init(allocator: std.mem.Allocator, self_id: [32]u8) !Table {
        var buckets: [256]Bucket = undefined;

        for (&buckets) |*bucket| {
            bucket.* = .{
                .frees = try .init(allocator, 16),
                .records = .{},
            };
        }
        return .{ .buckets = buckets, .self_id = self_id };
    }

    pub fn addOrUpdate(self: *Table, record: enr.Record, now: std.Io.Timestamp) ?*Table.Entry {
        const dist = logDistance(self.self_id, record.node_id.?);
        const bucket = &self.buckets[dist];

        var current_node = bucket.records.inner.first;
        while (current_node) |node| {
            const next_node = node.next;
            const entry: *List(Table.Entry).Node = @alignCast(@fieldParentPtr("node", node));

            if (std.meta.eql(entry.elem.record.pubkey, record.pubkey) and entry.elem.record.seq < record.seq) {
                entry.elem.record = record;
                return &entry.elem;
            }
            current_node = next_node;
        }

        if (bucket.frees.pop()) |slot| {
            slot.* = .{ .record = record, .last_seen = now };
            bucket.records.prepend(slot);
            return slot;
        }
        return null;
    }

    pub fn clearStalePeers(self: *Table, now: std.Io.Timestamp) !void {
        for (0..256) |index| {
            const bucket = &self.buckets[index];
            var current_node = bucket.records.inner.first;
            while (current_node) |node| {
                const next_node = node.next;
                const entry: *List(Table.Entry).Node = @alignCast(@fieldParentPtr("node", node));

                if (now.toSeconds() - entry.elem.last_seen.toSeconds() > 900) {
                    bucket.records.inner.remove(node);
                    bucket.frees.push(&entry.elem);
                }
                current_node = next_node;
            }
        }
    }

    fn logDistance(a: [32]u8, b: [32]u8) usize {
        const a_int = std.mem.readInt(u256, &a, .big);
        const b_int = std.mem.readInt(u256, &b, .big);

        return std.math.log2_int(u256, a_int ^ b_int);
    }
};

fn nodeId(pubkey: [64]u8) [32]u8 {
    var id: [32]u8 = undefined;
    std.crypto.hash.sha3.Keccak256.hash(&pubkey, &id, .{});
    return id;
}

fn ecdh(pubkey: [33]u8, seckey: [32]u8) ![33]u8 {
    const p = try Secp256k1.fromSec1(&pubkey);
    return (try p.mul(seckey, .big)).toCompressedSec1();
}

fn deriveKeys(
    ephemeral_key: [32]u8,
    dest_pubkey: [33]u8,
    node_id_a: [32]u8,
    node_id_b: [32]u8,
    challenge_data: []const u8,
) !struct { initiator: [16]u8, recipient: [16]u8 } {
    const secret = try ecdh(dest_pubkey, ephemeral_key);
    const prk = HkdfSha256.extract(challenge_data, &secret);

    var info: [26 + 32 + 32]u8 = undefined;
    @memcpy(info[0..26], "discovery v5 key agreement");
    @memcpy(info[26..58], &node_id_a);
    @memcpy(info[58..90], &node_id_b);

    var okm: [32]u8 = undefined;
    HkdfSha256.expand(&okm, &info, prk);
    return .{ .initiator = okm[0..16].*, .recipient = okm[16..32].* };
}

fn idSign(
    allocator: std.mem.Allocator,
    static_key: [32]u8,
    challenge_data: []const u8,
    ephemeral_pubkey: [33]u8,
    node_id_b: [32]u8,
) ![64]u8 {
    const secp256k1_order: u256 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    const input = try idSignatureInput(allocator, challenge_data, ephemeral_pubkey, node_id_b);
    defer allocator.free(input);

    const kp = try Ecdsa.KeyPair.fromSecretKey(try Ecdsa.SecretKey.fromBytes(static_key));
    var sig = (try kp.sign(input, null)).toBytes();

    const s = std.mem.readInt(u256, sig[32..64], .big);
    if (s > secp256k1_order / 2) std.mem.writeInt(u256, sig[32..64], secp256k1_order - s, .big);
    return sig;
}

fn idSignatureInput(
    allocator: std.mem.Allocator,
    challenge_data: []const u8,
    ephemeral_pubkey: [33]u8,
    node_id_b: [32]u8,
) ![]u8 {
    const prefix = "discovery v5 identity proof";
    const input = try allocator.alloc(u8, prefix.len + challenge_data.len + 33 + 32);
    @memcpy(input[0..prefix.len], prefix);
    @memcpy(input[prefix.len..][0..challenge_data.len], challenge_data);
    @memcpy(input[prefix.len + challenge_data.len ..][0..33], &ephemeral_pubkey);
    @memcpy(input[prefix.len + challenge_data.len + 33 ..][0..32], &node_id_b);
    return input;
}

fn idVerify(
    allocator: std.mem.Allocator,
    signer_pubkey: [33]u8,
    challenge_data: []const u8,
    ephemeral_pubkey: [33]u8,
    node_id_b: [32]u8,
    id_signature: [64]u8,
) !void {
    const input = try idSignatureInput(allocator, challenge_data, ephemeral_pubkey, node_id_b);
    defer allocator.free(input);

    const pk = try Ecdsa.PublicKey.fromSec1(&signer_pubkey);
    try Ecdsa.Signature.fromBytes(id_signature).verify(input, pk);
}

fn h(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

test "ecdh" {
    const shared = try ecdh(
        h("039961e4c2356d61bedb83052c115d311acb3a96f5777296dcf297351130266231"),
        h("fb757dc581730490a1d7a00deea65e9b1936924caaea8f44d476014856b68736"),
    );
    try std.testing.expectEqual(
        h("033b11a2a1f214567e1537ce5e509ffd9b21373247f2a3ff6841f4976f53165e7e"),
        shared,
    );
}

test "key derivation" {
    const cd = h("000000000000000000000000000000006469736376350001010102030405060708090a0b0c00180102030405060708090a0b0c0d0e0f100000000000000000");
    const keys = try deriveKeys(
        h("fb757dc581730490a1d7a00deea65e9b1936924caaea8f44d476014856b68736"),
        h("0317931e6e0840220642f230037d285d122bc59063221ef3226b1f403ddc69ca91"),
        h("aaaa8419e9f49d0083561b48287df592939a8d19947d8c0ef88f2a4856a69fbb"),
        h("bbbb9d047f0488c0b5a93c1c3f2d8bafc7c8ff337024a55434a0d0555de64db9"),
        &cd,
    );
    try std.testing.expectEqual(h("dccc82d81bd610f4f76d3ebe97a40571"), keys.initiator);
    try std.testing.expectEqual(h("ac74bb8773749920b0d3a8881c173ec5"), keys.recipient);
}

test "id signature" {
    const alloc = std.testing.allocator;
    const cd = h("000000000000000000000000000000006469736376350001010102030405060708090a0b0c00180102030405060708090a0b0c0d0e0f100000000000000000");
    const static_key = h("fb757dc581730490a1d7a00deea65e9b1936924caaea8f44d476014856b68736");
    const eph_pub = h("039961e4c2356d61bedb83052c115d311acb3a96f5777296dcf297351130266231");
    const id_b = h("bbbb9d047f0488c0b5a93c1c3f2d8bafc7c8ff337024a55434a0d0555de64db9");
    const kat = h("94852a1e2318c4e5e9d422c98eaf19d1d90d876b29cd06ca7cb7546d0fff7b484fe86c09a064fe72bdbef73ba8e9c34df0cd2b53e9d65528c2c7f336d5dfc6e6");

    const kp = try Ecdsa.KeyPair.fromSecretKey(try Ecdsa.SecretKey.fromBytes(static_key));
    const signer_pub = kp.public_key.p.toCompressedSec1();

    try idVerify(alloc, signer_pub, &cd, eph_pub, id_b, kat);

    const sig = try idSign(alloc, static_key, &cd, eph_pub, id_b);
    try idVerify(alloc, signer_pub, &cd, eph_pub, id_b, sig);
}

test "aes-gcm" {
    const ct_tag = h("a5d12a2d94b8ccb3ba55558229867dc13bfa3648");
    var out: [4]u8 = undefined;
    var tag: [16]u8 = undefined;
    Aes128Gcm.encrypt(
        &out,
        &tag,
        &h("01c20101"),
        &h("93a7400fa0d6a694ebc24d5cf570f65d04215b6ac00757875e3f3a5f42107903"),
        h("27b5af763c446acd2749fe8e"),
        h("9f2d77db7004bf8a1a85107ac686990b"),
    );
    try std.testing.expectEqualSlices(u8, ct_tag[0..4], &out);
    try std.testing.expectEqualSlices(u8, ct_tag[4..20], &tag);
}

test "aes-ctr masking round-trips" {
    const key = h("9f2d77db7004bf8a1a85107ac686990b");
    const iv = h("0102030405060708090a0b0c0d0e0f10");
    const header = h("6469736376350001000102030405060708090a0b0c0020");

    var buf = header;
    const enc = Aes128.initEnc(key);
    std.crypto.core.modes.ctr(@TypeOf(enc), enc, &buf, &buf, iv, .big);
    try std.testing.expect(!std.mem.eql(u8, &header, &buf));
    const dec = Aes128.initEnc(key);
    std.crypto.core.modes.ctr(@TypeOf(dec), dec, &buf, &buf, iv, .big);
    try std.testing.expectEqualSlices(u8, &header, &buf);
}
