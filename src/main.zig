// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");
const clap = @import("clap");
const rlp = @import("rlp");
const discv5 = @import("devp2p/discv5.zig");
const rlpx = @import("devp2p/rlpx.zig");
const proto = @import("devp2p/proto.zig");
const eth = @import("devp2p/eth.zig");
const snap = @import("devp2p/snap.zig");
const kv = @import("db/kv.zig");
const enr = @import("devp2p/enr.zig");
const bootnodes = @import("devp2p/bootnodes.zig");
pub const node_view = @import("node/view.zig"); // for the committed_state module

const EthDb = @import("db/eth.zig").Eth;
const Dialer = @import("devp2p/dialer.zig").Dialer;
const SlabAllocator = @import("devp2p/allocator.zig").SlabAllocator;
const Record = @import("devp2p/enr.zig").Record;
const forks = @import("forks.zig");
const config = @import("node/config.zig");
const Downloader = @import("node/downloader.zig").Downloader;
const FileStorage = @import("db/file.zig").Storage;
const EthApi = @import("rpc/eth.zig").Eth;
const EngineApi = @import("rpc/engine.zig").Engine;
const Engine = @import("node/engine.zig").Engine;
const RpcServer = @import("rpc/jsonrpc.zig").Server;
const RpcHttpServer = @import("rpc/http.zig").HttpServer;
const jwt = @import("rpc/jwt.zig");
const metrics = @import("metrics.zig");
const Shutdown = @import("signals.zig").Shutdown;
const Ecdsa = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256;

pub const std_options: std.Options = .{
    .log_level = .info,
    .logFn = @import("log.zig").timestamped,
};

const Network = enum { glamsterdam_devnet8, mainnet, sepolia, hoodi };

const params = clap.parseParamsComptime(
    \\-h, --help                Display this help and exit.
    \\-n, --network <network>   Network to join: glamsterdam_devnet8, mainnet, sepolia, hoodi (default: glamsterdam_devnet8).
    \\-d, --datadir <str>       Data directory (default: datadir).
    \\    --port <u16>          RLPx TCP listening port (default: 30303).
    \\    --discovery-port <u16> discv5 UDP listening port (default: 33034).
    \\    --external-ip <str>   External IP address to advertise in the node record (default: none).
    \\    --bootnode <str>...   Bootnode ENR, can be repeated. Replaces the network's default bootnodes.
    \\    --http-addr <str>     JSON-RPC HTTP listening address (default: 127.0.0.1).
    \\    --http-port <u16>     JSON-RPC HTTP listening port (default: 8545).
    \\    --authrpc-addr <str>  Authenticated (Engine API) RPC listening address (default: 127.0.0.1).
    \\    --authrpc-port <u16>  Authenticated (Engine API) RPC listening port (default: 8551).
    \\    --authrpc-jwtsecret <str> Path to the hex-encoded JWT secret; created if missing (default: <datadir>/jwt.hex).
    \\    --metrics-addr <str>  Prometheus metrics HTTP listening address (default: 127.0.0.1).
    \\    --metrics-port <u16>  Prometheus metrics HTTP listening port (default: 6060).
    \\
);

const parsers = .{
    .str = clap.parsers.string,
    .u16 = clap.parsers.int(u16, 10),
    .network = clap.parsers.enumeration(Network),
};

const Options = struct {
    config: config.Config,
    bootnodes: []const []const u8,
    datadir: []const u8,
    port: u16,
    discovery_port: u16,
    tcp_addr: std.Io.net.IpAddress,
    http_addr: std.Io.net.IpAddress,
    authrpc_addr: std.Io.net.IpAddress,
    authrpc_jwtsecret: ?[]const u8,
    metrics_addr: std.Io.net.IpAddress,

    fn parse(init: std.process.Init) !?Options {
        var diag = clap.Diagnostic{};
        const res = clap.parse(clap.Help, &params, parsers, init.minimal.args, .{
            .diagnostic = &diag,
            .allocator = init.arena.allocator(),
        }) catch |err| {
            try diag.reportToFile(init.io, std.Io.File.stderr(), err);
            std.process.exit(1);
        };

        if (res.args.help != 0) {
            try clap.helpToFile(init.io, std.Io.File.stderr(), clap.Help, &params, .{});
            return null;
        }

        const network = res.args.network orelse .glamsterdam_devnet8;
        const http_addr = res.args.@"http-addr" orelse "127.0.0.1";
        const http_port = res.args.@"http-port" orelse 8545;
        const authrpc_addr = res.args.@"authrpc-addr" orelse "127.0.0.1";
        const authrpc_port = res.args.@"authrpc-port" orelse 8551;
        const metrics_addr = res.args.@"metrics-addr" orelse "127.0.0.1";
        const metrics_port = res.args.@"metrics-port" orelse 6060;
        const port = res.args.port orelse 30303;
        return .{
            .config = switch (network) {
                .glamsterdam_devnet8 => config.glamsterdam_devnet8_config,
                .mainnet => config.mainnet_config,
                .sepolia => config.sepolia_config,
                .hoodi => config.hoodi_config,
            },
            .bootnodes = if (res.args.bootnode.len > 0) res.args.bootnode else switch (network) {
                .glamsterdam_devnet8 => &bootnodes.glamsterdam_devnet8,
                .mainnet => &bootnodes.mainnet,
                .sepolia => &bootnodes.sepolia,
                .hoodi => &bootnodes.hoodi,
            },
            .datadir = res.args.datadir orelse "datadir",
            .port = port,
            .discovery_port = res.args.@"discovery-port" orelse 33034,
            .tcp_addr = if (res.args.@"external-ip") |ip| std.Io.net.IpAddress.parse(ip, port) catch |e| {
                std.log.err("invalid --external-ip {s}: {}", .{ ip, e });
                std.process.exit(1);
            } else .{ .ip4 = .unspecified(port) },
            .http_addr = std.Io.net.IpAddress.parse(http_addr, http_port) catch |e| {
                std.log.err("invalid --http-addr {s}: {}", .{ http_addr, e });
                std.process.exit(1);
            },
            .authrpc_addr = std.Io.net.IpAddress.parse(authrpc_addr, authrpc_port) catch |e| {
                std.log.err("invalid --authrpc-addr {s}: {}", .{ authrpc_addr, e });
                std.process.exit(1);
            },
            .authrpc_jwtsecret = res.args.@"authrpc-jwtsecret",
            .metrics_addr = std.Io.net.IpAddress.parse(metrics_addr, metrics_port) catch |e| {
                std.log.err("invalid --metrics-addr {s}: {}", .{ metrics_addr, e });
                std.process.exit(1);
            },
        };
    }
};

fn openDataSubdir(io: std.Io, allocator: std.mem.Allocator, datadir: std.Io.Dir, sub_path: []const u8) ![]const u8 {
    var dir = try datadir.createDirPathOpen(io, sub_path, .{});
    defer dir.close(io);
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try dir.realPath(io, &path);
    return allocator.dupe(u8, path[0..len]);
}

fn loadOrCreateNodeKey(io: std.Io, datadir: std.Io.Dir) !Ecdsa.KeyPair {
    const file_name = "nodekey";

    var buf: [128]u8 = undefined;
    if (datadir.readFile(io, file_name, &buf)) |contents| {
        const secret = jwt.parseSecret(contents) catch |e| {
            std.log.err("invalid node key in {s}: {}", .{ file_name, e });
            return e;
        };
        return Ecdsa.KeyPair.fromSecretKey(try .fromBytes(secret));
    } else |e| switch (e) {
        error.FileNotFound => {},
        else => return e,
    }

    const kp = Ecdsa.KeyPair.generate(io);
    const hex = std.fmt.bytesToHex(kp.secret_key.toBytes(), .lower);
    try datadir.writeFile(io, .{
        .sub_path = file_name,
        .data = &hex,
        .flags = .{ .exclusive = true, .permissions = .fromMode(0o600) },
    });
    std.log.info("generated node key at {s}", .{file_name});
    return kp;
}

pub fn main(init: std.process.Init) !void {
    const threaded: *std.Io.Threaded = @ptrCast(@alignCast(init.io.userdata));
    threaded.setAsyncLimit(.unlimited);

    var shutdown = try Shutdown.init();
    defer shutdown.deinit(init.io);

    const opts = try Options.parse(init) orelse return;

    const Event = union(enum) {
        node: @typeInfo(@TypeOf(runNode)).@"fn".return_type.?,
        signal: @typeInfo(@TypeOf(Shutdown.wait)).@"fn".return_type.?,
    };
    var buf: [2]Event = undefined;
    var select: std.Io.Select(Event) = .init(init.io, &buf);
    defer select.cancelDiscard();
    try select.concurrent(.node, runNode, .{ init, opts });
    try select.concurrent(.signal, Shutdown.wait, .{ &shutdown, init.io });

    switch (try select.await()) {
        .node => |res| try res,
        .signal => |res| {
            std.log.info("received {t}, shutting down", .{try res});
            // a second signal kills the process
            shutdown.unblock();
        },
    }
}

const peers_file = "peers";
const peers_file_max_len = rlpx.Server.max_peers * 256;

fn savePeers(io: std.Io, datadir: std.Io.Dir, server: *rlpx.Server) !void {
    var records_buf: [rlpx.Server.max_peers]enr.Record = undefined;
    const records = server.peerRecords(&records_buf);
    var buf: [peers_file_max_len]u8 = undefined;
    const data = try rlp.serializeToSlice([]const enr.Record, records, &buf);
    try datadir.writeFile(io, .{ .sub_path = peers_file, .data = data });
}

fn dialSavedPeers(io: std.Io, datadir: std.Io.Dir, dialer: *Dialer) !void {
    var buf: [peers_file_max_len]u8 = undefined;
    const contents = datadir.readFile(io, peers_file, &buf) catch |e| switch (e) {
        error.FileNotFound => return,
        else => return e,
    };
    var records_buf: [rlpx.Server.max_peers * @sizeOf(enr.Record)]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&records_buf);
    var records: []enr.Record = undefined;
    _ = try rlp.deserialize([]enr.Record, fba.allocator(), contents, &records);
    for (records) |record| dialer.dial(io, record);
    std.log.info("dialing {} saved peers", .{records.len});
}

fn runNode(init: std.process.Init, opts: Options) !void {
    var slabs = SlabAllocator.init(init.arena.allocator());

    var datadir = try std.Io.Dir.cwd().createDirPathOpen(init.io, opts.datadir, .{});
    defer datadir.close(init.io);
    const kp = try loadOrCreateNodeKey(init.io, datadir);
    const static_path = try openDataSubdir(init.io, init.arena.allocator(), datadir, "static");
    const mdbx_path = try openDataSubdir(init.io, init.arena.allocator(), datadir, "mdbx");

    var fs = try FileStorage.init(init.io, slabs.allocator(), static_path);
    defer fs.deinit(init.io, slabs.allocator()) catch |e| std.log.err("closing file storage failed: {}", .{e});

    var store = try kv.Store.init(slabs.allocator(), mdbx_path);
    defer store.deinit() catch |e| std.log.err("closing mdbx failed: {}", .{e});
    var eth_db = EthDb.init(init.io, slabs.allocator(), &store, &fs);
    if (fs.ranges[@backingInt(FileStorage.Table.headers)] == null) {
        try eth_db.appendHeader(&opts.config.genesis_header);
    }

    const genesis_hash = opts.config.genesis_header.hash();
    var id_filter = forks.IdFilter.init(genesis_hash, &opts.config.fork_schedule);
    const genesis_head_header = try eth_db.headHeader();

    var ethproto = try eth.Provider.init(slabs.allocator());
    ethproto.hello = .{
        .status = .{
            .protocol_version = 71,
            .network_id = opts.config.chain_id,
            .genesis = genesis_hash,
            .fork_id = id_filter.currentId(genesis_head_header.number, genesis_head_header.timestamp), //todo: make dynamic
            .earliest_block = 0,
            .latest_block = (try eth_db.head()).number,
            .latest_block_hash = (try eth_db.head()).hash,
        },
    };
    var snapproto = try snap.Provider.init(slabs.allocator());
    var caps = [2]rlpx.RegisteredCapability{
        ethproto.register(),
        snapproto.register(),
    };
    var rlpx_server = try rlpx.Server.init(slabs.allocator(), init.io, kp, opts.port, &caps);
    defer rlpx_server.deinit();
    defer savePeers(init.io, datadir, &rlpx_server) catch {};
    ethproto.server = &rlpx_server;
    snapproto.server = &rlpx_server;

    var dialer = Dialer.init(&rlpx_server, &id_filter, &eth_db);
    defer dialer.deinit(init.io);

    var server = try discv5.Server.init(
        slabs.allocator(),
        init.io,
        kp,
        opts.discovery_port,
        opts.tcp_addr,
        try bootnodes.parse(init.arena.allocator(), opts.bootnodes),
        &dialer,
    );

    var downloader = try Downloader.init(
        init.io,
        slabs.allocator(),
        &eth_db,
        &ethproto,
        &snapproto,
    );

    var engine: Engine = try .init(init.io, slabs.allocator(), &opts.config, &eth_db, &downloader);
    defer engine.deinit();

    const metrics_sources = [_]metrics.Source{
        .from(rlpx.Server, &rlpx_server),
        .from(Downloader, &downloader),
        .from(Engine, &engine),
    };
    var metrics_http: metrics.HttpServer = try .init(init.io, slabs.allocator(), &metrics_sources, opts.metrics_addr);

    var eth_api: EthApi = .init(&opts.config, &eth_db, &downloader);
    var jsonrpc_server: RpcServer = .{};
    try eth_api.register(init.arena.allocator(), &jsonrpc_server);
    var jsonrpc_http: RpcHttpServer = try .init(init.io, slabs.allocator(), &jsonrpc_server, opts.http_addr);

    const jwt_secret = try jwt.loadOrCreateSecret(init.io, datadir, opts.authrpc_jwtsecret);
    var authrpc_server: RpcServer = .{};
    try eth_api.register(init.arena.allocator(), &authrpc_server);
    var engine_api: EngineApi = .init(&engine);
    try engine_api.register(init.arena.allocator(), &authrpc_server);
    var authrpc_http = (try RpcHttpServer.init(init.io, slabs.allocator(), &authrpc_server, opts.authrpc_addr))
        .with_auth(jwt_secret);

    var rlpx_thread = try init.io.concurrent(rlpx.Server.run, .{&rlpx_server});
    defer rlpx_thread.cancel(init.io) catch {};
    var discv_thread = try init.io.concurrent(discv5.Server.run, .{&server});
    defer discv_thread.cancel(init.io) catch {};
    var metrics_thread = try init.io.concurrent(metrics.HttpServer.run, .{&metrics_http});
    defer metrics_thread.cancel(init.io) catch {};
    var rpc_thread = try init.io.concurrent(RpcHttpServer.run, .{&jsonrpc_http});
    defer rpc_thread.cancel(init.io) catch {};
    var authrpc_thread = try init.io.concurrent(RpcHttpServer.run, .{&authrpc_http});
    defer authrpc_thread.cancel(init.io) catch {};

    dialSavedPeers(init.io, datadir, &dialer) catch {};

    try downloader.run();
}
