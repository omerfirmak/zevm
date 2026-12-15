// Copyright (c) 2025-2026 zevm authors
// SPDX-License-Identifier: MIT OR Apache-2.0

const std = @import("std");

const json_parse_err =
    \\{"jsonrpc":"2.0","error":{"code":-32600}}
;
const method_not_found_err =
    \\{"jsonrpc":"2.0","error":{"code":-32601}}
;

pub const Server = struct {
    const Self = @This();
    pub const Errors = error{
        InvalidJSON,
        InvalidRequest,
        MethodNotFound,
        InvalidParams,
        InternalError,
    } || std.mem.Allocator.Error;
    pub const ErrorCodes = enum(i32) {
        InvalidJSON = -32700,
        InvalidRequest = -32600,
        MethodNotFound = -32601,
        InvalidParams = -32602,
        InternalError = -32603,
    };

    methods: std.StringHashMapUnmanaged(Handler) = .empty,

    pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
        self.methods.deinit(allocator);
    }

    pub fn register(
        self: *Self,
        allocator: std.mem.Allocator,
        method: []const u8,
        ctx: *anyopaque,
        comptime handler_fn: anytype,
    ) !void {
        try self.methods.put(allocator, method, Handler.init(ctx, handler_fn));
    }

    pub fn handle(self: *const Self, io: std.Io, arena: std.mem.Allocator, json: []const u8) !RawJson {
        const method_name = findStringWithKey(arena, json, "method") catch {
            return .{ .raw = json_parse_err };
        };

        return if (self.methods.get(method_name)) |method|
            method.call(io, arena, json)
        else
            .{ .raw = method_not_found_err }; // todo: add id
    }

    pub fn errorCode(e: anyerror) i32 {
        return @backingInt(switch (e) {
            Errors.InvalidJSON => ErrorCodes.InvalidJSON,
            Errors.InvalidRequest => ErrorCodes.InvalidRequest,
            Errors.MethodNotFound => ErrorCodes.MethodNotFound,
            Errors.InvalidParams => ErrorCodes.InvalidParams,
            else => ErrorCodes.InternalError,
        });
    }
};

const Handler = struct {
    const Self = @This();
    const CallFn = *const fn (
        std.Io,
        std.mem.Allocator,
        *anyopaque,
        []const u8,
    ) anyerror!RawJson;

    ctx: *anyopaque,
    call_fn: CallFn,

    fn init(ctx: *anyopaque, comptime handler_fn: anytype) Self {
        return .{
            .ctx = ctx,
            .call_fn = makeCallFn(handler_fn),
        };
    }

    fn call(self: *const Self, io: std.Io, allocator: std.mem.Allocator, json: []const u8) !RawJson {
        return self.call_fn(io, allocator, self.ctx, json);
    }
};

fn makeCallFn(comptime handler_fn: anytype) Handler.CallFn {
    const HandlerParams = std.meta.ArgsTuple(@TypeOf(handler_fn));
    const ReturnType = @typeInfo(@typeInfo(@TypeOf(handler_fn)).@"fn".return_type.?).error_union.payload;
    const MethodArgsParser = struct {
        value: HandlerParams,

        pub fn jsonParse(
            allocator: std.mem.Allocator,
            source: anytype,
            options: std.json.ParseOptions,
        ) !@This() {
            var params: HandlerParams = undefined;

            if (try source.next() != .array_begin) return error.UnexpectedToken;
            if (params.len > 3) {
                inline for (3..params.len) |index| {
                    const T = @TypeOf(params[index]);
                    if (try source.peekNextTokenType() == .array_end) {
                        if (comptime @typeInfo(T) == .optional) params[index] = null else return error.MissingField;
                    } else params[index] = try std.json.innerParse(T, allocator, source, options);
                }
            }
            if (try source.next() != .array_end) return error.UnexpectedToken;

            return .{ .value = params };
        }
    };
    const Request = struct {
        jsonrpc: []const u8,
        method: []const u8,
        params: MethodArgsParser,
        id: ?RawJson,
    };
    const Response = struct {
        const Self = @This();

        jsonrpc: []const u8 = "2.0",
        result: ?ReturnType = null,
        err: ?struct {
            code: i32,
            message: []const u8,
        } = null,
        id: ?RawJson = null,

        pub fn jsonStringify(self: *const Self, jws: anytype) !void {
            try jws.beginObject();
            try jws.objectField("jsonrpc");
            try jws.write(self.jsonrpc);
            if (self.result) |result| {
                try jws.objectField("result");
                try jws.write(result);
            }
            if (self.err) |err| {
                try jws.objectField("error");
                try jws.write(err);
            }
            if (self.id) |id| {
                try jws.objectField("id");
                try jws.write(id);
            }
            try jws.endObject();
        }
    };

    return struct {
        fn handler(io: std.Io, arena: std.mem.Allocator, ctx: *anyopaque, json: []const u8) !RawJson {
            var resp: Response = .{};
            var err: ?anyerror = null;

            if (std.json.parseFromSliceLeaky(Request, arena, json, .{})) |r| {
                var req = r;
                req.params.value[0] = @ptrCast(@alignCast(ctx));
                req.params.value[1] = io;
                req.params.value[2] = arena;

                resp.id = req.id;
                if (@call(.auto, handler_fn, req.params.value)) |result| {
                    resp.result = result;
                } else |e| {
                    err = e;
                }
            } else |_| {
                if (std.json.parseFromSliceLeaky(struct {
                    jsonrpc: []const u8,
                    method: []const u8,
                    params: RawJson,
                    id: RawJson,
                }, arena, json, .{})) |header| {
                    resp.id = header.id;
                    err = Server.Errors.InvalidParams;
                } else |_| err = Server.Errors.InvalidJSON;
            }

            if (err) |e| {
                resp.err = .{
                    .code = Server.errorCode(e),
                    .message = @errorName(e),
                };
            }

            return .{ .raw = try std.fmt.allocPrint(arena, "{f}", .{std.json.fmt(resp, .{})}) };
        }
    }.handler;
}

pub const RawJson = struct {
    const Self = @This();

    raw: []const u8,

    pub fn jsonParse(
        allocator: std.mem.Allocator,
        source: anytype,
        options: std.json.ParseOptions,
    ) !Self {
        _ = allocator;
        _ = options;

        _ = try source.peekNextTokenType();
        const start_idx = source.cursor;
        try source.skipValue();
        const end_idx = source.cursor;
        return .{
            .raw = source.input[start_idx..end_idx],
        };
    }

    pub fn jsonStringify(
        self: *const Self,
        jws: anytype,
    ) !void {
        try jws.beginWriteRaw();
        try jws.writer.writeAll(self.raw);
        jws.endWriteRaw();
    }
};

fn findStringWithKey(allocator: std.mem.Allocator, json: []const u8, key: []const u8) ![]const u8 {
    var scanner = std.json.Scanner.initCompleteInput(allocator, json);
    defer scanner.deinit();
    if (try scanner.next() != .object_begin) return error.UnexpectedToken;
    while (true) switch (try scanner.next()) {
        .string => |cur| if (std.mem.eql(u8, cur, key)) return switch (try scanner.next()) {
            .string => |value| value,
            else => error.UnexpectedToken,
        } else try scanner.skipValue(),
        else => return error.MissingField,
    };
}

test "server" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const API = struct {
        const Self = @This();
        a: u32 = 3,
        pub fn sum(self: *Self, _: std.Io, _: std.mem.Allocator, a: u32, b: u32) !u32 {
            if (a == b) return error.No;
            return self.a + a + b;
        }
        pub fn echo(_: *Self, _: std.Io, _: std.mem.Allocator, values: []const u64) ![]const u64 {
            return values;
        }
    };

    var api: API = .{};
    var server: Server = .{};
    defer server.deinit(std.testing.allocator);
    try server.register(std.testing.allocator, "sum", &api, API.sum);
    try server.register(std.testing.allocator, "echo", &api, API.echo);

    for ([_]struct {
        input: []const u8,
        expected: []const u8,
    }{
        .{
            .input =
            \\{"jsonrpc" : "2.0", "method" : "sum", "params" : [1,2], "id" : 1}
            ,
            .expected =
            \\{"jsonrpc":"2.0","result":6,"id":1}
            ,
        },
        .{
            .input =
            \\{"jsonrpc" : "2.0", "method" : "sum", "params" : [1,1], "id" : 1}
            ,
            .expected =
            \\{"jsonrpc":"2.0","error":{"code":-32603,"message":"No"},"id":1}
            ,
        },
        .{
            .input =
            \\{"jsonrpc" : "2.0", "method" : "notfound", "params" : [1,1], "id" : 1}
            ,
            .expected = method_not_found_err,
        },
        .{
            .input =
            \\{"jsonrpc":"2.0","method":"echo","params":[[1,2,3]],"id":1}
            ,
            .expected =
            \\{"jsonrpc":"2.0","result":[1,2,3],"id":1}
            ,
        },
        .{
            .input =
            \\{"jsonrpc":"2.0","method":"echo","params":[[1,2,true]],"id":1}
            ,
            .expected =
            \\{"jsonrpc":"2.0","error":{"code":-32602,"message":"InvalidParams"},"id":1}
            ,
        },
        .{
            .input =
            \\{"jsonrpc":"2.0","id":7,"method":"sum","params":[1,2]}
            ,
            .expected =
            \\{"jsonrpc":"2.0","result":6,"id":7}
            ,
        },
        .{
            .input =
            \\{"params":[1,2],"id":7,"jsonrpc":"2.0","method":"sum"}
            ,
            .expected =
            \\{"jsonrpc":"2.0","result":6,"id":7}
            ,
        },
        .{
            .input =
            \\{"jsonrpc":"2.0","id":7,"method":"echo","params":[[1,2,true]]}
            ,
            .expected =
            \\{"jsonrpc":"2.0","error":{"code":-32602,"message":"InvalidParams"},"id":7}
            ,
        },
        .{
            .input =
            \\{}}
            ,
            .expected = json_parse_err,
        },
        .{
            .input =
            \\{]
            ,
            .expected =
            \\{"jsonrpc":"2.0","error":{"code":-32600}}
            ,
        },
    }) |test_case| {
        const res = try server.handle(std.testing.io, arena.allocator(), test_case.input);
        std.testing.expectEqualStrings(test_case.expected, res.raw) catch |e| {
            std.debug.print("failed test case \"{s}\"\n", .{test_case.input});
            return e;
        };
    }
}
