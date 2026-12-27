const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const c_abi = @import("c_abi.zig");

const model = zdb_core.model;
const codec = zdb_core.codec;
const ffi_codec = codec.ffi_codec;
const ZdbHandle = c_abi.ZdbHandle;
const ErrorCode = model.ErrorCode;

const napi_alloc: Allocator = std.heap.smp_allocator;

// --- Pure-Zig Node-API (N-API) C ABI Declarations (Zero External C Headers) ---

const napi_env = *opaque {};
const napi_value = *opaque {};
const napi_callback_info = *opaque {};
const napi_deferred = *opaque {};

const napi_status = enum(c_int) {
    napi_ok = 0,
    napi_invalid_arg = 1,
    napi_object_expected = 2,
    napi_string_expected = 3,
    napi_name_expected = 4,
    napi_function_expected = 5,
    napi_number_expected = 6,
    napi_boolean_expected = 7,
    napi_array_expected = 8,
    napi_generic_failure = 9,
    napi_pending_exception = 10,
    napi_cancelled = 11,
    napi_escape_called_twice = 12,
    napi_handle_scope_mismatch = 13,
    napi_callback_scope_mismatch = 14,
    napi_queue_full = 15,
    napi_closing = 16,
    napi_bigint_expected = 17,
    napi_date_expected = 18,
    napi_arraybuffer_expected = 19,
    napi_detachable_arraybuffer_expected = 20,
    napi_would_deadlock = 21,
    napi_no_external_buffers_allowed = 22,
    _,
};

const napi_valuetype = enum(c_int) {
    napi_undefined = 0,
    napi_null = 1,
    napi_boolean = 2,
    napi_number = 3,
    napi_string = 4,
    napi_symbol = 5,
    napi_object = 6,
    napi_function = 7,
    napi_external = 8,
    napi_bigint = 9,
};

const napi_callback = *const fn (napi_env, napi_callback_info) callconv(.c) ?napi_value;
const napi_finalize = *const fn (napi_env, ?*anyopaque, ?*anyopaque) callconv(.c) void;

const napi_property_descriptor = extern struct {
    utf8name: ?[*:0]const u8 = null,
    name: ?napi_value = null,
    method: ?napi_callback = null,
    getter: ?napi_callback = null,
    setter: ?napi_callback = null,
    value: ?napi_value = null,
    attributes: c_int = 7, // napi_writable | napi_enumerable | napi_configurable
    data: ?*anyopaque = null,
};

const NAPI_AUTO_LENGTH: usize = std.math.maxInt(usize);

extern "c" fn napi_define_properties(env: napi_env, object: napi_value, property_count: usize, properties: [*]const napi_property_descriptor) napi_status;
extern "c" fn napi_get_cb_info(env: napi_env, cbinfo: napi_callback_info, argc: *usize, argv: ?[*]napi_value, this_arg: ?*napi_value, data: ?*?*anyopaque) napi_status;
extern "c" fn napi_typeof(env: napi_env, value: napi_value, result: *napi_valuetype) napi_status;
extern "c" fn napi_get_value_string_utf8(env: napi_env, value: napi_value, buf: ?[*]u8, bufsize: usize, result: *usize) napi_status;
extern "c" fn napi_get_value_int32(env: napi_env, value: napi_value, result: *i32) napi_status;
extern "c" fn napi_get_value_uint32(env: napi_env, value: napi_value, result: *u32) napi_status;
extern "c" fn napi_get_value_int64(env: napi_env, value: napi_value, result: *i64) napi_status;
extern "c" fn napi_get_value_bigint_uint64(env: napi_env, value: napi_value, result: *u64, lossless: *bool) napi_status;
extern "c" fn napi_get_buffer_info(env: napi_env, value: napi_value, data: *?[*]u8, length: *usize) napi_status;
extern "c" fn napi_is_buffer(env: napi_env, value: napi_value, result: *bool) napi_status;

extern "c" fn napi_get_undefined(env: napi_env, result: *napi_value) napi_status;
extern "c" fn napi_create_int32(env: napi_env, value: i32, result: *napi_value) napi_status;
extern "c" fn napi_create_uint32(env: napi_env, value: u32, result: *napi_value) napi_status;
extern "c" fn napi_create_string_utf8(env: napi_env, str: [*]const u8, length: usize, result: *napi_value) napi_status;
extern "c" fn napi_create_external(env: napi_env, data: ?*anyopaque, finalize_cb: ?napi_finalize, finalize_hint: ?*anyopaque, result: *napi_value) napi_status;
extern "c" fn napi_get_value_external(env: napi_env, value: napi_value, result: *?*anyopaque) napi_status;
extern "c" fn napi_create_buffer_copy(env: napi_env, length: usize, data: ?[*]const u8, result_data: ?*?[*]u8, result: *napi_value) napi_status;
extern "c" fn napi_create_external_buffer(env: napi_env, length: usize, data: ?*anyopaque, finalize_cb: ?napi_finalize, finalize_hint: ?*anyopaque, result: *napi_value) napi_status;
extern "c" fn napi_throw_error(env: napi_env, code: ?[*:0]const u8, msg: [*:0]const u8) napi_status;

// --- Handle Box for Safe Explicit Close + GC Finalize ---

const HandleBox = struct {
    handle: ?*ZdbHandle,
};

fn finalizeHandleBox(_: napi_env, data: ?*anyopaque, _: ?*anyopaque) callconv(.c) void {
    const raw = data orelse return;
    const box: *HandleBox = @ptrCast(@alignCast(raw));
    if (box.handle) |h| {
        h.close();
        box.handle = null;
    }
    napi_alloc.destroy(box);
}

const OwnedSliceHint = struct {
    ptr: [*]u8,
    len: usize,
};

fn finalizeOwnedBuffer(_: napi_env, _: ?*anyopaque, hint: ?*anyopaque) callconv(.c) void {
    const h_raw = hint orelse return;
    const info: *OwnedSliceHint = @ptrCast(@alignCast(h_raw));
    napi_alloc.free(info.ptr[0..info.len]);
    napi_alloc.destroy(info);
}

// --- Module Entrypoint ---

pub export fn zdb_napi_abi_version() callconv(.c) u32 {
    return 1;
}

pub export fn napi_register_module_v1(env: napi_env, exports: napi_value) callconv(.c) napi_value {
    const descriptors = [_]napi_property_descriptor{
        .{ .utf8name = "abiVersion", .method = napiAbiVersion },
        .{ .utf8name = "open", .method = napiOpen },
        .{ .utf8name = "close", .method = napiClose },
        .{ .utf8name = "mutate", .method = napiMutate },
        .{ .utf8name = "query", .method = napiQuery },
        .{ .utf8name = "explain", .method = napiExplain },
        .{ .utf8name = "get", .method = napiGet },
        .{ .utf8name = "registerIndex", .method = napiRegisterIndex },
        .{ .utf8name = "registerPolicy", .method = napiRegisterPolicy },
        .{ .utf8name = "pullChanges", .method = napiPullChanges },
        .{ .utf8name = "statsJson", .method = napiStatsJson },
        .{ .utf8name = "valueCompare", .method = napiValueCompare },
        .{ .utf8name = "bucketFnv1a", .method = napiBucketFnv1a },
    };
    _ = napi_define_properties(env, exports, descriptors.len, &descriptors);
    return exports;
}

// --- N-API Method Implementations ---

fn napiAbiVersion(env: napi_env, _: napi_callback_info) callconv(.c) ?napi_value {
    var out: napi_value = undefined;
    _ = napi_create_uint32(env, 1, &out);
    return out;
}

fn napiOpen(env: napi_env, cbinfo: napi_callback_info) callconv(.c) ?napi_value {
    var argc: usize = 2;
    var argv: [2]napi_value = undefined;
    if (napi_get_cb_info(env, cbinfo, &argc, &argv, null, null) != .napi_ok or argc < 1) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "open(dataDir, configJson?) requires dataDir");
    }

    const data_dir = readUtf8String(env, argv[0]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "dataDir must be a UTF-8 string");
    };
    defer napi_alloc.free(data_dir);

    var cfg_json: ?[]u8 = null;
    defer if (cfg_json) |c| napi_alloc.free(c);
    if (argc >= 2) {
        var vt: napi_valuetype = undefined;
        if (napi_typeof(env, argv[1], &vt) == .napi_ok and vt == .napi_string) {
            cfg_json = readUtf8String(env, argv[1]) catch {
                return throwErr(env, "ZDB_INVALID_ARGUMENT", "configJson must be a UTF-8 string");
            };
        }
    }

    const handle = ZdbHandle.open(data_dir, cfg_json) catch |err| {
        return throwErr(env, "ZDB_OPEN_FAILED", switch (err) {
            error.InvalidArgument => "invalid ZDB open config JSON",
            else => "failed to open ZDB handle",
        });
    };

    const box = napi_alloc.create(HandleBox) catch {
        handle.close();
        return throwErr(env, "ZDB_OUT_OF_MEMORY", "out of memory");
    };
    box.* = .{ .handle = handle };

    var ext: napi_value = undefined;
    if (napi_create_external(env, box, finalizeHandleBox, null, &ext) != .napi_ok) {
        finalizeHandleBox(env, box, null);
        return throwErr(env, "ZDB_INTERNAL_ERROR", "failed to create external handle");
    }
    return ext;
}

fn napiClose(env: napi_env, cbinfo: napi_callback_info) callconv(.c) ?napi_value {
    var argc: usize = 1;
    var argv: [1]napi_value = undefined;
    if (napi_get_cb_info(env, cbinfo, &argc, &argv, null, null) != .napi_ok or argc < 1) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "close(handle) requires handle");
    }
    const box = getHandleBox(env, argv[0]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "invalid ZDB handle");
    };
    if (box.handle) |h| {
        h.close();
        box.handle = null;
    }
    var undef: napi_value = undefined;
    _ = napi_get_undefined(env, &undef);
    return undef;
}

const AuthArg = struct {
    owned: ?[]u8 = null,
    slice: ?[]const u8 = null,

    fn deinit(self: AuthArg) void {
        if (self.owned) |a| napi_alloc.free(a);
    }
};

fn readOptionalAuthArg(env: napi_env, val: napi_value) !AuthArg {
    var vt: napi_valuetype = undefined;
    if (napi_typeof(env, val, &vt) != .napi_ok) return error.InvalidAuthArg;
    if (vt == .napi_undefined or vt == .napi_null) return .{};
    if (vt == .napi_string) {
        const s = try readUtf8String(env, val);
        return .{ .owned = s, .slice = s };
    }
    if (vt == .napi_object) {
        var is_buf = false;
        if (napi_is_buffer(env, val, &is_buf) == .napi_ok and is_buf) {
            return .{ .slice = try readBufferSlice(env, val) };
        }
    }
    return error.InvalidAuthArg;
}

fn napiMutate(env: napi_env, cbinfo: napi_callback_info) callconv(.c) ?napi_value {
    var argc: usize = 3;
    var argv: [3]napi_value = undefined;
    if (napi_get_cb_info(env, cbinfo, &argc, &argv, null, null) != .napi_ok or argc < 2) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "mutate(handle, wireReqBuffer, authCtx?) requires 2-3 args");
    }
    const handle = unwrapOpenHandle(env, argv[0]) orelse {
        return throwErr(env, "ZDB_CLOSED", "ZDB handle is invalid or closed");
    };
    const req = readBufferSlice(env, argv[1]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "wireReq must be a Buffer");
    };
    const auth_arg: AuthArg = if (argc >= 3) readOptionalAuthArg(env, argv[2]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "authCtx must be a UTF-8 string or Buffer");
    } else .{};
    defer auth_arg.deinit();

    const res = handle.executeMutateWithAuth(req, auth_arg.slice);
    const frame = res.frame orelse return throwErr(env, "ZDB_INTERNAL_ERROR", "mutation failed without frame");
    return createZeroCopyOrCopiedBuffer(env, frame);
}

fn napiQuery(env: napi_env, cbinfo: napi_callback_info) callconv(.c) ?napi_value {
    var argc: usize = 3;
    var argv: [3]napi_value = undefined;
    if (napi_get_cb_info(env, cbinfo, &argc, &argv, null, null) != .napi_ok or argc < 2) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "query(handle, wireReqBuffer, authCtx?) requires 2-3 args");
    }
    const handle = unwrapOpenHandle(env, argv[0]) orelse {
        return throwErr(env, "ZDB_CLOSED", "ZDB handle is invalid or closed");
    };
    const req = readBufferSlice(env, argv[1]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "wireReq must be a Buffer");
    };
    const auth_arg: AuthArg = if (argc >= 3) readOptionalAuthArg(env, argv[2]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "authCtx must be a UTF-8 string or Buffer");
    } else .{};
    defer auth_arg.deinit();

    const res = handle.executeQueryWithAuth(req, auth_arg.slice);
    const frame = res.frame orelse return throwErr(env, "ZDB_INTERNAL_ERROR", "query failed without frame");
    return createZeroCopyOrCopiedBuffer(env, frame);
}

fn napiExplain(env: napi_env, cbinfo: napi_callback_info) callconv(.c) ?napi_value {
    var argc: usize = 3;
    var argv: [3]napi_value = undefined;
    if (napi_get_cb_info(env, cbinfo, &argc, &argv, null, null) != .napi_ok or argc < 2) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "explain(handle, wireReqBuffer, authCtx?) requires 2-3 args");
    }
    const handle = unwrapOpenHandle(env, argv[0]) orelse {
        return throwErr(env, "ZDB_CLOSED", "ZDB handle is invalid or closed");
    };
    const req = readBufferSlice(env, argv[1]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "wireReq must be a Buffer");
    };
    const auth_arg: AuthArg = if (argc >= 3) readOptionalAuthArg(env, argv[2]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "authCtx must be a UTF-8 string or Buffer");
    } else .{};
    defer auth_arg.deinit();

    const res = handle.executeExplainWithAuth(req, auth_arg.slice);
    const frame = res.frame orelse return throwErr(env, "ZDB_INTERNAL_ERROR", "explain failed without frame");
    return createZeroCopyOrCopiedBuffer(env, frame);
}

fn napiGet(env: napi_env, cbinfo: napi_callback_info) callconv(.c) ?napi_value {
    var argc: usize = 3;
    var argv: [3]napi_value = undefined;
    if (napi_get_cb_info(env, cbinfo, &argc, &argv, null, null) != .napi_ok or argc < 2) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "get(handle, path, authCtx?) requires 2-3 args");
    }
    const handle = unwrapOpenHandle(env, argv[0]) orelse {
        return throwErr(env, "ZDB_CLOSED", "ZDB handle is invalid or closed");
    };
    const path_str = readUtf8String(env, argv[1]) catch {
        return throwErr(env, "ZDB_INVALID_PATH", "path must be a UTF-8 string");
    };
    defer napi_alloc.free(path_str);

    var auth_owned: ?[]u8 = null;
    defer if (auth_owned) |a| napi_alloc.free(a);
    var auth_slice: ?[]const u8 = null;
    if (argc >= 3) {
        var vt: napi_valuetype = undefined;
        if (napi_typeof(env, argv[2], &vt) == .napi_ok) {
            if (vt == .napi_string) {
                auth_owned = readUtf8String(env, argv[2]) catch {
                    return throwErr(env, "ZDB_INVALID_ARGUMENT", "invalid auth string");
                };
                auth_slice = auth_owned;
            } else if (vt == .napi_object) {
                var is_buf = false;
                if (napi_is_buffer(env, argv[2], &is_buf) == .napi_ok and is_buf) {
                    auth_slice = readBufferSlice(env, argv[2]) catch null;
                }
            }
        }
    }

    const res = handle.executeGet(path_str, auth_slice);
    if (res.status != .ok) {
        if (res.bytes) |b| napi_alloc.free(b);
        return throwStatusError(env, res.status);
    }
    const bytes = res.bytes orelse return throwErr(env, "ZDB_INTERNAL_ERROR", "missing get buffer");
    return createZeroCopyOrCopiedBuffer(env, bytes);
}

fn napiRegisterIndex(env: napi_env, cbinfo: napi_callback_info) callconv(.c) ?napi_value {
    var argc: usize = 2;
    var argv: [2]napi_value = undefined;
    if (napi_get_cb_info(env, cbinfo, &argc, &argv, null, null) != .napi_ok or argc < 2) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "registerIndex(handle, defJsonOrBuffer) requires 2 args");
    }
    const handle = unwrapOpenHandle(env, argv[0]) orelse {
        return throwErr(env, "ZDB_CLOSED", "ZDB handle is invalid or closed");
    };

    var owned_str: ?[]u8 = null;
    defer if (owned_str) |s| napi_alloc.free(s);

    var vt: napi_valuetype = undefined;
    if (napi_typeof(env, argv[1], &vt) != .napi_ok) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "invalid index definition argument");
    }
    const def_bytes: []const u8 = if (vt == .napi_string) blk: {
        owned_str = readUtf8String(env, argv[1]) catch return throwErr(env, "ZDB_INVALID_ARGUMENT", "invalid index JSON string");
        break :blk owned_str.?;
    } else readBufferSlice(env, argv[1]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "index definition must be JSON string or Buffer");
    };

    const st = handle.registerIndex(def_bytes);
    if (st != .ok) return throwStatusError(env, st);

    var out: napi_value = undefined;
    _ = napi_create_uint32(env, @intFromEnum(st), &out);
    return out;
}

fn napiRegisterPolicy(env: napi_env, cbinfo: napi_callback_info) callconv(.c) ?napi_value {
    var argc: usize = 3;
    var argv: [3]napi_value = undefined;
    if (napi_get_cb_info(env, cbinfo, &argc, &argv, null, null) != .napi_ok or argc < 3) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "registerPolicy(handle, pattern, rulesJson) requires 3 args");
    }
    const handle = unwrapOpenHandle(env, argv[0]) orelse {
        return throwErr(env, "ZDB_CLOSED", "ZDB handle is invalid or closed");
    };
    const pattern = readUtf8String(env, argv[1]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "pattern must be a string");
    };
    defer napi_alloc.free(pattern);
    const rules_json = readUtf8String(env, argv[2]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "rulesJson must be a string");
    };
    defer napi_alloc.free(rules_json);

    const st = handle.registerPolicy(pattern, rules_json);
    if (st != .ok) return throwStatusError(env, st);

    var out: napi_value = undefined;
    _ = napi_create_uint32(env, @intFromEnum(st), &out);
    return out;
}

fn napiPullChanges(env: napi_env, cbinfo: napi_callback_info) callconv(.c) ?napi_value {
    var argc: usize = 3;
    var argv: [3]napi_value = undefined;
    if (napi_get_cb_info(env, cbinfo, &argc, &argv, null, null) != .napi_ok or argc < 3) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "pullChanges(handle, partitionId, afterRev) requires 3 args");
    }
    const handle = unwrapOpenHandle(env, argv[0]) orelse {
        return throwErr(env, "ZDB_CLOSED", "ZDB handle is invalid or closed");
    };
    const pid = readUtf8String(env, argv[1]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "partitionId must be a string");
    };
    defer napi_alloc.free(pid);

    const after_rev = readU64Arg(env, argv[2]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "afterRev must be a non-negative integer or bigint");
    };

    const res = handle.pullChanges(pid, after_rev);
    const frame = res.frame orelse return throwErr(env, "ZDB_INTERNAL_ERROR", "pullChanges failed");
    return createZeroCopyOrCopiedBuffer(env, frame);
}

fn napiStatsJson(env: napi_env, cbinfo: napi_callback_info) callconv(.c) ?napi_value {
    var argc: usize = 1;
    var argv: [1]napi_value = undefined;
    if (napi_get_cb_info(env, cbinfo, &argc, &argv, null, null) != .napi_ok or argc < 1) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "statsJson(handle) requires 1 arg");
    }
    const handle = unwrapOpenHandle(env, argv[0]) orelse {
        return throwErr(env, "ZDB_CLOSED", "ZDB handle is invalid or closed");
    };
    const json = handle.statsJson() catch return throwErr(env, "ZDB_INTERNAL_ERROR", "failed to format stats JSON");
    defer napi_alloc.free(json);

    var out: napi_value = undefined;
    _ = napi_create_string_utf8(env, json.ptr, json.len, &out);
    return out;
}

fn napiValueCompare(env: napi_env, cbinfo: napi_callback_info) callconv(.c) ?napi_value {
    var argc: usize = 2;
    var argv: [2]napi_value = undefined;
    if (napi_get_cb_info(env, cbinfo, &argc, &argv, null, null) != .napi_ok or argc < 2) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "valueCompare(aBuf, bBuf) requires 2 Buffer args");
    }
    const a_slice = readBufferSlice(env, argv[0]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "first argument must be a Buffer");
    };
    const b_slice = readBufferSlice(env, argv[1]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "second argument must be a Buffer");
    };

    var cmp: i32 = 0;
    const rc = c_abi.zdb_value_compare(a_slice.ptr, a_slice.len, b_slice.ptr, b_slice.len, &cmp);
    if (rc != 0) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "invalid encoded ZDB Value");
    }
    var out: napi_value = undefined;
    _ = napi_create_int32(env, cmp, &out);
    return out;
}

fn napiBucketFnv1a(env: napi_env, cbinfo: napi_callback_info) callconv(.c) ?napi_value {
    var argc: usize = 2;
    var argv: [2]napi_value = undefined;
    if (napi_get_cb_info(env, cbinfo, &argc, &argv, null, null) != .napi_ok or argc < 2) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "bucketFnv1a(id, n) requires 2 args");
    }

    var owned_str: ?[]u8 = null;
    defer if (owned_str) |s| napi_alloc.free(s);

    var vt: napi_valuetype = undefined;
    if (napi_typeof(env, argv[0], &vt) != .napi_ok) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "invalid id arg");
    }
    const id_bytes: []const u8 = if (vt == .napi_string) blk: {
        owned_str = readUtf8String(env, argv[0]) catch return throwErr(env, "ZDB_INVALID_ARGUMENT", "invalid UTF-8 id");
        break :blk owned_str.?;
    } else readBufferSlice(env, argv[0]) catch {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "id must be string or Buffer");
    };

    var n: u32 = 0;
    if (napi_get_value_uint32(env, argv[1], &n) != .napi_ok) {
        return throwErr(env, "ZDB_INVALID_ARGUMENT", "n must be a uint32");
    }

    const bucket_idx = model.bucket(id_bytes, n);
    var out: napi_value = undefined;
    _ = napi_create_uint32(env, bucket_idx, &out);
    return out;
}

// --- N-API Conversion & Buffer Helpers ---

fn getHandleBox(env: napi_env, val: napi_value) !*HandleBox {
    var vt: napi_valuetype = undefined;
    if (napi_typeof(env, val, &vt) != .napi_ok or vt != .napi_external) return error.InvalidHandle;
    var raw: ?*anyopaque = null;
    if (napi_get_value_external(env, val, &raw) != .napi_ok) return error.InvalidHandle;
    const ptr = raw orelse return error.InvalidHandle;
    return @ptrCast(@alignCast(ptr));
}

fn unwrapOpenHandle(env: napi_env, val: napi_value) ?*ZdbHandle {
    const box = getHandleBox(env, val) catch return null;
    return box.handle;
}

fn readUtf8String(env: napi_env, val: napi_value) ![]u8 {
    var vt: napi_valuetype = undefined;
    if (napi_typeof(env, val, &vt) != .napi_ok or vt != .napi_string) return error.ExpectedString;
    var len: usize = 0;
    if (napi_get_value_string_utf8(env, val, null, 0, &len) != .napi_ok) return error.InvalidString;
    const buf = try napi_alloc.alloc(u8, len + 1);
    errdefer napi_alloc.free(buf);
    var copied: usize = 0;
    if (napi_get_value_string_utf8(env, val, buf.ptr, len + 1, &copied) != .napi_ok) return error.InvalidString;
    // Shrink to exact length
    return napi_alloc.realloc(buf, copied) catch buf[0..copied];
}

fn readBufferSlice(env: napi_env, val: napi_value) ![]const u8 {
    var is_buf = false;
    if (napi_is_buffer(env, val, &is_buf) != .napi_ok or !is_buf) return error.ExpectedBuffer;
    var ptr: ?[*]u8 = null;
    var len: usize = 0;
    if (napi_get_buffer_info(env, val, &ptr, &len) != .napi_ok) return error.InvalidBuffer;
    if (len == 0 or ptr == null) return &.{};
    return ptr.?[0..len];
}

fn readU64Arg(env: napi_env, val: napi_value) !u64 {
    var vt: napi_valuetype = undefined;
    if (napi_typeof(env, val, &vt) != .napi_ok) return error.InvalidArg;
    if (vt == .napi_bigint) {
        var res: u64 = 0;
        var lossless = false;
        if (napi_get_value_bigint_uint64(env, val, &res, &lossless) != .napi_ok or !lossless) return error.InvalidArg;
        return res;
    }
    if (vt == .napi_number) {
        var res: i64 = 0;
        if (napi_get_value_int64(env, val, &res) != .napi_ok or res < 0) return error.InvalidArg;
        return @intCast(res);
    }
    return error.InvalidArg;
}

fn createZeroCopyOrCopiedBuffer(env: napi_env, owned_slice: []u8) ?napi_value {
    var out: napi_value = undefined;
    if (owned_slice.len == 0) {
        napi_alloc.free(owned_slice);
        if (napi_create_buffer_copy(env, 0, null, null, &out) != .napi_ok) {
            return throwErr(env, "ZDB_INTERNAL_ERROR", "failed to create empty buffer");
        }
        return out;
    }

    const hint = napi_alloc.create(OwnedSliceHint) catch {
        napi_alloc.free(owned_slice);
        return throwErr(env, "ZDB_OUT_OF_MEMORY", "out of memory");
    };
    hint.* = .{ .ptr = owned_slice.ptr, .len = owned_slice.len };

    const st = napi_create_external_buffer(env, owned_slice.len, owned_slice.ptr, finalizeOwnedBuffer, hint, &out);
    if (st == .napi_ok) {
        return out;
    }

    // Fallback (e.g. if V8 external buffers are disabled): copy into V8 buffer & free Zig slice immediately.
    napi_alloc.destroy(hint);
    defer napi_alloc.free(owned_slice);
    if (napi_create_buffer_copy(env, owned_slice.len, owned_slice.ptr, null, &out) != .napi_ok) {
        return throwErr(env, "ZDB_INTERNAL_ERROR", "failed to allocate N-API buffer");
    }
    return out;
}

fn throwErr(env: napi_env, code: [*:0]const u8, msg: [*:0]const u8) ?napi_value {
    _ = napi_throw_error(env, code, msg);
    return null;
}

fn throwStatusError(env: napi_env, code: ErrorCode) ?napi_value {
    var code_buf: [64]u8 = undefined;
    const cname = code.name();
    const clen = @min(cname.len, code_buf.len - 1);
    @memcpy(code_buf[0..clen], cname[0..clen]);
    code_buf[clen] = 0;
    const zcode: [*:0]const u8 = code_buf[0..clen :0];
    _ = napi_throw_error(env, zcode, zcode);
    return null;
}
