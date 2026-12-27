const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");

const model = zdb_core.model;
const codec = zdb_core.codec;
const io_mod = zdb_core.io;
const storage = zdb_core.storage;
const partition = zdb_core.partition;
const query = zdb_core.query;
const security = zdb_core.security;

const wire = codec.wire_codec;
const ffi_codec = codec.ffi_codec;
const ZdbBuffer = ffi_codec.ZdbBuffer;
const FfiBufferArena = ffi_codec.FfiBufferArena;

const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const ErrorCode = model.ErrorCode;
const RecordEnvelope = model.RecordEnvelope;
const MutationEnvelope = model.MutationEnvelope;
const MutationOp = model.MutationOp;
const TxSubOp = model.TxSubOp;
const ReadSetEntry = model.ReadSetEntry;
const RangeReadEntry = model.RangeReadEntry;
const ChangeEvent = model.ChangeEvent;
const IndexDef = model.IndexDef;
const IndexField = model.IndexField;
const IndexKind = model.IndexKind;
const IndexState = model.IndexState;
const SortDirection = model.SortDirection;
const BoundaryRegistry = model.BoundaryRegistry;
const SchemaRegistry = model.SchemaRegistry;

const LsmEngine = storage.LsmEngine;
const PartitionEngine = partition.PartitionEngine;
const ChangeJournal = partition.ChangeJournal;
const Executor = query.Executor;
const QueryAst = query.QueryAst;
const AuthContext = security.AuthContext;
const JwksCache = security.JwksCache;
const JwtValidator = security.JwtValidator;
const RlsEngine = security.RlsEngine;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;

const abi_alloc: Allocator = std.heap.smp_allocator;

const handle_magic: u64 = 0x5A4442484E444C45;

pub const ZdbHandle = struct {
    magic: u64 = handle_magic,
    allocator: Allocator,
    threaded: std.Io.Threaded,
    mutex: std.Io.Mutex = .init,

    base_dir: std.Io.Dir,
    storage_io: io_mod.PosixStorageIO,
    clock: io_mod.RealClock,
    lsm: LsmEngine,

    boundaries: BoundaryRegistry,
    schemas: SchemaRegistry,
    rls: RlsEngine,
    security_tracker: SecurityVersionTracker,
    membership_store: MembershipStore,
    jwks: JwksCache,
    jwt_validator: JwtValidator,
    partition_engine: PartitionEngine,

    allow_anonymous: bool = true,
    jwt_secret_owned: ?[]u8 = null,
    jwt_issuer_owned: ?[]u8 = null,
    jwt_audience_owned: ?[]u8 = null,

    pub fn open(data_dir: []const u8, config_json: ?[]const u8) !*ZdbHandle {
        const self = try abi_alloc.create(ZdbHandle);
        errdefer abi_alloc.destroy(self);

        var allow_anon = true;
        var msg_buckets: u32 = 8;
        var sync_wal = true;
        var max_payload: usize = model.default_max_payload_bytes;
        var jwt_secret: ?[]u8 = null;
        var jwt_issuer: ?[]u8 = null;
        var jwt_audience: ?[]u8 = null;
        errdefer {
            if (jwt_secret) |s| abi_alloc.free(s);
            if (jwt_issuer) |s| abi_alloc.free(s);
            if (jwt_audience) |s| abi_alloc.free(s);
        }

        if (config_json) |cjson| {
            const trimmed = std.mem.trim(u8, cjson, " \t\r\n");
            if (trimmed.len > 0) {
                var parsed = std.json.parseFromSlice(std.json.Value, abi_alloc, trimmed, .{}) catch {
                    return error.InvalidArgument;
                };
                defer parsed.deinit();
                if (parsed.value != .object) return error.InvalidArgument;
                const obj = parsed.value.object;
                if (obj.get("allow_anonymous")) |v| {
                    if (v == .bool) allow_anon = v.bool;
                }
                if (obj.get("message_buckets")) |v| {
                    if (v != .integer or v.integer <= 0) return error.InvalidArgument;
                    msg_buckets = std.math.cast(u32, v.integer) orelse return error.InvalidArgument;
                }
                if (obj.get("sync_wal")) |v| {
                    if (v == .bool) sync_wal = v.bool;
                }
                if (obj.get("max_payload_bytes")) |v| {
                    if (v != .integer or v.integer <= 0) return error.InvalidArgument;
                    max_payload = std.math.cast(usize, v.integer) orelse return error.InvalidArgument;
                }
                if (obj.get("jwt_hs256_secret")) |v| {
                    if (v == .string and v.string.len > 0) jwt_secret = try abi_alloc.dupe(u8, v.string);
                }
                if (obj.get("jwt_issuer")) |v| {
                    if (v == .string and v.string.len > 0) jwt_issuer = try abi_alloc.dupe(u8, v.string);
                }
                if (obj.get("jwt_audience")) |v| {
                    if (v == .string and v.string.len > 0) jwt_audience = try abi_alloc.dupe(u8, v.string);
                }
            }
        }

        self.magic = handle_magic;
        self.allocator = abi_alloc;
        self.threaded = .init_single_threaded;
        self.mutex = .init;
        self.allow_anonymous = allow_anon;
        self.jwt_secret_owned = jwt_secret;
        self.jwt_issuer_owned = jwt_issuer;
        self.jwt_audience_owned = jwt_audience;

        const io = self.threaded.io();
        try std.Io.Dir.cwd().createDirPath(io, data_dir);
        self.base_dir = try std.Io.Dir.cwd().openDir(io, data_dir, .{ .iterate = true });
        errdefer self.base_dir.close(io);

        self.storage_io = io_mod.PosixStorageIO.init(abi_alloc, io, self.base_dir);
        errdefer self.storage_io.deinit();
        self.clock = io_mod.RealClock.init(io);
        self.lsm = try LsmEngine.open(abi_alloc, self.storage_io.storageIO(), self.clock.clock(), ".", .{});
        errdefer self.lsm.close();

        self.boundaries = try BoundaryRegistry.initDefault(abi_alloc, msg_buckets);
        errdefer self.boundaries.deinit();
        try partition.SecurityCatalog.loadBoundaries(abi_alloc, &self.lsm, &self.boundaries, null);
        self.schemas = SchemaRegistry.init(abi_alloc);
        errdefer self.schemas.deinit();
        self.rls = RlsEngine.init(abi_alloc);
        errdefer self.rls.deinit();
        self.security_tracker = SecurityVersionTracker.init(1);
        self.membership_store = MembershipStore.init(abi_alloc, &self.security_tracker);
        errdefer self.membership_store.deinit();
        try partition.SecurityCatalog.loadSecurityCatalog(
            abi_alloc,
            &self.lsm,
            &self.rls,
            &self.membership_store,
            &self.security_tracker,
            null,
        );
        self.jwks = JwksCache.init(abi_alloc);
        errdefer self.jwks.deinit();

        if (self.jwt_secret_owned) |sec| {
            try self.jwks.putKey("default", .{ .HS256 = sec }, null);
            try self.jwks.setDefaultKid("default");
        }

        self.jwt_validator = JwtValidator.init(abi_alloc, &self.jwks, .{
            .expected_issuer = self.jwt_issuer_owned,
            .expected_audience = self.jwt_audience_owned,
            .clock_skew_seconds = 30,
            .require_exp = true,
            .require_kid = false,
        });

        self.partition_engine = try PartitionEngine.init(
            abi_alloc,
            &self.lsm,
            &self.boundaries,
            &self.schemas,
            &self.rls,
            self.membership_store.lookup(),
            &self.security_tracker,
            .{ .max_payload_bytes = max_payload },
            self.clock.clock(),
        );
        self.partition_engine.sync_wal = sync_wal;
        return self;
    }

    pub fn close(self: *ZdbHandle) void {
        if (self.magic != handle_magic) return;
        self.magic = 0;
        const io = self.threaded.io();
        self.partition_engine.deinit();
        self.jwks.deinit();
        self.membership_store.deinit();
        self.rls.deinit();
        self.schemas.deinit();
        self.boundaries.deinit();
        self.lsm.close();
        self.storage_io.deinit();
        self.base_dir.close(io);
        if (self.jwt_secret_owned) |s| abi_alloc.free(s);
        if (self.jwt_issuer_owned) |s| abi_alloc.free(s);
        if (self.jwt_audience_owned) |s| abi_alloc.free(s);
        abi_alloc.destroy(self);
    }

    pub fn executeMutate(self: *ZdbHandle, wire_req: []const u8) struct { status: ErrorCode, frame: ?[]u8 } {
        return self.executeMutateWithAuth(wire_req, null);
    }

    pub fn executeMutateWithAuth(self: *ZdbHandle, wire_req: []const u8, auth_raw: ?[]const u8) struct { status: ErrorCode, frame: ?[]u8 } {
        const hdr = wire.FrameHeader.decode(wire_req) catch {
            return .{
                .status = .invalid_argument,
                .frame = encodeErrFrame(0, .invalid_argument, "invalid wire frame header", ""),
            };
        };
        if (wire.header_size + hdr.payload_len > wire_req.len) {
            return .{
                .status = .invalid_argument,
                .frame = encodeErrFrame(hdr.request_id, .invalid_argument, "truncated wire payload", ""),
            };
        }
        const payload = wire_req[wire.header_size .. wire.header_size + hdr.payload_len];

        const io = self.threaded.io();
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        var parsed_auth: ?AuthContext = null;
        defer if (parsed_auth) |a| a.deinit(abi_alloc);
        const auth = self.resolveAuth(auth_raw, &parsed_auth) catch {
            return .{
                .status = .permission_denied,
                .frame = encodeErrFrame(hdr.request_id, .permission_denied, "authentication required", ""),
            };
        };

        switch (hdr.msg_type) {
            .mutate_req => {
                const env = decodeMutationEnvelope(abi_alloc, payload) catch {
                    return .{
                        .status = .invalid_argument,
                        .frame = encodeErrFrame(hdr.request_id, .invalid_argument, "malformed MutateReq", ""),
                    };
                };
                defer freeDecodedMutationEnvelope(abi_alloc, env);

                const outcome = self.partition_engine.mutate(env, auth) catch |err| {
                    return .{
                        .status = .internal_error,
                        .frame = encodeErrFrame(hdr.request_id, .internal_error, @errorName(err), ""),
                    };
                };
                defer outcome.deinit(abi_alloc);

                switch (outcome) {
                    .err => |code| {
                        return .{
                            .status = code,
                            .frame = encodeErrFrame(hdr.request_id, code, code.name(), ""),
                        };
                    },
                    .ok => |receipt| {
                        var out: std.ArrayList(u8) = .empty;
                        defer out.deinit(abi_alloc);
                        wire.encodeMutationReceipt(&out, abi_alloc, receipt) catch return .{ .status = .internal_error, .frame = null };
                        const frame = wire.encodeFrame(abi_alloc, .mutate_resp, 0, hdr.request_id, out.items) catch return .{ .status = .internal_error, .frame = null };
                        return .{ .status = .ok, .frame = frame };
                    },
                }
            },
            .tx_req => {
                var dec = decodeTxReq(abi_alloc, payload) catch {
                    return .{
                        .status = .invalid_argument,
                        .frame = encodeErrFrame(hdr.request_id, .invalid_argument, "malformed TxReq", ""),
                    };
                };
                defer dec.deinit(abi_alloc);

                const outcome = self.partition_engine.mutate(dec.env, auth) catch |err| {
                    return .{
                        .status = .internal_error,
                        .frame = encodeErrFrame(hdr.request_id, .internal_error, @errorName(err), ""),
                    };
                };
                defer outcome.deinit(abi_alloc);

                switch (outcome) {
                    .err => |code| {
                        return .{
                            .status = code,
                            .frame = encodeErrFrame(hdr.request_id, code, code.name(), ""),
                        };
                    },
                    .ok => |receipt| {
                        var out: std.ArrayList(u8) = .empty;
                        defer out.deinit(abi_alloc);
                        wire.encodeMutationReceipt(&out, abi_alloc, receipt) catch return .{ .status = .internal_error, .frame = null };
                        const frame = wire.encodeFrame(abi_alloc, .tx_resp, 0, hdr.request_id, out.items) catch return .{ .status = .internal_error, .frame = null };
                        return .{ .status = .ok, .frame = frame };
                    },
                }
            },
            else => {
                return .{
                    .status = .invalid_argument,
                    .frame = encodeErrFrame(hdr.request_id, .invalid_argument, "expected mutate_req or tx_req", ""),
                };
            },
        }
    }

    pub fn executeQuery(self: *ZdbHandle, wire_req: []const u8) struct { status: ErrorCode, frame: ?[]u8 } {
        return self.executeQueryWithAuth(wire_req, null);
    }

    pub fn executeQueryWithAuth(self: *ZdbHandle, wire_req: []const u8, auth_raw: ?[]const u8) struct { status: ErrorCode, frame: ?[]u8 } {
        const hdr = wire.FrameHeader.decode(wire_req) catch {
            return .{
                .status = .invalid_argument,
                .frame = encodeErrFrame(0, .invalid_argument, "invalid wire frame header", ""),
            };
        };
        if (wire.header_size + hdr.payload_len > wire_req.len) {
            return .{
                .status = .invalid_argument,
                .frame = encodeErrFrame(hdr.request_id, .invalid_argument, "truncated wire payload", ""),
            };
        }
        const payload = wire_req[wire.header_size .. wire.header_size + hdr.payload_len];

        var dec = decodeQueryPayload(abi_alloc, payload) catch {
            return .{
                .status = .invalid_argument,
                .frame = encodeErrFrame(hdr.request_id, .invalid_argument, "malformed QueryReq", ""),
            };
        };
        defer dec.deinit(abi_alloc);

        const io = self.threaded.io();
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        var parsed_auth: ?AuthContext = null;
        defer if (parsed_auth) |a| a.deinit(abi_alloc);
        const auth = self.resolveAuth(auth_raw, &parsed_auth) catch {
            return .{
                .status = .permission_denied,
                .frame = encodeErrFrame(hdr.request_id, .permission_denied, "authentication required", ""),
            };
        };

        const epoch = self.partition_engine.databaseEpoch();

        if (dec.exact_get) {
            const val = self.partition_engine.get(dec.ast.collection_path, auth, null) catch |err| switch (err) {
                error.PermissionDenied => return .{ .status = .permission_denied, .frame = encodeErrFrame(hdr.request_id, .permission_denied, "permission denied", "") },
                error.NoMatchingBoundary => return .{ .status = .invalid_path, .frame = encodeErrFrame(hdr.request_id, .invalid_path, "no matching boundary", "") },
                else => return .{ .status = .internal_error, .frame = encodeErrFrame(hdr.request_id, .internal_error, @errorName(err), "") },
            };
            defer val.deinit(abi_alloc);

            const env_opt = self.partition_engine.getEnvelope(dec.ast.collection_path, null) catch null;
            defer if (env_opt) |e| e.deinit(abi_alloc);

            const resolved = self.boundaries.resolve(abi_alloc, dec.ast.collection_path) catch null;
            defer if (resolved) |r| r.deinit(abi_alloc);

            const pid: []const u8 = if (resolved) |r| r.partition_id else "";
            const snap_rev = if (pid.len > 0) (self.partition_engine.currentRevision(pid, null) catch 0) else 0;

            var items_buf: [1]RecordEnvelope = undefined;
            var items_len: usize = 0;
            if (val != .absent) {
                items_buf[0] = .{
                    .partition_id = pid,
                    .path = dec.ast.collection_path,
                    .revision = if (env_opt) |e| e.revision else snap_rev,
                    .generation = if (env_opt) |e| e.generation else 1,
                    .deleted = false,
                    .payload = val,
                };
                items_len = 1;
            }

            const refs = if (items_len == 1 and dec.ast.include_refs.len > 0 and val == .object)
                (query.RefResolver.resolveIncludedRefs(abi_alloc, &self.partition_engine, items_buf[0..1], dec.ast.include_refs, auth, null) catch return .{ .status = .internal_error, .frame = null })
            else
                (abi_alloc.alloc(query.RefResult, 0) catch return .{ .status = .internal_error, .frame = null });
            defer query.RefResolver.freeResults(abi_alloc, refs);

            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(abi_alloc);
            encodeQueryRespPayload(&out, abi_alloc, snap_rev, epoch, items_len, items_buf[0..items_len], null, refs) catch return .{ .status = .internal_error, .frame = null };
            const frame = wire.encodeFrame(abi_alloc, .query_resp, 0, hdr.request_id, out.items) catch return .{ .status = .internal_error, .frame = null };
            return .{ .status = .ok, .frame = frame };
        }

        const outcome = Executor.execute(abi_alloc, &self.partition_engine, dec.ast, auth, .{}) catch |err| {
            return .{
                .status = .internal_error,
                .frame = encodeErrFrame(hdr.request_id, .internal_error, @errorName(err), ""),
            };
        };
        defer outcome.deinit(abi_alloc);

        switch (outcome) {
            .err => |fail| {
                const detail = if (fail.suggested_index) |si| (formatSuggestedIndexJson(abi_alloc, si) catch "") else "";
                defer if (detail.len > 0) abi_alloc.free(detail);
                return .{
                    .status = fail.code,
                    .frame = encodeErrFrame(hdr.request_id, fail.code, fail.message, detail),
                };
            },
            .ok => |res| {
                var out: std.ArrayList(u8) = .empty;
                defer out.deinit(abi_alloc);
                encodeQueryRespPayload(
                    &out,
                    abi_alloc,
                    res.snapshot_revision,
                    epoch,
                    res.count,
                    res.items,
                    res.next_page_cursor,
                    res.included_refs,
                ) catch return .{ .status = .internal_error, .frame = null };
                const frame = wire.encodeFrame(abi_alloc, .query_resp, 0, hdr.request_id, out.items) catch return .{ .status = .internal_error, .frame = null };
                return .{ .status = .ok, .frame = frame };
            },
        }
    }

    pub fn executeExplain(self: *ZdbHandle, wire_req: []const u8) struct { status: ErrorCode, frame: ?[]u8 } {
        return self.executeExplainWithAuth(wire_req, null);
    }

    pub fn executeExplainWithAuth(self: *ZdbHandle, wire_req: []const u8, auth_raw: ?[]const u8) struct { status: ErrorCode, frame: ?[]u8 } {
        const hdr = wire.FrameHeader.decode(wire_req) catch {
            return .{ .status = .invalid_argument, .frame = encodeErrFrame(0, .invalid_argument, "invalid wire frame header", "") };
        };
        if (wire.header_size + hdr.payload_len > wire_req.len) {
            return .{ .status = .invalid_argument, .frame = encodeErrFrame(hdr.request_id, .invalid_argument, "truncated payload", "") };
        }
        const payload = wire_req[wire.header_size .. wire.header_size + hdr.payload_len];

        var dec = decodeQueryPayload(abi_alloc, payload) catch {
            return .{ .status = .invalid_argument, .frame = encodeErrFrame(hdr.request_id, .invalid_argument, "malformed ExplainReq", "") };
        };
        defer dec.deinit(abi_alloc);

        const io = self.threaded.io();
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        var parsed_auth: ?AuthContext = null;
        defer if (parsed_auth) |a| a.deinit(abi_alloc);
        const auth = self.resolveAuth(auth_raw, &parsed_auth) catch {
            return .{ .status = .permission_denied, .frame = encodeErrFrame(hdr.request_id, .permission_denied, "authentication required", "") };
        };

        const outcome = Executor.execute(abi_alloc, &self.partition_engine, dec.ast, auth, .{}) catch |err| {
            return .{ .status = .internal_error, .frame = encodeErrFrame(hdr.request_id, .internal_error, @errorName(err), "") };
        };
        defer outcome.deinit(abi_alloc);

        switch (outcome) {
            .err => |fail| {
                const detail = if (fail.suggested_index) |si| (formatSuggestedIndexJson(abi_alloc, si) catch "") else "";
                defer if (detail.len > 0) abi_alloc.free(detail);
                return .{ .status = fail.code, .frame = encodeErrFrame(hdr.request_id, fail.code, fail.message, detail) };
            },
            .ok => |res| {
                const caller_is_admin = if (auth) |a| isAdminAuth(a) else self.allow_anonymous;
                var out: std.ArrayList(u8) = .empty;
                defer out.deinit(abi_alloc);
                if (caller_is_admin) {
                    out.append(abi_alloc, @backingInt(res.explain.plan_kind)) catch return .{ .status = .internal_error, .frame = null };
                    if (res.explain.index_id) |iid| {
                        out.append(abi_alloc, 1) catch return .{ .status = .internal_error, .frame = null };
                        wire.writeU32Le(&out, abi_alloc, iid) catch return .{ .status = .internal_error, .frame = null };
                    } else {
                        out.append(abi_alloc, 0) catch return .{ .status = .internal_error, .frame = null };
                    }
                    wire.writeBytes(&out, abi_alloc, res.explain.index_name orelse "") catch return .{ .status = .internal_error, .frame = null };
                    wire.writeU64Le(&out, abi_alloc, res.explain.records_scanned) catch return .{ .status = .internal_error, .frame = null };
                    wire.writeU64Le(&out, abi_alloc, res.explain.results_returned) catch return .{ .status = .internal_error, .frame = null };
                    wire.writeU64Le(&out, abi_alloc, res.explain.rls_filtered) catch return .{ .status = .internal_error, .frame = null };
                    wire.writeU64Le(&out, abi_alloc, res.explain.elapsed_us) catch return .{ .status = .internal_error, .frame = null };
                    wire.writeU64Le(&out, abi_alloc, res.explain.estimated_cost) catch return .{ .status = .internal_error, .frame = null };
                } else {
                    // Redact forbidden-row-influenced diagnostics for non-admin callers
                    // so hidden records cannot serve as a predicate/cardinality oracle (CWE-200/203).
                    out.append(abi_alloc, @backingInt(query.PlanKind.primary_scan)) catch return .{ .status = .internal_error, .frame = null };
                    out.append(abi_alloc, 0) catch return .{ .status = .internal_error, .frame = null };
                    wire.writeBytes(&out, abi_alloc, "") catch return .{ .status = .internal_error, .frame = null };
                    wire.writeU64Le(&out, abi_alloc, res.explain.results_returned) catch return .{ .status = .internal_error, .frame = null };
                    wire.writeU64Le(&out, abi_alloc, res.explain.results_returned) catch return .{ .status = .internal_error, .frame = null };
                    wire.writeU64Le(&out, abi_alloc, 0) catch return .{ .status = .internal_error, .frame = null };
                    wire.writeU64Le(&out, abi_alloc, 0) catch return .{ .status = .internal_error, .frame = null };
                    wire.writeU64Le(&out, abi_alloc, 0) catch return .{ .status = .internal_error, .frame = null };
                }
                const frame = wire.encodeFrame(abi_alloc, .explain_resp, 0, hdr.request_id, out.items) catch return .{ .status = .internal_error, .frame = null };
                return .{ .status = .ok, .frame = frame };
            },
        }
    }

    pub fn executeGet(self: *ZdbHandle, raw_path: []const u8, auth_raw: ?[]const u8) struct { status: ErrorCode, bytes: ?[]u8 } {
        const path = Path.parse(raw_path) catch return .{ .status = .invalid_path, .bytes = null };

        var parsed_auth: ?AuthContext = null;
        defer if (parsed_auth) |a| a.deinit(abi_alloc);

        if (auth_raw) |ab| {
            if (ab.len > 0) {
                parsed_auth = self.parseAuthBytes(ab) catch return .{ .status = .permission_denied, .bytes = null };
            }
        }

        const auth: ?AuthContext = if (parsed_auth) |a|
            a
        else if (self.allow_anonymous)
            null
        else
            return .{ .status = .permission_denied, .bytes = null };

        const io = self.threaded.io();
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        const val = self.partition_engine.get(path, auth, null) catch |err| switch (err) {
            error.PermissionDenied => return .{ .status = .permission_denied, .bytes = null },
            error.NoMatchingBoundary => return .{ .status = .invalid_path, .bytes = null },
            else => return .{ .status = .internal_error, .bytes = null },
        };
        defer val.deinit(abi_alloc);

        const enc = ffi_codec.encodeFfiValue(abi_alloc, val) catch return .{ .status = .internal_error, .bytes = null };
        return .{ .status = .ok, .bytes = enc };
    }

    fn isAdminAuth(auth: AuthContext) bool {
        if (!auth.authenticated) return false;
        if (auth.claims != .object) return false;
        const admin = auth.claims.getField("admin");
        if (admin == .boolean and admin.boolean) return true;
        const role = auth.claims.getField("role");
        if (role == .string and std.mem.eql(u8, role.string, "admin")) return true;
        const roles = auth.claims.getField("roles");
        if (roles == .array) {
            for (roles.array) |r| {
                if (r == .string and std.mem.eql(u8, r.string, "admin")) return true;
            }
        }
        return false;
    }

    fn resolveAuth(self: *ZdbHandle, auth_raw: ?[]const u8, out_owned: *?AuthContext) !?AuthContext {
        if (auth_raw) |ab| {
            if (ab.len > 0) {
                const parsed = try self.parseAuthBytes(ab);
                out_owned.* = parsed;
                return parsed;
            }
        }
        if (self.allow_anonymous) return null;
        return error.PermissionDenied;
    }

    fn parseAuthBytes(self: *ZdbHandle, raw: []const u8) !AuthContext {
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        if (trimmed.len > 0 and trimmed[0] == '{') {
            // Security: when a JWT secret is configured, reject arbitrary unsigned JSON AuthContext
            // to prevent callers from forging uid/claims bypassing JWT verification.
            if (self.jwt_secret_owned != null) return error.InvalidAuth;
            var parsed = try std.json.parseFromSlice(std.json.Value, abi_alloc, trimmed, .{});
            defer parsed.deinit();
            if (parsed.value != .object) return error.InvalidAuth;
            const uid_v = parsed.value.object.get("uid") orelse return error.InvalidAuth;
            if (uid_v != .string) return error.InvalidAuth;
            const authed = if (parsed.value.object.get("authenticated")) |av| (av == .bool and av.bool) else true;
            const uid_dup = try abi_alloc.dupe(u8, uid_v.string);
            errdefer abi_alloc.free(uid_dup);
            const claims = if (parsed.value.object.get("claims")) |cv| blk: {
                if (cv != .object) return error.InvalidAuth;
                break :blk try jsonToModelValue(abi_alloc, cv);
            } else try model.buildCanonicalObject(abi_alloc, &.{});
            return .{
                .uid = uid_dup,
                .claims = claims,
                .security_version = self.security_tracker.currentVersion(),
                .authenticated = authed,
            };
        }
        return self.jwt_validator.validate(trimmed, self.clock.clock(), self.security_tracker.currentVersion());
    }

    pub fn registerIndex(self: *ZdbHandle, def_bytes: []const u8) ErrorCode {
        if (def_bytes.len == 0) return .invalid_argument;
        const io = self.threaded.io();
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        const trimmed = std.mem.trim(u8, def_bytes, " \t\r\n");
        if (trimmed.len > 0 and trimmed[0] == '{') {
            var parsed = std.json.parseFromSlice(std.json.Value, abi_alloc, trimmed, .{}) catch return .invalid_argument;
            defer parsed.deinit();
            if (parsed.value != .object) return .invalid_argument;
            const obj = parsed.value.object;

            const id_v = obj.get("id") orelse return .invalid_argument;
            if (id_v != .integer or id_v.integer <= 0) return .invalid_argument;
            const name_v = obj.get("name") orelse return .invalid_argument;
            if (name_v != .string) return .invalid_argument;
            const pat_v = obj.get("collection_pattern") orelse return .invalid_argument;
            if (pat_v != .string) return .invalid_argument;

            var kind: IndexKind = .scalar;
            if (obj.get("kind")) |kv| {
                if (kv == .string) {
                    if (std.mem.eql(u8, kv.string, "composite")) kind = .composite else if (std.mem.eql(u8, kv.string, "array_contains")) kind = .array_contains else if (std.mem.eql(u8, kv.string, "fulltext")) kind = .fulltext;
                }
            }

            var state: IndexState = .ready;
            if (obj.get("state")) |sv| {
                if (sv == .string) {
                    if (std.mem.eql(u8, sv.string, "building")) state = .building else if (std.mem.eql(u8, sv.string, "dropping")) state = .dropping;
                }
            }

            var max_arr: usize = model.default_max_array_index_elements;
            if (obj.get("max_array_index_elements")) |mv| {
                if (mv != .integer or mv.integer <= 0) return .invalid_argument;
                max_arr = std.math.cast(usize, mv.integer) orelse return .invalid_argument;
            }

            const fields_v = obj.get("fields") orelse return .invalid_argument;
            if (fields_v != .array) return .invalid_argument;
            const fields = abi_alloc.alloc(IndexField, fields_v.array.items.len) catch return .internal_error;
            defer abi_alloc.free(fields);

            for (fields_v.array.items, 0..) |item, i| {
                if (item != .object) return .invalid_argument;
                const fn_v = item.object.get("name") orelse return .invalid_argument;
                if (fn_v != .string) return .invalid_argument;
                var dir: SortDirection = .asc;
                if (item.object.get("direction")) |dv| {
                    if (dv == .string and std.mem.eql(u8, dv.string, "desc")) dir = .desc;
                }
                fields[i] = .{ .name = fn_v.string, .direction = dir };
            }

            const idx_id = std.math.cast(u32, id_v.integer) orelse return .invalid_argument;
            const new_def = IndexDef{
                .id = idx_id,
                .name = name_v.string,
                .collection_pattern = pat_v.string,
                .kind = kind,
                .fields = fields,
                .state = state,
                .max_array_index_elements = max_arr,
            };
            self.partition_engine.index_mgr.addIndex(new_def) catch return .invalid_argument;
            _ = self.partition_engine.index_mgr.persistIndexDef(&self.lsm, new_def, self.partition_engine.sync_wal) catch {
                _ = self.partition_engine.index_mgr.removeIndex(new_def.id);
                return .internal_error;
            };
            return .ok;
        }

        // Binary AdminIndexReq payload
        var pos: usize = 0;
        if (pos >= def_bytes.len) return .invalid_argument;
        const action = def_bytes[pos];
        pos += 1;
        const id = wire.readU32Le(def_bytes, &pos) catch return .invalid_argument;
        const name = wire.readBytesSlice(def_bytes, &pos) catch return .invalid_argument;
        const pat = wire.readBytesSlice(def_bytes, &pos) catch return .invalid_argument;
        if (pos + 2 > def_bytes.len) return .invalid_argument;
        const kind = std.enums.fromInt(IndexKind, def_bytes[pos]) orelse return .invalid_argument;
        pos += 1;
        const state = std.enums.fromInt(IndexState, def_bytes[pos]) orelse return .invalid_argument;
        pos += 1;
        const max_arr = wire.readU32Le(def_bytes, &pos) catch return .invalid_argument;
        const fcount = wire.readU32Le(def_bytes, &pos) catch return .invalid_argument;
        checkDecodeCount(def_bytes, pos, fcount, 5) catch return .invalid_argument;

        const fields = abi_alloc.alloc(IndexField, fcount) catch return .internal_error;
        defer abi_alloc.free(fields);
        for (0..fcount) |i| {
            const fname = wire.readBytesSlice(def_bytes, &pos) catch return .invalid_argument;
            if (pos >= def_bytes.len) return .invalid_argument;
            const dir = std.enums.fromInt(SortDirection, def_bytes[pos]) orelse return .invalid_argument;
            pos += 1;
            fields[i] = .{ .name = fname, .direction = dir };
        }

        switch (action) {
            0 => {
                const new_def = IndexDef{
                    .id = id,
                    .name = name,
                    .collection_pattern = pat,
                    .kind = kind,
                    .fields = fields,
                    .state = state,
                    .max_array_index_elements = if (max_arr > 0) max_arr else model.default_max_array_index_elements,
                };
                self.partition_engine.index_mgr.addIndex(new_def) catch return .invalid_argument;
                _ = self.partition_engine.index_mgr.persistIndexDef(&self.lsm, new_def, self.partition_engine.sync_wal) catch {
                    _ = self.partition_engine.index_mgr.removeIndex(id);
                    return .internal_error;
                };
            },
            1 => {
                const prev = self.partition_engine.index_mgr.getIndex(id) orelse return .not_found;
                const prev_state = prev.state;
                self.partition_engine.index_mgr.setIndexState(id, state) catch return .not_found;
                if (self.partition_engine.index_mgr.getIndex(id)) |updated| {
                    _ = self.partition_engine.index_mgr.persistIndexDef(&self.lsm, updated, self.partition_engine.sync_wal) catch {
                        self.partition_engine.index_mgr.setIndexState(id, prev_state) catch {};
                        return .internal_error;
                    };
                }
            },
            2 => {
                _ = self.partition_engine.index_mgr.deletePersistedIndexDef(&self.lsm, id, self.partition_engine.sync_wal) catch return .internal_error;
                _ = self.partition_engine.index_mgr.removeIndex(id);
            },
            else => return .invalid_argument,
        }
        return .ok;
    }

    pub fn registerPolicy(self: *ZdbHandle, pattern: []const u8, rules_json: []const u8) ErrorCode {
        var parsed = std.json.parseFromSlice(std.json.Value, abi_alloc, rules_json, .{}) catch return .invalid_argument;
        defer parsed.deinit();
        if (parsed.value != .object) return .invalid_argument;
        const obj = parsed.value.object;

        const io = self.threaded.io();
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        if (obj.get("memberships")) |mv| {
            if (mv == .array) {
                for (mv.array.items) |item| {
                    if (item != .object) continue;
                    const oid = item.object.get("org_id") orelse continue;
                    const uid = item.object.get("uid") orelse continue;
                    const role = item.object.get("role") orelse continue;
                    if (oid == .string and uid == .string and role == .string) {
                        const ev = self.membership_store.grantMembership(oid.string, uid.string, role.string) catch return .internal_error;
                        _ = partition.SecurityCatalog.persistGrantMembership(
                            abi_alloc,
                            &self.lsm,
                            oid.string,
                            uid.string,
                            role.string,
                            ev.new_security_version,
                            self.partition_engine.sync_wal,
                        ) catch return .internal_error;
                    }
                }
            }
        }

        const raw_pol = security.RawPolicy{
            .pattern = pattern,
            .can_get = getJsonOptString(obj, "can_get"),
            .can_list = getJsonOptString(obj, "can_list"),
            .can_create = getJsonOptString(obj, "can_create"),
            .can_update = getJsonOptString(obj, "can_update"),
            .can_delete = getJsonOptString(obj, "can_delete"),
        };
        self.rls.registerPolicy(raw_pol) catch return .invalid_argument;
        const ev_pol = self.membership_store.recordRuleUpdate(pattern) catch return .internal_error;
        _ = partition.SecurityCatalog.persistPolicy(
            abi_alloc,
            &self.lsm,
            raw_pol,
            ev_pol.new_security_version,
            self.partition_engine.sync_wal,
        ) catch return .internal_error;

        return .ok;
    }

    pub const FrameResult = struct { status: ErrorCode, frame: ?[]u8 };

    pub fn pullChanges(self: *ZdbHandle, partition_id: []const u8, after_rev: u64) FrameResult {
        return self.pullChangesWithAuth(partition_id, after_rev, null);
    }

    pub fn pullChangesWithAuth(
        self: *ZdbHandle,
        partition_id: []const u8,
        after_rev: u64,
        auth_raw: ?[]const u8,
    ) FrameResult {
        const io = self.threaded.io();
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);

        var owned_auth: ?AuthContext = null;
        defer if (owned_auth) |a| a.deinit(abi_alloc);
        const auth_opt = self.resolveAuth(auth_raw, &owned_auth) catch {
            return .{
                .status = .permission_denied,
                .frame = encodeErrFrame(0, .permission_denied, "authentication required", ""),
            };
        };

        const cur_epoch = self.partition_engine.databaseEpoch();
        const cur_rev = self.partition_engine.currentRevision(partition_id, null) catch return .{ .status = .internal_error, .frame = null };
        const gc_floor = self.partition_engine.gcFloorRevision(partition_id, null) catch return .{ .status = .internal_error, .frame = null };
        const cur_sec_ver = self.partition_engine.currentSecurityVersion();

        const events = ChangeJournal.scanFrom(abi_alloc, &self.lsm, partition_id, after_rev, null) catch |err| switch (err) {
            error.CursorExpired => return .{
                .status = .cursor_expired,
                .frame = encodeErrFrame(0, .cursor_expired, "change journal retention expired", ""),
            },
            else => return .{
                .status = .internal_error,
                .frame = encodeErrFrame(0, .internal_error, @errorName(err), ""),
            },
        };
        defer ChangeJournal.freeEvents(abi_alloc, events);

        var filtered: std.ArrayList(ChangeEvent) = .empty;
        defer {
            for (filtered.items) |fev| fev.deinit(abi_alloc);
            filtered.deinit(abi_alloc);
        }

        const now_sec: i64 = @divFloor(self.clock.clock().nowNs(), std.time.ns_per_s);
        for (events) |ev| {
            if (auth_opt) |ctx| {
                const exp_opt: ?i64 = ctx.effectiveExpSec();
                const sanitized = (security.sanitizeOutboundChangeEvent(
                    abi_alloc,
                    &self.rls,
                    .list,
                    ev,
                    ctx,
                    ctx.security_version,
                    cur_sec_ver,
                    self.membership_store.lookup(),
                    exp_opt,
                    now_sec,
                ) catch return .{ .status = .internal_error, .frame = null }) orelse continue;
                filtered.append(abi_alloc, sanitized) catch {
                    sanitized.deinit(abi_alloc);
                    return .{ .status = .internal_error, .frame = null };
                };
            } else {
                const cloned = ev.clone(abi_alloc) catch return .{ .status = .internal_error, .frame = null };
                filtered.append(abi_alloc, cloned) catch {
                    cloned.deinit(abi_alloc);
                    return .{ .status = .internal_error, .frame = null };
                };
            }
        }

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(abi_alloc);
        wire.writeU64Le(&out, abi_alloc, cur_epoch) catch return .{ .status = .internal_error, .frame = null };
        wire.writeU64Le(&out, abi_alloc, cur_rev) catch return .{ .status = .internal_error, .frame = null };
        wire.writeU64Le(&out, abi_alloc, gc_floor) catch return .{ .status = .internal_error, .frame = null };
        wire.writeU64Le(&out, abi_alloc, cur_sec_ver) catch return .{ .status = .internal_error, .frame = null };
        wire.writeU32Le(&out, abi_alloc, @intCast(filtered.items.len)) catch return .{ .status = .internal_error, .frame = null };
        for (filtered.items) |ev| {
            encodeWireChangeEvent(&out, abi_alloc, ev) catch return .{ .status = .internal_error, .frame = null };
        }
        const frame = wire.encodeFrame(abi_alloc, .sync_pull_resp, 0, 0, out.items) catch return .{ .status = .internal_error, .frame = null };
        return .{ .status = .ok, .frame = frame };
    }

    pub fn statsJson(self: *ZdbHandle) ![]u8 {
        const io = self.threaded.io();
        self.mutex.lockUncancelable(io);
        const s = self.partition_engine.stats();
        const idx_count = self.partition_engine.index_mgr.indexes.items.len;
        self.mutex.unlock(io);

        return std.fmt.allocPrint(
            abi_alloc,
            "{{\"database_epoch\":{d},\"current_seq\":{d},\"commit_count\":{d},\"commit_latency_p50_us\":{d},\"commit_latency_p95_us\":{d},\"commit_latency_p99_us\":{d},\"commit_latency_p999_us\":{d},\"write_amplification\":{d:.4},\"index_entries_per_write\":{d:.4},\"storage_bytes\":{d},\"l0_count\":{d},\"total_sst_count\":{d},\"transaction_conflict_rate\":{d:.6},\"index_count\":{d}}}",
            .{
                s.lsm.database_epoch,
                s.lsm.current_seq,
                s.commit_count,
                s.commit_latency_p50_us,
                s.commit_latency_p95_us,
                s.commit_latency_p99_us,
                s.commit_latency_p999_us,
                s.lsm.write_amplification,
                s.index_entries_per_write,
                s.lsm.storage_bytes,
                s.lsm.l0_count,
                s.lsm.total_sst_count,
                s.transaction_conflict_rate,
                idx_count,
            },
        );
    }
};

// --- Exported C99 ABI Functions (`ffi/include/zdb.h`) ---

pub export fn zdb_abi_version() callconv(.c) u32 {
    return 1;
}

pub export fn zdb_buffer_free(buf: ?*ZdbBuffer) callconv(.c) void {
    if (buf) |b| {
        ffi_codec.freeZdbBuffer(b, abi_alloc);
    }
}

pub export fn zdb_open(
    data_dir: ?[*:0]const u8,
    config_json_or_null: ?[*:0]const u8,
    out: ?*?*ZdbHandle,
) callconv(.c) u16 {
    const dir_ptr = data_dir orelse return @backingInt(ErrorCode.invalid_argument);
    const out_ptr = out orelse return @backingInt(ErrorCode.invalid_argument);
    out_ptr.* = null;

    const dir_slice = std.mem.span(dir_ptr);
    const cfg_slice: ?[]const u8 = if (config_json_or_null) |p| std.mem.span(p) else null;

    const h = ZdbHandle.open(dir_slice, cfg_slice) catch |err| switch (err) {
        error.InvalidArgument => return @backingInt(ErrorCode.invalid_argument),
        else => return @backingInt(ErrorCode.internal_error),
    };
    out_ptr.* = h;
    return @backingInt(ErrorCode.ok);
}

pub export fn zdb_close(handle: ?*ZdbHandle) callconv(.c) void {
    if (handle) |h| {
        h.close();
    }
}

pub export fn zdb_mutate(
    handle: ?*ZdbHandle,
    wire_req: ?[*]const u8,
    req_len: usize,
    out: ?*ZdbBuffer,
) callconv(.c) u16 {
    return zdb_mutate_auth(handle, wire_req, req_len, null, 0, out);
}

pub export fn zdb_mutate_auth(
    handle: ?*ZdbHandle,
    wire_req: ?[*]const u8,
    req_len: usize,
    auth_ctx_or_null: ?[*]const u8,
    auth_len: usize,
    out: ?*ZdbBuffer,
) callconv(.c) u16 {
    const h = handle orelse return @backingInt(ErrorCode.invalid_argument);
    const req_ptr = wire_req orelse return @backingInt(ErrorCode.invalid_argument);
    const out_buf = out orelse return @backingInt(ErrorCode.invalid_argument);
    out_buf.* = .{};

    const auth_slice: ?[]const u8 = if (auth_ctx_or_null) |ap| if (auth_len > 0) ap[0..auth_len] else null else null;
    const res = h.executeMutateWithAuth(req_ptr[0..req_len], auth_slice);
    if (res.frame) |frame| {
        defer abi_alloc.free(frame);
        writeBufferArena(out_buf, frame) catch return @backingInt(ErrorCode.internal_error);
    }
    return @backingInt(res.status);
}

pub export fn zdb_query(
    handle: ?*ZdbHandle,
    wire_req: ?[*]const u8,
    req_len: usize,
    out: ?*ZdbBuffer,
) callconv(.c) u16 {
    return zdb_query_auth(handle, wire_req, req_len, null, 0, out);
}

pub export fn zdb_query_auth(
    handle: ?*ZdbHandle,
    wire_req: ?[*]const u8,
    req_len: usize,
    auth_ctx_or_null: ?[*]const u8,
    auth_len: usize,
    out: ?*ZdbBuffer,
) callconv(.c) u16 {
    const h = handle orelse return @backingInt(ErrorCode.invalid_argument);
    const req_ptr = wire_req orelse return @backingInt(ErrorCode.invalid_argument);
    const out_buf = out orelse return @backingInt(ErrorCode.invalid_argument);
    out_buf.* = .{};

    const auth_slice: ?[]const u8 = if (auth_ctx_or_null) |ap| if (auth_len > 0) ap[0..auth_len] else null else null;
    const res = h.executeQueryWithAuth(req_ptr[0..req_len], auth_slice);
    if (res.frame) |frame| {
        defer abi_alloc.free(frame);
        writeBufferArena(out_buf, frame) catch return @backingInt(ErrorCode.internal_error);
    }
    return @backingInt(res.status);
}

pub export fn zdb_explain(
    handle: ?*ZdbHandle,
    wire_req: ?[*]const u8,
    req_len: usize,
    out: ?*ZdbBuffer,
) callconv(.c) u16 {
    return zdb_explain_auth(handle, wire_req, req_len, null, 0, out);
}

pub export fn zdb_explain_auth(
    handle: ?*ZdbHandle,
    wire_req: ?[*]const u8,
    req_len: usize,
    auth_ctx_or_null: ?[*]const u8,
    auth_len: usize,
    out: ?*ZdbBuffer,
) callconv(.c) u16 {
    const h = handle orelse return @backingInt(ErrorCode.invalid_argument);
    const req_ptr = wire_req orelse return @backingInt(ErrorCode.invalid_argument);
    const out_buf = out orelse return @backingInt(ErrorCode.invalid_argument);
    out_buf.* = .{};

    const auth_slice: ?[]const u8 = if (auth_ctx_or_null) |ap| if (auth_len > 0) ap[0..auth_len] else null else null;
    const res = h.executeExplainWithAuth(req_ptr[0..req_len], auth_slice);
    if (res.frame) |frame| {
        defer abi_alloc.free(frame);
        writeBufferArena(out_buf, frame) catch return @backingInt(ErrorCode.internal_error);
    }
    return @backingInt(res.status);
}

pub export fn zdb_get(
    handle: ?*ZdbHandle,
    path: ?[*:0]const u8,
    auth_ctx_or_null: ?[*]const u8,
    auth_len: usize,
    out: ?*ZdbBuffer,
) callconv(.c) u16 {
    const h = handle orelse return @backingInt(ErrorCode.invalid_argument);
    const p_ptr = path orelse return @backingInt(ErrorCode.invalid_argument);
    const out_buf = out orelse return @backingInt(ErrorCode.invalid_argument);
    out_buf.* = .{};

    const auth_slice: ?[]const u8 = if (auth_ctx_or_null) |ap| ap[0..auth_len] else null;
    const res = h.executeGet(std.mem.span(p_ptr), auth_slice);
    if (res.bytes) |b| {
        defer abi_alloc.free(b);
        writeBufferArena(out_buf, b) catch return @backingInt(ErrorCode.internal_error);
    }
    return @backingInt(res.status);
}

pub export fn zdb_register_index(
    handle: ?*ZdbHandle,
    index_def_wire_or_json: ?[*]const u8,
    def_len: usize,
) callconv(.c) u16 {
    const h = handle orelse return @backingInt(ErrorCode.invalid_argument);
    const ptr = index_def_wire_or_json orelse return @backingInt(ErrorCode.invalid_argument);
    return @backingInt(h.registerIndex(ptr[0..def_len]));
}

pub export fn zdb_register_policy(
    handle: ?*ZdbHandle,
    pattern: ?[*:0]const u8,
    rules_json: ?[*:0]const u8,
) callconv(.c) u16 {
    const h = handle orelse return @backingInt(ErrorCode.invalid_argument);
    const p_ptr = pattern orelse return @backingInt(ErrorCode.invalid_argument);
    const r_ptr = rules_json orelse return @backingInt(ErrorCode.invalid_argument);
    return @backingInt(h.registerPolicy(std.mem.span(p_ptr), std.mem.span(r_ptr)));
}

pub export fn zdb_pull_changes(
    handle: ?*ZdbHandle,
    partition_id: ?[*:0]const u8,
    after_rev: u64,
    out: ?*ZdbBuffer,
) callconv(.c) u16 {
    const h = handle orelse return @backingInt(ErrorCode.invalid_argument);
    const pid_ptr = partition_id orelse return @backingInt(ErrorCode.invalid_argument);
    const out_buf = out orelse return @backingInt(ErrorCode.invalid_argument);
    out_buf.* = .{};

    const res = h.pullChanges(std.mem.span(pid_ptr), after_rev);
    if (res.frame) |frame| {
        defer abi_alloc.free(frame);
        writeBufferArena(out_buf, frame) catch return @backingInt(ErrorCode.internal_error);
    }
    return @backingInt(res.status);
}

pub export fn zdb_stats_json(handle: ?*ZdbHandle, out: ?*ZdbBuffer) callconv(.c) u16 {
    const h = handle orelse return @backingInt(ErrorCode.invalid_argument);
    const out_buf = out orelse return @backingInt(ErrorCode.invalid_argument);
    out_buf.* = .{};

    const json = h.statsJson() catch return @backingInt(ErrorCode.internal_error);
    defer abi_alloc.free(json);
    writeBufferArena(out_buf, json) catch return @backingInt(ErrorCode.internal_error);
    return @backingInt(ErrorCode.ok);
}

pub export fn zdb_value_compare(
    a_enc: ?[*]const u8,
    a_len: usize,
    b_enc: ?[*]const u8,
    b_len: usize,
    out_cmp: ?*i32,
) callconv(.c) u16 {
    const ap = a_enc orelse return @backingInt(ErrorCode.invalid_argument);
    const bp = b_enc orelse return @backingInt(ErrorCode.invalid_argument);
    const cmp_ptr = out_cmp orelse return @backingInt(ErrorCode.invalid_argument);

    const va = ffi_codec.decodeFfiValue(abi_alloc, ap[0..a_len]) catch return @backingInt(ErrorCode.invalid_argument);
    defer va.deinit(abi_alloc);
    const vb = ffi_codec.decodeFfiValue(abi_alloc, bp[0..b_len]) catch return @backingInt(ErrorCode.invalid_argument);
    defer vb.deinit(abi_alloc);

    cmp_ptr.* = switch (Value.compare(va, vb)) {
        .lt => -1,
        .eq => 0,
        .gt => 1,
    };
    return @backingInt(ErrorCode.ok);
}

pub export fn zdb_bucket_fnv1a(id: ?[*]const u8, id_len: usize, n: u32) callconv(.c) u32 {
    const ptr = id orelse return 0;
    return model.bucket(ptr[0..id_len], n);
}

// --- Internal Helpers ---

pub fn writeBufferArena(out: *ZdbBuffer, bytes: []const u8) Allocator.Error!void {
    const arena = try FfiBufferArena.create(abi_alloc);
    errdefer arena.destroy();
    out.* = try arena.allocBuffer(bytes);
}

fn getJsonOptString(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    if (v != .string) return null;
    return v.string;
}

fn encodeErrFrame(request_id: u32, code: ErrorCode, message: []const u8, detail: []const u8) ?[]u8 {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(abi_alloc);
    wire.encodeErrorResp(&buf, abi_alloc, .{ .code = code, .message = message, .detail = detail }) catch return null;
    return wire.encodeFrame(abi_alloc, .error_resp, 0, request_id, buf.items) catch null;
}

const DecodedQueryPayload = struct {
    ast: QueryAst,
    exact_get: bool,

    fn deinit(self: *DecodedQueryPayload, allocator: Allocator) void {
        allocator.free(self.ast.collection_path.bytes);
        for (self.ast.filters) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        allocator.free(self.ast.filters);
        for (self.ast.order_by) |ob| allocator.free(ob.field);
        allocator.free(self.ast.order_by);
        if (self.ast.page_cursor) |pc| pc.deinit(allocator);
        for (self.ast.projection) |p| allocator.free(p);
        allocator.free(self.ast.projection);
        for (self.ast.include_refs) |r| allocator.free(r);
        allocator.free(self.ast.include_refs);
    }
};

fn decodeQueryPayload(allocator: Allocator, input: []const u8) !DecodedQueryPayload {
    var pos: usize = 0;
    const raw_path = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(raw_path);
    const path = Path.parse(raw_path) catch return error.InvalidPath;

    if (pos >= input.len) return error.UnexpectedEof;
    const flags = input[pos];
    pos += 1;

    const shallow = (flags & 0x01) != 0;
    const count_only = (flags & 0x02) != 0;
    const has_depth = (flags & 0x04) != 0;
    const has_limit = (flags & 0x08) != 0;
    const has_pc = (flags & 0x10) != 0;
    const exact_get = (flags & 0x20) != 0;

    const depth: ?u16 = if (has_depth) try wire.readU16Le(input, &pos) else null;

    const fcount = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, fcount, 6);
    const filters = try allocator.alloc(wire.QueryFilter, fcount);
    var f_init: usize = 0;
    errdefer {
        for (filters[0..f_init]) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        allocator.free(filters);
    }
    for (0..fcount) |i| {
        const fname = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(fname);
        if (pos >= input.len) return error.UnexpectedEof;
        const op = std.enums.fromInt(wire.FilterOp, input[pos]) orelse return error.InvalidEncoding;
        pos += 1;
        const val = try wire.decodeValue(input, &pos, allocator);
        filters[i] = .{ .field = fname, .op = op, .value = val };
        f_init += 1;
    }

    const ob_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, ob_count, 5);
    const order_by = try allocator.alloc(wire.QueryOrderBy, ob_count);
    var ob_init: usize = 0;
    errdefer {
        for (order_by[0..ob_init]) |ob| allocator.free(ob.field);
        allocator.free(order_by);
    }
    for (0..ob_count) |i| {
        const fname = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(fname);
        if (pos >= input.len) return error.UnexpectedEof;
        const dir = std.enums.fromInt(SortDirection, input[pos]) orelse return error.InvalidEncoding;
        pos += 1;
        order_by[i] = .{ .field = fname, .direction = dir };
        ob_init += 1;
    }

    const limit: ?u32 = if (has_limit) try wire.readU32Le(input, &pos) else null;
    const page_cursor: ?wire.PageCursor = if (has_pc) try wire.decodePageCursor(input, &pos, allocator) else null;
    errdefer if (page_cursor) |pc| pc.deinit(allocator);

    const proj_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, proj_count, 4);
    const proj = try allocator.alloc([]const u8, proj_count);
    var p_init: usize = 0;
    errdefer {
        for (proj[0..p_init]) |p| allocator.free(p);
        allocator.free(proj);
    }
    for (0..proj_count) |i| {
        proj[i] = try wire.readBytesDup(input, &pos, allocator);
        p_init += 1;
    }

    const ref_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, ref_count, 4);
    const refs = try allocator.alloc([]const u8, ref_count);
    var r_init: usize = 0;
    errdefer {
        for (refs[0..r_init]) |r| allocator.free(r);
        allocator.free(refs);
    }
    for (0..ref_count) |i| {
        refs[i] = try wire.readBytesDup(input, &pos, allocator);
        r_init += 1;
    }

    return .{
        .ast = .{
            .collection_path = path,
            .filters = filters,
            .order_by = order_by,
            .limit = limit,
            .page_cursor = page_cursor,
            .shallow = shallow,
            .depth = depth,
            .projection = proj,
            .count_only = count_only,
            .include_refs = refs,
        },
        .exact_get = exact_get,
    };
}

fn encodeQueryRespPayload(
    buf: *std.ArrayList(u8),
    allocator: Allocator,
    snapshot_revision: u64,
    database_epoch: u64,
    count: usize,
    items: []const RecordEnvelope,
    next_page_cursor: ?wire.PageCursor,
    included_refs: []const query.RefResult,
) !void {
    try wire.writeU64Le(buf, allocator, snapshot_revision);
    try wire.writeU64Le(buf, allocator, database_epoch);
    try wire.writeU64Le(buf, allocator, @intCast(count));
    try wire.writeU32Le(buf, allocator, @intCast(items.len));
    for (items) |rec| {
        try encodeWireRecordEnvelope(buf, allocator, rec);
    }
    if (next_page_cursor) |pc| {
        try buf.append(allocator, 1);
        try wire.encodePageCursor(buf, allocator, pc);
    } else {
        try buf.append(allocator, 0);
    }
    try wire.writeU32Le(buf, allocator, @intCast(included_refs.len));
    for (included_refs) |rr| {
        try wire.writeBytes(buf, allocator, rr.path.bytes);
        try buf.append(allocator, @backingInt(rr.status));
        if (rr.record) |rec| {
            try buf.append(allocator, 1);
            try encodeWireRecordEnvelope(buf, allocator, rec);
        } else {
            try buf.append(allocator, 0);
        }
    }
}

fn encodeWireRecordEnvelope(buf: *std.ArrayList(u8), allocator: Allocator, rec: RecordEnvelope) !void {
    try wire.writeBytes(buf, allocator, rec.partition_id);
    try wire.writeBytes(buf, allocator, rec.path.bytes);
    try wire.writeU64Le(buf, allocator, rec.revision);
    try wire.writeU64Le(buf, allocator, rec.generation);
    try buf.append(allocator, @intFromBool(rec.deleted));
    try wire.encodeValue(buf, allocator, rec.payload);
}

fn encodeWireChangeEvent(buf: *std.ArrayList(u8), allocator: Allocator, ev: ChangeEvent) !void {
    try wire.writeBytes(buf, allocator, ev.partition_id);
    try wire.writeU64Le(buf, allocator, ev.revision);
    try wire.writeU32Le(buf, allocator, ev.ordinal);
    try wire.writeU64Le(buf, allocator, ev.tx_id);
    try wire.writeBytes(buf, allocator, ev.mutation_id);
    try wire.writeBytes(buf, allocator, ev.record_path.bytes);
    try buf.append(allocator, @backingInt(ev.op));
    try wire.writeU32Le(buf, allocator, @intCast(ev.changed_fields.len));
    for (ev.changed_fields) |cf| {
        try wire.writeBytes(buf, allocator, cf);
    }
    try wire.encodeValue(buf, allocator, ev.before_indexed_fields);
    try wire.encodeValue(buf, allocator, ev.after_or_delta);
}

fn decodeMutationEnvelope(allocator: Allocator, input: []const u8) !MutationEnvelope {
    var pos: usize = 0;
    const cid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(cid);
    const mid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(mid);
    const base_rev = try wire.readU64Le(input, &pos);
    if (pos >= input.len) return error.UnexpectedEof;
    const has_gen = input[pos] != 0;
    pos += 1;
    const rec_gen: ?u64 = if (has_gen) try wire.readU64Le(input, &pos) else null;
    if (pos >= input.len) return error.UnexpectedEof;
    const op = std.enums.fromInt(MutationOp, input[pos]) orelse return error.InvalidEncoding;
    pos += 1;
    const raw_path = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(raw_path);
    const path = Path.parse(raw_path) catch return error.InvalidPath;
    const payload = try wire.decodeValue(input, &pos, allocator);
    errdefer payload.deinit(allocator);
    const cas_rev = try wire.readU64Le(input, &pos);
    const cas_gen = try wire.readU64Le(input, &pos);
    return .{
        .client_id = cid,
        .mutation_id = mid,
        .base_revision = base_rev,
        .record_generation = rec_gen,
        .op = op,
        .path = path,
        .payload = payload,
        .cas_expected_revision = cas_rev,
        .cas_expected_generation = cas_gen,
    };
}

fn freeDecodedMutationEnvelope(allocator: Allocator, env: MutationEnvelope) void {
    allocator.free(env.client_id);
    allocator.free(env.mutation_id);
    allocator.free(env.path.bytes);
    env.payload.deinit(allocator);
}

const DecodedTxReq = struct {
    env: MutationEnvelope,
    read_set: []ReadSetEntry,
    range_reads: []RangeReadEntry,
    ops: []TxSubOp,

    fn deinit(self: *DecodedTxReq, allocator: Allocator) void {
        allocator.free(self.env.client_id);
        allocator.free(self.env.mutation_id);
        if (self.env.tx) |t| allocator.free(t.partition_id);
        for (self.read_set) |rs| allocator.free(rs.path.bytes);
        allocator.free(self.read_set);
        for (self.range_reads) |rr| {
            allocator.free(rr.start_key);
            allocator.free(rr.end_key);
        }
        allocator.free(self.range_reads);
        for (self.ops) |op| {
            allocator.free(op.path.bytes);
            op.payload.deinit(allocator);
        }
        allocator.free(self.ops);
    }
};

fn decodeTxReq(allocator: Allocator, input: []const u8) !DecodedTxReq {
    var pos: usize = 0;
    const cid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(cid);
    const mid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(mid);
    const base_rev = try wire.readU64Le(input, &pos);
    const pid = try wire.readBytesDup(input, &pos, allocator);
    errdefer allocator.free(pid);

    const rs_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, rs_count, 20);
    const read_set = try allocator.alloc(ReadSetEntry, rs_count);
    var rs_init: usize = 0;
    errdefer {
        for (read_set[0..rs_init]) |r| allocator.free(r.path.bytes);
        allocator.free(read_set);
    }
    for (0..rs_count) |i| {
        const rp = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(rp);
        const p = Path.parse(rp) catch return error.InvalidPath;
        const rev = try wire.readU64Le(input, &pos);
        const gen = try wire.readU64Le(input, &pos);
        read_set[i] = .{ .path = p, .expected_revision = rev, .expected_generation = gen };
        rs_init += 1;
    }

    const rr_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, rr_count, 20);
    const range_reads = try allocator.alloc(RangeReadEntry, rr_count);
    var rr_init: usize = 0;
    errdefer {
        for (range_reads[0..rr_init]) |r| {
            allocator.free(r.start_key);
            allocator.free(r.end_key);
        }
        allocator.free(range_reads);
    }
    for (0..rr_count) |i| {
        const iid = try wire.readU32Le(input, &pos);
        const sk = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(sk);
        const ek = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(ek);
        const srev = try wire.readU64Le(input, &pos);
        range_reads[i] = .{ .index_id = iid, .start_key = sk, .end_key = ek, .snapshot_revision = srev };
        rr_init += 1;
    }

    const ops_count = try wire.readU32Le(input, &pos);
    try checkDecodeCount(input, pos, ops_count, 24);
    const ops = try allocator.alloc(TxSubOp, ops_count);
    var ops_init: usize = 0;
    errdefer {
        for (ops[0..ops_init]) |op| {
            allocator.free(op.path.bytes);
            op.payload.deinit(allocator);
        }
        allocator.free(ops);
    }
    for (0..ops_count) |i| {
        if (pos >= input.len) return error.UnexpectedEof;
        const op = std.enums.fromInt(MutationOp, input[pos]) orelse return error.InvalidEncoding;
        pos += 1;
        const rp = try wire.readBytesDup(input, &pos, allocator);
        errdefer allocator.free(rp);
        const p = Path.parse(rp) catch return error.InvalidPath;
        if (pos >= input.len) return error.UnexpectedEof;
        const has_gen = input[pos] != 0;
        pos += 1;
        const rgen: ?u64 = if (has_gen) try wire.readU64Le(input, &pos) else null;
        const payload = try wire.decodeValue(input, &pos, allocator);
        errdefer payload.deinit(allocator);
        const cas_rev = try wire.readU64Le(input, &pos);
        const cas_gen = try wire.readU64Le(input, &pos);
        ops[i] = .{
            .op = op,
            .path = p,
            .record_generation = rgen,
            .payload = payload,
            .cas_expected_revision = cas_rev,
            .cas_expected_generation = cas_gen,
        };
        ops_init += 1;
    }

    return .{
        .env = .{
            .client_id = cid,
            .mutation_id = mid,
            .base_revision = base_rev,
            .op = .tx,
            .path = Path.root,
            .tx = .{
                .partition_id = pid,
                .read_set = read_set,
                .range_reads = range_reads,
                .ops = ops,
            },
        },
        .read_set = read_set,
        .range_reads = range_reads,
        .ops = ops,
    };
}

fn checkDecodeCount(input: []const u8, pos: usize, count: u32, min_elem_bytes: usize) !void {
    if (count > wire.max_decode_elements) return error.InvalidEncoding;
    const rem = input.len -| pos;
    const needed = std.math.mul(usize, count, min_elem_bytes) catch return error.UnexpectedEof;
    if (needed > rem) return error.UnexpectedEof;
}

fn jsonToModelValue(allocator: Allocator, jv: std.json.Value) !Value {
    return jsonToModelValueDepth(allocator, jv, 0);
}

fn jsonToModelValueDepth(allocator: Allocator, jv: std.json.Value, depth: usize) !Value {
    if (depth > model.max_value_depth) return error.InvalidAuth;
    return switch (jv) {
        .null => .null,
        .bool => |b| .{ .boolean = b },
        .integer => |i| .{ .int64 = i },
        .float => |f| .{ .float64 = f },
        .number_string => |s| blk: {
            if (std.fmt.parseInt(i64, s, 10)) |iv| break :blk .{ .int64 = iv } else |_| {}
            if (std.fmt.parseFloat(f64, s)) |fv| break :blk .{ .float64 = fv } else |_| {}
            return error.InvalidAuth;
        },
        .string => |s| .{ .string = try allocator.dupe(u8, s) },
        .array => |arr| blk: {
            var elems = try allocator.alloc(Value, arr.items.len);
            var init_len: usize = 0;
            errdefer {
                for (elems[0..init_len]) |el| el.deinit(allocator);
                allocator.free(elems);
            }
            for (arr.items, 0..) |item, i| {
                elems[i] = try jsonToModelValueDepth(allocator, item, depth + 1);
                init_len += 1;
            }
            break :blk .{ .array = elems };
        },
        .object => |obj| blk: {
            var kvs = try allocator.alloc(model.Field, obj.count());
            var init_len: usize = 0;
            errdefer {
                for (kvs[0..init_len]) |kv| {
                    allocator.free(kv.key);
                    kv.value.deinit(allocator);
                }
                allocator.free(kvs);
            }
            var it = obj.iterator();
            var idx: usize = 0;
            while (it.next()) |entry| {
                const k = try allocator.dupe(u8, entry.key_ptr.*);
                errdefer allocator.free(k);
                const v = try jsonToModelValueDepth(allocator, entry.value_ptr.*, depth + 1);
                kvs[idx] = .{ .key = k, .value = v };
                idx += 1;
                init_len += 1;
            }
            const built = try model.buildCanonicalObject(allocator, kvs);
            for (kvs) |kv| {
                allocator.free(kv.key);
                kv.value.deinit(allocator);
            }
            allocator.free(kvs);
            break :blk built;
        },
    };
}

fn formatSuggestedIndexJson(allocator: Allocator, si: query.budgets.SuggestedIndex) Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(allocator);
    try buf.print(allocator, "{{\"name\":\"{s}\",\"collection_pattern\":\"{s}\",\"fields\":[", .{ si.name, si.collection_pattern });
    for (si.fields, 0..) |f, i| {
        if (i > 0) try buf.append(allocator, ',');
        const dir_str: []const u8 = if (f.direction == .asc) "asc" else "desc";
        try buf.print(allocator, "{{\"name\":\"{s}\",\"direction\":\"{s}\"}}", .{ f.name, dir_str });
    }
    try buf.appendSlice(allocator, "]}");
    return buf.toOwnedSlice(allocator);
}

test "c_abi zdb_mutate_auth, zdb_query_auth, zdb_explain_auth and DoS count guard" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const tmp_z = try std.fmt.allocPrintSentinel(testing.allocator, ".zig-cache/tmp/{s}", .{&tmp.sub_path}, 0);
    defer testing.allocator.free(tmp_z);

    var handle: ?*ZdbHandle = null;
    try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_open(tmp_z.ptr, "{\"allow_anonymous\":false}", &handle));
    defer zdb_close(handle);

    // Register permissive policy for authenticated users with claims.role == "member"
    const policy_rules =
        \\{"can_get":"auth.authenticated == true && auth.claims.role == \"member\"","can_list":"auth.authenticated == true && auth.claims.role == \"member\"","can_create":"auth.authenticated == true && auth.claims.role == \"member\"","can_update":"auth.authenticated == true && auth.claims.role == \"member\"","can_delete":"auth.authenticated == true && auth.claims.role == \"member\""}
    ;
    try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_register_policy(handle, "/orgs/$orgId/posts/$postId", policy_rules));

    // Build MutateReq wire frame
    var m_payload: std.ArrayList(u8) = .empty;
    defer m_payload.deinit(testing.allocator);
    try wire.writeBytes(&m_payload, testing.allocator, "cli-1");
    try wire.writeBytes(&m_payload, testing.allocator, "mut-1");
    try wire.writeU64Le(&m_payload, testing.allocator, 0);
    try m_payload.append(testing.allocator, 0); // no record_generation
    try m_payload.append(testing.allocator, @backingInt(MutationOp.set));
    try wire.writeBytes(&m_payload, testing.allocator, "/orgs/o1/posts/p1");
    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "title", .value = .{ .string = "hello" } },
    });
    defer doc.deinit(testing.allocator);
    try wire.encodeValue(&m_payload, testing.allocator, doc);
    try wire.writeU64Le(&m_payload, testing.allocator, 0);
    try wire.writeU64Le(&m_payload, testing.allocator, 0);
    const m_frame = try wire.encodeFrame(testing.allocator, .mutate_req, 0, 1, m_payload.items);
    defer testing.allocator.free(m_frame);

    // Unauthenticated zdb_mutate fails with permission_denied
    var out_buf: ZdbBuffer = .{};
    try testing.expectEqual(@backingInt(ErrorCode.permission_denied), zdb_mutate(handle, m_frame.ptr, m_frame.len, &out_buf));
    zdb_buffer_free(&out_buf);

    // Authenticated zdb_mutate_auth succeeds
    const auth_json = "{\"uid\":\"u1\",\"authenticated\":true,\"claims\":{\"role\":\"member\"}}";
    try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_mutate_auth(handle, m_frame.ptr, m_frame.len, auth_json.ptr, auth_json.len, &out_buf));
    zdb_buffer_free(&out_buf);

    // Build QueryReq wire frame (collection /orgs/o1/posts)
    var q_payload: std.ArrayList(u8) = .empty;
    defer q_payload.deinit(testing.allocator);
    try wire.writeBytes(&q_payload, testing.allocator, "/orgs/o1/posts");
    try q_payload.append(testing.allocator, 0); // flags
    try wire.writeU32Le(&q_payload, testing.allocator, 0); // fcount
    try wire.writeU32Le(&q_payload, testing.allocator, 0); // ob_count
    try wire.writeU32Le(&q_payload, testing.allocator, 0); // proj_count
    try wire.writeU32Le(&q_payload, testing.allocator, 0); // ref_count
    const q_frame = try wire.encodeFrame(testing.allocator, .query_req, 0, 2, q_payload.items);
    defer testing.allocator.free(q_frame);

    // Unauthenticated zdb_query / zdb_explain fail
    try testing.expectEqual(@backingInt(ErrorCode.permission_denied), zdb_query(handle, q_frame.ptr, q_frame.len, &out_buf));
    zdb_buffer_free(&out_buf);
    try testing.expectEqual(@backingInt(ErrorCode.permission_denied), zdb_explain(handle, q_frame.ptr, q_frame.len, &out_buf));
    zdb_buffer_free(&out_buf);

    // Authenticated zdb_query_auth / zdb_explain_auth succeed
    try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_query_auth(handle, q_frame.ptr, q_frame.len, auth_json.ptr, auth_json.len, &out_buf));
    zdb_buffer_free(&out_buf);
    try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_explain_auth(handle, q_frame.ptr, q_frame.len, auth_json.ptr, auth_json.len, &out_buf));
    zdb_buffer_free(&out_buf);

    // DoS guard: QueryReq with fcount = 0xFFFFFFFF fails fast with invalid_argument
    var dos_payload: std.ArrayList(u8) = .empty;
    defer dos_payload.deinit(testing.allocator);
    try wire.writeBytes(&dos_payload, testing.allocator, "/orgs/o1/posts");
    try dos_payload.append(testing.allocator, 0);
    try wire.writeU32Le(&dos_payload, testing.allocator, 0xFFFF_FFFF);
    const dos_frame = try wire.encodeFrame(testing.allocator, .query_req, 0, 3, dos_payload.items);
    defer testing.allocator.free(dos_frame);
    try testing.expectEqual(@backingInt(ErrorCode.invalid_argument), zdb_query_auth(handle, dos_frame.ptr, dos_frame.len, auth_json.ptr, auth_json.len, &out_buf));
    zdb_buffer_free(&out_buf);
}

test "c_abi persists RLS policies, memberships, and security_version across close and reopen" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const tmp_z = try std.fmt.allocPrintSentinel(testing.allocator, ".zig-cache/tmp/{s}", .{&tmp.sub_path}, 0);
    defer testing.allocator.free(tmp_z);

    const alice_auth = "{\"uid\":\"alice\",\"authenticated\":true,\"claims\":{}}";
    const bob_auth = "{\"uid\":\"bob\",\"authenticated\":true,\"claims\":{}}";

    var sec_ver_before: u64 = 0;

    // 1. Open, grant membership + register RLS policy, write doc d1 as alice, close
    {
        var handle: ?*ZdbHandle = null;
        try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_open(tmp_z.ptr, "{\"allow_anonymous\":false}", &handle));
        defer zdb_close(handle);

        const rules =
            \\{"memberships":[{"org_id":"org1","uid":"alice","role":"editor"}],"can_get":"isMember($orgId)","can_list":"isMember($orgId)","can_create":"isMember($orgId)","can_update":"isMember($orgId)","can_delete":"isMember($orgId)"}
        ;
        try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_register_policy(handle, "/orgs/$orgId/posts/$postId", rules));
        sec_ver_before = handle.?.security_tracker.currentVersion();
        try testing.expect(sec_ver_before > 1);

        var m_payload: std.ArrayList(u8) = .empty;
        defer m_payload.deinit(testing.allocator);
        try wire.writeBytes(&m_payload, testing.allocator, "cli-rls");
        try wire.writeBytes(&m_payload, testing.allocator, "mut-d1");
        try wire.writeU64Le(&m_payload, testing.allocator, 0);
        try m_payload.append(testing.allocator, 0);
        try m_payload.append(testing.allocator, @backingInt(MutationOp.set));
        try wire.writeBytes(&m_payload, testing.allocator, "/orgs/org1/posts/d1");
        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "body", .value = .{ .string = "persisted-rls" } },
        });
        defer doc.deinit(testing.allocator);
        try wire.encodeValue(&m_payload, testing.allocator, doc);
        try wire.writeU64Le(&m_payload, testing.allocator, 0);
        try wire.writeU64Le(&m_payload, testing.allocator, 0);
        const m_frame = try wire.encodeFrame(testing.allocator, .mutate_req, 0, 1, m_payload.items);
        defer testing.allocator.free(m_frame);

        var out_buf: ZdbBuffer = .{};
        try testing.expectEqual(@backingInt(ErrorCode.permission_denied), zdb_mutate_auth(handle, m_frame.ptr, m_frame.len, bob_auth.ptr, bob_auth.len, &out_buf));
        zdb_buffer_free(&out_buf);
        try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_mutate_auth(handle, m_frame.ptr, m_frame.len, alice_auth.ptr, alice_auth.len, &out_buf));
        zdb_buffer_free(&out_buf);
    }

    // 2. Reopen on the SAME data_dir WITHOUT calling zdb_register_policy again!
    {
        var handle: ?*ZdbHandle = null;
        try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_open(tmp_z.ptr, "{\"allow_anonymous\":false}", &handle));
        defer zdb_close(handle);

        try testing.expectEqual(sec_ver_before, handle.?.security_tracker.currentVersion());

        var q_payload: std.ArrayList(u8) = .empty;
        defer q_payload.deinit(testing.allocator);
        try wire.writeBytes(&q_payload, testing.allocator, "/orgs/org1/posts");
        try q_payload.append(testing.allocator, 0);
        try wire.writeU32Le(&q_payload, testing.allocator, 0);
        try wire.writeU32Le(&q_payload, testing.allocator, 0);
        try wire.writeU32Le(&q_payload, testing.allocator, 0);
        try wire.writeU32Le(&q_payload, testing.allocator, 0);
        const q_frame = try wire.encodeFrame(testing.allocator, .query_req, 0, 2, q_payload.items);
        defer testing.allocator.free(q_frame);

        var out_buf: ZdbBuffer = .{};
        // bob receives `.absent` (indistinguishable from missing doc, zero existence oracle) after reopen
        const doc_path = "/orgs/org1/posts/d1";
        try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_get(handle, doc_path, bob_auth.ptr, bob_auth.len, &out_buf));
        try testing.expect(out_buf.ptr != null and out_buf.len == 1 and out_buf.ptr.?[0] == @backingInt(model.ValueTag.absent));
        zdb_buffer_free(&out_buf);

        // bob's collection query returns 0 visible rows (filtered by persisted RLS)
        try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_query_auth(handle, q_frame.ptr, q_frame.len, bob_auth.ptr, bob_auth.len, &out_buf));
        try testing.expect(out_buf.ptr != null and out_buf.len > 0);
        try testing.expect(std.mem.find(u8, out_buf.ptr.?[0..out_buf.len], "persisted-rls") == null);
        zdb_buffer_free(&out_buf);

        // alice is STILL allowed point-get and collection query after reopen and sees d1
        try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_get(handle, doc_path, alice_auth.ptr, alice_auth.len, &out_buf));
        try testing.expect(out_buf.ptr != null and out_buf.len > 0);
        try testing.expect(std.mem.find(u8, out_buf.ptr.?[0..out_buf.len], "persisted-rls") != null);
        zdb_buffer_free(&out_buf);

        try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_query_auth(handle, q_frame.ptr, q_frame.len, alice_auth.ptr, alice_auth.len, &out_buf));
        try testing.expect(out_buf.ptr != null and out_buf.len > 0);
        const slice = out_buf.ptr.?[0..out_buf.len];
        try testing.expect(std.mem.find(u8, slice, "persisted-rls") != null);
        zdb_buffer_free(&out_buf);
    }
}

test "Wave 1 (C-ABI): JWT secret blocks unsigned JSON auth bypass and zdb_pull_changes enforces auth" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const dir_z = try std.fmt.allocPrintSentinel(testing.allocator, ".zig-cache/tmp/{s}/cabi_jwt_sec", .{&tmp.sub_path}, 0);
    defer testing.allocator.free(dir_z);

    var handle: ?*ZdbHandle = null;
    const cfg = "{\"allow_anonymous\":false,\"jwt_hs256_secret\":\"super-secret-hs256-key-for-cabi-test\"}";
    try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_open(dir_z.ptr, cfg, &handle));
    defer zdb_close(handle);

    // Forged unsigned JSON auth context MUST be rejected when jwt_hs256_secret is configured
    const forged_json = "{\"uid\":\"admin\",\"authenticated\":true,\"claims\":{\"admin\":true}}";
    var out_buf: ZdbBuffer = .{};
    try testing.expectEqual(
        @backingInt(ErrorCode.permission_denied),
        zdb_get(handle, "/orgs/acme/posts/p1", forged_json.ptr, forged_json.len, &out_buf),
    );
    zdb_buffer_free(&out_buf);

    // Unauthenticated zdb_pull_changes MUST be rejected when allow_anonymous is false
    try testing.expectEqual(
        @backingInt(ErrorCode.permission_denied),
        zdb_pull_changes(handle, "acme", 0, &out_buf),
    );
    zdb_buffer_free(&out_buf);

    // Invalid integer overflow in config JSON is rejected cleanly
    var bad_handle: ?*ZdbHandle = null;
    try testing.expectEqual(
        @backingInt(ErrorCode.invalid_argument),
        zdb_open(dir_z.ptr, "{\"message_buckets\":5000000000}", &bad_handle),
    );
    try testing.expect(bad_handle == null);
}

test "Pass 3 #4: Native zdb_explain_auth redacts rls_filtered & records_scanned for non-admin callers" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const dir_z = try std.fmt.allocPrintSentinel(testing.allocator, ".zig-cache/tmp/{s}/p3_cabi_explain", .{&tmp.sub_path}, 0);
    defer testing.allocator.free(dir_z);

    var handle: ?*ZdbHandle = null;
    try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_open(dir_z.ptr, "{\"allow_anonymous\":false}", &handle));
    defer zdb_close(handle);

    const rules =
        \\{"can_get":"record.public == true || record.owner == auth.uid","can_list":"record.public == true || record.owner == auth.uid","can_create":"auth.authenticated","can_update":"auth.authenticated"}
    ;
    try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_register_policy(handle, "/orgs/$orgId/posts/$postId", rules));

    const alice_auth = "{\"uid\":\"alice\",\"authenticated\":true,\"claims\":{}}";
    const bob_auth = "{\"uid\":\"bob\",\"authenticated\":true,\"claims\":{}}";
    const admin_auth = "{\"uid\":\"ops\",\"authenticated\":true,\"claims\":{\"role\":\"admin\"}}";

    // Seed Alice's private record with a secret int64
    var m_payload: std.ArrayList(u8) = .empty;
    defer m_payload.deinit(testing.allocator);
    try wire.writeBytes(&m_payload, testing.allocator, "alice");
    try wire.writeBytes(&m_payload, testing.allocator, "m-sec");
    try wire.writeU64Le(&m_payload, testing.allocator, 0);
    try m_payload.append(testing.allocator, 0);
    try m_payload.append(testing.allocator, @backingInt(MutationOp.set));
    try wire.writeBytes(&m_payload, testing.allocator, "/orgs/acme/posts/s1");
    const doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "owner", .value = .{ .string = "alice" } },
        .{ .key = "public", .value = .{ .boolean = false } },
        .{ .key = "secret_val", .value = .{ .int64 = 123456 } },
    });
    defer doc.deinit(testing.allocator);
    try wire.encodeValue(&m_payload, testing.allocator, doc);
    try wire.writeU64Le(&m_payload, testing.allocator, 0);
    try wire.writeU64Le(&m_payload, testing.allocator, 0);
    const m_frame = try wire.encodeFrame(testing.allocator, .mutate_req, 0, 1, m_payload.items);
    defer testing.allocator.free(m_frame);

    var out_buf: ZdbBuffer = .{};
    try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_mutate_auth(handle, m_frame.ptr, m_frame.len, alice_auth.ptr, alice_auth.len, &out_buf));
    zdb_buffer_free(&out_buf);

    // Build ExplainReq for /orgs/acme/secrets
    var q_payload: std.ArrayList(u8) = .empty;
    defer q_payload.deinit(testing.allocator);
    try wire.writeBytes(&q_payload, testing.allocator, "/orgs/acme/posts");
    try q_payload.append(testing.allocator, 0);
    try wire.writeU32Le(&q_payload, testing.allocator, 0);
    try wire.writeU32Le(&q_payload, testing.allocator, 0);
    try wire.writeU32Le(&q_payload, testing.allocator, 0);
    try wire.writeU32Le(&q_payload, testing.allocator, 0);
    const q_frame = try wire.encodeFrame(testing.allocator, .explain_req, 0, 2, q_payload.items);
    defer testing.allocator.free(q_frame);

    // Non-admin Bob MUST see redacted diagnostics (records_scanned=0, rls_filtered=0)
    try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_explain_auth(handle, q_frame.ptr, q_frame.len, bob_auth.ptr, bob_auth.len, &out_buf));
    defer zdb_buffer_free(&out_buf);
    const bbytes = out_buf.ptr.?[0..out_buf.len];
    var bpos: usize = wire.header_size;
    bpos += 1; // plan_kind
    if (bbytes[bpos] != 0) bpos += 5 else bpos += 1;
    _ = try wire.readBytesSlice(bbytes, &bpos); // index_name
    const b_scanned = try wire.readU64Le(bbytes, &bpos);
    const b_returned = try wire.readU64Le(bbytes, &bpos);
    const b_filtered = try wire.readU64Le(bbytes, &bpos);
    try testing.expectEqual(@as(u64, 0), b_returned);
    try testing.expectEqual(@as(u64, 0), b_scanned);
    try testing.expectEqual(@as(u64, 0), b_filtered);

    // Admin retains full diagnostics (records_scanned >= 1, rls_filtered == 1)
    var adm_buf: ZdbBuffer = .{};
    try testing.expectEqual(@backingInt(ErrorCode.ok), zdb_explain_auth(handle, q_frame.ptr, q_frame.len, admin_auth.ptr, admin_auth.len, &adm_buf));
    defer zdb_buffer_free(&adm_buf);
    const abytes = adm_buf.ptr.?[0..adm_buf.len];
    var apos: usize = wire.header_size;
    apos += 1;
    if (abytes[apos] != 0) apos += 5 else apos += 1;
    _ = try wire.readBytesSlice(abytes, &apos);
    const a_scanned = try wire.readU64Le(abytes, &apos);
    _ = try wire.readU64Le(abytes, &apos);
    const a_filtered = try wire.readU64Le(abytes, &apos);
    try testing.expect(a_scanned >= 1);
    try testing.expectEqual(@as(u64, 1), a_filtered);
}
