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
const wire_payloads = codec.wire_payloads;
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
        var sync_wal = true;
        var max_payload: usize = model.default_max_payload_bytes;
        var jwt_secret: ?[]u8 = null;
        var jwt_issuer: ?[]u8 = null;
        var jwt_audience: ?[]u8 = null;
        errdefer {
            if (jwt_secret) |s| {
                std.crypto.secureZero(u8, s);
                abi_alloc.free(s);
            }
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

        self.boundaries = BoundaryRegistry.initAuto(abi_alloc);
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
        if (self.jwt_secret_owned) |s| {
            std.crypto.secureZero(u8, s);
            abi_alloc.free(s);
        }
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
            const snap = self.partition_engine.openSnapshot() catch |err| {
                return .{ .status = .internal_error, .frame = encodeErrFrame(hdr.request_id, .internal_error, @errorName(err), "") };
            };
            defer self.partition_engine.releaseSnapshot(snap);

            const gm = self.partition_engine.getWithMetadata(abi_alloc, dec.ast.collection_path, auth, snap.seq) catch |err| switch (err) {
                error.PermissionDenied => return .{ .status = .permission_denied, .frame = encodeErrFrame(hdr.request_id, .permission_denied, "permission denied", "") },
                error.NoMatchingBoundary => return .{ .status = .invalid_path, .frame = encodeErrFrame(hdr.request_id, .invalid_path, "no matching boundary", "") },
                else => return .{ .status = .internal_error, .frame = encodeErrFrame(hdr.request_id, .internal_error, @errorName(err), "") },
            };
            defer gm.deinit(abi_alloc);

            // Do not disclose private partition revision when an authenticated exact-get returns no authorized record.
            const snap_rev: u64 = if ((gm.found or auth == null) and gm.partition_id.len > 0)
                (self.partition_engine.currentRevision(gm.partition_id, snap.seq) catch |err| {
                    return .{ .status = .internal_error, .frame = encodeErrFrame(hdr.request_id, .internal_error, @errorName(err), "") };
                })
            else
                0;

            var items_buf: [1]RecordEnvelope = undefined;
            var items_len: usize = 0;
            if (gm.found) {
                items_buf[0] = .{
                    .partition_id = gm.partition_id,
                    .path = dec.ast.collection_path,
                    .revision = gm.revision,
                    .generation = gm.generation,
                    .deleted = false,
                    .payload = gm.value,
                };
                items_len = 1;
            }

            const refs = if (items_len == 1 and dec.ast.include_refs.len > 0 and gm.value == .object)
                (query.RefResolver.resolveIncludedRefs(abi_alloc, &self.partition_engine, items_buf[0..1], dec.ast.include_refs, auth, snap.seq) catch |err| switch (err) {
                    error.QueryTooExpensive => return .{
                        .status = .query_too_expensive,
                        .frame = encodeErrFrame(hdr.request_id, .query_too_expensive, "included references exceeded budget", ""),
                    },
                    else => return .{
                        .status = .internal_error,
                        .frame = encodeErrFrame(hdr.request_id, .internal_error, @errorName(err), ""),
                    },
                })
            else
                (abi_alloc.alloc(query.RefResult, 0) catch return .{ .status = .internal_error, .frame = null });
            defer query.RefResolver.freeResults(abi_alloc, refs);

            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(abi_alloc);
            encodeQueryRespPayload(&out, abi_alloc, snap_rev, epoch, items_len, items_buf[0..items_len], null, refs) catch return .{ .status = .internal_error, .frame = null };
            const frame = wire.encodeFrame(abi_alloc, .query_resp, 0, hdr.request_id, out.items) catch return .{ .status = .internal_error, .frame = null };
            return .{ .status = .ok, .frame = frame };
        }

        const query_budget = query.CostBudget{
            .max_partitions = if (dec.ast.collection_group != null) query.budgets.default_collection_group_max_partitions else query.budgets.default_max_partitions,
        };
        const outcome = Executor.execute(abi_alloc, &self.partition_engine, dec.ast, auth, query_budget) catch |err| {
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
                wire_payloads.encodeQueryRespPayloadWithExt(
                    &out,
                    abi_alloc,
                    res.snapshot_revision,
                    epoch,
                    res.count,
                    res.items,
                    res.next_page_cursor,
                    res.included_refs,
                    .{
                        .distances = res.distances,
                        .scores = res.scores,
                        .bm25_scores = res.bm25_scores,
                        .has_bm25_scores = res.has_bm25_scores,
                        .aggregate_result = res.aggregate_result,
                        .geo_distances = res.geo_distances,
                    },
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

        const query_budget = query.CostBudget{
            .max_partitions = if (dec.ast.collection_group != null) query.budgets.default_collection_group_max_partitions else query.budgets.default_max_partitions,
        };
        const outcome = Executor.execute(abi_alloc, &self.partition_engine, dec.ast, auth, query_budget) catch |err| {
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
                const caller_is_admin = if (auth) |a| security.isAdminClaims(a) else self.allow_anonymous;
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

        const snap = self.partition_engine.openSnapshot() catch return .{ .status = .internal_error, .bytes = null };
        defer self.partition_engine.releaseSnapshot(snap);

        const gm = self.partition_engine.getWithMetadata(abi_alloc, path, auth, snap.seq) catch |err| switch (err) {
            error.PermissionDenied => return .{ .status = .permission_denied, .bytes = null },
            error.NoMatchingBoundary => return .{ .status = .invalid_path, .bytes = null },
            else => return .{ .status = .internal_error, .bytes = null },
        };
        defer gm.deinit(abi_alloc);

        const val: Value = if (gm.found) gm.value else .absent;
        const enc = ffi_codec.encodeFfiValue(abi_alloc, val) catch return .{ .status = .internal_error, .bytes = null };
        return .{ .status = .ok, .bytes = enc };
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
                    if (std.mem.eql(u8, kv.string, "composite")) {
                        kind = .composite;
                    } else if (std.mem.eql(u8, kv.string, "array_contains")) {
                        kind = .array_contains;
                    } else if (std.mem.eql(u8, kv.string, "fulltext")) {
                        kind = .fulltext;
                    } else if (std.mem.eql(u8, kv.string, "vector")) {
                        kind = .vector;
                    } else if (std.mem.eql(u8, kv.string, "geo")) {
                        kind = .geo;
                    } else if (!std.mem.eql(u8, kv.string, "scalar")) {
                        return .invalid_argument;
                    }
                } else if (kv != .null) {
                    return .invalid_argument;
                }
            }

            var state: IndexState = .ready;
            if (obj.get("state")) |sv| {
                if (sv == .string) {
                    if (std.mem.eql(u8, sv.string, "building")) {
                        state = .building;
                    } else if (std.mem.eql(u8, sv.string, "dropping")) {
                        state = .dropping;
                    } else if (!std.mem.eql(u8, sv.string, "ready")) {
                        return .invalid_argument;
                    }
                } else if (sv != .null) {
                    return .invalid_argument;
                }
            }

            var max_arr: usize = model.default_max_array_index_elements;
            if (obj.get("max_array_index_elements")) |mv| {
                if (mv != .integer or mv.integer <= 0) return .invalid_argument;
                max_arr = std.math.cast(usize, mv.integer) orelse return .invalid_argument;
            }

            var vector_dims: u32 = 0;
            var vector_metric: model.VectorMetric = .cosine;
            var vector_m: u16 = model.default_vector_m;
            var vector_ef_construction: u16 = model.default_vector_ef_construction;
            if (kind == .vector) {
                const dv = obj.get("dimensions") orelse return .invalid_argument;
                if (dv != .integer or dv.integer <= 0 or dv.integer > model.max_vector_dimensions) return .invalid_argument;
                vector_dims = @intCast(dv.integer);
                if (obj.get("metric")) |mv| {
                    if (mv == .string) {
                        if (std.mem.eql(u8, mv.string, "cosine")) vector_metric = .cosine else if (std.mem.eql(u8, mv.string, "euclidean") or std.mem.eql(u8, mv.string, "l2")) vector_metric = .l2 else if (std.mem.eql(u8, mv.string, "dot")) vector_metric = .dot else return .invalid_argument;
                    }
                }
                if (obj.get("m")) |mv| {
                    if (mv != .integer or mv.integer <= 0 or mv.integer > std.math.maxInt(u16)) return .invalid_argument;
                    vector_m = @intCast(mv.integer);
                }
                if (obj.get("ef_construction")) |efv| {
                    if (efv != .integer or efv.integer <= 0 or efv.integer > std.math.maxInt(u16)) return .invalid_argument;
                    vector_ef_construction = @intCast(efv.integer);
                }
            }

            var geo_curve: model.GeoCurve = .hilbert64;
            var geo_min_level: u8 = model.default_geo_min_level;
            var geo_max_level: u8 = model.default_geo_max_level;
            if (kind == .geo) {
                if (obj.get("geo_curve")) |gcv| {
                    if (gcv != .null) {
                        if (gcv != .string or !std.mem.eql(u8, gcv.string, "hilbert64")) return .invalid_argument;
                        geo_curve = .hilbert64;
                    }
                }
                if (obj.get("geo_min_level")) |glv| {
                    if (glv != .integer or glv.integer < 1 or glv.integer > 30) return .invalid_argument;
                    geo_min_level = @intCast(glv.integer);
                }
                if (obj.get("geo_max_level")) |glv| {
                    if (glv != .integer or glv.integer < 1 or glv.integer > 30) return .invalid_argument;
                    geo_max_level = @intCast(glv.integer);
                }
                if (geo_min_level > geo_max_level) return .invalid_argument;
            }

            var collection_group: bool = false;
            if (obj.get("collection_group")) |cgv| {
                if (cgv != .null) {
                    if (cgv != .bool) return .invalid_argument;
                    collection_group = cgv.bool;
                }
            }
            if (collection_group) {
                if (kind == .vector or kind == .fulltext) return .invalid_argument;
                if (model.BoundaryRegistry.extractCollectionGroupId(pat_v.string) == null) return .invalid_argument;
            } else if (std.mem.startsWith(u8, pat_v.string, "**/")) {
                return .invalid_argument;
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

            if (kind == .geo) {
                if (fields.len == 0 or fields.len > 9) return .invalid_argument;
                if (fields[fields.len - 1].name.len == 0 or fields[fields.len - 1].direction != .asc) return .invalid_argument;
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
                .vector_dims = vector_dims,
                .vector_metric = vector_metric,
                .vector_m = vector_m,
                .vector_ef_construction = vector_ef_construction,
                .geo_curve = geo_curve,
                .geo_min_level = geo_min_level,
                .geo_max_level = geo_max_level,
                .collection_group = collection_group,
            };
            self.partition_engine.index_mgr.addIndex(new_def) catch return .invalid_argument;
            if (new_def.state == .ready) {
                _ = self.partition_engine.backfillIndex(new_def) catch {
                    _ = self.partition_engine.index_mgr.removeIndex(new_def.id);
                    return .internal_error;
                };
            }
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

        var vector_dims: u32 = 0;
        var vector_metric: model.VectorMetric = .cosine;
        var vector_m: u16 = model.default_vector_m;
        var vector_ef_construction: u16 = model.default_vector_ef_construction;
        if (kind == .vector and pos < def_bytes.len) {
            if (pos + 5 > def_bytes.len) return .invalid_argument;
            vector_dims = wire.readU32Le(def_bytes, &pos) catch return .invalid_argument;
            vector_metric = std.enums.fromInt(model.VectorMetric, def_bytes[pos]) orelse return .invalid_argument;
            pos += 1;
            if (pos + 4 <= def_bytes.len) {
                vector_m = wire.readU16Le(def_bytes, &pos) catch return .invalid_argument;
                vector_ef_construction = wire.readU16Le(def_bytes, &pos) catch return .invalid_argument;
            }
        }
        var geo_curve: model.GeoCurve = .hilbert64;
        var geo_min_level: u8 = model.default_geo_min_level;
        var geo_max_level: u8 = model.default_geo_max_level;
        var collection_group: bool = false;
        if (pos < def_bytes.len) {
            const v3_flags = def_bytes[pos];
            pos += 1;
            if ((v3_flags & 0xF9) != 0) return .invalid_argument;
            if ((v3_flags & 0x02) != 0) {
                if (pos + 3 > def_bytes.len) return .invalid_argument;
                geo_curve = std.enums.fromInt(model.GeoCurve, def_bytes[pos]) orelse return .invalid_argument;
                pos += 1;
                geo_min_level = def_bytes[pos];
                pos += 1;
                geo_max_level = def_bytes[pos];
                pos += 1;
            }
            collection_group = (v3_flags & 0x04) != 0;
            if (pos != def_bytes.len) return .invalid_argument;
        }

        switch (action) {
            0 => {
                if (collection_group) {
                    if (kind == .vector or kind == .fulltext) return .invalid_argument;
                    if (model.BoundaryRegistry.extractCollectionGroupId(pat) == null) return .invalid_argument;
                } else if (std.mem.startsWith(u8, pat, "**/")) {
                    return .invalid_argument;
                }
                const new_def = IndexDef{
                    .id = id,
                    .name = name,
                    .collection_pattern = pat,
                    .kind = kind,
                    .fields = fields,
                    .state = state,
                    .max_array_index_elements = if (max_arr > 0) max_arr else model.default_max_array_index_elements,
                    .vector_dims = vector_dims,
                    .vector_metric = vector_metric,
                    .vector_m = vector_m,
                    .vector_ef_construction = vector_ef_construction,
                    .geo_curve = geo_curve,
                    .geo_min_level = geo_min_level,
                    .geo_max_level = geo_max_level,
                    .collection_group = collection_group,
                };
                self.partition_engine.index_mgr.addIndex(new_def) catch return .invalid_argument;
                if (new_def.state == .ready) {
                    _ = self.partition_engine.backfillIndex(new_def) catch {
                        _ = self.partition_engine.index_mgr.removeIndex(id);
                        return .internal_error;
                    };
                }
                _ = self.partition_engine.index_mgr.persistIndexDef(&self.lsm, new_def, self.partition_engine.sync_wal) catch {
                    _ = self.partition_engine.index_mgr.removeIndex(id);
                    return .internal_error;
                };
            },
            1 => {
                const prev = self.partition_engine.index_mgr.getIndex(id) orelse return .not_found;
                const prev_state = prev.state;
                if (state == .ready and prev_state != .ready) {
                    var ready_def = prev;
                    ready_def.state = .ready;
                    _ = self.partition_engine.backfillIndex(ready_def) catch return .internal_error;
                }
                self.partition_engine.index_mgr.setIndexState(id, state) catch return .not_found;
                if (self.partition_engine.index_mgr.getIndex(id)) |updated| {
                    _ = self.partition_engine.index_mgr.persistIndexDef(&self.lsm, updated, self.partition_engine.sync_wal) catch {
                        self.partition_engine.index_mgr.setIndexState(id, prev_state) catch |rollback_err| {
                            std.log.warn("zdb c-abi: failed to roll back index {d} state after persist error: {s}", .{ id, @errorName(rollback_err) });
                        };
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

inline fn cStatus(code: ErrorCode) c_int {
    return @intCast(@backingInt(code));
}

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
) callconv(.c) c_int {
    const dir_ptr = data_dir orelse return cStatus(.invalid_argument);
    const out_ptr = out orelse return cStatus(.invalid_argument);
    out_ptr.* = null;

    const dir_slice = std.mem.span(dir_ptr);
    const cfg_slice: ?[]const u8 = if (config_json_or_null) |p| std.mem.span(p) else null;

    const h = ZdbHandle.open(dir_slice, cfg_slice) catch |err| switch (err) {
        error.InvalidArgument => return cStatus(.invalid_argument),
        else => return cStatus(.internal_error),
    };
    out_ptr.* = h;
    return cStatus(.ok);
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
) callconv(.c) c_int {
    return zdb_mutate_auth(handle, wire_req, req_len, null, 0, out);
}

pub export fn zdb_mutate_auth(
    handle: ?*ZdbHandle,
    wire_req: ?[*]const u8,
    req_len: usize,
    auth_ctx_or_null: ?[*]const u8,
    auth_len: usize,
    out: ?*ZdbBuffer,
) callconv(.c) c_int {
    const h = handle orelse return cStatus(.invalid_argument);
    const req_ptr = wire_req orelse return cStatus(.invalid_argument);
    const out_buf = out orelse return cStatus(.invalid_argument);
    out_buf.* = .{};

    const auth_slice: ?[]const u8 = if (auth_ctx_or_null) |ap| if (auth_len > 0) ap[0..auth_len] else null else null;
    const res = h.executeMutateWithAuth(req_ptr[0..req_len], auth_slice);
    if (res.frame) |frame| {
        defer abi_alloc.free(frame);
        writeBufferArena(out_buf, frame) catch return cStatus(.internal_error);
    }
    return cStatus(res.status);
}

pub export fn zdb_query(
    handle: ?*ZdbHandle,
    wire_req: ?[*]const u8,
    req_len: usize,
    out: ?*ZdbBuffer,
) callconv(.c) c_int {
    return zdb_query_auth(handle, wire_req, req_len, null, 0, out);
}

pub export fn zdb_query_auth(
    handle: ?*ZdbHandle,
    wire_req: ?[*]const u8,
    req_len: usize,
    auth_ctx_or_null: ?[*]const u8,
    auth_len: usize,
    out: ?*ZdbBuffer,
) callconv(.c) c_int {
    const h = handle orelse return cStatus(.invalid_argument);
    const req_ptr = wire_req orelse return cStatus(.invalid_argument);
    const out_buf = out orelse return cStatus(.invalid_argument);
    out_buf.* = .{};

    const auth_slice: ?[]const u8 = if (auth_ctx_or_null) |ap| if (auth_len > 0) ap[0..auth_len] else null else null;
    const res = h.executeQueryWithAuth(req_ptr[0..req_len], auth_slice);
    if (res.frame) |frame| {
        defer abi_alloc.free(frame);
        writeBufferArena(out_buf, frame) catch return cStatus(.internal_error);
    }
    return cStatus(res.status);
}

pub export fn zdb_explain(
    handle: ?*ZdbHandle,
    wire_req: ?[*]const u8,
    req_len: usize,
    out: ?*ZdbBuffer,
) callconv(.c) c_int {
    return zdb_explain_auth(handle, wire_req, req_len, null, 0, out);
}

pub export fn zdb_explain_auth(
    handle: ?*ZdbHandle,
    wire_req: ?[*]const u8,
    req_len: usize,
    auth_ctx_or_null: ?[*]const u8,
    auth_len: usize,
    out: ?*ZdbBuffer,
) callconv(.c) c_int {
    const h = handle orelse return cStatus(.invalid_argument);
    const req_ptr = wire_req orelse return cStatus(.invalid_argument);
    const out_buf = out orelse return cStatus(.invalid_argument);
    out_buf.* = .{};

    const auth_slice: ?[]const u8 = if (auth_ctx_or_null) |ap| if (auth_len > 0) ap[0..auth_len] else null else null;
    const res = h.executeExplainWithAuth(req_ptr[0..req_len], auth_slice);
    if (res.frame) |frame| {
        defer abi_alloc.free(frame);
        writeBufferArena(out_buf, frame) catch return cStatus(.internal_error);
    }
    return cStatus(res.status);
}

pub export fn zdb_get(
    handle: ?*ZdbHandle,
    path: ?[*:0]const u8,
    auth_ctx_or_null: ?[*]const u8,
    auth_len: usize,
    out: ?*ZdbBuffer,
) callconv(.c) c_int {
    const h = handle orelse return cStatus(.invalid_argument);
    const p_ptr = path orelse return cStatus(.invalid_argument);
    const out_buf = out orelse return cStatus(.invalid_argument);
    out_buf.* = .{};

    const auth_slice: ?[]const u8 = if (auth_ctx_or_null) |ap| ap[0..auth_len] else null;
    const res = h.executeGet(std.mem.span(p_ptr), auth_slice);
    if (res.bytes) |b| {
        defer abi_alloc.free(b);
        writeBufferArena(out_buf, b) catch return cStatus(.internal_error);
    }
    return cStatus(res.status);
}

pub export fn zdb_register_index(
    handle: ?*ZdbHandle,
    index_def_wire_or_json: ?[*]const u8,
    def_len: usize,
) callconv(.c) c_int {
    const h = handle orelse return cStatus(.invalid_argument);
    const ptr = index_def_wire_or_json orelse return cStatus(.invalid_argument);
    return cStatus(h.registerIndex(ptr[0..def_len]));
}

pub export fn zdb_register_policy(
    handle: ?*ZdbHandle,
    pattern: ?[*:0]const u8,
    rules_json: ?[*:0]const u8,
) callconv(.c) c_int {
    const h = handle orelse return cStatus(.invalid_argument);
    const p_ptr = pattern orelse return cStatus(.invalid_argument);
    const r_ptr = rules_json orelse return cStatus(.invalid_argument);
    return cStatus(h.registerPolicy(std.mem.span(p_ptr), std.mem.span(r_ptr)));
}

pub export fn zdb_pull_changes(
    handle: ?*ZdbHandle,
    partition_id: ?[*:0]const u8,
    after_rev: u64,
    out: ?*ZdbBuffer,
) callconv(.c) c_int {
    const h = handle orelse return cStatus(.invalid_argument);
    const pid_ptr = partition_id orelse return cStatus(.invalid_argument);
    const out_buf = out orelse return cStatus(.invalid_argument);
    out_buf.* = .{};

    const res = h.pullChanges(std.mem.span(pid_ptr), after_rev);
    if (res.frame) |frame| {
        defer abi_alloc.free(frame);
        writeBufferArena(out_buf, frame) catch return cStatus(.internal_error);
    }
    return cStatus(res.status);
}

pub export fn zdb_stats_json(handle: ?*ZdbHandle, out: ?*ZdbBuffer) callconv(.c) c_int {
    const h = handle orelse return cStatus(.invalid_argument);
    const out_buf = out orelse return cStatus(.invalid_argument);
    out_buf.* = .{};

    const json = h.statsJson() catch return cStatus(.internal_error);
    defer abi_alloc.free(json);
    writeBufferArena(out_buf, json) catch return cStatus(.internal_error);
    return cStatus(.ok);
}

pub export fn zdb_value_compare(
    a_enc: ?[*]const u8,
    a_len: usize,
    b_enc: ?[*]const u8,
    b_len: usize,
    out_cmp: ?*i32,
) callconv(.c) c_int {
    const ap = a_enc orelse return cStatus(.invalid_argument);
    const bp = b_enc orelse return cStatus(.invalid_argument);
    const cmp_ptr = out_cmp orelse return cStatus(.invalid_argument);

    const va = ffi_codec.decodeFfiValue(abi_alloc, ap[0..a_len]) catch return cStatus(.invalid_argument);
    defer va.deinit(abi_alloc);
    const vb = ffi_codec.decodeFfiValue(abi_alloc, bp[0..b_len]) catch return cStatus(.invalid_argument);
    defer vb.deinit(abi_alloc);

    cmp_ptr.* = switch (Value.compare(va, vb)) {
        .lt => -1,
        .eq => 0,
        .gt => 1,
    };
    return cStatus(.ok);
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

const checkDecodeCount = wire_payloads.checkDecodeCount;
const DecodedQueryPayload = wire_payloads.DecodedQueryPayload;
const decodeQueryPayload = wire_payloads.decodeQueryPayload;
const encodeQueryRespPayload = wire_payloads.encodeQueryRespPayload;
const encodeWireRecordEnvelope = wire_payloads.encodeWireRecordEnvelope;
const encodeWireChangeEvent = wire_payloads.encodeWireChangeEvent;
const decodeMutationEnvelope = wire_payloads.decodeMutationEnvelope;
const freeDecodedMutationEnvelope = wire_payloads.freeDecodedMutationEnvelope;
const DecodedTxReq = wire_payloads.DecodedTxReq;
const decodeTxReq = wire_payloads.decodeTxReq;
const formatSuggestedIndexJson = wire_payloads.formatSuggestedIndexJson;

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

test "c_abi zdb_mutate_auth, zdb_query_auth, zdb_explain_auth and DoS count guard" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const tmp_z = try std.fmt.allocPrintSentinel(testing.allocator, ".zig-cache/tmp/{s}", .{&tmp.sub_path}, 0);
    defer testing.allocator.free(tmp_z);

    var handle: ?*ZdbHandle = null;
    try testing.expectEqual(cStatus(.ok), zdb_open(tmp_z.ptr, "{\"allow_anonymous\":false}", &handle));
    defer zdb_close(handle);

    // Register permissive policy for authenticated users with claims.role == "member"
    const policy_rules =
        \\{"can_get":"auth.authenticated == true && auth.claims.role == \"member\"","can_list":"auth.authenticated == true && auth.claims.role == \"member\"","can_create":"auth.authenticated == true && auth.claims.role == \"member\"","can_update":"auth.authenticated == true && auth.claims.role == \"member\"","can_delete":"auth.authenticated == true && auth.claims.role == \"member\""}
    ;
    try testing.expectEqual(cStatus(.ok), zdb_register_policy(handle, "/orgs/$orgId/posts/$postId", policy_rules));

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
    try testing.expectEqual(cStatus(.permission_denied), zdb_mutate(handle, m_frame.ptr, m_frame.len, &out_buf));
    zdb_buffer_free(&out_buf);

    // Authenticated zdb_mutate_auth succeeds
    const auth_json = "{\"uid\":\"u1\",\"authenticated\":true,\"claims\":{\"role\":\"member\"}}";
    try testing.expectEqual(cStatus(.ok), zdb_mutate_auth(handle, m_frame.ptr, m_frame.len, auth_json.ptr, auth_json.len, &out_buf));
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
    try testing.expectEqual(cStatus(.permission_denied), zdb_query(handle, q_frame.ptr, q_frame.len, &out_buf));
    zdb_buffer_free(&out_buf);
    try testing.expectEqual(cStatus(.permission_denied), zdb_explain(handle, q_frame.ptr, q_frame.len, &out_buf));
    zdb_buffer_free(&out_buf);

    // Authenticated zdb_query_auth / zdb_explain_auth succeed
    try testing.expectEqual(cStatus(.ok), zdb_query_auth(handle, q_frame.ptr, q_frame.len, auth_json.ptr, auth_json.len, &out_buf));
    zdb_buffer_free(&out_buf);
    try testing.expectEqual(cStatus(.ok), zdb_explain_auth(handle, q_frame.ptr, q_frame.len, auth_json.ptr, auth_json.len, &out_buf));
    zdb_buffer_free(&out_buf);

    // DoS guard: QueryReq with fcount = 0xFFFFFFFF fails fast with invalid_argument
    var dos_payload: std.ArrayList(u8) = .empty;
    defer dos_payload.deinit(testing.allocator);
    try wire.writeBytes(&dos_payload, testing.allocator, "/orgs/o1/posts");
    try dos_payload.append(testing.allocator, 0);
    try wire.writeU32Le(&dos_payload, testing.allocator, 0xFFFF_FFFF);
    const dos_frame = try wire.encodeFrame(testing.allocator, .query_req, 0, 3, dos_payload.items);
    defer testing.allocator.free(dos_frame);
    try testing.expectEqual(cStatus(.invalid_argument), zdb_query_auth(handle, dos_frame.ptr, dos_frame.len, auth_json.ptr, auth_json.len, &out_buf));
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
        try testing.expectEqual(cStatus(.ok), zdb_open(tmp_z.ptr, "{\"allow_anonymous\":false}", &handle));
        defer zdb_close(handle);

        const rules =
            \\{"memberships":[{"org_id":"org1","uid":"alice","role":"editor"}],"can_get":"isMember($orgId)","can_list":"isMember($orgId)","can_create":"isMember($orgId)","can_update":"isMember($orgId)","can_delete":"isMember($orgId)"}
        ;
        try testing.expectEqual(cStatus(.ok), zdb_register_policy(handle, "/orgs/$orgId/posts/$postId", rules));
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
        try testing.expectEqual(cStatus(.permission_denied), zdb_mutate_auth(handle, m_frame.ptr, m_frame.len, bob_auth.ptr, bob_auth.len, &out_buf));
        zdb_buffer_free(&out_buf);
        try testing.expectEqual(cStatus(.ok), zdb_mutate_auth(handle, m_frame.ptr, m_frame.len, alice_auth.ptr, alice_auth.len, &out_buf));
        zdb_buffer_free(&out_buf);
    }

    // 2. Reopen on the SAME data_dir WITHOUT calling zdb_register_policy again!
    {
        var handle: ?*ZdbHandle = null;
        try testing.expectEqual(cStatus(.ok), zdb_open(tmp_z.ptr, "{\"allow_anonymous\":false}", &handle));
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
        try testing.expectEqual(cStatus(.ok), zdb_get(handle, doc_path, bob_auth.ptr, bob_auth.len, &out_buf));
        try testing.expect(out_buf.ptr != null and out_buf.len == 1 and out_buf.ptr.?[0] == @backingInt(model.ValueTag.absent));
        zdb_buffer_free(&out_buf);

        // bob's collection query returns 0 visible rows (filtered by persisted RLS)
        try testing.expectEqual(cStatus(.ok), zdb_query_auth(handle, q_frame.ptr, q_frame.len, bob_auth.ptr, bob_auth.len, &out_buf));
        try testing.expect(out_buf.ptr != null and out_buf.len > 0);
        try testing.expect(std.mem.find(u8, out_buf.ptr.?[0..out_buf.len], "persisted-rls") == null);
        zdb_buffer_free(&out_buf);

        // alice is STILL allowed point-get and collection query after reopen and sees d1
        try testing.expectEqual(cStatus(.ok), zdb_get(handle, doc_path, alice_auth.ptr, alice_auth.len, &out_buf));
        try testing.expect(out_buf.ptr != null and out_buf.len > 0);
        try testing.expect(std.mem.find(u8, out_buf.ptr.?[0..out_buf.len], "persisted-rls") != null);
        zdb_buffer_free(&out_buf);

        try testing.expectEqual(cStatus(.ok), zdb_query_auth(handle, q_frame.ptr, q_frame.len, alice_auth.ptr, alice_auth.len, &out_buf));
        try testing.expect(out_buf.ptr != null and out_buf.len > 0);
        const slice = out_buf.ptr.?[0..out_buf.len];
        try testing.expect(std.mem.find(u8, slice, "persisted-rls") != null);
        zdb_buffer_free(&out_buf);
    }
}

test "JWT secret blocks unsigned JSON auth bypass and zdb_pull_changes enforces auth" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const dir_z = try std.fmt.allocPrintSentinel(testing.allocator, ".zig-cache/tmp/{s}/cabi_jwt_sec", .{&tmp.sub_path}, 0);
    defer testing.allocator.free(dir_z);

    var handle: ?*ZdbHandle = null;
    const cfg = "{\"allow_anonymous\":false,\"jwt_hs256_secret\":\"super-secret-hs256-key-for-cabi-test\"}";
    try testing.expectEqual(cStatus(.ok), zdb_open(dir_z.ptr, cfg, &handle));
    defer zdb_close(handle);

    // Forged unsigned JSON auth context MUST be rejected when jwt_hs256_secret is configured
    const forged_json = "{\"uid\":\"admin\",\"authenticated\":true,\"claims\":{\"admin\":true}}";
    var out_buf: ZdbBuffer = .{};
    try testing.expectEqual(
        cStatus(.permission_denied),
        zdb_get(handle, "/orgs/acme/posts/p1", forged_json.ptr, forged_json.len, &out_buf),
    );
    zdb_buffer_free(&out_buf);

    // Unauthenticated zdb_pull_changes MUST be rejected when allow_anonymous is false
    try testing.expectEqual(
        cStatus(.permission_denied),
        zdb_pull_changes(handle, "acme", 0, &out_buf),
    );
    zdb_buffer_free(&out_buf);

    // Invalid integer in config JSON is rejected cleanly
    var bad_handle: ?*ZdbHandle = null;
    try testing.expectEqual(
        cStatus(.invalid_argument),
        zdb_open(dir_z.ptr, "{\"max_payload_bytes\":0}", &bad_handle),
    );
    try testing.expect(bad_handle == null);
}

test "Native zdb_explain_auth redacts rls_filtered & records_scanned for non-admin callers" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const dir_z = try std.fmt.allocPrintSentinel(testing.allocator, ".zig-cache/tmp/{s}/p3_cabi_explain", .{&tmp.sub_path}, 0);
    defer testing.allocator.free(dir_z);

    var handle: ?*ZdbHandle = null;
    try testing.expectEqual(cStatus(.ok), zdb_open(dir_z.ptr, "{\"allow_anonymous\":false}", &handle));
    defer zdb_close(handle);

    const rules =
        \\{"can_get":"record.public == true || record.owner == auth.uid","can_list":"record.public == true || record.owner == auth.uid","can_create":"auth.authenticated","can_update":"auth.authenticated"}
    ;
    try testing.expectEqual(cStatus(.ok), zdb_register_policy(handle, "/orgs/$orgId/posts/$postId", rules));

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
    try testing.expectEqual(cStatus(.ok), zdb_mutate_auth(handle, m_frame.ptr, m_frame.len, alice_auth.ptr, alice_auth.len, &out_buf));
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
    try testing.expectEqual(cStatus(.ok), zdb_explain_auth(handle, q_frame.ptr, q_frame.len, bob_auth.ptr, bob_auth.len, &out_buf));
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
    try testing.expectEqual(cStatus(.ok), zdb_explain_auth(handle, q_frame.ptr, q_frame.len, admin_auth.ptr, admin_auth.len, &adm_buf));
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

test "security.c_abi: zdb_query_auth exact-get hides partition revision on RLS-denied or missing path and bounds include_refs" {
    const testing = std.testing;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const dir_z = try std.fmt.allocPrintSentinel(testing.allocator, ".zig-cache/tmp/{s}/cabi_exact_rev", .{&tmp.sub_path}, 0);
    defer testing.allocator.free(dir_z);

    var handle: ?*ZdbHandle = null;
    try testing.expectEqual(cStatus(.ok), zdb_open(dir_z.ptr, "{\"allow_anonymous\":false}", &handle));
    defer zdb_close(handle);

    const rules =
        \\{"can_get":"record.owner == auth.uid","can_list":"record.owner == auth.uid","can_create":"auth.authenticated","can_update":"record.owner == auth.uid"}
    ;
    try testing.expectEqual(cStatus(.ok), zdb_register_policy(handle, "/orgs/$orgId/posts/$postId", rules));

    const alice_auth = "{\"uid\":\"alice\",\"authenticated\":true,\"claims\":{}}";
    const bob_auth = "{\"uid\":\"bob\",\"authenticated\":true,\"claims\":{}}";

    // Seed two Alice-private records (advancing partition revision to 2)
    {
        var ref_bufs: [query.ref_resolver.max_included_targets + 1][48]u8 = undefined;
        var ref_vals: [query.ref_resolver.max_included_targets + 1]Value = undefined;
        for (0..query.ref_resolver.max_included_targets + 1) |i| {
            const s = try std.fmt.bufPrint(&ref_bufs[i], "/orgs/acme/posts/r{d:0>4}", .{i});
            ref_vals[i] = .{ .reference = try Path.parse(s) };
        }
        const doc1 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "links", .value = .{ .array = &ref_vals } },
            .{ .key = "owner", .value = .{ .string = "alice" } },
        });
        defer doc1.deinit(testing.allocator);

        var m1: std.ArrayList(u8) = .empty;
        defer m1.deinit(testing.allocator);
        try wire.writeBytes(&m1, testing.allocator, "alice");
        try wire.writeBytes(&m1, testing.allocator, "m1");
        try wire.writeU64Le(&m1, testing.allocator, 0);
        try m1.append(testing.allocator, 0);
        try m1.append(testing.allocator, @backingInt(MutationOp.set));
        try wire.writeBytes(&m1, testing.allocator, "/orgs/acme/posts/p1");
        try wire.encodeValue(&m1, testing.allocator, doc1);
        try wire.writeU64Le(&m1, testing.allocator, 0);
        try wire.writeU64Le(&m1, testing.allocator, 0);
        const f1 = try wire.encodeFrame(testing.allocator, .mutate_req, 0, 1, m1.items);
        defer testing.allocator.free(f1);
        var out_buf: ZdbBuffer = .{};
        try testing.expectEqual(cStatus(.ok), zdb_mutate_auth(handle, f1.ptr, f1.len, alice_auth.ptr, alice_auth.len, &out_buf));
        zdb_buffer_free(&out_buf);

        const doc2 = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "owner", .value = .{ .string = "alice" } },
        });
        defer doc2.deinit(testing.allocator);
        var m2: std.ArrayList(u8) = .empty;
        defer m2.deinit(testing.allocator);
        try wire.writeBytes(&m2, testing.allocator, "alice");
        try wire.writeBytes(&m2, testing.allocator, "m2");
        try wire.writeU64Le(&m2, testing.allocator, 0);
        try m2.append(testing.allocator, 0);
        try m2.append(testing.allocator, @backingInt(MutationOp.set));
        try wire.writeBytes(&m2, testing.allocator, "/orgs/acme/posts/p2");
        try wire.encodeValue(&m2, testing.allocator, doc2);
        try wire.writeU64Le(&m2, testing.allocator, 0);
        try wire.writeU64Le(&m2, testing.allocator, 0);
        const f2 = try wire.encodeFrame(testing.allocator, .mutate_req, 0, 2, m2.items);
        defer testing.allocator.free(f2);
        try testing.expectEqual(cStatus(.ok), zdb_mutate_auth(handle, f2.ptr, f2.len, alice_auth.ptr, alice_auth.len, &out_buf));
        zdb_buffer_free(&out_buf);
    }

    const buildExactGetFrame = struct {
        fn build(alloc: Allocator, path_s: []const u8, include_ref: ?[]const u8) ![]u8 {
            var q: std.ArrayList(u8) = .empty;
            defer q.deinit(alloc);
            try wire.writeBytes(&q, alloc, path_s);
            try q.append(alloc, 0x20); // exact_get
            try wire.writeU32Le(&q, alloc, 0); // filters
            try wire.writeU32Le(&q, alloc, 0); // order_by
            try wire.writeU32Le(&q, alloc, 0); // projection
            if (include_ref) |rf| {
                try wire.writeU32Le(&q, alloc, 1);
                try wire.writeBytes(&q, alloc, rf);
            } else {
                try wire.writeU32Le(&q, alloc, 0);
            }
            return wire.encodeFrame(alloc, .query_req, 0, 10, q.items);
        }
    }.build;

    // 1. Bob exact-get on RLS-denied `/orgs/acme/posts/p1` -> snapshot_revision == 0, count == 0
    {
        const qf = try buildExactGetFrame(testing.allocator, "/orgs/acme/posts/p1", null);
        defer testing.allocator.free(qf);
        var out_buf: ZdbBuffer = .{};
        try testing.expectEqual(cStatus(.ok), zdb_query_auth(handle, qf.ptr, qf.len, bob_auth.ptr, bob_auth.len, &out_buf));
        defer zdb_buffer_free(&out_buf);
        const raw = out_buf.ptr.?[0..out_buf.len];
        var pos: usize = wire.header_size;
        const snap_rev = try wire.readU64Le(raw, &pos);
        _ = try wire.readU64Le(raw, &pos); // epoch
        const count = try wire.readU64Le(raw, &pos);
        const items_len = try wire.readU32Le(raw, &pos);
        try testing.expectEqual(@as(u64, 0), snap_rev);
        try testing.expectEqual(@as(u64, 0), count);
        try testing.expectEqual(@as(u32, 0), items_len);
    }

    // 2. Bob exact-get on missing `/orgs/acme/posts/missing` -> snapshot_revision == 0, count == 0
    {
        const qf = try buildExactGetFrame(testing.allocator, "/orgs/acme/posts/missing", null);
        defer testing.allocator.free(qf);
        var out_buf: ZdbBuffer = .{};
        try testing.expectEqual(cStatus(.ok), zdb_query_auth(handle, qf.ptr, qf.len, bob_auth.ptr, bob_auth.len, &out_buf));
        defer zdb_buffer_free(&out_buf);
        const raw = out_buf.ptr.?[0..out_buf.len];
        var pos: usize = wire.header_size;
        const snap_rev = try wire.readU64Le(raw, &pos);
        _ = try wire.readU64Le(raw, &pos); // epoch
        const count = try wire.readU64Le(raw, &pos);
        try testing.expectEqual(@as(u64, 0), snap_rev);
        try testing.expectEqual(@as(u64, 0), count);
    }

    // 3. Alice authorized exact-get on `/orgs/acme/posts/p2` -> real snapshot_revision == 2, count == 1
    {
        const qf = try buildExactGetFrame(testing.allocator, "/orgs/acme/posts/p2", null);
        defer testing.allocator.free(qf);
        var out_buf: ZdbBuffer = .{};
        try testing.expectEqual(cStatus(.ok), zdb_query_auth(handle, qf.ptr, qf.len, alice_auth.ptr, alice_auth.len, &out_buf));
        defer zdb_buffer_free(&out_buf);
        const raw = out_buf.ptr.?[0..out_buf.len];
        var pos: usize = wire.header_size;
        const snap_rev = try wire.readU64Le(raw, &pos);
        _ = try wire.readU64Le(raw, &pos); // epoch
        const count = try wire.readU64Le(raw, &pos);
        const items_len = try wire.readU32Le(raw, &pos);
        try testing.expectEqual(@as(u64, 2), snap_rev);
        try testing.expectEqual(@as(u64, 1), count);
        try testing.expectEqual(@as(u32, 1), items_len);
    }

    // 4. Alice exact-get with include_refs exceeding max_included_targets -> `.query_too_expensive`
    {
        const qf = try buildExactGetFrame(testing.allocator, "/orgs/acme/posts/p1", "links");
        defer testing.allocator.free(qf);
        var out_buf: ZdbBuffer = .{};
        try testing.expectEqual(cStatus(.query_too_expensive), zdb_query_auth(handle, qf.ptr, qf.len, alice_auth.ptr, alice_auth.len, &out_buf));
        zdb_buffer_free(&out_buf);
    }
}

test "C-ABI ZdbStatus exports match 32-bit c_int enum ABI" {
    comptime {
        const exports = .{
            zdb_open,
            zdb_mutate,
            zdb_mutate_auth,
            zdb_query,
            zdb_query_auth,
            zdb_explain,
            zdb_explain_auth,
            zdb_get,
            zdb_register_index,
            zdb_register_policy,
            zdb_pull_changes,
            zdb_stats_json,
            zdb_value_compare,
        };
        for (exports) |f| {
            const ret = @typeInfo(@TypeOf(f)).@"fn".return_type.?;
            if (ret != c_int) @compileError("ZdbStatus C-ABI export must return c_int");
        }
    }
}
