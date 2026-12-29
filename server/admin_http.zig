const std = @import("std");
const Allocator = std.mem.Allocator;
const zdb_core = @import("core");
const archive = @import("archive/mod.zig");
const logger = @import("logger.zig");
const http_ws = @import("http_ws.zig");
const http_codec = @import("http_codec.zig");
const json_codec = @import("json_codec.zig");

const model = zdb_core.model;
const codec = zdb_core.codec;
const partition = zdb_core.partition;
const query = zdb_core.query;
const security = zdb_core.security;

const wire = codec.wire_codec;
const wire_payloads = codec.wire_payloads;
const Path = model.Path;
const Value = model.Value;
const Field = model.Field;
const ErrorCode = model.ErrorCode;
const MutationEnvelope = model.MutationEnvelope;
const MutationOp = model.MutationOp;
const IndexDef = model.IndexDef;
const IndexField = model.IndexField;
const IndexKind = model.IndexKind;
const IndexState = model.IndexState;
const SortDirection = model.SortDirection;
const BoundaryRegistry = model.BoundaryRegistry;

const Executor = query.Executor;
const QueryAst = query.QueryAst;
const CostBudget = query.CostBudget;
const AuthContext = security.AuthContext;
const MembershipStore = security.MembershipStore;
const SecurityVersionTracker = security.SecurityVersionTracker;

const ServerRuntime = http_ws.ServerRuntime;
const AdminHttpResult = http_ws.AdminHttpResult;
const AdminSecurityAction = http_ws.AdminSecurityAction;
const SchemaValidationMode = http_ws.SchemaValidationMode;
const isAdminAuth = http_ws.isAdminAuth;
const openArchiveClient = ServerRuntime.openArchiveClient;
const extractQueryParamAlloc = http_codec.extractQueryParamAlloc;
const formatSuggestedIndexJson = wire_payloads.formatSuggestedIndexJson;

const writeJsonString = json_codec.writeJsonString;
const writeModelValueJson = json_codec.writeModelValueJson;
const jsonValueToModelValue = json_codec.jsonValueToModelValue;
const getJsonOptStr = json_codec.getJsonOptStr;
const parseRlsOperationStr = json_codec.parseRlsOperationStr;
const formatRlsExprAlloc = json_codec.formatRlsExprAlloc;
const formatRlsSimulateResp = json_codec.formatRlsSimulateResp;
const parseJsonFilterList = json_codec.parseJsonFilterList;
const parseJsonOptU64 = json_codec.parseJsonOptU64;
const parseFieldTypeStr = json_codec.parseFieldTypeStr;
const buildSchemaMatchPatternAlloc = json_codec.buildSchemaMatchPatternAlloc;

/// Handles dynamic Admin RLS / Membership HTTP endpoints (`POST /admin/rls`,
/// `POST /admin/memberships`, `DELETE /admin/memberships`).
/// Replicates via Raft in multi-node Core mode, or persists atomically via `SecurityCatalog` in standalone mode.
pub fn handleAdminSecurity(
    self: *ServerRuntime,
    allocator: Allocator,
    auth_opt: ?AuthContext,
    action_raw: u8,
    json_body: []const u8,
) !AdminHttpResult {
    const action = std.enums.fromInt(AdminSecurityAction, action_raw) orelse {
        return .{
            .status_code = 400,
            .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"unknown admin action\"}"),
        };
    };

    const requires_admin = switch (action) {
        .register_policy,
        .grant_membership,
        .revoke_membership,
        .register_boundary,
        .create_index,
        .drop_index,
        .upsert_schema_rule,
        .delete_schema_rule,
        .run_gc,
        .trigger_backup,
        .get_schema,
        .simulate_rls,
        => true,
        .json_query, .json_mutate => false,
    };

    if (requires_admin) {
        if (auth_opt) |a| {
            if (!isAdminAuth(a)) {
                return .{
                    .status_code = 403,
                    .body = try allocator.dupe(u8, "{\"error\":\"permission_denied\",\"message\":\"admin privileges required\"}"),
                };
            }
        } else if (!self.config.allow_anonymous_dev) {
            return .{
                .status_code = 403,
                .body = try allocator.dupe(u8, "{\"error\":\"permission_denied\",\"message\":\"authentication required\"}"),
            };
        }
    } else if (auth_opt == null and !self.config.allow_anonymous_dev) {
        return .{
            .status_code = 401,
            .body = try allocator.dupe(u8, "{\"error\":\"permission_denied\",\"message\":\"authentication required\"}"),
        };
    }

    switch (action) {
        .get_schema => return handleGetSchemaJson(self, allocator),
        .create_index => return handleAdminIndexHttp(self, allocator, auth_opt, "POST", "", json_body),
        .drop_index => return handleAdminIndexHttp(self, allocator, auth_opt, "DELETE", "", json_body),
        .upsert_schema_rule => return handleAdminSchemaRulesHttp(self, allocator, auth_opt, "POST", "", json_body),
        .delete_schema_rule => return handleAdminSchemaRulesHttp(self, allocator, auth_opt, "DELETE", "", json_body),
        .run_gc => return handleAdminGcHttp(self, allocator, auth_opt, json_body),
        .trigger_backup => return handleAdminBackupHttp(self, allocator, auth_opt, json_body),
        else => {},
    }

    var parsed = std.json.parseFromSlice(std.json.Value, allocator, json_body, .{}) catch {
        return .{
            .status_code = 400,
            .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid JSON body\"}"),
        };
    };
    defer parsed.deinit();
    if (parsed.value != .object) {
        return .{
            .status_code = 400,
            .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"JSON body must be an object\"}"),
        };
    }
    const obj = parsed.value.object;

    switch (action) {
        .get_schema, .create_index, .drop_index, .upsert_schema_rule, .delete_schema_rule, .run_gc, .trigger_backup => unreachable,
        .register_boundary => {
            const pat = getJsonOptStr(obj, "pattern") orelse {
                return .{
                    .status_code = 400,
                    .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing pattern\"}"),
                };
            };
            const psrc = getJsonOptStr(obj, "partition_source") orelse "default";
            const is_lit = if (obj.get("partition_is_literal")) |v| (v == .bool and v.bool) else false;
            const bvar = getJsonOptStr(obj, "bucket_var");
            const bcount: u32 = if (obj.get("bucket_count")) |v| blk_bc: {
                if (v != .integer or v.integer < 0) {
                    return .{
                        .status_code = 400,
                        .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid bucket_count\"}"),
                    };
                }
                break :blk_bc std.math.cast(u32, v.integer) orelse {
                    return .{
                        .status_code = 400,
                        .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"bucket_count out of range\"}"),
                    };
                };
            } else 0;

            // Validate boundary pattern syntax BEFORE replicating/persisting
            if (pat.len < 2 or pat[0] != '/' or pat[pat.len - 1] == '/' or psrc.len == 0) {
                return .{
                    .status_code = 400,
                    .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid boundary pattern\"}"),
                };
            }

            // Replicate dynamic boundary via Raft Group 0 when consensus is enabled
            if (self.raft_engine) |re| {
                const res = re.proposeAndAwaitAdminCommand(.{
                    .register_boundary = .{
                        .pattern = pat,
                        .partition_source = psrc,
                        .partition_is_literal = is_lit,
                        .bucket_var = bvar,
                        .bucket_count = bcount,
                    },
                }, 5000) catch |err| switch (err) {
                    error.InvalidPattern => return .{
                        .status_code = 400,
                        .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid boundary pattern\"}"),
                    },
                    else => return .{
                        .status_code = 500,
                        .body = try allocator.dupe(u8, "{\"error\":\"internal_error\"}"),
                    },
                };
                switch (res) {
                    .applied => {},
                    .not_leader => return .{
                        .status_code = 503,
                        .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}"),
                    },
                    .timeout => return .{
                        .status_code = 504,
                        .body = try allocator.dupe(u8, "{\"error\":\"timeout\",\"message\":\"raft boundary replication timeout\"}"),
                    },
                }
            } else {
                self.lockEngineExclusiveDrained();
                defer self.unlockEngineExclusive();
                // Validate by parsing in a scratch registry BEFORE persisting to LSM
                var check_reg = model.BoundaryRegistry.init(allocator);
                defer check_reg.deinit();
                check_reg.addRule(pat, psrc, is_lit, bvar, bcount) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return .{
                        .status_code = 400,
                        .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid boundary pattern\"}"),
                    },
                };
                _ = try partition.SecurityCatalog.persistBoundary(
                    allocator,
                    &self.lsm,
                    pat,
                    psrc,
                    is_lit,
                    bvar,
                    bcount,
                    self.partition_engine.sync_wal,
                );
                try self.boundaries.addOrReplaceRule(pat, psrc, is_lit, bvar, bcount);
            }
            var jout: std.ArrayList(u8) = .empty;
            defer jout.deinit(allocator);
            try jout.appendSlice(allocator, "{\"ok\":true,\"pattern\":");
            try writeJsonString(&jout, allocator, pat);
            try jout.append(allocator, '}');
            return .{ .status_code = 200, .body = try jout.toOwnedSlice(allocator) };
        },
        .json_query => return handleJsonQuery(self, allocator, auth_opt, obj),
        .json_mutate => return handleJsonMutate(self, allocator, auth_opt, obj),
        .simulate_rls => return handleRlsSimulate(self, allocator, obj),
        .register_policy => {
            const pat = getJsonOptStr(obj, "pattern") orelse {
                return .{
                    .status_code = 400,
                    .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing pattern\"}"),
                };
            };
            const raw_pol = security.RawPolicy{
                .pattern = pat,
                .can_get = getJsonOptStr(obj, "can_get"),
                .can_list = getJsonOptStr(obj, "can_list"),
                .can_create = getJsonOptStr(obj, "can_create"),
                .can_update = getJsonOptStr(obj, "can_update"),
                .can_delete = getJsonOptStr(obj, "can_delete"),
            };
            // Validate policy expression syntax before touching Raft or LSM
            var compiled = security.CompiledPolicy.compile(allocator, raw_pol) catch {
                return .{
                    .status_code = 400,
                    .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid RLS policy expression\"}"),
                };
            };
            compiled.deinit(allocator);

            if (self.raft_engine) |re| {
                const res = re.proposeAndAwaitAdminCommand(.{
                    .register_policy = .{
                        .partition_id = "__catalog__",
                        .policy = raw_pol,
                    },
                }, 5000) catch {
                    return .{
                        .status_code = 500,
                        .body = try allocator.dupe(u8, "{\"error\":\"internal_error\",\"message\":\"raft proposal failed\"}"),
                    };
                };
                return switch (res) {
                    .applied => .{
                        .status_code = 200,
                        .body = try std.fmt.allocPrint(allocator, "{{\"ok\":true,\"security_version\":{d}}}", .{self.security_tracker.currentVersion()}),
                    },
                    .not_leader => .{
                        .status_code = 503,
                        .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}"),
                    },
                    .timeout => .{
                        .status_code = 504,
                        .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}"),
                    },
                };
            }

            self.lockEngineExclusiveDrained();
            self.rls.registerPolicy(raw_pol) catch {
                self.unlockEngineExclusive();
                return .{
                    .status_code = 400,
                    .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"failed to register policy\"}"),
                };
            };
            const ev = self.membership_store.recordRuleUpdate(pat) catch |err| {
                self.unlockEngineExclusive();
                return err;
            };
            _ = partition.SecurityCatalog.persistPolicy(
                allocator,
                &self.lsm,
                raw_pol,
                ev.new_security_version,
                self.partition_engine.sync_wal,
            ) catch |err| {
                self.unlockEngineExclusive();
                return err;
            };
            self.realtime_engine.onRevocation(ev) catch {};
            self.unlockEngineExclusive();
            self.broadcastPendingDeltas();
            return .{
                .status_code = 200,
                .body = try std.fmt.allocPrint(allocator, "{{\"ok\":true,\"security_version\":{d}}}", .{ev.new_security_version}),
            };
        },
        .grant_membership => {
            const org_id = getJsonOptStr(obj, "org_id") orelse {
                return .{
                    .status_code = 400,
                    .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing org_id\"}"),
                };
            };
            const uid = getJsonOptStr(obj, "uid") orelse {
                return .{
                    .status_code = 400,
                    .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing uid\"}"),
                };
            };
            const role = getJsonOptStr(obj, "role") orelse "member";

            if (self.raft_engine) |re| {
                const res = re.proposeAndAwaitAdminCommand(.{
                    .grant_membership = .{
                        .partition_id = "__catalog__",
                        .org_id = org_id,
                        .uid = uid,
                        .role = role,
                    },
                }, 5000) catch {
                    return .{
                        .status_code = 500,
                        .body = try allocator.dupe(u8, "{\"error\":\"internal_error\",\"message\":\"raft proposal failed\"}"),
                    };
                };
                return switch (res) {
                    .applied => .{
                        .status_code = 200,
                        .body = try std.fmt.allocPrint(allocator, "{{\"ok\":true,\"security_version\":{d}}}", .{self.security_tracker.currentVersion()}),
                    },
                    .not_leader => .{
                        .status_code = 503,
                        .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}"),
                    },
                    .timeout => .{
                        .status_code = 504,
                        .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}"),
                    },
                };
            }

            self.lockEngineExclusiveDrained();
            const ev = self.membership_store.grantMembership(org_id, uid, role) catch |err| {
                self.unlockEngineExclusive();
                return err;
            };
            _ = partition.SecurityCatalog.persistGrantMembership(
                allocator,
                &self.lsm,
                org_id,
                uid,
                role,
                ev.new_security_version,
                self.partition_engine.sync_wal,
            ) catch |err| {
                self.unlockEngineExclusive();
                return err;
            };
            self.realtime_engine.onRevocation(ev) catch {};
            self.unlockEngineExclusive();
            self.broadcastPendingDeltas();
            return .{
                .status_code = 200,
                .body = try std.fmt.allocPrint(allocator, "{{\"ok\":true,\"security_version\":{d}}}", .{ev.new_security_version}),
            };
        },
        .revoke_membership => {
            const org_id = getJsonOptStr(obj, "org_id") orelse {
                return .{
                    .status_code = 400,
                    .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing org_id\"}"),
                };
            };
            const uid = getJsonOptStr(obj, "uid") orelse {
                return .{
                    .status_code = 400,
                    .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing uid\"}"),
                };
            };

            if (self.raft_engine) |re| {
                const res = re.proposeAndAwaitAdminCommand(.{
                    .revoke_membership = .{
                        .partition_id = "__catalog__",
                        .org_id = org_id,
                        .uid = uid,
                    },
                }, 5000) catch {
                    return .{
                        .status_code = 500,
                        .body = try allocator.dupe(u8, "{\"error\":\"internal_error\",\"message\":\"raft proposal failed\"}"),
                    };
                };
                return switch (res) {
                    .applied => .{
                        .status_code = 200,
                        .body = try std.fmt.allocPrint(allocator, "{{\"ok\":true,\"security_version\":{d}}}", .{self.security_tracker.currentVersion()}),
                    },
                    .not_leader => .{
                        .status_code = 503,
                        .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}"),
                    },
                    .timeout => .{
                        .status_code = 504,
                        .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}"),
                    },
                };
            }

            self.lockEngineExclusiveDrained();
            const ev = self.membership_store.revokeMembership(org_id, uid) catch |err| {
                self.unlockEngineExclusive();
                return err;
            };
            _ = partition.SecurityCatalog.persistRevokeMembership(
                allocator,
                &self.lsm,
                org_id,
                uid,
                ev.new_security_version,
                self.partition_engine.sync_wal,
            ) catch |err| {
                self.unlockEngineExclusive();
                return err;
            };
            self.realtime_engine.onRevocation(ev) catch {};
            self.unlockEngineExclusive();
            self.broadcastPendingDeltas();
            return .{
                .status_code = 200,
                .body = try std.fmt.allocPrint(allocator, "{{\"ok\":true,\"security_version\":{d}}}", .{ev.new_security_version}),
            };
        },
    }
}

fn appendIndexesJsonLocked(self: *ServerRuntime, out: *std.ArrayList(u8), allocator: Allocator) Allocator.Error!void {
    try out.append(allocator, '[');
    const defs = try self.partition_engine.index_mgr.listIndexesAlloc(allocator);
    defer allocator.free(defs);
    for (defs, 0..) |d, i| {
        if (i > 0) try out.append(allocator, ',');
        try out.print(allocator, "{{\"id\":{d},\"name\":", .{d.id});
        try writeJsonString(out, allocator, d.name);
        try out.appendSlice(allocator, ",\"collection_pattern\":");
        try writeJsonString(out, allocator, d.collection_pattern);
        try out.print(allocator, ",\"kind\":\"{s}\",\"state\":\"{s}\",\"fields\":[", .{ @tagName(d.kind), @tagName(d.state) });
        for (d.fields, 0..) |f, fi| {
            if (fi > 0) try out.append(allocator, ',');
            try out.appendSlice(allocator, "{\"name\":");
            try writeJsonString(out, allocator, f.name);
            try out.print(allocator, ",\"direction\":\"{s}\"}}", .{@tagName(f.direction)});
        }
        try out.append(allocator, ']');
        if (d.kind == .vector) {
            try out.print(allocator, ",\"dimensions\":{d},\"metric\":\"{s}\",\"m\":{d},\"ef_construction\":{d}", .{
                d.vector_dims,
                @tagName(d.vector_metric),
                d.vector_m,
                d.vector_ef_construction,
            });
        } else if (d.kind == .geo) {
            try out.print(allocator, ",\"geo_curve\":\"{s}\",\"geo_min_level\":{d},\"geo_max_level\":{d}", .{
                @tagName(d.geo_curve),
                d.geo_min_level,
                d.geo_max_level,
            });
        }
        if (d.collection_group) {
            try out.appendSlice(allocator, ",\"collection_group\":true");
        }
        try out.append(allocator, '}');
    }
    try out.append(allocator, ']');
}

fn appendSchemasJsonLocked(self: *ServerRuntime, out: *std.ArrayList(u8), allocator: Allocator) Allocator.Error!void {
    const rules = try self.partition_engine.listSchemaRulesAlloc(allocator);
    defer allocator.free(rules);
    try out.append(allocator, '[');
    for (rules, 0..) |rule, i| {
        if (i > 0) try out.append(allocator, ',');
        try out.appendSlice(allocator, "{\"collection_pattern\":");
        try writeJsonString(out, allocator, rule.collection_pattern);
        try out.print(allocator, ",\"mode\":\"{s}\",\"strict_fields\":{s},\"fields\":[", .{
            rule.mode.toString(),
            if (rule.strict_fields) "true" else "false",
        });
        for (rule.fields, 0..) |f, fi| {
            if (fi > 0) try out.append(allocator, ',');
            try out.appendSlice(allocator, "{\"name\":");
            try writeJsonString(out, allocator, f.name);
            try out.print(allocator, ",\"type\":\"{s}\",\"required\":{s},\"nullable\":{s}}}", .{
                @tagName(f.field_type),
                if (f.required) "true" else "false",
                if (f.nullable) "true" else "false",
            });
        }
        try out.appendSlice(allocator, "]}");
    }
    try out.append(allocator, ']');
}

fn appendIndexJobsJsonLocked(self: *const ServerRuntime, out: *std.ArrayList(u8), allocator: Allocator) Allocator.Error!void {
    try out.append(allocator, '[');
    const jobs = try self.online_index_builder.allJobProgressAlloc(allocator);
    defer allocator.free(jobs);
    for (jobs, 0..) |job, i| {
        if (i > 0) try out.append(allocator, ',');
        try out.appendSlice(allocator, "{\"partition_id\":");
        try writeJsonString(out, allocator, job.partition_id);
        try out.print(
            allocator,
            ",\"index_id\":{d},\"state\":\"{s}\",\"scanned_records\":{d},\"indexed_entries\":{d},\"replayed_events\":{d},\"snapshot_revision\":{d},\"replay_revision\":{d},\"retries\":{d},\"error_name\":",
            .{
                job.index_id,
                @tagName(job.state),
                job.scanned_records,
                job.indexed_entries,
                job.replayed_events,
                job.snapshot_revision,
                job.replay_revision,
                job.retries,
            },
        );
        if (job.error_name) |en| {
            try writeJsonString(out, allocator, en);
        } else {
            try out.appendSlice(allocator, "null");
        }
        try out.append(allocator, '}');
    }
    try out.append(allocator, ']');
}

/// Read-only interactive RLS policy simulator (`POST /admin/rls/simulate`).
/// Runs the real `RlsEngine` / `rls_compiler` without mutating any storage or catalog state.
fn handleRlsSimulate(self: *ServerRuntime, allocator: Allocator, obj: std.json.ObjectMap) !AdminHttpResult {
    const path_str = getJsonOptStr(obj, "path") orelse {
        return .{
            .status_code = 400,
            .body = try formatRlsSimulateResp(allocator, false, null, null, "missing path"),
        };
    };
    const path = Path.parse(path_str) catch {
        return .{
            .status_code = 400,
            .body = try formatRlsSimulateResp(allocator, false, null, null, "invalid path"),
        };
    };

    const op_str = getJsonOptStr(obj, "operation") orelse "get";
    const op = parseRlsOperationStr(op_str) catch {
        return .{
            .status_code = 400,
            .body = try formatRlsSimulateResp(allocator, false, null, null, "invalid operation (expected get, list, create, update, or delete)"),
        };
    };

    // Parse simulated AuthContext (null or omitted => anonymous)
    const sec_ver = self.security_tracker.currentVersion();
    var sim_auth: AuthContext = AuthContext.anonymous(sec_ver);
    var owns_sim_auth = false;
    defer if (owns_sim_auth) sim_auth.deinit(allocator);

    if (obj.get("auth")) |av| {
        if (av != .null) {
            if (av != .object) {
                return .{
                    .status_code = 400,
                    .body = try formatRlsSimulateResp(allocator, false, null, null, "auth must be an object or null"),
                };
            }
            const uid_str = getJsonOptStr(av.object, "uid") orelse "";
            const authenticated = if (av.object.get("authenticated")) |auth_b|
                (auth_b == .bool and auth_b.bool)
            else
                (uid_str.len > 0);

            var claim_fields: std.ArrayList(Field) = .empty;
            defer {
                for (claim_fields.items) |cf| {
                    allocator.free(cf.key);
                    cf.value.deinit(allocator);
                }
                claim_fields.deinit(allocator);
            }

            var has_role_claim = false;
            var has_roles_claim = false;
            if (av.object.get("claims")) |cv| {
                if (cv != .null) {
                    if (cv != .object) {
                        return .{
                            .status_code = 400,
                            .body = try formatRlsSimulateResp(allocator, false, null, null, "auth.claims must be an object"),
                        };
                    }
                    var cit = cv.object.iterator();
                    while (cit.next()) |ce| {
                        if (std.mem.eql(u8, ce.key_ptr.*, "role")) has_role_claim = true;
                        if (std.mem.eql(u8, ce.key_ptr.*, "roles")) has_roles_claim = true;
                        const v = jsonValueToModelValue(allocator, ce.value_ptr.*) catch {
                            return .{
                                .status_code = 400,
                                .body = try formatRlsSimulateResp(allocator, false, null, null, "invalid auth.claims value"),
                            };
                        };
                        errdefer v.deinit(allocator);
                        const k = try allocator.dupe(u8, ce.key_ptr.*);
                        errdefer allocator.free(k);
                        try claim_fields.append(allocator, .{ .key = k, .value = v });
                    }
                }
            }
            if (!has_role_claim) {
                if (getJsonOptStr(av.object, "role")) |role_str| {
                    const k = try allocator.dupe(u8, "role");
                    errdefer allocator.free(k);
                    const v = Value{ .string = try allocator.dupe(u8, role_str) };
                    errdefer v.deinit(allocator);
                    try claim_fields.append(allocator, .{ .key = k, .value = v });
                }
            }
            if (!has_roles_claim) {
                if (av.object.get("roles")) |rv| {
                    if (rv == .array) {
                        const v = jsonValueToModelValue(allocator, rv) catch {
                            return .{
                                .status_code = 400,
                                .body = try formatRlsSimulateResp(allocator, false, null, null, "invalid auth.roles value"),
                            };
                        };
                        errdefer v.deinit(allocator);
                        const k = try allocator.dupe(u8, "roles");
                        errdefer allocator.free(k);
                        try claim_fields.append(allocator, .{ .key = k, .value = v });
                    }
                }
            }

            const uid_dup = try allocator.dupe(u8, uid_str);
            errdefer allocator.free(uid_dup);
            const claims_val = try model.buildCanonicalObject(allocator, claim_fields.items);
            sim_auth = .{
                .uid = uid_dup,
                .claims = claims_val,
                .security_version = sec_ver,
                .authenticated = authenticated,
            };
            owns_sim_auth = true;
        }
    }

    // Parse optional `record` and `new_record`
    var rec_opt: ?Value = null;
    defer if (rec_opt) |v| v.deinit(allocator);
    if (obj.get("record")) |rv| {
        if (rv != .null) {
            rec_opt = jsonValueToModelValue(allocator, rv) catch {
                return .{
                    .status_code = 400,
                    .body = try formatRlsSimulateResp(allocator, false, null, null, "invalid record JSON"),
                };
            };
        }
    }

    var new_rec_opt: ?Value = null;
    defer if (new_rec_opt) |v| v.deinit(allocator);
    if (obj.get("new_record")) |nrv| {
        if (nrv != .null) {
            new_rec_opt = jsonValueToModelValue(allocator, nrv) catch {
                return .{
                    .status_code = 400,
                    .body = try formatRlsSimulateResp(allocator, false, null, null, "invalid new_record JSON"),
                };
            };
        }
    }

    // Parse optional ephemeral `memberships` override (zero mutation to live store)
    var temp_tracker = SecurityVersionTracker.init(1);
    var temp_members = MembershipStore.init(allocator, &temp_tracker);
    defer temp_members.deinit();
    var use_override_memberships = false;

    if (obj.get("memberships")) |mv| {
        if (mv != .null) {
            if (mv != .array) {
                return .{
                    .status_code = 400,
                    .body = try formatRlsSimulateResp(allocator, false, null, null, "memberships must be an array"),
                };
            }
            use_override_memberships = true;
            for (mv.array.items) |item| {
                if (item != .object) {
                    return .{
                        .status_code = 400,
                        .body = try formatRlsSimulateResp(allocator, false, null, null, "memberships entries must be objects"),
                    };
                }
                const m_org = getJsonOptStr(item.object, "org_id") orelse {
                    return .{
                        .status_code = 400,
                        .body = try formatRlsSimulateResp(allocator, false, null, null, "membership entry missing org_id"),
                    };
                };
                const m_uid = getJsonOptStr(item.object, "uid") orelse {
                    return .{
                        .status_code = 400,
                        .body = try formatRlsSimulateResp(allocator, false, null, null, "membership entry missing uid"),
                    };
                };
                const m_role = getJsonOptStr(item.object, "role") orelse "member";
                _ = try temp_members.grantMembership(m_org, m_uid, m_role);
            }
        }
    }

    const old_for_op: ?Value = switch (op) {
        .get, .list, .update, .delete => rec_opt,
        .create => null,
    };
    const new_for_op: ?Value = switch (op) {
        .create, .update => new_rec_opt,
        .get, .list, .delete => null,
    };

    const inline_expr_opt = getJsonOptStr(obj, "expression");
    const explicit_pattern_opt = getJsonOptStr(obj, "pattern");

    self.lockEngineShared();
    defer self.unlockEngineShared();

    const mem_lookup: security.MembershipLookup = if (use_override_memberships)
        temp_members.lookup()
    else
        self.membership_store.lookup();

    // Mode A: Inline CEL expression compiled & evaluated on the fly
    if (inline_expr_opt) |expr_str| {
        if (expr_str.len > 0) {
            var matched_pat_owned: ?[]u8 = null;
            defer if (matched_pat_owned) |mp| allocator.free(mp);
            const resolved_pat: ?[]const u8 = if (explicit_pattern_opt) |ep|
                (if (ep.len > 0) ep else null)
            else if (if (op == .list) self.rls.findPolicyForList(path) else self.rls.findPolicyForPath(path)) |pol|
                pol.pattern
            else blk_b: {
                if (self.boundaries.resolve(allocator, path)) |rb| {
                    defer rb.deinit(allocator);
                    matched_pat_owned = try allocator.dupe(u8, rb.rule_pattern);
                    break :blk_b matched_pat_owned;
                } else |_| break :blk_b null;
            };

            const compiled = security.CompiledRule.compile(allocator, expr_str) catch |err| {
                return .{
                    .status_code = 200,
                    .body = try formatRlsSimulateResp(allocator, false, resolved_pat, expr_str, @errorName(err)),
                };
            };
            defer compiled.deinit(allocator);

            const path_vars = if (resolved_pat) |pat|
                try security.extractPathVarsAlloc(allocator, pat, path)
            else
                try allocator.alloc(security.PathVar, 0);
            defer allocator.free(path_vars);

            const allowed = compiled.evaluate(sim_auth, path_vars, old_for_op, new_for_op, mem_lookup);
            return .{
                .status_code = 200,
                .body = try formatRlsSimulateResp(allocator, allowed, resolved_pat, expr_str, null),
            };
        }
    }

    // Mode B: Evaluate against the live compiled `RlsEngine` policy
    const policy = (if (op == .list) self.rls.findPolicyForList(path) else self.rls.findPolicyForPath(path)) orelse {
        return .{
            .status_code = 200,
            .body = try formatRlsSimulateResp(allocator, false, null, null, null),
        };
    };
    const rule = policy.ruleFor(op) orelse {
        return .{
            .status_code = 200,
            .body = try formatRlsSimulateResp(allocator, false, policy.pattern, null, null),
        };
    };

    const rendered_expr = try formatRlsExprAlloc(allocator, &rule.root);
    defer allocator.free(rendered_expr);

    const allowed = self.rls.evaluate(op, path, sim_auth, old_for_op, new_for_op, mem_lookup);
    return .{
        .status_code = 200,
        .body = try formatRlsSimulateResp(allocator, allowed, policy.pattern, rendered_expr, null),
    };
}

fn handleGetSchemaJson(self: *ServerRuntime, allocator: Allocator) !AdminHttpResult {
    self.lockEngineShared();
    defer self.unlockEngineShared();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.print(allocator, "{{\"security_version\":{d},\"dev_mode\":{s},\"unindexed_scan_threshold\":{d},\"boundaries\":[", .{
        self.security_tracker.currentVersion(),
        if (self.config.dev_mode) "true" else "false",
        self.config.unindexed_scan_threshold,
    });
    for (self.boundaries.rules.items, 0..) |r, i| {
        if (i > 0) try out.append(allocator, ',');
        try out.appendSlice(allocator, "{\"pattern\":");
        try writeJsonString(&out, allocator, r.pattern);
        try out.appendSlice(allocator, ",\"partition_source\":");
        try writeJsonString(&out, allocator, r.partition_source);
        try out.print(allocator, ",\"partition_is_literal\":{s},\"bucket_count\":{d}}}", .{
            if (r.partition_is_literal) "true" else "false",
            r.bucket_count,
        });
    }
    try out.appendSlice(allocator, "],\"indexes\":");
    try appendIndexesJsonLocked(self, &out, allocator);

    // Bounded live record scan for auto-boundary collection discovery (max 5000 records, 200 distinct collections)
    const max_discover_records: usize = 5000;
    const max_discover_collections: usize = 200;
    var col_counts: std.StringHashMapUnmanaged(usize) = .empty;
    defer {
        var kit = col_counts.keyIterator();
        while (kit.next()) |k| allocator.free(k.*);
        col_counts.deinit(allocator);
    }

    const rec_start = [_]u8{@backingInt(codec.storage_codec.KeyFamily.record)};
    const rec_end = [_]u8{@backingInt(codec.storage_codec.KeyFamily.record) + 1};
    if (self.lsm.iterator(&rec_start, &rec_end, null)) |it_val| {
        var it = it_val;
        defer it.deinit();
        var scratch_arena = std.heap.ArenaAllocator.init(allocator);
        defer scratch_arena.deinit();
        var scanned: usize = 0;
        while (scanned < max_discover_records) {
            const kv = (it.next() catch break) orelse break;
            scanned += 1;
            _ = scratch_arena.reset(.retain_capacity);
            const scratch = scratch_arena.allocator();
            var kpos: usize = 1;
            const pid = codec.storage_codec.decodeBytes(kv.key, &kpos, scratch) catch continue;
            const raw_path = codec.storage_codec.decodeBytes(kv.key, &kpos, scratch) catch continue;
            const p = Path.parse(raw_path) catch continue;
            const rec = codec.storage_codec.decodeRecordValue(scratch, pid, p, kv.value) catch continue;
            if (rec.deleted) continue;
            const parent = p.parent() orelse continue;
            if (parent.isRoot()) continue;
            if (col_counts.getPtr(parent.bytes)) |cnt| {
                cnt.* += 1;
            } else if (col_counts.count() < max_discover_collections) {
                const dup_col = try allocator.dupe(u8, parent.bytes);
                errdefer allocator.free(dup_col);
                try col_counts.put(allocator, dup_col, 1);
            }
        }
    } else |_| {}

    const ColEntry = struct { path: []const u8, count: usize };
    var sorted_cols: std.ArrayList(ColEntry) = .empty;
    defer sorted_cols.deinit(allocator);
    {
        var cit = col_counts.iterator();
        while (cit.next()) |entry| {
            try sorted_cols.append(allocator, .{ .path = entry.key_ptr.*, .count = entry.value_ptr.* });
        }
        std.mem.sort(ColEntry, sorted_cols.items, {}, struct {
            fn lessThan(_: void, a: ColEntry, b: ColEntry) bool {
                return std.mem.order(u8, a.path, b.path) == .lt;
            }
        }.lessThan);
    }

    try out.appendSlice(allocator, ",\"collections\":[");
    for (sorted_cols.items, 0..) |ce, ci| {
        if (ci > 0) try out.append(allocator, ',');
        try out.appendSlice(allocator, "{\"path\":");
        try writeJsonString(&out, allocator, ce.path);
        try out.print(allocator, ",\"count\":{d}}}", .{ce.count});
    }
    try out.appendSlice(allocator, "],\"schemas\":");
    try appendSchemasJsonLocked(self, &out, allocator);
    try out.appendSlice(allocator, ",\"index_jobs\":");
    try appendIndexJobsJsonLocked(self, &out, allocator);
    try out.append(allocator, '}');
    return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
}

fn handleJsonQuery(self: *ServerRuntime, allocator: Allocator, auth: ?AuthContext, obj: std.json.ObjectMap) !AdminHttpResult {
    // Parse optional collection_group (string shorthand `"comments"` or object `{ collection_id, scope_prefix?, min_depth?, max_depth? }`)
    var cg_opt: ?query.ast.CollectionGroupSpec = null;
    if (obj.get("collection_group")) |cgv| {
        if (cgv != .null) {
            if (cgv == .string) {
                if (!model.BoundaryRegistry.isValidCollectionGroupId(cgv.string)) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid collection_group collection_id\"}") };
                }
                cg_opt = .{ .collection_id = cgv.string };
            } else if (cgv == .object) {
                const cid = getJsonOptStr(cgv.object, "collection_id") orelse getJsonOptStr(cgv.object, "id") orelse {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"collection_group requires collection_id\"}") };
                };
                if (!model.BoundaryRegistry.isValidCollectionGroupId(cid)) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid collection_group collection_id\"}") };
                }
                var scope_opt: ?Path = null;
                if (getJsonOptStr(cgv.object, "scope_prefix")) |sp_s| {
                    if (sp_s.len > 0) {
                        scope_opt = Path.parse(sp_s) catch {
                            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_path\",\"message\":\"invalid collection_group scope_prefix\"}") };
                        };
                    }
                }
                var min_d: ?u16 = null;
                if (cgv.object.get("min_depth")) |dv| {
                    if (dv != .null) {
                        if (dv != .integer or dv.integer < 2 or dv.integer > 32) {
                            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"min_depth must be 2..32\"}") };
                        }
                        min_d = @intCast(dv.integer);
                    }
                }
                var max_d: ?u16 = null;
                if (cgv.object.get("max_depth")) |dv| {
                    if (dv != .null) {
                        if (dv != .integer or dv.integer < 2 or dv.integer > 32) {
                            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"max_depth must be 2..32\"}") };
                        }
                        max_d = @intCast(dv.integer);
                    }
                }
                cg_opt = .{
                    .collection_id = cid,
                    .scope_prefix = scope_opt,
                    .min_depth = min_d,
                    .max_depth = max_d,
                };
            } else {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"collection_group must be a string or object\"}") };
            }
        }
    }

    const col_str = getJsonOptStr(obj, "collection") orelse (if (cg_opt != null) "/" else {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing collection\"}") };
    });
    const col_path = Path.parse(col_str) catch {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_path\",\"message\":\"invalid collection path\"}") };
    };

    const caller_is_admin = if (auth) |a| isAdminAuth(a) else self.config.allow_anonymous_dev;

    const max_query_filters = query.max_query_filters;
    const max_query_order_by = query.max_query_order_by;
    const max_query_or_groups = query.max_query_or_groups;
    const max_query_includes = query.max_query_includes;
    const max_query_projections = query.max_query_projections;
    const max_query_projection_bytes = query.max_query_projection_bytes;

    // Parse filters
    var filter_list: std.ArrayList(wire.QueryFilter) = .empty;
    defer {
        for (filter_list.items) |f| {
            allocator.free(f.field);
            f.value.deinit(allocator);
        }
        filter_list.deinit(allocator);
    }
    if (obj.get("filters")) |fv| {
        if (fv != .null) {
            if (fv != .array) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"filters must be an array\"}") };
            }
            if (fv.array.items.len > max_query_filters) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"too many filters (max 64)\"}") };
            }
            parseJsonFilterList(allocator, fv.array, &filter_list) catch {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"malformed filter entry\"}") };
            };
        }
    }

    // Parse or_groups
    var or_groups_storage: std.ArrayList([]wire.QueryFilter) = .empty;
    defer {
        for (or_groups_storage.items) |grp| {
            for (grp) |f| {
                allocator.free(f.field);
                f.value.deinit(allocator);
            }
            allocator.free(grp);
        }
        or_groups_storage.deinit(allocator);
    }
    var or_groups_slices: std.ArrayList([]const wire.QueryFilter) = .empty;
    defer or_groups_slices.deinit(allocator);
    if (obj.get("or_groups")) |ogv| {
        if (ogv != .null) {
            if (ogv != .array) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"or_groups must be an array\"}") };
            }
            if (ogv.array.items.len > max_query_or_groups) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"too many or_groups (max 16)\"}") };
            }
            for (ogv.array.items) |grp_jv| {
                if (grp_jv != .array) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"or_groups entries must be filter arrays\"}") };
                }
                if (grp_jv.array.items.len > max_query_filters) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"too many filters in or_group (max 64)\"}") };
                }
                var g_list: std.ArrayList(wire.QueryFilter) = .empty;
                defer {
                    for (g_list.items) |f| {
                        allocator.free(f.field);
                        f.value.deinit(allocator);
                    }
                    g_list.deinit(allocator);
                }
                parseJsonFilterList(allocator, grp_jv.array, &g_list) catch {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"malformed or_groups filter\"}") };
                };
                try or_groups_storage.ensureUnusedCapacity(allocator, 1);
                try or_groups_slices.ensureUnusedCapacity(allocator, 1);
                const owned = try g_list.toOwnedSlice(allocator);
                or_groups_storage.appendAssumeCapacity(owned);
                or_groups_slices.appendAssumeCapacity(owned);
            }
        }
    }

    // Parse fulltext
    var fulltext_opt: ?query.ast.FulltextQuery = null;
    if (obj.get("fulltext")) |ftv| {
        if (ftv != .null) {
            if (ftv != .object) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"fulltext must be an object\"}") };
            }
            const text_str = getJsonOptStr(ftv.object, "text") orelse getJsonOptStr(ftv.object, "query") orelse {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"fulltext requires text\"}") };
            };
            if (text_str.len > 4096) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"query_too_expensive\",\"message\":\"fulltext query text exceeds max bytes (4096)\"}") };
            }
            const field_str = getJsonOptStr(ftv.object, "field");
            if (field_str) |fs| {
                if (fs.len > 256) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"query_too_expensive\",\"message\":\"fulltext field name exceeds max bytes (256)\"}") };
                }
            }
            const mode_str = getJsonOptStr(ftv.object, "match_mode") orelse "all";
            const match_mode: query.ast.FulltextMatchMode = if (std.ascii.eqlIgnoreCase(mode_str, "any") or std.ascii.eqlIgnoreCase(mode_str, "any_term"))
                .any_term
            else
                .all_terms;
            fulltext_opt = .{
                .field = if (field_str) |fs| (if (fs.len > 0) fs else null) else null,
                .text = text_str,
                .match_mode = match_mode,
            };
        }
    }

    // Parse order_by
    var order_list: std.ArrayList(wire.QueryOrderBy) = .empty;
    defer order_list.deinit(allocator);
    if (obj.get("order_by")) |obv| {
        if (obv != .null) {
            if (obv != .array) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"order_by must be an array\"}") };
            }
            if (obv.array.items.len > max_query_order_by) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"too many order_by clauses (max 16)\"}") };
            }
            for (obv.array.items) |item| {
                if (item != .object) continue;
                const fname = getJsonOptStr(item.object, "field") orelse continue;
                const dir_str = getJsonOptStr(item.object, "direction") orelse "asc";
                const dir: SortDirection = if (std.ascii.eqlIgnoreCase(dir_str, "desc")) .desc else .asc;
                try order_list.append(allocator, .{ .field = fname, .direction = dir });
            }
        }
    }

    // Parse optional include_refs / includes with hard cap
    var include_list: std.ArrayList([]const u8) = .empty;
    defer include_list.deinit(allocator);
    if (obj.get("include_refs") orelse obj.get("includes") orelse obj.get("include")) |incv| {
        if (incv != .null) {
            if (incv != .array) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"includes must be an array\"}") };
            }
            if (incv.array.items.len > max_query_includes) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"too many includes (max 16)\"}") };
            }
            for (incv.array.items) |item| {
                if (item != .string) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"includes entries must be strings\"}") };
                }
                try include_list.append(allocator, item.string);
            }
        }
    }

    // Parse optional projection / projections / select with hard count & byte caps
    var projection_list: std.ArrayList([]const u8) = .empty;
    defer projection_list.deinit(allocator);
    if (obj.get("projection") orelse obj.get("projections") orelse obj.get("select")) |pv| {
        if (pv != .null) {
            if (pv != .array) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"projection must be an array\"}") };
            }
            if (pv.array.items.len > max_query_projections) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"too many projection fields (max 64)\"}") };
            }
            var proj_bytes: usize = 0;
            for (pv.array.items) |item| {
                if (item != .string) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"projection entries must be strings\"}") };
                }
                proj_bytes = std.math.add(usize, proj_bytes, item.string.len) catch {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"projection field names exceed max bytes (4096)\"}") };
                };
                if (proj_bytes > max_query_projection_bytes) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"projection field names exceed max bytes (4096)\"}") };
                }
                try projection_list.append(allocator, item.string);
            }
        }
    }

    // Parse optional vector similarity query
    var vector_opt: ?query.ast.VectorQuery = null;
    var vector_vals_owned: ?[]f32 = null;
    defer if (vector_vals_owned) |vv| allocator.free(vv);
    if (obj.get("vector")) |vv| {
        if (vv != .null) {
            if (vv != .object) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"vector must be an object\"}") };
            }
            const vfield = getJsonOptStr(vv.object, "field") orelse {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"vector requires field\"}") };
            };
            if (vfield.len == 0 or vfield.len > query.ast.max_vector_field_bytes) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"vector field must be 1..256 bytes\"}") };
            }
            const vals_jv = vv.object.get("values") orelse vv.object.get("query") orelse {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"vector requires values array\"}") };
            };
            if (vals_jv != .array or vals_jv.array.items.len == 0 or vals_jv.array.items.len > query.ast.max_vector_dimensions) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"vector values must be a non-empty array of 1..4096 finite numbers\"}") };
            }
            const vals = try allocator.alloc(f32, vals_jv.array.items.len);
            errdefer allocator.free(vals);
            for (vals_jv.array.items, 0..) |item, vi| {
                const fv: f32 = switch (item) {
                    .float => |fl| @floatCast(fl),
                    .integer => |iv| @floatFromInt(iv),
                    else => {
                        allocator.free(vals);
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"vector values must be finite numbers\"}") };
                    },
                };
                if (!std.math.isFinite(fv)) {
                    allocator.free(vals);
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"vector values must be finite numbers\"}") };
                }
                vals[vi] = fv;
            }
            vector_vals_owned = vals;

            const vmetric: model.VectorMetric = if (getJsonOptStr(vv.object, "metric")) |ms| blk_m: {
                if (std.ascii.eqlIgnoreCase(ms, "cosine")) break :blk_m .cosine;
                if (std.ascii.eqlIgnoreCase(ms, "l2") or std.ascii.eqlIgnoreCase(ms, "euclidean")) break :blk_m .l2;
                if (std.ascii.eqlIgnoreCase(ms, "dot") or std.ascii.eqlIgnoreCase(ms, "ip")) break :blk_m .dot;
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"unknown vector metric (expected cosine, l2, or dot)\"}") };
            } else .cosine;

            const vef: u16 = if (vv.object.get("ef_search")) |efv| blk_ef: {
                if (efv == .null) break :blk_ef 0;
                if (efv != .integer or efv.integer < 0 or efv.integer > 1024) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"ef_search must be 0..1024\"}") };
                }
                break :blk_ef @intCast(efv.integer);
            } else 0;

            const max_dist: ?f32 = if (vv.object.get("max_distance")) |mdv| blk_md: {
                if (mdv == .null) break :blk_md null;
                const mf: f32 = switch (mdv) {
                    .float => |fl| @floatCast(fl),
                    .integer => |iv| @floatFromInt(iv),
                    else => return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"max_distance must be a finite number\"}") },
                };
                if (!std.math.isFinite(mf)) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"max_distance must be finite\"}") };
                }
                break :blk_md mf;
            } else null;

            vector_opt = .{
                .field = vfield,
                .values = vals,
                .metric = vmetric,
                .ef_search = vef,
                .max_distance = max_dist,
            };
        }
    }

    // Parse optional Hybrid RRF / BM25 scoring config (`hybrid` object and/or `fulltext_score: true`)
    var hybrid_opt: ?query.ast.HybridRrfSpec = null;
    const fulltext_score_opt: bool = if (obj.get("fulltext_score")) |fsv| blk_fs: {
        if (fsv == .null) break :blk_fs false;
        if (fsv != .bool) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"fulltext_score must be a boolean\"}") };
        }
        break :blk_fs fsv.bool;
    } else false;
    if (obj.get("hybrid")) |hv| {
        if (hv != .null) {
            if (hv != .object) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"hybrid must be an object\"}") };
            }
            var spec = query.ast.HybridRrfSpec{};
            if (hv.object.get("bm25_only")) |bv| {
                if (bv != .bool) return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"hybrid.bm25_only must be boolean\"}") };
                spec.bm25_only = bv.bool;
                if (spec.bm25_only) spec.vector_weight = 0.0;
            }
            if (hv.object.get("rrf_k")) |rv| {
                if (rv != .integer or rv.integer <= 0 or rv.integer > 10_000) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"hybrid.rrf_k must be 1..10000\"}") };
                }
                spec.rrf_k = @intCast(rv.integer);
            }
            if (hv.object.get("bm25_weight")) |wv| {
                const f: f32 = switch (wv) {
                    .float => |fl| @floatCast(fl),
                    .integer => |iv| @floatFromInt(iv),
                    else => return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"hybrid.bm25_weight must be a finite number\"}") },
                };
                if (!std.math.isFinite(f) or f < 0.0) return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"hybrid.bm25_weight must be finite >= 0\"}") };
                spec.bm25_weight = f;
            }
            if (hv.object.get("vector_weight")) |wv| {
                const f: f32 = switch (wv) {
                    .float => |fl| @floatCast(fl),
                    .integer => |iv| @floatFromInt(iv),
                    else => return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"hybrid.vector_weight must be a finite number\"}") },
                };
                if (!std.math.isFinite(f) or f < 0.0) return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"hybrid.vector_weight must be finite >= 0\"}") };
                spec.vector_weight = f;
            }
            if (hv.object.get("bm25_k1")) |kv| {
                const f: f32 = switch (kv) {
                    .float => |fl| @floatCast(fl),
                    .integer => |iv| @floatFromInt(iv),
                    else => return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"hybrid.bm25_k1 must be a finite number\"}") },
                };
                spec.bm25_k1 = f;
            }
            if (hv.object.get("bm25_b")) |bv| {
                const f: f32 = switch (bv) {
                    .float => |fl| @floatCast(fl),
                    .integer => |iv| @floatFromInt(iv),
                    else => return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"hybrid.bm25_b must be a finite number\"}") },
                };
                spec.bm25_b = f;
            }
            if (hv.object.get("bm25_k")) |kv| {
                if (kv != .integer or kv.integer < 0 or kv.integer > 1000) return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"hybrid.bm25_k must be 0..1000\"}") };
                spec.bm25_k = @intCast(kv.integer);
            }
            if (hv.object.get("vector_k")) |kv| {
                if (kv != .integer or kv.integer < 0 or kv.integer > 1000) return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"hybrid.vector_k must be 0..1000\"}") };
                spec.vector_k = @intCast(kv.integer);
            }
            if (hv.object.get("candidate_multiplier")) |mv| {
                if (mv != .integer or mv.integer <= 0 or mv.integer > 16) return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"hybrid.candidate_multiplier must be 1..16\"}") };
                spec.candidate_multiplier = @intCast(mv.integer);
            }
            hybrid_opt = spec;
        }
    }

    // Parse optional server-side aggregations (`aggregations` / `aggregate`, `group_by`, `group_order_by`, `group_limit`)
    var agg_spec_opt: ?query.ast.AggregateSpec = null;
    var agg_gb_list: std.ArrayList([]const u8) = .empty;
    defer agg_gb_list.deinit(allocator);
    var agg_expr_list: std.ArrayList(query.ast.AggExpr) = .empty;
    defer agg_expr_list.deinit(allocator);
    var agg_ob_list: std.ArrayList(wire.QueryOrderBy) = .empty;
    defer agg_ob_list.deinit(allocator);
    if (obj.get("aggregations") orelse obj.get("aggregate")) |aggv| {
        if (aggv != .null) {
            const aggs_arr = if (aggv == .array)
                aggv.array.items
            else if (aggv == .object)
                if (aggv.object.get("aggregations") orelse aggv.object.get("aggs")) |inner|
                    if (inner == .array) inner.array.items else {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"aggregations must be an array\"}") };
                    }
                else
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"aggregate object requires aggregations array\"}") }
            else
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"aggregations must be an array or object\"}") };

            if (aggs_arr.len == 0 or aggs_arr.len > query.ast.max_agg_expressions) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"aggregations requires 1..8 expressions\"}") };
            }
            for (aggs_arr) |item| {
                if (item != .object) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"aggregation entry must be an object\"}") };
                }
                const alias = getJsonOptStr(item.object, "alias") orelse {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"aggregation requires alias\"}") };
                };
                const op_str = getJsonOptStr(item.object, "op") orelse {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"aggregation requires op\"}") };
                };
                const op: query.ast.AggOp = if (std.ascii.eqlIgnoreCase(op_str, "count"))
                    .count
                else if (std.ascii.eqlIgnoreCase(op_str, "sum"))
                    .sum
                else if (std.ascii.eqlIgnoreCase(op_str, "avg"))
                    .avg
                else if (std.ascii.eqlIgnoreCase(op_str, "min"))
                    .min
                else if (std.ascii.eqlIgnoreCase(op_str, "max"))
                    .max
                else {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"unknown aggregation op (expected count, sum, avg, min, max)\"}") };
                };
                const fld = getJsonOptStr(item.object, "field");
                try agg_expr_list.append(allocator, .{ .alias = alias, .op = op, .field = fld });
            }

            const gb_jv = obj.get("group_by") orelse (if (aggv == .object) aggv.object.get("group_by") else null);
            if (gb_jv) |gbv| {
                if (gbv != .null) {
                    if (gbv != .array) {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"group_by must be an array\"}") };
                    }
                    if (gbv.array.items.len > query.ast.max_agg_group_by_fields) {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"group_by exceeds max 4 fields\"}") };
                    }
                    for (gbv.array.items) |gi| {
                        if (gi != .string or gi.string.len == 0) {
                            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"group_by entries must be non-empty strings\"}") };
                        }
                        try agg_gb_list.append(allocator, gi.string);
                    }
                }
            }

            const gob_jv = obj.get("group_order_by") orelse (if (aggv == .object) aggv.object.get("group_order_by") else null);
            if (gob_jv) |gobv| {
                if (gobv != .null) {
                    if (gobv != .array) {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"group_order_by must be an array\"}") };
                    }
                    if (gobv.array.items.len > max_query_order_by) {
                        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"group_order_by exceeds max 16\"}") };
                    }
                    for (gobv.array.items) |item| {
                        if (item != .object) {
                            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"group_order_by entries must be objects\"}") };
                        }
                        const fname = getJsonOptStr(item.object, "field") orelse {
                            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"group_order_by entry requires non-empty field\"}") };
                        };
                        if (fname.len == 0) {
                            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"group_order_by entry requires non-empty field\"}") };
                        }
                        const dir: SortDirection = if (item.object.get("direction")) |dv| blk_d: {
                            if (dv == .null) break :blk_d .asc;
                            if (dv != .string) {
                                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"group_order_by direction must be 'asc' or 'desc'\"}") };
                            }
                            if (std.ascii.eqlIgnoreCase(dv.string, "asc")) break :blk_d .asc;
                            if (std.ascii.eqlIgnoreCase(dv.string, "desc")) break :blk_d .desc;
                            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"group_order_by direction must be 'asc' or 'desc'\"}") };
                        } else .asc;
                        try agg_ob_list.append(allocator, .{ .field = fname, .direction = dir });
                    }
                }
            }

            const gl_jv = obj.get("group_limit") orelse (if (aggv == .object) aggv.object.get("group_limit") else null);
            const group_limit: ?u32 = if (gl_jv) |glv| blk_gl: {
                if (glv == .null) break :blk_gl null;
                if (glv != .integer or glv.integer <= 0) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"group_limit must be a positive integer\"}") };
                }
                break :blk_gl std.math.cast(u32, glv.integer) orelse {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"group_limit out of range\"}") };
                };
            } else null;

            agg_spec_opt = .{
                .group_by = agg_gb_list.items,
                .aggs = agg_expr_list.items,
                .group_limit = group_limit,
                .group_order_by = agg_ob_list.items,
            };
        }
    }

    // Parse optional Geo / Spatial query (`geo`: `{ field, near: { lat, lng, radius_meters } | within_box: { min_lat, min_lng, max_lat, max_lng } }`)
    var geo_opt: ?query.ast.GeoQuery = null;
    if (obj.get("geo")) |gv| {
        if (gv != .null) {
            if (gv != .object) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo must be an object\"}") };
            }
            const gfield = getJsonOptStr(gv.object, "field") orelse {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo requires field\"}") };
            };
            const near_v = if (gv.object.get("near")) |v| (if (v == .null) null else v) else null;
            const box_v = blk_bv: {
                if (gv.object.get("within_box")) |v| if (v != .null) break :blk_bv v;
                if (gv.object.get("withinBox")) |v| if (v != .null) break :blk_bv v;
                if (gv.object.get("box")) |v| if (v != .null) break :blk_bv v;
                break :blk_bv null;
            };
            if (near_v != null and box_v != null) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo cannot specify both near and within_box\"}") };
            }
            if (near_v) |nv| {
                if (nv != .object) return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo.near must be an object\"}") };
                const lat = jsonNumToF64(nv.object.get("lat")) orelse return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo.near requires numeric lat\"}") };
                const lng = jsonNumToF64(nv.object.get("lng") orelse nv.object.get("lon")) orelse return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo.near requires numeric lng\"}") };
                const rad = jsonNumToF64(nv.object.get("radius_meters") orelse nv.object.get("radiusMeters")) orelse return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo.near requires numeric radius_meters\"}") };
                geo_opt = .{
                    .field = gfield,
                    .kind = .near,
                    .near = .{ .lat = lat, .lng = lng, .radius_meters = rad },
                };
            } else if (box_v) |bv| {
                if (bv != .object) return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo.within_box must be an object\"}") };
                const min_lat = jsonNumToF64(bv.object.get("min_lat") orelse bv.object.get("minLat")) orelse return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo.within_box requires min_lat\"}") };
                const min_lng = jsonNumToF64(bv.object.get("min_lng") orelse bv.object.get("minLng")) orelse return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo.within_box requires min_lng\"}") };
                const max_lat = jsonNumToF64(bv.object.get("max_lat") orelse bv.object.get("maxLat")) orelse return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo.within_box requires max_lat\"}") };
                const max_lng = jsonNumToF64(bv.object.get("max_lng") orelse bv.object.get("maxLng")) orelse return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo.within_box requires max_lng\"}") };
                geo_opt = .{
                    .field = gfield,
                    .kind = .within_box,
                    .box = .{ .min_lat = min_lat, .min_lng = min_lng, .max_lat = max_lat, .max_lng = max_lng },
                };
            } else {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo requires near or within_box\"}") };
            }
        }
    }

    const limit: ?u32 = if (obj.get("limit")) |lv| blk_lim: {
        if (lv == .null) break :blk_lim null;
        if (lv != .integer or lv.integer <= 0) {
            return .{
                .status_code = 400,
                .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"limit must be a positive integer\"}"),
            };
        }
        break :blk_lim std.math.cast(u32, lv.integer) orelse {
            return .{
                .status_code = 400,
                .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"limit out of range\"}"),
            };
        };
    } else null;

    // Parse optional base64 page_cursor
    var page_cursor_opt: ?wire.PageCursor = null;
    defer if (page_cursor_opt) |pc| pc.deinit(allocator);
    if (obj.get("page_cursor")) |pcv| {
        if (pcv != .null) {
            if (pcv != .string) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"page_cursor must be a base64 string\"}") };
            }
            if (pcv.string.len > 0) {
                const dec_len = std.base64.standard.Decoder.calcSizeForSlice(pcv.string) catch {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid page_cursor base64\"}") };
                };
                const raw_pc = try allocator.alloc(u8, dec_len);
                defer allocator.free(raw_pc);
                std.base64.standard.Decoder.decode(raw_pc, pcv.string) catch {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid page_cursor base64\"}") };
                };
                var pc_pos: usize = 0;
                page_cursor_opt = wire.decodePageCursor(raw_pc, &pc_pos, allocator) catch {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"malformed page_cursor\"}") };
                };
            }
        }
    }

    // Parse optional RLS Simulator `impersonate` (STRICTLY admin or allow_anonymous_dev only!)
    var impersonated_auth: ?AuthContext = null;
    defer if (impersonated_auth) |ia| ia.deinit(allocator);
    var impersonated_uid: ?[]const u8 = null;
    if (obj.get("impersonate")) |impv| {
        if (impv != .null) {
            if (!caller_is_admin) {
                return .{
                    .status_code = 403,
                    .body = try allocator.dupe(u8, "{\"error\":\"permission_denied\",\"message\":\"impersonate requires admin privileges\"}"),
                };
            }
            if (impv != .object) {
                return .{
                    .status_code = 400,
                    .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"impersonate must be an object\"}"),
                };
            }
            const imp_uid_str = getJsonOptStr(impv.object, "uid") orelse "";
            const imp_uid_dup = try allocator.dupe(u8, imp_uid_str);
            var imp_uid_owned = true;
            defer if (imp_uid_owned) allocator.free(imp_uid_dup);

            var claim_fields: std.ArrayList(Field) = .empty;
            defer {
                for (claim_fields.items) |cf| {
                    allocator.free(cf.key);
                    cf.value.deinit(allocator);
                }
                claim_fields.deinit(allocator);
            }

            var has_roles_claim = false;
            if (impv.object.get("claims")) |cv| {
                if (cv == .object) {
                    var cit = cv.object.iterator();
                    while (cit.next()) |ce| {
                        if (std.mem.eql(u8, ce.key_ptr.*, "roles")) has_roles_claim = true;
                        const v = jsonValueToModelValue(allocator, ce.value_ptr.*) catch {
                            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid impersonate claims\"}") };
                        };
                        errdefer v.deinit(allocator);
                        const k = try allocator.dupe(u8, ce.key_ptr.*);
                        errdefer allocator.free(k);
                        try claim_fields.append(allocator, .{ .key = k, .value = v });
                    }
                }
            }
            if (!has_roles_claim) {
                if (impv.object.get("roles")) |rv| {
                    if (rv == .array) {
                        const v = jsonValueToModelValue(allocator, rv) catch {
                            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid impersonate roles\"}") };
                        };
                        errdefer v.deinit(allocator);
                        const k = try allocator.dupe(u8, "roles");
                        errdefer allocator.free(k);
                        try claim_fields.append(allocator, .{ .key = k, .value = v });
                    }
                }
            }
            const claims_obj = try model.buildCanonicalObject(allocator, claim_fields.items);
            impersonated_auth = .{
                .uid = imp_uid_dup,
                .claims = claims_obj,
                .security_version = self.security_tracker.currentVersion(),
                .authenticated = imp_uid_dup.len > 0,
            };
            imp_uid_owned = false;
            impersonated_uid = imp_uid_dup;
        }
    }
    const effective_auth: ?AuthContext = impersonated_auth orelse auth;

    const ast = QueryAst{
        .collection_path = col_path,
        .filters = filter_list.items,
        .or_groups = or_groups_slices.items,
        .fulltext = fulltext_opt,
        .vector = vector_opt,
        .hybrid = hybrid_opt,
        .fulltext_score = fulltext_score_opt,
        .aggregate = agg_spec_opt,
        .geo = geo_opt,
        .collection_group = cg_opt,
        .order_by = order_list.items,
        .limit = limit,
        .page_cursor = page_cursor_opt,
        .projection = projection_list.items,
        .include_refs = include_list.items,
    };
    const query_budget = CostBudget{
        .max_partitions = if (cg_opt != null) query.budgets.default_collection_group_max_partitions else query.budgets.default_max_partitions,
        .unindexed_scan_threshold = self.config.unindexed_scan_threshold,
    };

    // Validate AST BEFORE Raft ReadIndex barriers to eliminate request amplification on invalid queries.
    if (try query.Planner.validateAst(allocator, ast, query_budget)) |fail| {
        defer fail.deinit(allocator);
        return formatPlanFailureHttp(allocator, fail);
    }

    var holding_shared_lock = false;
    defer if (holding_shared_lock) self.unlockEngineShared();

    if (self.raft_engine != null) {
        if (cg_opt) |cg| {
            if (effective_auth) |ctx| {
                self.lockEngineShared();
                if (!self.rls.isCollectionGroupListFeasible(cg.collection_id, cg.scope_prefix, ctx, self.membership_store.lookup())) {
                    holding_shared_lock = true;
                } else {
                    self.unlockEngineShared();
                }
            }
        }
        if (!holding_shared_lock) {
            if (try ensureLinearizableReadForQueryHttp(self, allocator, ast, query_budget)) |err_res| {
                return err_res;
            }
        }
    }

    if (!holding_shared_lock) {
        self.lockEngineShared();
        holding_shared_lock = true;
    }

    const outcome = try Executor.execute(allocator, &self.partition_engine, ast, effective_auth, query_budget);
    defer outcome.deinit(allocator);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    switch (outcome) {
        .err => |fail| return formatPlanFailureHttp(allocator, fail),
        .ok => |res| {
            self.metrics.recordQueryWithLatency(self.io, res.explain.elapsed_us, res.explain.records_scanned, res.explain.results_returned);
            if (caller_is_admin) {
                try out.print(allocator, "{{\"count\":{d},\"snapshot_revision\":{d},\"unindexed_scan_warning\":{s},\"impersonated_uid\":", .{
                    res.count,
                    res.snapshot_revision,
                    if (res.unindexed_scan_warning) "true" else "false",
                });
                if (impersonated_uid) |iuid| {
                    try writeJsonString(&out, allocator, iuid);
                } else {
                    try out.appendSlice(allocator, "null");
                }
                try out.appendSlice(allocator, ",\"next_cursor\":");
                if (res.next_page_cursor) |npc| {
                    var pc_wire: std.ArrayList(u8) = .empty;
                    defer pc_wire.deinit(allocator);
                    try wire.encodePageCursor(&pc_wire, allocator, npc);
                    const b64_len = std.base64.standard.Encoder.calcSize(pc_wire.items.len);
                    const b64_buf = try allocator.alloc(u8, b64_len);
                    defer allocator.free(b64_buf);
                    const b64_str = std.base64.standard.Encoder.encode(b64_buf, pc_wire.items);
                    try writeJsonString(&out, allocator, b64_str);
                } else {
                    try out.appendSlice(allocator, "null");
                }
                try out.print(allocator, ",\"explain\":{{\"plan_kind\":\"{s}\",\"index_name\":", .{
                    @tagName(res.explain.plan_kind),
                });
                if (res.explain.index_name) |iname| {
                    try writeJsonString(&out, allocator, iname);
                } else {
                    try out.appendSlice(allocator, "null");
                }
                try out.print(allocator, ",\"records_scanned\":{d},\"results_returned\":{d},\"rls_filtered\":{d},\"elapsed_us\":{d}}},\"items\":[", .{
                    res.explain.records_scanned,
                    res.explain.results_returned,
                    res.explain.rls_filtered,
                    res.explain.elapsed_us,
                });
            } else {
                // Omit/coarsen forbidden-row-influenced explain fields and empty snapshot_revision for ordinary users
                const exposed_snap_rev: u64 = if (res.count > 0 or res.items.len > 0) res.snapshot_revision else 0;
                try out.print(allocator, "{{\"count\":{d},\"snapshot_revision\":{d},\"unindexed_scan_warning\":false,\"impersonated_uid\":null,\"next_cursor\":", .{
                    res.count,
                    exposed_snap_rev,
                });
                if (res.next_page_cursor) |npc| {
                    var pc_wire: std.ArrayList(u8) = .empty;
                    defer pc_wire.deinit(allocator);
                    try wire.encodePageCursor(&pc_wire, allocator, npc);
                    const b64_len = std.base64.standard.Encoder.calcSize(pc_wire.items.len);
                    const b64_buf = try allocator.alloc(u8, b64_len);
                    defer allocator.free(b64_buf);
                    const b64_str = std.base64.standard.Encoder.encode(b64_buf, pc_wire.items);
                    try writeJsonString(&out, allocator, b64_str);
                } else {
                    try out.appendSlice(allocator, "null");
                }
                try out.print(allocator, ",\"explain\":{{\"plan_kind\":\"primary_scan\",\"index_name\":null,\"records_scanned\":{d},\"results_returned\":{d},\"rls_filtered\":0,\"elapsed_us\":0}},\"items\":[", .{
                    res.explain.results_returned,
                    res.explain.results_returned,
                });
            }
            for (res.items, 0..) |it, i| {
                if (i > 0) try out.append(allocator, ',');
                try out.appendSlice(allocator, "{\"path\":");
                try writeJsonString(&out, allocator, it.path.bytes);
                try out.print(allocator, ",\"revision\":{d},\"generation\":{d}", .{ it.revision, it.generation });
                if (i < res.distances.len and std.math.isFinite(res.distances[i])) {
                    try out.print(allocator, ",\"distance\":{d:.6}", .{res.distances[i]});
                }
                if (i < res.geo_distances.len and std.math.isFinite(res.geo_distances[i])) {
                    try out.print(allocator, ",\"distance_m\":{d:.2}", .{res.geo_distances[i]});
                }
                if (i < res.scores.len and std.math.isFinite(res.scores[i])) {
                    try out.print(allocator, ",\"score\":{d:.6}", .{res.scores[i]});
                }
                if (res.has_bm25_scores and i < res.bm25_scores.len and std.math.isFinite(res.bm25_scores[i])) {
                    try out.print(allocator, ",\"bm25_score\":{d:.6}", .{res.bm25_scores[i]});
                }
                try out.appendSlice(allocator, ",\"value\":");
                try writeModelValueJson(&out, allocator, it.payload);
                try out.append(allocator, '}');
            }
            try out.append(allocator, ']');
            if (res.aggregate_result) |ar| {
                try out.appendSlice(allocator, ",\"groups\":[");
                for (ar.groups, 0..) |grp, gi| {
                    if (gi > 0) try out.append(allocator, ',');
                    try out.appendSlice(allocator, "{\"key\":{");
                    var first_k = true;
                    for (ar.group_by, 0..) |gb_name, ki| {
                        const kv = grp.key_values[ki];
                        // Omit `.absent` properties from JSON key object so `{}` vs `{"f":null}` remain distinct!
                        if (kv == .absent) continue;
                        if (!first_k) try out.append(allocator, ',');
                        first_k = false;
                        try writeJsonString(&out, allocator, gb_name);
                        try out.append(allocator, ':');
                        try writeModelValueJson(&out, allocator, kv);
                    }
                    try out.appendSlice(allocator, "},\"values\":{");
                    for (ar.aliases, 0..) |al, ai| {
                        if (ai > 0) try out.append(allocator, ',');
                        try writeJsonString(&out, allocator, al);
                        try out.append(allocator, ':');
                        try writeModelValueJson(&out, allocator, grp.agg_values[ai]);
                    }
                    try out.appendSlice(allocator, "}}");
                }
                try out.append(allocator, ']');
            }
            try out.append(allocator, '}');
            return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
        },
    }
}

fn formatPlanFailureHttp(allocator: Allocator, fail: query.PlanFailure) !AdminHttpResult {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    const status_code: u16 = if (fail.code == .permission_denied) 403 else 400;
    try out.print(allocator, "{{\"error\":\"{s}\",\"message\":", .{fail.code.name()});
    try writeJsonString(&out, allocator, fail.message);
    if (fail.suggested_index) |si| {
        const si_json = try formatSuggestedIndexJson(allocator, si);
        defer allocator.free(si_json);
        try out.appendSlice(allocator, ",\"suggested_index\":");
        try out.appendSlice(allocator, si_json);
    }
    try out.append(allocator, '}');
    return .{ .status_code = status_code, .body = try out.toOwnedSlice(allocator) };
}

fn awaitLinearizableReadHttp(re: anytype, allocator: Allocator, gid: u32) !?AdminHttpResult {
    const pre = re.groupStatus(gid);
    if (pre.role != .leader) {
        return .{
            .status_code = 503,
            .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}"),
        };
    }
    const barrier = re.awaitLinearizableRead(gid, 3000) catch {
        return .{ .status_code = 500, .body = try allocator.dupe(u8, "{\"error\":\"internal_error\"}") };
    };
    return switch (barrier) {
        .ready => null,
        .not_leader => .{
            .status_code = 503,
            .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}"),
        },
        .timeout => .{ .status_code = 504, .body = try allocator.dupe(u8, "{\"error\":\"timeout\"}") },
    };
}

fn ensureLinearizableReadForQueryHttp(
    self: *ServerRuntime,
    allocator: Allocator,
    ast: QueryAst,
    budget: CostBudget,
) !?AdminHttpResult {
    const re = self.raft_engine orelse return null;
    const gcount = re.groupCount();
    if (gcount <= 1) {
        return awaitLinearizableReadHttp(re, allocator, 0);
    }

    if (ast.collection_group) |cg| {
        self.lockEngineShared();
        const single_pid_opt = if (cg.scope_prefix) |scope|
            query.planner.resolveSinglePartitionForCollectionGroupScope(allocator, &self.boundaries, scope, cg.collection_id) catch |err| {
                self.unlockEngineShared();
                return err;
            }
        else
            null;
        if (single_pid_opt) |spid| {
            self.unlockEngineShared();
            defer allocator.free(spid);
            return awaitLinearizableReadHttp(re, allocator, re.groupForPartition(spid));
        }

        // Multi-partition collection_group fan-out: discover actual target partitions under shared lock
        // and linearize ONLY the distinct targeted Raft groups (never blindly iterating 0..gcount).
        const pids = self.partition_engine.discoverPartitionsBoundedAlloc(allocator, budget.max_partitions +| 1) catch |err| {
            self.unlockEngineShared();
            return err;
        };
        self.unlockEngineShared();
        defer {
            for (pids) |p| allocator.free(p);
            allocator.free(pids);
        }

        if (pids.len > budget.max_partitions) {
            return .{
                .status_code = 400,
                .body = try allocator.dupe(u8, "{\"error\":\"too_many_partitions\",\"message\":\"collection_group exceeds max_partitions\"}"),
            };
        }

        var target_gids: std.ArrayList(u32) = .empty;
        defer target_gids.deinit(allocator);
        for (pids) |pid| {
            const gid = re.groupForPartition(pid);
            var seen = false;
            for (target_gids.items) |existing| {
                if (existing == gid) {
                    seen = true;
                    break;
                }
            }
            if (!seen) try target_gids.append(allocator, gid);
        }
        if (target_gids.items.len == 0) {
            try target_gids.append(allocator, re.groupForPartition("default"));
        }
        std.mem.sort(u32, target_gids.items, {}, std.sort.asc(u32));

        // Pre-check leadership across ALL targeted groups upfront (0ms fast-fail)
        // before awaiting any 3s ReadIndex barrier.
        var has_group0 = false;
        var has_nonzero = false;
        var g0_term_before: u64 = 0;
        for (target_gids.items) |gid| {
            const st = re.groupStatus(gid);
            if (st.role != .leader) {
                return .{
                    .status_code = 503,
                    .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}"),
                };
            }
            if (gid == 0) {
                has_group0 = true;
                g0_term_before = st.term;
            } else {
                has_nonzero = true;
            }
        }

        // Await deduplicated nonzero groups first; when this node leads Group 0,
        // `awaitLinearizableRead(gid > 0)` already linearizes Group 0 internally, so
        // avoid repeating Group 0 unless Group 0 leadership/term changed concurrently.
        for (target_gids.items) |gid| {
            if (gid == 0) continue;
            if (try awaitLinearizableReadHttp(re, allocator, gid)) |err_res| {
                return err_res;
            }
        }
        if (has_group0) {
            const need_g0_barrier = if (!has_nonzero) true else blk_g0: {
                const st0_after = re.groupStatus(0);
                break :blk_g0 (st0_after.role != .leader or st0_after.term != g0_term_before);
            };
            if (need_g0_barrier) {
                if (try awaitLinearizableReadHttp(re, allocator, 0)) |err_res| {
                    return err_res;
                }
            }
        }
        return null;
    }

    self.lockEngineShared();
    const pid_res = self.boundaries.resolveCollectionPartition(allocator, ast.collection_path) catch null;
    self.unlockEngineShared();
    const gid: u32 = if (pid_res) |pid| blk_g: {
        defer allocator.free(pid);
        break :blk_g re.groupForPartition(pid);
    } else 0;
    return awaitLinearizableReadHttp(re, allocator, gid);
}

fn jsonNumToF64(opt_v: ?std.json.Value) ?f64 {
    const v = opt_v orelse return null;
    const f: f64 = switch (v) {
        .float => |fl| fl,
        .integer => |iv| @floatFromInt(iv),
        else => return null,
    };
    if (!std.math.isFinite(f)) return null;
    return f;
}

fn handleJsonMutate(self: *ServerRuntime, allocator: Allocator, auth: ?AuthContext, obj: std.json.ObjectMap) !AdminHttpResult {
    const path_str = getJsonOptStr(obj, "path") orelse {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing path\"}") };
    };
    const path = Path.parse(path_str) catch {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_path\",\"message\":\"invalid path\"}") };
    };
    const op_str = getJsonOptStr(obj, "op") orelse "set";
    var op: MutationOp = if (std.ascii.eqlIgnoreCase(op_str, "patch"))
        .patch
    else if (std.ascii.eqlIgnoreCase(op_str, "delete"))
        .delete
    else if (std.ascii.eqlIgnoreCase(op_str, "compare_and_set") or std.ascii.eqlIgnoreCase(op_str, "cas"))
        .compare_and_set
    else
        .set;

    const expected_gen = parseJsonOptU64(obj, "expected_generation") catch {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid expected_generation\"}") };
    };
    const expected_rev = parseJsonOptU64(obj, "expected_revision") catch {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid expected_revision\"}") };
    };
    if (expected_rev != null and op == .set) {
        op = .compare_and_set;
    }

    const payload_val: Value = if (op == .delete)
        .null
    else if (obj.get("payload")) |pv|
        jsonValueToModelValue(allocator, pv) catch {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid payload\"}") };
        }
    else
        .null;
    defer payload_val.deinit(allocator);

    const mut_id = if (getJsonOptStr(obj, "mutation_id")) |m|
        try allocator.dupe(u8, m)
    else
        try std.fmt.allocPrint(allocator, "studio-{d}-{d}", .{
            self.clock.clock().nowNs(),
            self.next_studio_mut_id.fetchAdd(1, .monotonic),
        });
    defer allocator.free(mut_id);

    const studio_client_id = if (auth) |a|
        try std.fmt.allocPrint(allocator, "zdb-studio:{s}", .{a.uid})
    else
        try allocator.dupe(u8, "zdb-studio:anon");
    defer allocator.free(studio_client_id);

    var cas_rev: u64 = expected_rev orelse 0;
    var cas_gen: u64 = expected_gen orelse 0;
    var tx_part_id: ?[]u8 = null;
    defer if (tx_part_id) |pp| allocator.free(pp);
    const use_tx_cas = (op == .patch and expected_rev != null) or
        (op == .delete and (expected_rev != null or expected_gen != null));
    if ((expected_rev != null and expected_gen == null and expected_rev.? > 0) or
        (op == .delete and expected_rev == null and expected_gen != null) or
        use_tx_cas)
    {
        self.lockEngineShared();
        if (self.partition_engine.getWithMetadata(allocator, path, auth, null)) |meta| {
            defer meta.deinit(allocator);
            if (expected_rev != null and expected_gen == null and expected_rev.? > 0 and meta.found and meta.revision == expected_rev.?) {
                cas_gen = meta.generation;
            } else if (op == .delete and expected_rev == null and expected_gen != null and meta.found and meta.generation == expected_gen.?) {
                cas_rev = meta.revision;
            }
            if (use_tx_cas and meta.partition_id.len > 0) {
                tx_part_id = allocator.dupe(u8, meta.partition_id) catch null;
            }
        } else |_| {}
        if (use_tx_cas and tx_part_id == null) {
            if (self.boundaries.resolve(allocator, path)) |r| {
                defer r.deinit(allocator);
                tx_part_id = allocator.dupe(u8, r.partition_id) catch null;
            } else |_| {}
        }
        self.unlockEngineShared();
    }

    const read_set = [_]model.mutation.ReadSetEntry{.{
        .path = path,
        .expected_revision = cas_rev,
        .expected_generation = cas_gen,
    }};
    const sub_ops = [_]model.TxSubOp{.{
        .op = op,
        .path = path,
        .record_generation = if (op == .delete and cas_gen > 0) cas_gen else expected_gen,
        .payload = payload_val,
    }};

    const env = if (use_tx_cas) MutationEnvelope{
        .client_id = studio_client_id,
        .mutation_id = mut_id,
        .op = .tx,
        .path = Path.root,
        .tx = .{
            .partition_id = tx_part_id orelse "default",
            .read_set = &read_set,
            .ops = &sub_ops,
        },
    } else MutationEnvelope{
        .client_id = studio_client_id,
        .mutation_id = mut_id,
        .op = op,
        .path = path,
        .record_generation = if (op != .compare_and_set) expected_gen else null,
        .payload = payload_val,
        .cas_expected_revision = cas_rev,
        .cas_expected_generation = cas_gen,
    };

    const start_ns = self.clock.clock().nowNs();
    const outcome: partition.MutateOutcome = if (self.raft_engine) |re| blk: {
        self.lockEngineShared();
        const min_schema_ver = self.partition_engine.currentSchemaVersion();
        const gid: u32 = if (re.groupCount() > 1) blk_g: {
            if (use_tx_cas) {
                break :blk_g re.groupForPartition(tx_part_id orelse "default");
            }
            const resolved_res = self.boundaries.resolve(allocator, env.path);
            if (resolved_res) |resolved| {
                defer resolved.deinit(allocator);
                break :blk_g re.groupForPartition(resolved.partition_id);
            } else |_| break :blk_g 0;
        } else 0;
        self.unlockEngineShared();
        const wait_res = re.proposeAndAwaitCommandOnGroup(gid, .{ .mutate = .{
            .env = env,
            .auth = auth,
            .min_schema_version = min_schema_ver,
        } }, 5000) catch {
            return .{ .status_code = 500, .body = try allocator.dupe(u8, "{\"error\":\"internal_error\"}") };
        };
        switch (wait_res) {
            .committed => |o| break :blk o,
            .not_leader => return .{ .status_code = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") },
            .timeout => return .{ .status_code = 504, .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}") },
        }
    } else self.executeMutateSingleNode(env, auth, start_ns) catch {
        return .{ .status_code = 500, .body = try allocator.dupe(u8, "{\"error\":\"internal_error\"}") };
    };
    defer outcome.deinit(self.allocator);

    const end_ns = self.clock.clock().nowNs();
    const lat_us: u64 = if (end_ns > start_ns) @intCast(@divTrunc(end_ns - start_ns, 1000)) else 0;

    switch (outcome) {
        .err => |code| {
            const is_cas_err = code == .cas_conflict or
                code == .tx_conflict or
                ((expected_gen != null or expected_rev != null) and (code == .generation_mismatch or code == .record_deleted));
            if (is_cas_err) {
                return .{
                    .status_code = 409,
                    .body = try std.fmt.allocPrint(
                        allocator,
                        "{{\"error\":\"cas_conflict\",\"code\":\"{s}\",\"message\":\"precondition failed: expected_generation or expected_revision did not match current record\"}}",
                        .{code.name()},
                    ),
                };
            }
            const status_code: u16 = if (code == .permission_denied) 403 else 400;
            return .{
                .status_code = status_code,
                .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"{s}\",\"message\":\"{s}\"}}", .{ code.name(), code.name() }),
            };
        },
        .ok => |receipt| {
            if (self.raft_engine != null) {
                self.metrics.recordCommit(self.io, lat_us);
                self.broadcastPendingDeltas();
            }
            return .{
                .status_code = 200,
                .body = try std.fmt.allocPrint(allocator, "{{\"ok\":true,\"revision\":{d},\"generation\":{d}}}", .{ receipt.revision, receipt.generation }),
            };
        },
    }
}

fn requireAdminHttp(self: *const ServerRuntime, allocator: Allocator, auth_opt: ?AuthContext) !?AdminHttpResult {
    if (auth_opt) |a| {
        if (!isAdminAuth(a)) {
            return .{
                .status_code = 403,
                .body = try allocator.dupe(u8, "{\"error\":\"permission_denied\",\"message\":\"admin privileges required\"}"),
            };
        }
        return null;
    }
    if (self.config.allow_anonymous_dev) return null;
    return .{
        .status_code = 403,
        .body = try allocator.dupe(u8, "{\"error\":\"permission_denied\",\"message\":\"authentication required\"}"),
    };
}

pub fn handleAdminIndexHttp(
    self: *ServerRuntime,
    allocator: Allocator,
    auth_opt: ?AuthContext,
    method: []const u8,
    query_str: []const u8,
    json_body: []const u8,
) !AdminHttpResult {
    if (try requireAdminHttp(self, allocator, auth_opt)) |denied| return denied;

    const is_delete_method = std.mem.eql(u8, method, "DELETE");
    if (is_delete_method) {
        var drop_id: u32 = 0;
        if (try extractQueryParamAlloc(allocator, query_str, "id")) |id_str| {
            defer allocator.free(id_str);
            drop_id = std.fmt.parseInt(u32, id_str, 10) catch 0;
        }
        if (drop_id == 0 and json_body.len > 0) {
            if (std.json.parseFromSlice(std.json.Value, allocator, json_body, .{})) |parsed| {
                defer parsed.deinit();
                if (parsed.value == .object) {
                    if (parsed.value.object.get("id")) |iv| {
                        if (iv == .integer and iv.integer > 0) {
                            drop_id = std.math.cast(u32, iv.integer) orelse 0;
                        }
                    }
                }
            } else |_| {}
        }
        if (drop_id == 0) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing or invalid index id\"}") };
        }
        return dropIndexHttp(self, allocator, drop_id);
    }

    var parsed = std.json.parseFromSlice(std.json.Value, allocator, json_body, .{}) catch {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid JSON body\"}") };
    };
    defer parsed.deinit();
    if (parsed.value != .object) {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"JSON body must be an object\"}") };
    }
    const obj = parsed.value.object;
    const action_str = getJsonOptStr(obj, "action") orelse "create";

    if (std.ascii.eqlIgnoreCase(action_str, "drop")) {
        const drop_id: u32 = if (obj.get("id")) |iv| blk_d: {
            if (iv != .integer or iv.integer <= 0) break :blk_d 0;
            break :blk_d std.math.cast(u32, iv.integer) orelse 0;
        } else 0;
        if (drop_id == 0) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"drop requires positive id\"}") };
        }
        return dropIndexHttp(self, allocator, drop_id);
    }
    if (!std.ascii.eqlIgnoreCase(action_str, "create")) {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"action must be create or drop\"}") };
    }

    const pat = getJsonOptStr(obj, "collection_pattern") orelse getJsonOptStr(obj, "pattern") orelse {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing collection_pattern\"}") };
    };
    if (pat.len == 0) {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"empty collection_pattern\"}") };
    }

    var fields_list: std.ArrayList(IndexField) = .empty;
    defer fields_list.deinit(allocator);
    if (obj.get("fields")) |fv| {
        if (fv != .null) {
            if (fv != .array) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"fields must be an array\"}") };
            }
            for (fv.array.items) |item| {
                if (item != .object) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"field entries must be objects\"}") };
                }
                const fname = getJsonOptStr(item.object, "name") orelse getJsonOptStr(item.object, "field") orelse {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"field missing name\"}") };
                };
                const dir_str = getJsonOptStr(item.object, "direction") orelse "asc";
                const dir: SortDirection = if (std.ascii.eqlIgnoreCase(dir_str, "desc")) .desc else .asc;
                try fields_list.append(allocator, .{ .name = fname, .direction = dir });
            }
        }
    }

    const kind: IndexKind = if (getJsonOptStr(obj, "kind")) |ks| blk_k: {
        if (std.ascii.eqlIgnoreCase(ks, "scalar")) break :blk_k .scalar;
        if (std.ascii.eqlIgnoreCase(ks, "composite")) break :blk_k .composite;
        if (std.ascii.eqlIgnoreCase(ks, "array_contains") or std.ascii.eqlIgnoreCase(ks, "array-contains")) break :blk_k .array_contains;
        if (std.ascii.eqlIgnoreCase(ks, "fulltext")) break :blk_k .fulltext;
        if (std.ascii.eqlIgnoreCase(ks, "vector")) break :blk_k .vector;
        if (std.ascii.eqlIgnoreCase(ks, "geo")) break :blk_k .geo;
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"unknown index kind\"}") };
    } else if (fields_list.items.len > 1) .composite else .scalar;

    const is_collection_group: bool = if (obj.get("collection_group")) |cgv| blk_cg: {
        if (cgv == .null) break :blk_cg false;
        if (cgv != .bool) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"collection_group must be a boolean\"}") };
        }
        break :blk_cg cgv.bool;
    } else false;
    if (is_collection_group) {
        if (kind == .vector or kind == .fulltext) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"collection_group index is not supported for vector or fulltext indexes\"}") };
        }
        if (model.BoundaryRegistry.extractCollectionGroupId(pat) == null) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"collection_group index requires pattern '**/collectionId' or '**/collectionId/$docId'\"}") };
        }
    } else if (std.mem.startsWith(u8, pat, "**/")) {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"pattern starting with '**/' requires collection_group: true\"}") };
    }

    if (kind != .fulltext and !(kind == .scalar and is_collection_group) and fields_list.items.len == 0) {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"index requires at least one field\"}") };
    }
    if (kind == .array_contains and fields_list.items.len != 1) {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"array_contains index requires exactly 1 field\"}") };
    }

    var geo_min_level: u8 = model.default_geo_min_level;
    var geo_max_level: u8 = model.default_geo_max_level;
    if (kind == .geo) {
        if (fields_list.items.len == 0 or fields_list.items.len > 9) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo index requires 1..9 fields (optional prefixes + final geo field)\"}") };
        }
        if (obj.get("geo_min_level")) |gv| {
            if (gv != .null) {
                if (gv != .integer or gv.integer < 1 or gv.integer > 30) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo_min_level must be 1..30\"}") };
                }
                geo_min_level = @intCast(gv.integer);
            }
        }
        if (obj.get("geo_max_level")) |gv| {
            if (gv != .null) {
                if (gv != .integer or gv.integer < 1 or gv.integer > 30) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo_max_level must be 1..30\"}") };
                }
                geo_max_level = @intCast(gv.integer);
            }
        }
        if (geo_min_level > geo_max_level) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"geo_min_level must be <= geo_max_level\"}") };
        }
    }

    var vector_dims: u32 = 0;
    var vector_metric: model.VectorMetric = .cosine;
    var vector_m: u16 = model.default_vector_m;
    var vector_ef_c: u16 = model.default_vector_ef_construction;
    if (kind == .vector) {
        if (fields_list.items.len != 1) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"vector index requires exactly 1 field\"}") };
        }
        const dims_v = obj.get("dimensions") orelse obj.get("dims") orelse {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"vector index requires dimensions (1..4096)\"}") };
        };
        if (dims_v != .integer or dims_v.integer <= 0 or dims_v.integer > model.max_vector_dimensions) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"vector dimensions must be 1..4096\"}") };
        }
        vector_dims = @intCast(dims_v.integer);

        if (getJsonOptStr(obj, "metric")) |ms| {
            if (std.ascii.eqlIgnoreCase(ms, "cosine")) {
                vector_metric = .cosine;
            } else if (std.ascii.eqlIgnoreCase(ms, "l2") or std.ascii.eqlIgnoreCase(ms, "euclidean")) {
                vector_metric = .l2;
            } else if (std.ascii.eqlIgnoreCase(ms, "dot") or std.ascii.eqlIgnoreCase(ms, "ip")) {
                vector_metric = .dot;
            } else {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"unknown vector metric (expected cosine, l2, or dot)\"}") };
            }
        }
        if (obj.get("m")) |mv| {
            if (mv != .null) {
                if (mv != .integer or mv.integer < model.min_vector_m or mv.integer > model.max_vector_m) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"vector m must be 4..64\"}") };
                }
                vector_m = @intCast(mv.integer);
            }
        }
        if (obj.get("ef_construction")) |efv| {
            if (efv != .null) {
                if (efv != .integer or efv.integer < model.min_vector_ef_construction or efv.integer > model.max_vector_ef_construction) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"vector ef_construction must be 16..512\"}") };
                }
                vector_ef_c = @intCast(efv.integer);
            }
        }
    }

    const req_id: u32 = if (obj.get("id")) |iv| blk_id: {
        if (iv == .null) break :blk_id 0;
        if (iv != .integer or iv.integer < 0) {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid id\"}") };
        }
        break :blk_id std.math.cast(u32, iv.integer) orelse {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"id out of range\"}") };
        };
    } else 0;

    const is_online = if (obj.get("online")) |ov| (ov == .bool and ov.bool) else false;
    const explicit_part_id = getJsonOptStr(obj, "partition_id");
    const state: IndexState = if (is_online)
        .building
    else if (getJsonOptStr(obj, "state")) |ss|
        (if (std.ascii.eqlIgnoreCase(ss, "building")) .building else .ready)
    else
        .ready;
    const max_arr: usize = if (obj.get("max_array_index_elements")) |mv|
        (if (mv == .integer and mv.integer > 0) @as(usize, @intCast(mv.integer)) else model.default_max_array_index_elements)
    else
        model.default_max_array_index_elements;
    const req_name = getJsonOptStr(obj, "name") orelse "";

    var resolved_id: u32 = req_id;
    var created = false;
    var auto_name: ?[]u8 = null;
    defer if (auto_name) |an| allocator.free(an);

    if (self.raft_engine) |re| {
        var already_exists = false;
        const probe = IndexDef{
            .id = req_id,
            .name = req_name,
            .collection_pattern = pat,
            .kind = kind,
            .fields = fields_list.items,
            .state = state,
            .max_array_index_elements = max_arr,
            .vector_dims = vector_dims,
            .vector_metric = vector_metric,
            .vector_m = vector_m,
            .vector_ef_construction = vector_ef_c,
            .geo_min_level = geo_min_level,
            .geo_max_level = geo_max_level,
            .collection_group = is_collection_group,
        };
        if (req_id == 0) {
            self.lockEngineShared();
            if (self.partition_engine.index_mgr.findMatchingIndex(probe)) |existing| {
                resolved_id = existing.id;
                already_exists = true;
            }
            self.unlockEngineShared();
        }
        if (!already_exists) {
            // Pass `req_id` (0 for auto-ID) directly into Raft apply so ID assignment is deterministic.
            const res = re.proposeAndAwaitAdminCommand(.{ .add_index = .{
                .id = req_id,
                .name = req_name,
                .collection_pattern = pat,
                .kind = kind,
                .fields = fields_list.items,
                .state = state,
                .max_array_index_elements = max_arr,
                .vector_dims = vector_dims,
                .vector_metric = vector_metric,
                .vector_m = vector_m,
                .vector_ef_construction = vector_ef_c,
                .geo_min_level = geo_min_level,
                .geo_max_level = geo_max_level,
                .collection_group = is_collection_group,
            } }, 5000) catch |err| switch (err) {
                error.IndexIdConflict => return .{ .status_code = 409, .body = try allocator.dupe(u8, "{\"error\":\"index_id_conflict\",\"message\":\"index id already exists with different definition\"}") },
                else => return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"failed to add index\"}") },
            };
            switch (res) {
                .applied => created = true,
                .not_leader => return .{ .status_code = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") },
                .timeout => return .{ .status_code = 504, .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}") },
            }
        }

        var wake_raft_builder = false;
        self.lockEngineExclusiveDrained();
        defer {
            self.unlockEngineExclusive();
            if (wake_raft_builder) self.wakeIndexBuilder();
        }
        const applied_def = if (req_id != 0)
            self.partition_engine.index_mgr.getIndex(req_id)
        else
            self.partition_engine.index_mgr.findMatchingIndex(probe);
        if (applied_def) |def_applied| {
            resolved_id = def_applied.id;
            if (created and def_applied.state == .building) {
                self.enqueueOnlineIndexBuildLocked(def_applied, explicit_part_id) catch |err| {
                    return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"internal_error\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
                };
                wake_raft_builder = true;
            }
        }
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.print(allocator, "{{\"ok\":true,\"id\":{d},\"created\":{s},\"indexes\":", .{
            resolved_id,
            if (created) "true" else "false",
        });
        try appendIndexesJsonLocked(self, &out, allocator);
        try out.append(allocator, '}');
        return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
    }

    var should_wake_builder = false;
    self.lockEngineExclusiveDrained();
    defer {
        self.unlockEngineExclusive();
        if (should_wake_builder) self.wakeIndexBuilder();
    }

    if (req_id == 0) {
        const probe = IndexDef{
            .id = 0,
            .name = req_name,
            .collection_pattern = pat,
            .kind = kind,
            .fields = fields_list.items,
            .state = state,
            .max_array_index_elements = max_arr,
            .vector_dims = vector_dims,
            .vector_metric = vector_metric,
            .vector_m = vector_m,
            .vector_ef_construction = vector_ef_c,
            .geo_min_level = geo_min_level,
            .geo_max_level = geo_max_level,
            .collection_group = is_collection_group,
        };
        if (self.partition_engine.index_mgr.findMatchingIndex(probe)) |existing| {
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            try out.print(allocator, "{{\"ok\":true,\"id\":{d},\"created\":false,\"indexes\":", .{existing.id});
            try appendIndexesJsonLocked(self, &out, allocator);
            try out.append(allocator, '}');
            return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
        }
        resolved_id = self.partition_engine.index_mgr.nextAutoIndexId();
    }
    if (req_name.len == 0) {
        auto_name = try std.fmt.allocPrint(allocator, "idx_{d}", .{resolved_id});
    }
    const eff_name = auto_name orelse req_name;
    const new_def = IndexDef{
        .id = resolved_id,
        .name = eff_name,
        .collection_pattern = pat,
        .kind = kind,
        .fields = fields_list.items,
        .state = state,
        .max_array_index_elements = max_arr,
        .vector_dims = vector_dims,
        .vector_metric = vector_metric,
        .vector_m = vector_m,
        .vector_ef_construction = vector_ef_c,
        .geo_min_level = geo_min_level,
        .geo_max_level = geo_max_level,
        .collection_group = is_collection_group,
    };
    self.partition_engine.index_mgr.addIndex(new_def) catch |err| {
        return .{ .status_code = 400, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"invalid_argument\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
    };
    if (state == .ready) {
        _ = self.partition_engine.backfillIndex(new_def) catch |err| {
            _ = self.partition_engine.index_mgr.removeIndex(resolved_id);
            return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"internal_error\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
        };
    }
    _ = self.partition_engine.index_mgr.persistIndexDef(&self.lsm, new_def, self.partition_engine.sync_wal) catch |err| {
        _ = self.partition_engine.index_mgr.removeIndex(resolved_id);
        return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"internal_error\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
    };
    if (state == .building) {
        self.enqueueOnlineIndexBuildLocked(new_def, explicit_part_id) catch |err| {
            return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"internal_error\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
        };
        should_wake_builder = true;
    }
    self.refreshAtomicHealthSnapshotLocked();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.print(allocator, "{{\"ok\":true,\"id\":{d},\"created\":true,\"indexes\":", .{resolved_id});
    try appendIndexesJsonLocked(self, &out, allocator);
    try out.append(allocator, '}');
    return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
}

fn dropIndexHttp(self: *ServerRuntime, allocator: Allocator, index_id: u32) !AdminHttpResult {
    if (self.raft_engine) |re| {
        const res = re.proposeAndAwaitAdminCommand(.{ .drop_index = .{ .index_id = index_id } }, 5000) catch {
            return .{ .status_code = 500, .body = try allocator.dupe(u8, "{\"error\":\"internal_error\"}") };
        };
        switch (res) {
            .applied => {},
            .not_leader => return .{ .status_code = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") },
            .timeout => return .{ .status_code = 504, .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}") },
        }
    } else {
        self.lockEngineExclusiveDrained();
        defer self.unlockEngineExclusive();
        if (self.partition_engine.index_mgr.getIndex(index_id)) |existing| {
            var dropping_def = existing;
            dropping_def.state = .dropping;
            self.partition_engine.index_mgr.setIndexState(index_id, .dropping) catch {};
            _ = self.partition_engine.index_mgr.persistIndexDef(&self.lsm, dropping_def, self.partition_engine.sync_wal) catch |err| {
                return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"internal_error\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
            };
        }
        self.refreshAtomicHealthSnapshotLocked();
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.print(allocator, "{{\"ok\":true,\"id\":{d},\"indexes\":", .{index_id});
        try appendIndexesJsonLocked(self, &out, allocator);
        try out.append(allocator, '}');
        return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
    }

    self.lockEngineShared();
    defer self.unlockEngineShared();
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.print(allocator, "{{\"ok\":true,\"id\":{d},\"indexes\":", .{index_id});
    try appendIndexesJsonLocked(self, &out, allocator);
    try out.append(allocator, '}');
    return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
}

pub fn handleAdminSchemaRulesHttp(
    self: *ServerRuntime,
    allocator: Allocator,
    auth_opt: ?AuthContext,
    method: []const u8,
    query_str: []const u8,
    json_body: []const u8,
) !AdminHttpResult {
    if (try requireAdminHttp(self, allocator, auth_opt)) |denied| return denied;

    if (std.mem.eql(u8, method, "DELETE")) {
        var target_col_owned: ?[]u8 = try extractQueryParamAlloc(allocator, query_str, "collection");
        defer if (target_col_owned) |tc| allocator.free(tc);
        if (target_col_owned == null and json_body.len > 0) {
            if (std.json.parseFromSlice(std.json.Value, allocator, json_body, .{})) |parsed| {
                defer parsed.deinit();
                if (parsed.value == .object) {
                    if (getJsonOptStr(parsed.value.object, "collection_pattern") orelse getJsonOptStr(parsed.value.object, "collection")) |s| {
                        target_col_owned = try allocator.dupe(u8, s);
                    }
                }
            } else |_| {}
        }
        const target_col = target_col_owned orelse {
            return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing collection query parameter\"}") };
        };

        var removed = false;
        if (self.raft_engine) |re| {
            self.lockEngineShared();
            removed = self.partition_engine.getSchemaRule(target_col) != null;
            self.unlockEngineShared();

            const res = re.proposeAndAwaitAdminCommand(.{ .delete_schema = .{
                .collection_pattern = target_col,
            } }, 5000) catch {
                return .{ .status_code = 500, .body = try allocator.dupe(u8, "{\"error\":\"internal_error\",\"message\":\"failed to replicate schema deletion\"}") };
            };
            switch (res) {
                .applied => {},
                .not_leader => return .{ .status_code = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") },
                .timeout => return .{ .status_code = 504, .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}") },
            }

            self.lockEngineShared();
            defer self.unlockEngineShared();
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            try out.print(allocator, "{{\"ok\":true,\"removed\":{s},\"schemas\":", .{if (removed) "true" else "false"});
            try appendSchemasJsonLocked(self, &out, allocator);
            try out.append(allocator, '}');
            return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
        }

        self.lockEngineExclusiveDrained();
        defer self.unlockEngineExclusive();
        removed = self.partition_engine.deleteSchemaRule(target_col) catch |err| {
            return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"internal_error\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
        };
        self.refreshAtomicHealthSnapshotLocked();

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.print(allocator, "{{\"ok\":true,\"removed\":{s},\"schemas\":", .{if (removed) "true" else "false"});
        try appendSchemasJsonLocked(self, &out, allocator);
        try out.append(allocator, '}');
        return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
    }

    var parsed = std.json.parseFromSlice(std.json.Value, allocator, json_body, .{}) catch {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid JSON body\"}") };
    };
    defer parsed.deinit();
    if (parsed.value != .object) {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"JSON body must be an object\"}") };
    }
    const obj = parsed.value.object;

    const pat = getJsonOptStr(obj, "collection_pattern") orelse getJsonOptStr(obj, "pattern") orelse {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing collection_pattern\"}") };
    };
    if (pat.len < 2 or pat[0] != '/' or pat[pat.len - 1] == '/') {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid collection_pattern\"}") };
    }

    const mode_str = getJsonOptStr(obj, "mode") orelse "strict";
    const mode = SchemaValidationMode.fromString(mode_str) catch {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"mode must be strict, warn, or off\"}") };
    };
    const model_mode: model.schema.SchemaMode = switch (mode) {
        .off => .off,
        .warn => .warn,
        .strict => .strict,
    };
    const strict_fields = if (obj.get("strict_fields")) |sf| (sf == .bool and sf.bool) else false;

    var rules_list: std.ArrayList(model.FieldRule) = .empty;
    defer {
        for (rules_list.items) |fr| allocator.free(fr.name);
        rules_list.deinit(allocator);
    }

    if (obj.get("fields")) |fv| {
        if (fv != .null) {
            if (fv != .array) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"fields must be an array\"}") };
            }
            for (fv.array.items) |item| {
                if (item != .object) {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"field entries must be objects\"}") };
                }
                const fname = getJsonOptStr(item.object, "name") orelse {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"field missing name\"}") };
                };
                const type_str = getJsonOptStr(item.object, "type") orelse getJsonOptStr(item.object, "field_type") orelse "any";
                const ftype = parseFieldTypeStr(type_str) catch {
                    return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid field type\"}") };
                };
                const req = if (item.object.get("required")) |rv| (rv == .bool and rv.bool) else false;
                const nullable = if (item.object.get("nullable")) |nv| (nv == .bool and nv.bool) else false;
                const fname_dup = try allocator.dupe(u8, fname);
                errdefer allocator.free(fname_dup);
                try rules_list.append(allocator, .{
                    .name = fname_dup,
                    .field_type = ftype,
                    .required = req,
                    .nullable = nullable,
                });
            }
        }
    }

    const match_dup = try buildSchemaMatchPatternAlloc(allocator, pat);
    defer allocator.free(match_dup);

    const schema_rule = model.schema.SchemaRule{
        .collection_pattern = pat,
        .match_pattern = match_dup,
        .mode = model_mode,
        .strict_fields = strict_fields,
        .fields = rules_list.items,
    };

    if (self.raft_engine) |re| {
        const res = re.proposeAndAwaitAdminCommand(.{ .put_schema = schema_rule }, 5000) catch {
            return .{ .status_code = 500, .body = try allocator.dupe(u8, "{\"error\":\"internal_error\",\"message\":\"failed to replicate schema rule\"}") };
        };
        switch (res) {
            .applied => {},
            .not_leader => return .{ .status_code = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") },
            .timeout => return .{ .status_code = 504, .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}") },
        }

        self.lockEngineShared();
        defer self.unlockEngineShared();
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        try out.appendSlice(allocator, "{\"ok\":true,\"collection_pattern\":");
        try writeJsonString(&out, allocator, pat);
        try out.print(allocator, ",\"mode\":\"{s}\",\"schemas\":", .{mode.toString()});
        try appendSchemasJsonLocked(self, &out, allocator);
        try out.append(allocator, '}');
        return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
    }

    self.lockEngineExclusiveDrained();
    defer self.unlockEngineExclusive();

    self.partition_engine.putSchemaRule(schema_rule) catch |err| {
        return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"internal_error\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
    };
    self.refreshAtomicHealthSnapshotLocked();

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "{\"ok\":true,\"collection_pattern\":");
    try writeJsonString(&out, allocator, pat);
    try out.print(allocator, ",\"mode\":\"{s}\",\"schemas\":", .{mode.toString()});
    try appendSchemasJsonLocked(self, &out, allocator);
    try out.append(allocator, '}');
    return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
}

pub fn handleAdminBackupHttp(
    self: *ServerRuntime,
    allocator: Allocator,
    auth_opt: ?AuthContext,
    json_body: []const u8,
) !AdminHttpResult {
    if (try requireAdminHttp(self, allocator, auth_opt)) |denied| return denied;

    var custom_name: ?[]u8 = null;
    defer if (custom_name) |cn| allocator.free(cn);
    if (json_body.len > 0) {
        if (std.json.parseFromSlice(std.json.Value, allocator, json_body, .{})) |parsed| {
            defer parsed.deinit();
            if (parsed.value == .object) {
                if (getJsonOptStr(parsed.value.object, "name")) |n| {
                    if (n.len > 0) custom_name = try allocator.dupe(u8, n);
                }
            }
        } else |_| {}
    }

    const epoch = self.cached_epoch_atomic.load(.acquire);
    const now_sec: i64 = @divFloor(self.clock.clock().nowNs(), std.time.ns_per_s);
    const seq = self.manual_backup_seq.fetchAdd(1, .monotonic);
    const backup_id = if (custom_name) |cn|
        try allocator.dupe(u8, cn)
    else
        try archive.backup_restore.generateImmutableBackupId(allocator, epoch, now_sec, seq);
    defer allocator.free(backup_id);

    const bucket = self.config.archive_bucket;
    var client = openArchiveClient(allocator, self.io, self.config, bucket) catch |err| {
        logger.err(self.io, "backup", "manual backup client init failed", &.{
            logger.Field.str("backup_id", backup_id),
            logger.Field.str("error", @errorName(err)),
        });
        self.metrics.recordBackupFailure(self.io);
        return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"backup_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
    };
    defer client.deinit();

    // Capture pinned MVCC checkpoint under a brief shared lock and stream files outside
    // any exclusive engine lock so manual backups never stall concurrent traffic.
    self.lockEngineShared();
    const cp = self.lsm.createCheckpoint(allocator) catch |err| {
        self.unlockEngineShared();
        logger.err(self.io, "backup", "manual backup checkpoint failed", &.{
            logger.Field.str("backup_id", backup_id),
            logger.Field.str("error", @errorName(err)),
        });
        self.metrics.recordBackupFailure(self.io);
        return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"backup_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
    };
    self.unlockEngineShared();
    defer cp.deinit(allocator);

    const lineage_id = archive.wal_archiver.loadOrCreateLineageId(allocator, self.io, self.config.data_dir) catch |err| {
        logger.err(self.io, "backup", "manual backup lineage id load failed", &.{
            logger.Field.str("backup_id", backup_id),
            logger.Field.str("error", @errorName(err)),
        });
        self.metrics.recordBackupFailure(self.io);
        return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"backup_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
    };
    defer allocator.free(lineage_id);

    const sum = archive.BackupManager.streamBackupFromCheckpointWithOptions(
        allocator,
        &self.lsm,
        &cp,
        &client,
        backup_id,
        .{ .node_id = self.config.node_id, .lineage_id = lineage_id },
    ) catch |err| {
        logger.err(self.io, "backup", "manual backup stream failed", &.{
            logger.Field.str("backup_id", backup_id),
            logger.Field.str("error", @errorName(err)),
        });
        self.metrics.recordBackupFailure(self.io);
        const code: u16 = if (err == error.InvalidBackupName or err == error.InvalidNodeId) 400 else 500;
        return .{ .status_code = code, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"backup_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
    };
    defer sum.deinit(allocator);

    self.metrics.recordBackupSuccess(self.io);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "{\"ok\":true,\"backup_id\":");
    try writeJsonString(&out, allocator, sum.backup_name);
    try out.print(allocator, ",\"database_epoch\":{d},\"checkpoint_seq\":{d},\"sst_count\":{d},\"wal_count\":{d},\"total_bytes_uploaded\":{d}}}", .{
        sum.database_epoch,
        sum.checkpoint_seq,
        sum.sst_count,
        sum.wal_count,
        sum.total_bytes_uploaded,
    });
    return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
}

fn hasDotDotSegment(path: []const u8) bool {
    var i: usize = 0;
    while (i < path.len) {
        while (i < path.len and (path[i] == '/' or path[i] == '\\')) : (i += 1) {}
        const start = i;
        while (i < path.len and path[i] != '/' and path[i] != '\\') : (i += 1) {}
        const seg = path[start..i];
        if (std.mem.eql(u8, seg, "..")) return true;
    }
    return false;
}

fn canonicalizePathAllowMissingLeafAlloc(io: std.Io, allocator: Allocator, raw_path: []const u8) ![]u8 {
    const trimmed = std.mem.trimEnd(u8, raw_path, "/");
    if (trimmed.len == 0) return error.InvalidPath;
    if (std.Io.Dir.cwd().realPathFileAlloc(io, trimmed, allocator)) |canon| {
        return canon;
    } else |_| {}

    // Walk up ancestors until an existing directory is found, then canonicalize that ancestor
    // and append the verified relative tail (already proven free of `..`).
    var split_idx: usize = trimmed.len;
    while (std.mem.findScalarLast(u8, trimmed[0..split_idx], '/')) |slash| {
        const parent = if (slash == 0) "/" else trimmed[0..slash];
        if (std.Io.Dir.cwd().realPathFileAlloc(io, parent, allocator)) |canon_parent| {
            defer allocator.free(canon_parent);
            const tail = std.mem.trimStart(u8, trimmed[slash + 1 ..], "/");
            const clean_parent = std.mem.trimEnd(u8, canon_parent, "/");
            if (tail.len == 0) return allocator.dupe(u8, if (clean_parent.len == 0) "/" else clean_parent);
            return std.fmt.allocPrint(allocator, "{s}/{s}", .{ clean_parent, tail });
        } else |_| {}
        if (slash == 0) break;
        split_idx = slash;
    }

    // Relative path whose first segment does not yet exist: anchor at canonical cwd.
    if (trimmed[0] != '/') {
        const canon_cwd = try std.Io.Dir.cwd().realPathFileAlloc(io, ".", allocator);
        defer allocator.free(canon_cwd);
        const clean_cwd = std.mem.trimEnd(u8, canon_cwd, "/");
        return std.fmt.allocPrint(allocator, "{s}/{s}", .{ clean_cwd, trimmed });
    }
    return error.FileNotFound;
}

fn isPathStrictlyInside(child: []const u8, root: []const u8) bool {
    const clean_child = std.mem.trimEnd(u8, child, "/");
    const clean_root = std.mem.trimEnd(u8, root, "/");
    if (clean_root.len == 0) return clean_child.len > 1 and clean_child[0] == '/';
    if (clean_child.len <= clean_root.len) return false;
    return std.mem.startsWith(u8, clean_child, clean_root) and clean_child[clean_root.len] == '/';
}

fn isPathSameOrNested(a: []const u8, b: []const u8) bool {
    const ca = std.mem.trimEnd(u8, a, "/");
    const cb = std.mem.trimEnd(u8, b, "/");
    if (std.mem.eql(u8, ca, cb)) return true;
    return isPathStrictlyInside(ca, cb) or isPathStrictlyInside(cb, ca);
}

pub fn handleAdminRestoreHttp(
    self: *ServerRuntime,
    allocator: Allocator,
    auth_opt: ?AuthContext,
    json_body: []const u8,
) !AdminHttpResult {
    if (try requireAdminHttp(self, allocator, auth_opt)) |denied| return denied;

    if (self.config.restore_root.len == 0) {
        return .{
            .status_code = 403,
            .body = try allocator.dupe(u8, "{\"error\":\"forbidden\",\"message\":\"HTTP restore requires --restore-root configuration\"}"),
        };
    }

    var parsed = std.json.parseFromSlice(std.json.Value, allocator, json_body, .{}) catch {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid JSON body\"}") };
    };
    defer parsed.deinit();
    if (parsed.value != .object) {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"JSON body must be an object\"}") };
    }
    const obj = parsed.value.object;
    if (obj.get("archive_endpoint")) |ep_v| {
        if (ep_v != .null) {
            return .{
                .status_code = 403,
                .body = try allocator.dupe(u8, "{\"error\":\"forbidden\",\"message\":\"caller-supplied archive_endpoint is not allowed\"}"),
            };
        }
    }
    const backup_id = getJsonOptStr(obj, "backup_id") orelse getJsonOptStr(obj, "backup") orelse {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing backup_id\"}") };
    };
    if (backup_id.len == 0 or std.mem.findScalar(u8, backup_id, '/') != null or std.mem.findScalar(u8, backup_id, '\\') != null or hasDotDotSegment(backup_id)) {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid backup_id\"}") };
    }
    const target_dir = getJsonOptStr(obj, "target_data_dir") orelse getJsonOptStr(obj, "data_dir") orelse {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"missing target_data_dir\"}") };
    };
    if (target_dir.len == 0 or std.mem.findScalar(u8, target_dir, 0) != null or hasDotDotSegment(target_dir)) {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"target_data_dir contains invalid path traversal\"}") };
    }

    const canon_root = std.Io.Dir.cwd().realPathFileAlloc(self.io, self.config.restore_root, allocator) catch {
        return .{ .status_code = 403, .body = try allocator.dupe(u8, "{\"error\":\"forbidden\",\"message\":\"configured restore_root does not exist\"}") };
    };
    defer allocator.free(canon_root);

    const canon_data = std.Io.Dir.cwd().realPathFileAlloc(self.io, self.config.data_dir, allocator) catch {
        return .{ .status_code = 500, .body = try allocator.dupe(u8, "{\"error\":\"internal_error\",\"message\":\"failed to canonicalize live data_dir\"}") };
    };
    defer allocator.free(canon_data);

    const canon_target = canonicalizePathAllowMissingLeafAlloc(self.io, allocator, target_dir) catch {
        return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"failed to canonicalize target_data_dir\"}") };
    };
    defer allocator.free(canon_target);

    if (!isPathStrictlyInside(canon_target, canon_root)) {
        return .{
            .status_code = 403,
            .body = try allocator.dupe(u8, "{\"error\":\"forbidden\",\"message\":\"target_data_dir must be strictly inside configured restore_root\"}"),
        };
    }
    if (isPathSameOrNested(canon_target, canon_data)) {
        return .{
            .status_code = 400,
            .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"cannot restore directly over live running data_dir\"}"),
        };
    }

    // Always use server-configured archive endpoint and bucket (zero SSRF or arbitrary local path read).
    const archive_bucket = self.config.archive_bucket;
    const effective_ep = if (self.config.archive_endpoint.len > 0)
        try allocator.dupe(u8, self.config.archive_endpoint)
    else
        try std.fmt.allocPrint(allocator, "{s}/archive", .{self.config.data_dir});
    defer allocator.free(effective_ep);

    const use_sigv4 = self.config.archive_access_key_id.len > 0 and
        self.config.archive_secret_access_key.len > 0 and
        (std.mem.startsWith(u8, effective_ep, "http://") or std.mem.startsWith(u8, effective_ep, "https://"));

    const rsum = (if (use_sigv4) blk_sv4: {
        var client = openArchiveClient(allocator, self.io, self.config, archive_bucket) catch |err| {
            break :blk_sv4 err;
        };
        defer client.deinit();
        break :blk_sv4 archive.BackupManager.restoreFromStorePitrForNode(
            allocator,
            self.io,
            &client,
            backup_id,
            canon_target,
            archive.backup_restore.default_max_total_backup_bytes,
            null,
            null,
            false,
            self.config.node_id,
        );
    } else archive.BackupManager.restoreFromArchive(allocator, self.io, .{
        .backup_id_or_path = backup_id,
        .target_data_dir = canon_target,
        .archive_endpoint = effective_ep,
        .archive_bucket = archive_bucket,
        .signing_key = if (self.config.archive_signing_key.len > 0) self.config.archive_signing_key else null,
        .bearer_token = if (self.config.archive_bearer_token.len > 0) self.config.archive_bearer_token else null,
        .node_id = self.config.node_id,
    })) catch |err| {
        logger.err(self.io, "backup", "admin restore failed", &.{
            logger.Field.str("backup_id", backup_id),
            logger.Field.str("target_data_dir", target_dir),
            logger.Field.str("error", @errorName(err)),
        });
        return .{ .status_code = 400, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"restore_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
    };
    defer rsum.deinit(allocator);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "{\"ok\":true,\"backup_name\":");
    try writeJsonString(&out, allocator, rsum.backup_name);
    try out.print(allocator, ",\"previous_epoch\":{d},\"new_epoch\":{d},\"sst_count\":{d},\"wal_count\":{d},\"partitions_updated\":{d}}}", .{
        rsum.previous_epoch,
        rsum.new_epoch,
        rsum.sst_count,
        rsum.wal_count,
        rsum.partitions_updated,
    });
    return .{ .status_code = 200, .body = try out.toOwnedSlice(allocator) };
}

pub fn handleAdminGcHttp(
    self: *ServerRuntime,
    allocator: Allocator,
    auth_opt: ?AuthContext,
    json_body: []const u8,
) !AdminHttpResult {
    if (try requireAdminHttp(self, allocator, auth_opt)) |denied| return denied;

    var target_partition: ?[]u8 = null;
    defer if (target_partition) |tp| allocator.free(tp);
    var explicit_floor: ?u64 = null;
    var retain_override: ?u64 = null;
    var retention_sec_override: ?u64 = null;

    if (json_body.len > 0) {
        const trimmed = std.mem.trim(u8, json_body, " \t\r\n");
        if (trimmed.len > 0) {
            var parsed = std.json.parseFromSlice(std.json.Value, allocator, trimmed, .{}) catch {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid JSON body\"}") };
            };
            defer parsed.deinit();
            if (parsed.value != .object) {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"JSON body must be an object\"}") };
            }
            const obj = parsed.value.object;
            if (getJsonOptStr(obj, "partition_id")) |pid| {
                if (pid.len > 0) target_partition = try allocator.dupe(u8, pid);
            }
            explicit_floor = parseJsonOptU64(obj, "target_floor") catch {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid target_floor\"}") };
            };
            retain_override = parseJsonOptU64(obj, "retain_revisions") catch {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid retain_revisions\"}") };
            };
            retention_sec_override = parseJsonOptU64(obj, "retention_sec") catch {
                return .{ .status_code = 400, .body = try allocator.dupe(u8, "{\"error\":\"invalid_argument\",\"message\":\"invalid retention_sec\"}") };
            };
        }
    }

    if (self.raft_engine) |re| {
        var pids_owned: [][]u8 = &.{};
        defer {
            for (pids_owned) |p| allocator.free(p);
            if (pids_owned.len > 0) allocator.free(pids_owned);
        }
        if (target_partition) |tp| {
            pids_owned = try allocator.alloc([]u8, 1);
            pids_owned[0] = try allocator.dupe(u8, tp);
        } else {
            self.lockEngineShared();
            pids_owned = self.discoverActivePartitionsLocked(allocator) catch |err| {
                self.unlockEngineShared();
                return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
            };
            self.unlockEngineShared();
        }

        var stats: partition.gc.GcCycleStats = .{};
        for (pids_owned) |pid| {
            const gid: u32 = if (re.groupCount() > 1) re.groupForPartition(pid) else 0;
            const is_leader = re.groupStatus(gid).role == .leader;
            if (is_leader) {
                self.lockEngineExclusiveDrained();
                const saved_retain = self.gc_manager.config.retain_revisions;
                const saved_ret_ns = self.gc_manager.config.retention_ns;
                if (retain_override) |ro| {
                    self.gc_manager.config.retain_revisions = ro;
                    if (retention_sec_override == null) self.gc_manager.config.retention_ns = 0;
                }
                if (retention_sec_override) |rs| {
                    self.gc_manager.config.retention_ns = rs *| std.time.ns_per_s;
                }
                const cur_floor = self.partition_engine.gcFloorRevision(pid, null) catch 0;
                const safe_floor = self.gc_manager.computeSafeTargetFloor(pid, explicit_floor) catch |err| {
                    self.gc_manager.config.retain_revisions = saved_retain;
                    self.gc_manager.config.retention_ns = saved_ret_ns;
                    self.unlockEngineExclusive();
                    return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
                };
                const sweep_pending = zdb_core.consensus.raft.hasReceiptSweepPending(allocator, &self.lsm, pid) catch false;
                self.gc_manager.config.retain_revisions = saved_retain;
                self.gc_manager.config.retention_ns = saved_ret_ns;
                self.unlockEngineExclusive();

                if (safe_floor > cur_floor or sweep_pending) {
                    const prop = re.proposeAndAwaitCommandOnGroup(gid, .{ .advance_gc_floor = .{
                        .partition_id = pid,
                        .new_gc_floor = @max(safe_floor, cur_floor),
                    } }, 5000) catch |err| {
                        return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
                    };
                    switch (prop) {
                        .committed => |o| o.deinit(self.allocator),
                        .not_leader => return .{ .status_code = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") },
                        .timeout => return .{ .status_code = 504, .body = try allocator.dupe(u8, "{\"error\":\"raft_timeout\"}") },
                    }
                }
            } else if (explicit_floor != null) {
                return .{ .status_code = 503, .body = try allocator.dupe(u8, "{\"error\":\"not_leader\"}") };
            }

            // Physically sweep ONLY up to the Raft-replicated `gc_floor_revision`.
            self.lockEngineExclusiveDrained();
            const s = self.gc_manager.sweepUpToReplicatedFloor(pid) catch |err| {
                self.unlockEngineExclusive();
                return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
            };
            self.unlockEngineExclusive();
            stats.previous_gc_floor = @max(stats.previous_gc_floor, s.previous_gc_floor);
            stats.new_gc_floor = @max(stats.new_gc_floor, s.new_gc_floor);
            stats.journal_deleted += s.journal_deleted;
            stats.receipts_deleted += s.receipts_deleted;
            stats.tombstones_deleted += s.tombstones_deleted;
            stats.snapshots_expired += s.snapshots_expired;
            if (s.has_more) stats.has_more = true;
        }
        self.lockEngineExclusiveDrained();
        const d = self.gc_manager.collectDroppedIndexes(null) catch |err| {
            self.unlockEngineExclusive();
            return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
        };
        stats.dropped_index_keys_deleted += d.keys_deleted;
        stats.dropped_indexes_removed += d.indexes_removed;
        if (d.has_more) stats.has_more = true;
        self.refreshAtomicHealthSnapshotLocked();
        self.unlockEngineExclusive();

        return .{
            .status_code = 200,
            .body = try std.fmt.allocPrint(
                allocator,
                "{{\"ok\":true,\"journal_deleted\":{d},\"receipts_deleted\":{d},\"tombstones_deleted\":{d},\"dropped_index_keys_deleted\":{d},\"dropped_indexes_removed\":{d},\"snapshots_expired\":{d},\"previous_gc_floor\":{d},\"new_gc_floor\":{d},\"has_more\":{s}}}",
                .{
                    stats.journal_deleted,
                    stats.receipts_deleted,
                    stats.tombstones_deleted,
                    stats.dropped_index_keys_deleted,
                    stats.dropped_indexes_removed,
                    stats.snapshots_expired,
                    stats.previous_gc_floor,
                    stats.new_gc_floor,
                    if (stats.has_more) "true" else "false",
                },
            ),
        };
    }

    self.lockEngineExclusiveDrained();
    defer self.unlockEngineExclusive();

    const saved_retain = self.gc_manager.config.retain_revisions;
    const saved_retention_ns = self.gc_manager.config.retention_ns;
    if (retain_override) |ro| {
        self.gc_manager.config.retain_revisions = ro;
        if (retention_sec_override == null) {
            self.gc_manager.config.retention_ns = 0;
        }
    }
    if (retention_sec_override) |rs| {
        self.gc_manager.config.retention_ns = rs *| std.time.ns_per_s;
    }
    defer {
        self.gc_manager.config.retain_revisions = saved_retain;
        self.gc_manager.config.retention_ns = saved_retention_ns;
    }

    var stats: partition.gc.GcCycleStats = .{};
    if (target_partition) |pid| {
        stats = self.gc_manager.runCycle(pid, explicit_floor) catch |err| {
            return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
        };
    } else {
        const pids = try self.discoverActivePartitionsLocked(allocator);
        defer {
            for (pids) |p| allocator.free(p);
            allocator.free(pids);
        }
        if (explicit_floor != null) {
            for (pids) |pid| {
                const s = self.gc_manager.sweepStep(pid, explicit_floor) catch |err| {
                    return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
                };
                stats.journal_deleted += s.journal_deleted;
                stats.receipts_deleted += s.receipts_deleted;
                stats.tombstones_deleted += s.tombstones_deleted;
                stats.snapshots_expired += s.snapshots_expired;
                stats.new_gc_floor = @max(stats.new_gc_floor, s.new_gc_floor);
                if (s.has_more) stats.has_more = true;
            }
            const d = self.gc_manager.collectDroppedIndexes(null) catch |err| {
                return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
            };
            stats.dropped_index_keys_deleted += d.keys_deleted;
            stats.dropped_indexes_removed += d.indexes_removed;
            if (d.has_more) stats.has_more = true;
        } else {
            const const_pids = try allocator.alloc([]const u8, pids.len);
            defer allocator.free(const_pids);
            for (pids, 0..) |p, i| const_pids[i] = p;
            stats = self.gc_manager.runCycleAllPartitions(const_pids) catch |err| {
                return .{ .status_code = 500, .body = try std.fmt.allocPrint(allocator, "{{\"error\":\"gc_failed\",\"message\":\"{s}\"}}", .{@errorName(err)}) };
            };
        }
    }
    self.refreshAtomicHealthSnapshotLocked();

    return .{
        .status_code = 200,
        .body = try std.fmt.allocPrint(
            allocator,
            "{{\"ok\":true,\"journal_deleted\":{d},\"receipts_deleted\":{d},\"tombstones_deleted\":{d},\"dropped_index_keys_deleted\":{d},\"dropped_indexes_removed\":{d},\"snapshots_expired\":{d},\"previous_gc_floor\":{d},\"new_gc_floor\":{d},\"has_more\":{s}}}",
            .{
                stats.journal_deleted,
                stats.receipts_deleted,
                stats.tombstones_deleted,
                stats.dropped_index_keys_deleted,
                stats.dropped_indexes_removed,
                stats.snapshots_expired,
                stats.previous_gc_floor,
                stats.new_gc_floor,
                if (stats.has_more) "true" else "false",
            },
        ),
    };
}
