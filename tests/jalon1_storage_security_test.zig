const std = @import("std");
const testing = std.testing;
const core = @import("core");

const model = core.model;
const io = core.io;
const storage = core.storage;
const security = core.security;

const Path = model.Path;
const Value = model.Value;
const LsmEngine = storage.LsmEngine;
const WriteBatch = storage.WriteBatch;
const BatchEntry = storage.BatchEntry;
const RangeDelete = storage.RangeDelete;
const CompactionStepStatus = storage.CompactionStepStatus;
const freeScanResults = storage.freeScanResults;

const JwtValidator = security.JwtValidator;
const JwksCache = security.JwksCache;
const AuthContext = security.AuthContext;
const signCompactJwt = security.signCompactJwt;
const encodeBase64UrlAlloc = security.encodeBase64UrlAlloc;

const parseRule = security.parseRule;
const RlsEngine = security.RlsEngine;
const PredicateOp = security.PredicateOp;
const SecurityVersionTracker = security.SecurityVersionTracker;
const MembershipStore = security.MembershipStore;
const OutboundFilterResult = security.OutboundFilterResult;
const shouldInvalidate = security.shouldInvalidate;
const filterOutboundEvent = security.filterOutboundEvent;

test "Jalon 1 Storage 1: LsmEngine atomic applyBatch, RangeDelete across memtable+SSTables, flush & leveled compaction" {
    var rng = io.Rng.init(1001);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "lsm_range", .{
        .max_memtable_bytes = 256,
        .l0_compaction_trigger = 2,
        .l0_stall_count = 8,
        .auto_compact_on_flush = false,
    });
    defer db.close();

    // 1. Atomic multi-key WriteBatch across families 0x01, 0x02, 0x03
    var wb = WriteBatch.init(testing.allocator);
    defer wb.deinit();
    try wb.put("\x01acme\x00\x00/p1\x00\x00", "rec-p1");
    try wb.put("\x02acme\x00\x00\x00\x00\x00\x01/p1\x00\x00", "");
    try wb.put("\x03acme\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00", "ev-1");
    const s1 = try db.applyWriteBatch(&wb, true);
    try testing.expectEqual(@as(u64, 1), s1);

    {
        const v1 = (try db.get("\x01acme\x00\x00/p1\x00\x00", null)).?;
        defer testing.allocator.free(v1);
        try testing.expectEqualStrings("rec-p1", v1);
        const v2 = (try db.get("\x02acme\x00\x00\x00\x00\x00\x01/p1\x00\x00", null)).?;
        defer testing.allocator.free(v2);
        try testing.expectEqualStrings("", v2);
        const v3 = (try db.get("\x03acme\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00", null)).?;
        defer testing.allocator.free(v3);
        try testing.expectEqualStrings("ev-1", v3);
    }

    // 2. Write k/01..k/05 and flush to L0 SSTable, then write k/06..k/08 into MemTable
    _ = try db.applyBatch(&.{
        .{ .key = "k/01", .value = "v1" },
        .{ .key = "k/02", .value = "v2" },
        .{ .key = "k/03", .value = "v3" },
        .{ .key = "k/04", .value = "v4" },
        .{ .key = "k/05", .value = "v5" },
    }, &.{}, true);
    try db.flush();

    _ = try db.applyBatch(&.{
        .{ .key = "k/06", .value = "v6" },
        .{ .key = "k/07", .value = "v7" },
        .{ .key = "k/08", .value = "v8" },
    }, &.{}, true);

    // Apply RangeDelete [k/03, k/07) spanning both SSTable (k/03..k/05) and MemTable (k/06)
    _ = try db.applyBatch(&.{}, &.{
        .{ .start_key = "k/03", .end_key = "k/07" },
    }, true);

    // Verify point lookups and range scan across memtable + SSTable
    try testing.expect((try db.get("k/03", null)) == null);
    try testing.expect((try db.get("k/05", null)) == null);
    try testing.expect((try db.get("k/06", null)) == null);
    {
        const k7 = (try db.get("k/07", null)).?;
        defer testing.allocator.free(k7);
        try testing.expectEqualStrings("v7", k7);
    }

    {
        const scanned = try db.scan("k/", "k/\xff", null, testing.allocator);
        defer freeScanResults(testing.allocator, scanned);
        try testing.expectEqual(@as(usize, 4), scanned.len);
        try testing.expectEqualStrings("k/01", scanned[0].key);
        try testing.expectEqualStrings("k/02", scanned[1].key);
        try testing.expectEqualStrings("k/07", scanned[2].key);
        try testing.expectEqualStrings("k/08", scanned[3].key);
    }

    // Flush and trigger leveled compaction L0 -> L1; verify RangeDelete remains enforced
    try db.flush();
    try testing.expect(db.stats().l0_count >= 2);
    const cres = try db.compactStep();
    try testing.expectEqual(CompactionStepStatus.compacted, cres.status);
    try testing.expectEqual(@as(usize, 0), db.stats().l0_count);

    const post_comp_scan = try db.scan("k/", "k/\xff", null, testing.allocator);
    defer freeScanResults(testing.allocator, post_comp_scan);
    try testing.expectEqual(@as(usize, 4), post_comp_scan.len);
    try testing.expectEqualStrings("k/01", post_comp_scan[0].key);
    try testing.expectEqualStrings("k/02", post_comp_scan[1].key);
    try testing.expectEqualStrings("k/07", post_comp_scan[2].key);
    try testing.expectEqualStrings("k/08", post_comp_scan[3].key);
}

test "Jalon 1 Storage 2: MVCC snapshot isolation across overwrites, deletes, flush, and compaction" {
    var rng = io.Rng.init(2002);
    var clk = io.SimClock.init(1_700_000_000_000_000_000);
    var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
    defer sim.deinit();

    var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "lsm_mvcc", .{
        .max_memtable_bytes = 256,
        .l0_compaction_trigger = 2,
        .auto_compact_on_flush = false,
    });
    defer db.close();

    _ = try db.applyBatch(&.{
        .{ .key = "doc/a", .value = "v1" },
        .{ .key = "doc/b", .value = "v1" },
    }, &.{}, true);

    const snap = try db.openSnapshot();

    // Overwrite doc/a and delete doc/b across multiple flushes + compaction while snapshot is pinned
    _ = try db.applyBatch(&.{
        .{ .key = "doc/a", .value = "v2" },
        .{ .key = "doc/b", .value = &.{}, .is_tombstone = true },
    }, &.{}, true);
    try db.flush();

    _ = try db.applyBatch(&.{
        .{ .key = "doc/a", .value = "v3" },
        .{ .key = "doc/c", .value = "v3" },
    }, &.{}, true);
    try db.flush();

    const cres = try db.compactStep();
    try testing.expectEqual(CompactionStepStatus.compacted, cres.status);

    // Pinned snapshot still observes exact v1 state for doc/a and doc/b, and does not see doc/c
    {
        const old_a = (try db.get("doc/a", snap.seq)).?;
        defer testing.allocator.free(old_a);
        try testing.expectEqualStrings("v1", old_a);

        const old_b = (try db.get("doc/b", snap.seq)).?;
        defer testing.allocator.free(old_b);
        try testing.expectEqualStrings("v1", old_b);

        try testing.expect((try db.get("doc/c", snap.seq)) == null);

        const old_scan = try db.scan("doc/", "doc/\xff", snap.seq, testing.allocator);
        defer freeScanResults(testing.allocator, old_scan);
        try testing.expectEqual(@as(usize, 2), old_scan.len);
    }

    // Latest view sees v3 and deleted doc/b
    {
        const cur_a = (try db.get("doc/a", null)).?;
        defer testing.allocator.free(cur_a);
        try testing.expectEqualStrings("v3", cur_a);
        try testing.expect((try db.get("doc/b", null)) == null);
    }

    db.releaseSnapshot(snap);
    try testing.expectEqual(@as(usize, 0), db.stats().active_snapshots);
}

test "Jalon 1 Storage 3: WAL torn tail recovery, NoSpaceLeft, and WriteStall backpressure" {
    // Part A: Crash recovery truncating torn WAL tail
    {
        var rng = io.Rng.init(3003);
        var clk = io.SimClock.init(1_700_000_000_000_000_000);
        var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim.deinit();
        const sio = sim.storageIO();

        {
            var db = try LsmEngine.open(testing.allocator, sio, clk.clock(), "lsm_crash", .{});
            defer db.close();

            _ = try db.applyBatch(&.{
                .{ .key = "k1", .value = "durable-val" },
            }, &.{}, true);
        }

        // Inject a partial/corrupt torn frame at the end of wal_00000001.log and fsync it
        {
            const h = try sio.open("lsm_crash/wal/wal_00000001.log", .{ .read = true, .write = true });
            defer sio.close(h);
            const sz = try sio.fileSize(h);
            const torn_tail = [_]u8{ 0x40, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x02, 0x00, 0x00 };
            try sio.pwriteAll(h, &torn_tail, sz);
            try sio.fsync(h);
        }

        // Reopen must cleanly truncate torn tail and recover k1, then accept new writes
        var db2 = try LsmEngine.open(testing.allocator, sio, clk.clock(), "lsm_crash", .{});
        defer db2.close();

        const v1 = (try db2.get("k1", null)).?;
        defer testing.allocator.free(v1);
        try testing.expectEqualStrings("durable-val", v1);

        const seq2 = try db2.applyBatch(&.{
            .{ .key = "k2", .value = "post-recovery" },
        }, &.{}, true);
        try testing.expectEqual(@as(u64, 2), seq2);
        const v2 = (try db2.get("k2", null)).?;
        defer testing.allocator.free(v2);
        try testing.expectEqualStrings("post-recovery", v2);
    }

    // Part B: NoSpaceLeft propagates cleanly without partial memtable visibility
    {
        var rng = io.Rng.init(3004);
        var clk = io.SimClock.init(1_700_000_000_000_000_000);
        var sim = io.SimStorageIO.init(testing.allocator, &rng, .{ .enospc_after_bytes = 256 });
        defer sim.deinit();

        var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "lsm_enospc", .{});
        defer db.close();

        _ = try db.applyBatch(&.{.{ .key = "ok", .value = "yes" }}, &.{}, true);

        var big_val: [512]u8 = undefined;
        @memset(&big_val, 'Z');
        try testing.expectError(
            error.NoSpaceLeft,
            db.applyBatch(&.{.{ .key = "too-big", .value = &big_val }}, &.{}, true),
        );

        // Failed batch must NOT appear in memtable, while prior batch remains intact
        try testing.expect((try db.get("too-big", null)) == null);
        const ok_v = (try db.get("ok", null)).?;
        defer testing.allocator.free(ok_v);
        try testing.expectEqualStrings("yes", ok_v);
    }

    // Part C: WriteStall backpressure when L0 reaches l0_stall_count, cleared by compactStep
    {
        var rng = io.Rng.init(3005);
        var clk = io.SimClock.init(1_700_000_000_000_000_000);
        var sim = io.SimStorageIO.init(testing.allocator, &rng, .{});
        defer sim.deinit();

        var db = try LsmEngine.open(testing.allocator, sim.storageIO(), clk.clock(), "lsm_stall", .{
            .max_memtable_bytes = 256,
            .l0_compaction_trigger = 2,
            .l0_stall_count = 4,
            .auto_compact_on_flush = false,
        });
        defer db.close();

        var hit_stall = false;
        for (0..10) |i| {
            var kbuf: [24]u8 = undefined;
            const k = try std.fmt.bufPrint(&kbuf, "stall-{d:0>3}", .{i});
            _ = db.applyBatch(&.{.{ .key = k, .value = "val" }}, &.{}, true) catch |err| switch (err) {
                error.WriteStall => {
                    hit_stall = true;
                    break;
                },
                else => return err,
            };
            try db.flush();
        }
        try testing.expect(hit_stall);
        try testing.expect(db.stats().write_stall_active);

        const cres = try db.compactStep();
        try testing.expectEqual(CompactionStepStatus.compacted, cres.status);
        try testing.expect(!db.stats().write_stall_active);

        const after_seq = try db.applyBatch(&.{.{ .key = "resumed", .value = "ok" }}, &.{}, true);
        try testing.expect(after_seq > 0);
    }
}

test "Jalon 1 Storage 4: LsmEngine persistence and recovery over PosixStorageIO" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var posix = io.PosixStorageIO.init(testing.allocator, testing.io, tmp.dir);
    defer posix.deinit();
    var real_clk = io.RealClock.init(testing.io);

    {
        var db = try LsmEngine.open(testing.allocator, posix.storageIO(), real_clk.clock(), "db", .{
            .max_memtable_bytes = 256,
            .l0_compaction_trigger = 2,
        });
        defer db.close();

        _ = try db.applyBatch(&.{
            .{ .key = "p/1", .value = "one" },
            .{ .key = "p/2", .value = "two" },
            .{ .key = "p/3", .value = "three" },
        }, &.{}, true);
        try db.flush();

        // Write + RangeDelete staying in WAL (not flushed to SSTable)
        _ = try db.applyBatch(&.{
            .{ .key = "p/4", .value = "four" },
        }, &.{
            .{ .start_key = "p/2", .end_key = "p/3" },
        }, true);
    }

    // Reopen over real filesystem and verify SSTable + WAL replay
    {
        var db2 = try LsmEngine.open(testing.allocator, posix.storageIO(), real_clk.clock(), "db", .{
            .max_memtable_bytes = 256,
        });
        defer db2.close();

        const rows = try db2.scan("p/", "p/\xff", null, testing.allocator);
        defer freeScanResults(testing.allocator, rows);
        try testing.expectEqual(@as(usize, 3), rows.len);
        try testing.expectEqualStrings("p/1", rows[0].key);
        try testing.expectEqualStrings("one", rows[0].value);
        try testing.expectEqualStrings("p/3", rows[1].key);
        try testing.expectEqualStrings("three", rows[1].value);
        try testing.expectEqualStrings("p/4", rows[2].key);
        try testing.expectEqualStrings("four", rows[2].value);
    }
}

test "Jalon 1 Security 1: JwtValidator + JwksCache HS256 & EdDSA validation and RFC 8725 rejections" {
    var sim_clk = io.SimClock.init(1_700_000_000 * std.time.ns_per_s);
    const clk = sim_clk.clock();

    var jwks = JwksCache.init(testing.allocator);
    defer jwks.deinit();

    const hmac_secret = "zdb-blackbox-hmac-secret-key-32b";
    try jwks.putKey("hs-key-1", .{ .HS256 = hmac_secret }, null);

    const ed_kp = std.crypto.sign.Ed25519.KeyPair.generate(testing.io);
    try jwks.putKey("ed-key-1", .{ .EdDSA = ed_kp.public_key.toBytes() }, null);

    const validator = JwtValidator.init(testing.allocator, &jwks, .{
        .expected_issuer = "https://idp.zdb.test",
        .expected_audience = "zdb-cluster",
        .clock_skew_seconds = 0,
        .require_exp = true,
        .require_kid = true,
    });

    // 1. Valid HS256
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","typ":"JWT","kid":"hs-key-1"}
            ,
            \\{"sub":"alice","iss":"https://idp.zdb.test","aud":"zdb-cluster","exp":1700000600,"org":"acme"}
            ,
            .{ .HS256 = hmac_secret },
        );
        defer testing.allocator.free(tok);

        const ctx = try validator.validate(tok, clk, 11);
        defer ctx.deinit(testing.allocator);
        try testing.expect(ctx.authenticated);
        try testing.expectEqualStrings("alice", ctx.uid);
        try testing.expectEqual(@as(u64, 11), ctx.security_version);
        try testing.expectEqualStrings("acme", ctx.claims.getField("org").string);
    }

    // 2. Valid EdDSA
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"EdDSA","typ":"JWT","kid":"ed-key-1"}
            ,
            \\{"sub":"bob","iss":"https://idp.zdb.test","aud":["other","zdb-cluster"],"exp":1700000600}
            ,
            .{ .EdDSA = ed_kp },
        );
        defer testing.allocator.free(tok);

        const ctx = try validator.validate(tok, clk, 12);
        defer ctx.deinit(testing.allocator);
        try testing.expect(ctx.authenticated);
        try testing.expectEqualStrings("bob", ctx.uid);
        try testing.expectEqual(@as(u64, 12), ctx.security_version);
    }

    // 3. Reject alg=none
    {
        const h_b64 = try encodeBase64UrlAlloc(testing.allocator, \\{"alg":"none","typ":"JWT","kid":"hs-key-1"}
        );
        defer testing.allocator.free(h_b64);
        const p_b64 = try encodeBase64UrlAlloc(testing.allocator, \\{"sub":"mallory","iss":"https://idp.zdb.test","aud":"zdb-cluster","exp":1700000600}
        );
        defer testing.allocator.free(p_b64);
        const tok = try std.fmt.allocPrint(testing.allocator, "{s}.{s}.", .{ h_b64, p_b64 });
        defer testing.allocator.free(tok);
        try testing.expectError(error.AlgNoneRejected, validator.validate(tok, clk, 1));
    }

    // 4. Reject expired exp
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","kid":"hs-key-1"}
            ,
            \\{"sub":"alice","iss":"https://idp.zdb.test","aud":"zdb-cluster","exp":1699999990}
            ,
            .{ .HS256 = hmac_secret },
        );
        defer testing.allocator.free(tok);
        try testing.expectError(error.TokenExpired, validator.validate(tok, clk, 1));
    }

    // 5. Reject wrong iss
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"EdDSA","kid":"ed-key-1"}
            ,
            \\{"sub":"bob","iss":"https://wrong.issuer","aud":"zdb-cluster","exp":1700000600}
            ,
            .{ .EdDSA = ed_kp },
        );
        defer testing.allocator.free(tok);
        try testing.expectError(error.InvalidIssuer, validator.validate(tok, clk, 1));
    }

    // 6. Reject wrong aud
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","kid":"hs-key-1"}
            ,
            \\{"sub":"alice","iss":"https://idp.zdb.test","aud":"wrong-audience","exp":1700000600}
            ,
            .{ .HS256 = hmac_secret },
        );
        defer testing.allocator.free(tok);
        try testing.expectError(error.InvalidAudience, validator.validate(tok, clk, 1));
    }

    // 7. Reject unknown kid
    {
        const tok = try signCompactJwt(
            testing.allocator,
            \\{"alg":"HS256","kid":"nonexistent-kid"}
            ,
            \\{"sub":"alice","iss":"https://idp.zdb.test","aud":"zdb-cluster","exp":1700000600}
            ,
            .{ .HS256 = hmac_secret },
        );
        defer testing.allocator.free(tok);
        try testing.expectError(error.UnknownKeyId, validator.validate(tok, clk, 1));
    }
}

test "Jalon 1 Security 2: RlsParser compile-time rejections, predicate extraction, and MembershipStore live revocation" {
    // 1. Compile-time UnsupportedRlsConstruct rejections
    const forbidden = [_][]const u8{
        "get(/orgs/$orgId/users/u1).role == 'admin'",
        "exists(/orgs/$orgId/members/u1)",
        "getAfter(/orgs/$orgId/posts/p1).published == true",
        "record.authorRef.get().name == auth.uid",
        "record.authorRef->name == auth.uid",
        "record.authorRef->orgRef->owner == auth.uid",
        "record.fields[auth.uid] == true",
    };
    for (forbidden) |src| {
        try testing.expectError(error.UnsupportedRlsConstruct, parseRule(testing.allocator, src));
    }

    // 2. RlsEngine indexable predicate extraction (`ownerId == auth.uid`) + residual checks
    var tracker = SecurityVersionTracker.init(1);
    var store = MembershipStore.init(testing.allocator, &tracker);
    defer store.deinit();

    const ev_grant = try store.grantMembership("acme", "alice", "member");
    try testing.expectEqual(@as(u64, 2), ev_grant.new_security_version);

    var rls = RlsEngine.init(testing.allocator);
    defer rls.deinit();

    try rls.registerPolicy(.{
        .pattern = "/orgs/$orgId/posts/$postId",
        .can_get = "isMember($orgId) && record.ownerId == auth.uid",
        .can_list = "isMember($orgId) && record.ownerId == auth.uid",
        .can_create = "isMember($orgId) && newRecord.ownerId == auth.uid",
        .can_update = "isMember($orgId) && record.ownerId == auth.uid",
        .can_delete = "isMember($orgId) && record.ownerId == auth.uid",
    });

    const empty_claims = try model.buildCanonicalObject(testing.allocator, &.{});
    defer empty_claims.deinit(testing.allocator);

    const alice_ver = tracker.currentVersion();
    const alice = AuthContext{
        .uid = "alice",
        .claims = empty_claims,
        .security_version = alice_ver,
        .authenticated = true,
    };
    const bob = AuthContext{
        .uid = "bob",
        .claims = empty_claims,
        .security_version = alice_ver,
        .authenticated = true,
    };

    const list_path = try Path.parse("/orgs/acme/posts");
    const c_alice = try rls.extractListPredicates(testing.allocator, list_path, alice, store.lookup());
    defer c_alice.deinit(testing.allocator);
    try testing.expect(c_alice.allowed);
    try testing.expect(!c_alice.has_residual);
    try testing.expectEqual(@as(usize, 1), c_alice.predicates.len);
    try testing.expectEqualStrings("ownerId", c_alice.predicates[0].field_name);
    try testing.expectEqual(PredicateOp.eq, c_alice.predicates[0].op);
    try testing.expectEqualStrings("alice", c_alice.predicates[0].value.string);

    const c_bob = try rls.extractListPredicates(testing.allocator, list_path, bob, store.lookup());
    defer c_bob.deinit(testing.allocator);
    try testing.expect(!c_bob.allowed);

    // 3. Live revocation: security_version bumps and filterOutboundEvent drops previously-allowed queued events
    const post_path = try Path.parse("/orgs/acme/posts/p1");
    const post_doc = try model.buildCanonicalObject(testing.allocator, &.{
        .{ .key = "ownerId", .value = .{ .string = "alice" } },
        .{ .key = "title", .value = .{ .string = "Private Note" } },
    });
    defer post_doc.deinit(testing.allocator);

    try testing.expect(rls.canGet(post_path, alice, post_doc, store.lookup()));
    try testing.expect(!shouldInvalidate(alice_ver, tracker.currentVersion()));
    try testing.expectEqual(
        OutboundFilterResult.allow,
        filterOutboundEvent(&rls, post_path, post_doc, alice, alice_ver, tracker.currentVersion(), store.lookup()),
    );

    // Revoke Alice's membership -> bumps security_version to 3
    const ev_revoke = try store.revokeMembership("acme", "alice");
    try testing.expectEqual(@as(u64, 3), ev_revoke.new_security_version);
    try testing.expectEqual(@as(u64, 3), tracker.currentVersion());
    try testing.expect(shouldInvalidate(alice_ver, tracker.currentVersion()));

    // Queued event from before revocation must now be dropped before socket delivery
    try testing.expectEqual(
        OutboundFilterResult.drop_revoked,
        filterOutboundEvent(&rls, post_path, post_doc, alice, alice_ver, tracker.currentVersion(), store.lookup()),
    );

    const drained = try store.drainEvents(testing.allocator);
    defer {
        for (drained) |ev| ev.deinit(testing.allocator);
        testing.allocator.free(drained);
    }
    try testing.expectEqual(@as(usize, 2), drained.len);
    try testing.expectEqual(@as(u64, 3), drained[1].new_security_version);
}
