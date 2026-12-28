pub const local_object_store = @import("local_object_store.zig");
pub const backup_restore = @import("backup_restore.zig");
pub const wal_archiver = @import("wal_archiver.zig");
pub const sigv4 = @import("sigv4.zig");

pub const LocalObjectStoreServer = local_object_store.LocalObjectStoreServer;
pub const ObjectStoreClient = local_object_store.ObjectStoreClient;
pub const SigV4Credentials = sigv4.Credentials;
pub const BackupManager = backup_restore.BackupManager;
pub const BackupSummary = backup_restore.BackupSummary;
pub const RestoreSummary = backup_restore.RestoreSummary;
pub const RestoreFromArchiveOptions = backup_restore.RestoreFromArchiveOptions;
pub const WalArchiver = wal_archiver.WalArchiver;
pub const WalSegmentMeta = wal_archiver.WalSegmentMeta;
pub const WalArchiveManifest = wal_archiver.WalArchiveManifest;
pub const WalArchiveStats = wal_archiver.WalArchiveStats;

test {
    _ = local_object_store;
    _ = backup_restore;
    _ = wal_archiver;
    _ = sigv4;
}

test "LocalObjectStoreServer HTTP PUT/GET/HEAD/LIST/DELETE and BackupManager restore database_epoch increment" {
    const std = @import("std");
    const testing = std.testing;
    const zdb_core = @import("core");
    const model = zdb_core.model;
    const io_mod = zdb_core.io;
    const storage = zdb_core.storage;
    const partition = zdb_core.partition;
    const security = zdb_core.security;

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    const store_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/objstore", .{&tmp.sub_path});
    defer testing.allocator.free(store_dir);
    const src_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/src_db", .{&tmp.sub_path});
    defer testing.allocator.free(src_dir);
    const dst_dir = try std.fmt.allocPrint(testing.allocator, ".zig-cache/tmp/{s}/dst_db", .{&tmp.sub_path});
    defer testing.allocator.free(dst_dir);

    // 1. Start real localhost HTTP S3/GCS emulator
    const obj_srv = try LocalObjectStoreServer.start(testing.allocator, testing.io, store_dir, "127.0.0.1:0");
    const srv_thread = try std.Thread.spawn(.{}, LocalObjectStoreServer.serve, .{obj_srv});
    defer {
        obj_srv.requestStop();
        srv_thread.join();
        obj_srv.destroy();
    }

    const endpoint = try obj_srv.endpointAlloc(testing.allocator);
    defer testing.allocator.free(endpoint);

    var client = try ObjectStoreClient.initHttp(testing.allocator, testing.io, endpoint, "zdb-backups");
    defer client.deinit();

    // Test PUT/HEAD/GET/LIST/DELETE over real localhost HTTP
    try client.ensureBucket();
    try client.putObject("smoke/hello.txt", "world-data");
    try testing.expectEqual(@as(?u64, 10), try client.headObject("smoke/hello.txt"));
    const got = try client.getObject(testing.allocator, "smoke/hello.txt");
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("world-data", got);

    const listed = try client.listObjects(testing.allocator, "smoke/");
    defer {
        for (listed) |k| testing.allocator.free(k);
        testing.allocator.free(listed);
    }
    try testing.expectEqual(@as(usize, 1), listed.len);
    try testing.expectEqualStrings("smoke/hello.txt", listed[0]);

    try client.deleteObject("smoke/hello.txt");
    try testing.expect((try client.headObject("smoke/hello.txt")) == null);

    // 2. Populate source DB, backup via HTTP to LocalObjectStoreServer
    try std.Io.Dir.cwd().createDirPath(testing.io, src_dir);
    var src_handle = try std.Io.Dir.cwd().openDir(testing.io, src_dir, .{ .iterate = true });
    defer src_handle.close(testing.io);
    var src_posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, src_handle);
    defer src_posix.deinit();
    var clock = io_mod.RealClock.init(testing.io);

    var boundaries = try model.BoundaryRegistry.initDefault(testing.allocator, 8);
    defer boundaries.deinit();
    var schemas = model.SchemaRegistry.init(testing.allocator);
    defer schemas.deinit();
    var rls = security.RlsEngine.init(testing.allocator);
    defer rls.deinit();

    var initial_epoch: u64 = 0;
    {
        var lsm = try storage.LsmEngine.open(testing.allocator, src_posix.storageIO(), clock.clock(), ".", .{});
        defer lsm.close();
        var pe = try partition.PartitionEngine.init(testing.allocator, &lsm, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
        defer pe.deinit();

        const doc = try model.buildCanonicalObject(testing.allocator, &.{
            .{ .key = "title", .value = .{ .string = "Persisted across archive restore" } },
        });
        defer doc.deinit(testing.allocator);
        (try pe.mutate(.{
            .client_id = "c1",
            .mutation_id = "m1",
            .op = .set,
            .path = try model.Path.parse("/orgs/acme/posts/p1"),
            .payload = doc,
        }, null)).deinit(testing.allocator);

        initial_epoch = lsm.manifest.database_epoch;
        const bsum = try BackupManager.backupToStore(testing.allocator, &lsm, &client, "snap-001");
        defer bsum.deinit(testing.allocator);
        try testing.expect(bsum.sst_count >= 1);
        try testing.expect(bsum.total_bytes_uploaded > 0);
    }

    // 3. Restore via HTTP into `dst_dir` and verify epoch bumped in both Manifest & 0x05!
    const rsum = try BackupManager.restoreFromStore(testing.allocator, testing.io, &client, "snap-001", dst_dir);
    defer rsum.deinit(testing.allocator);
    try testing.expectEqual(initial_epoch, rsum.previous_epoch);
    try testing.expectEqual(initial_epoch + 1, rsum.new_epoch);
    try testing.expect(rsum.partitions_updated >= 1);

    var dst_handle = try std.Io.Dir.cwd().openDir(testing.io, dst_dir, .{ .iterate = true });
    defer dst_handle.close(testing.io);
    var dst_posix = io_mod.PosixStorageIO.init(testing.allocator, testing.io, dst_handle);
    defer dst_posix.deinit();

    var lsm_dst = try storage.LsmEngine.open(testing.allocator, dst_posix.storageIO(), clock.clock(), ".", .{});
    defer lsm_dst.close();
    var pe_dst = try partition.PartitionEngine.init(testing.allocator, &lsm_dst, &boundaries, &schemas, &rls, null, null, .{}, clock.clock());
    defer pe_dst.deinit();

    try testing.expectEqual(initial_epoch + 1, pe_dst.databaseEpoch());
    try testing.expectEqual(initial_epoch + 1, try pe_dst.readMetaU64("acme", "database_epoch", 0, null));

    const val = try pe_dst.get(try model.Path.parse("/orgs/acme/posts/p1/title"), null, null);
    defer val.deinit(testing.allocator);
    try testing.expectEqualStrings("Persisted across archive restore", val.string);
}
