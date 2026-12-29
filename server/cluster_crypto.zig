const std = @import("std");
const Allocator = std.mem.Allocator;
const net_util = @import("net_util.zig");
const config_mod = @import("config.zig");

const X25519 = std.crypto.dh.X25519;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;

const handshake_magic = "ZEC2".*;
const handshake_msg_len: usize = 4 + 1 + 4 + 32 + 16 + 32; // magic + role + node_id + X25519 pub + nonce + HMAC-SHA256
const tag_len: usize = ChaCha20Poly1305.tag_length; // 16

pub const min_cluster_secret_len: usize = 32;

pub const ClusterRole = enum(u8) {
    any = 0,
    gateway_rpc = 1,
    raft_peer = 2,
};

pub const ClusterCryptoError = error{
    InvalidMagic,
    ClusterAuthFailed,
    InsecureClusterSecret,
    KeyExchangeFailed,
    FrameTooLarge,
    NonceOverflow,
    DecryptionFailed,
    ConnectionClosed,
    UnexpectedEof,
    InputOutput,
    OutOfMemory,
};

/// Returns true iff `listen` binds strictly to a loopback interface (`127.0.0.0/8`, `localhost`, `::1`, `[::1]`).
pub fn isLoopbackListen(listen: []const u8) bool {
    return config_mod.isLoopbackListenAddr(listen);
}

/// Refuses to expose Core RPC or Raft listeners on non-loopback interfaces without a
/// `cluster_secret` of at least `min_cluster_secret_len` (32) bytes.
pub fn validateClusterSecretForAddress(listen: []const u8, secret: []const u8) error{InsecureClusterSecret}!void {
    @setRuntimeSafety(true);
    if (!isLoopbackListen(listen) and secret.len < min_cluster_secret_len) {
        return error.InsecureClusterSecret;
    }
}

/// Validates that a non-loopback listener has its own >=32B secret AND does not reuse
/// another trust domain's secret (e.g. Gateway PSK must differ from Raft PSK).
pub fn validateRoleSeparatedSecrets(listen: []const u8, secret: []const u8, other_domain_secret: []const u8) error{InsecureClusterSecret}!void {
    @setRuntimeSafety(true);
    try validateClusterSecretForAddress(listen, secret);
    if (!isLoopbackListen(listen) and other_domain_secret.len > 0 and std.mem.eql(u8, secret, other_domain_secret)) {
        return error.InsecureClusterSecret;
    }
}

/// Forward-secret, mutually-authenticated, role-and-node-bound AEAD channel (`ZDB-ENC2`) for inter-node
/// Raft (Core↔Core) and internal RPC (Gateway↔Core) traffic.
///
/// Handshake (1 RTT):
///   1. Initiator -> Responder: `"ZEC2" || role(1) || node_id(4) || E_i(32) || N_i(16) || HMAC(psk, "ZDB-ENC2-INIT" || role || node_id || E_i || N_i)`
///   2. Responder verifies expected role, optional allowed node_id allowlist, and HMAC (constant-time), replies:
///      `"ZEC2" || role(1) || node_id(4) || E_r(32) || N_r(16) || HMAC(psk, "ZDB-ENC2-RESP" || role || node_id_i || node_id_r || E_i || N_i || E_r || N_r)`
///   3. Both derive `shared = X25519(e_local, E_remote)` and directional role-bound ChaCha20-Poly1305 keys via HKDF-SHA256.
///   4. Every frame is encrypted with a strictly monotonic 64-bit nonce counter and length AAD.
pub const SecureChannel = struct {
    enabled: bool = false,
    peer_role: ClusterRole = .any,
    peer_node_id: u32 = 0,
    tx_key: [32]u8 = @splat(0),
    rx_key: [32]u8 = @splat(0),
    tx_nonce: u64 = 0,
    rx_nonce: u64 = 0,

    pub fn plaintext() SecureChannel {
        return .{ .enabled = false };
    }

    pub fn deinit(self: *SecureChannel) void {
        std.crypto.secureZero(u8, &self.tx_key);
        std.crypto.secureZero(u8, &self.rx_key);
        self.enabled = false;
        self.peer_role = .any;
        self.peer_node_id = 0;
        self.tx_nonce = 0;
        self.rx_nonce = 0;
    }

    pub fn handshakeInitiator(
        stream: std.Io.net.Stream,
        io: std.Io,
        secret: []const u8,
    ) anyerror!SecureChannel {
        return handshakeInitiatorForRole(stream, io, secret, .any, 0);
    }

    pub fn handshakeInitiatorForRole(
        stream: std.Io.net.Stream,
        io: std.Io,
        secret: []const u8,
        role: ClusterRole,
        self_node_id: u32,
    ) anyerror!SecureChannel {
        @setRuntimeSafety(true);
        if (secret.len == 0) return plaintext();

        var kp = X25519.KeyPair.generate(io);
        defer std.crypto.secureZero(u8, &kp.secret_key);
        var nonce_i: [16]u8 = undefined;
        io.random(&nonce_i);

        var nid_i_le: [4]u8 = undefined;
        std.mem.writeInt(u32, &nid_i_le, self_node_id, .little);
        const role_b: [1]u8 = .{@backingInt(role)};

        var mac_i: [32]u8 = undefined;
        {
            var h = HmacSha256.init(secret);
            h.update("ZDB-ENC2-INIT");
            h.update(&role_b);
            h.update(&nid_i_le);
            h.update(&kp.public_key);
            h.update(&nonce_i);
            h.final(&mac_i);
        }

        var hello_i: [handshake_msg_len]u8 = undefined;
        @memcpy(hello_i[0..4], &handshake_magic);
        hello_i[4] = role_b[0];
        @memcpy(hello_i[5..9], &nid_i_le);
        @memcpy(hello_i[9..41], &kp.public_key);
        @memcpy(hello_i[41..57], &nonce_i);
        @memcpy(hello_i[57..89], &mac_i);

        try writeAllStream(stream, io, &hello_i);

        var hello_r: [handshake_msg_len]u8 = undefined;
        var never_stop = std.atomic.Value(bool).init(false);
        try readExactPollTimeout(stream, io, &never_stop, &hello_r, 5000);

        if (!std.mem.eql(u8, hello_r[0..4], &handshake_magic)) return error.InvalidMagic;
        const resp_role = std.enums.fromInt(ClusterRole, hello_r[4]) orelse return error.ClusterAuthFailed;
        if (resp_role != role) return error.ClusterAuthFailed;
        const nid_r_le = hello_r[5..9].*;
        const peer_node_id = std.mem.readInt(u32, &nid_r_le, .little);
        const pub_r = hello_r[9..41].*;
        const nonce_r = hello_r[41..57].*;
        const got_mac_r = hello_r[57..89].*;

        var expected_mac_r: [32]u8 = undefined;
        {
            var h = HmacSha256.init(secret);
            h.update("ZDB-ENC2-RESP");
            h.update(&role_b);
            h.update(&nid_i_le);
            h.update(&nid_r_le);
            h.update(&kp.public_key);
            h.update(&nonce_i);
            h.update(&pub_r);
            h.update(&nonce_r);
            h.final(&expected_mac_r);
        }
        if (!std.crypto.timing_safe.eql([32]u8, got_mac_r, expected_mac_r)) {
            return error.ClusterAuthFailed;
        }

        var shared = X25519.scalarmult(kp.secret_key, pub_r) catch return error.KeyExchangeFailed;
        defer std.crypto.secureZero(u8, &shared);
        const keys = deriveDirectionalKeys(secret, role, &nonce_i, &nonce_r, &shared);

        return .{
            .enabled = true,
            .peer_role = resp_role,
            .peer_node_id = peer_node_id,
            .tx_key = keys.i2r,
            .rx_key = keys.r2i,
            .tx_nonce = 0,
            .rx_nonce = 0,
        };
    }

    pub fn handshakeResponder(
        stream: std.Io.net.Stream,
        io: std.Io,
        stop: *const std.atomic.Value(bool),
        secret: []const u8,
    ) anyerror!SecureChannel {
        return handshakeResponderForRole(stream, io, stop, secret, "", .any, 0, null);
    }

    /// Responder handshake supporting zero-downtime key rotation (`--cluster-secret` + `--cluster-secret-prev`).
    pub fn handshakeResponderWithRotation(
        stream: std.Io.net.Stream,
        io: std.Io,
        stop: *const std.atomic.Value(bool),
        secret: []const u8,
        prev_secret: []const u8,
    ) anyerror!SecureChannel {
        return handshakeResponderForRole(stream, io, stop, secret, prev_secret, .any, 0, null);
    }

    /// Role-and-node-bound responder handshake with key rotation.
    /// Rejects initiators whose role != `expected_role` or whose `node_id` is not in `allowed_node_ids`.
    pub fn handshakeResponderForRole(
        stream: std.Io.net.Stream,
        io: std.Io,
        stop: *const std.atomic.Value(bool),
        secret: []const u8,
        prev_secret: []const u8,
        expected_role: ClusterRole,
        self_node_id: u32,
        allowed_node_ids: ?[]const u32,
    ) anyerror!SecureChannel {
        @setRuntimeSafety(true);
        if (secret.len == 0 and prev_secret.len == 0) return plaintext();

        var hello_i: [handshake_msg_len]u8 = undefined;
        try readExactPollTimeout(stream, io, stop, &hello_i, 5000);

        if (!std.mem.eql(u8, hello_i[0..4], &handshake_magic)) return error.InvalidMagic;
        const init_role = std.enums.fromInt(ClusterRole, hello_i[4]) orelse return error.ClusterAuthFailed;
        if (init_role != expected_role) return error.ClusterAuthFailed;
        const nid_i_le = hello_i[5..9].*;
        const peer_node_id = std.mem.readInt(u32, &nid_i_le, .little);
        if (allowed_node_ids) |allow| {
            var found = false;
            for (allow) |id| {
                if (id == peer_node_id) {
                    found = true;
                    break;
                }
            }
            if (!found) return error.ClusterAuthFailed;
        }
        const pub_i = hello_i[9..41].*;
        const nonce_i = hello_i[41..57].*;
        const got_mac_i = hello_i[57..89].*;
        const role_b: [1]u8 = .{@backingInt(init_role)};

        var matched_secret: ?[]const u8 = null;
        if (secret.len > 0) {
            var expected_primary: [32]u8 = undefined;
            var h = HmacSha256.init(secret);
            h.update("ZDB-ENC2-INIT");
            h.update(&role_b);
            h.update(&nid_i_le);
            h.update(&pub_i);
            h.update(&nonce_i);
            h.final(&expected_primary);
            if (std.crypto.timing_safe.eql([32]u8, got_mac_i, expected_primary)) {
                matched_secret = secret;
            }
        }
        if (matched_secret == null and prev_secret.len > 0) {
            var expected_prev: [32]u8 = undefined;
            var h = HmacSha256.init(prev_secret);
            h.update("ZDB-ENC2-INIT");
            h.update(&role_b);
            h.update(&nid_i_le);
            h.update(&pub_i);
            h.update(&nonce_i);
            h.final(&expected_prev);
            if (std.crypto.timing_safe.eql([32]u8, got_mac_i, expected_prev)) {
                matched_secret = prev_secret;
            }
        }
        const active_secret = matched_secret orelse return error.ClusterAuthFailed;

        var kp = X25519.KeyPair.generate(io);
        defer std.crypto.secureZero(u8, &kp.secret_key);
        var nonce_r: [16]u8 = undefined;
        io.random(&nonce_r);
        var nid_r_le: [4]u8 = undefined;
        std.mem.writeInt(u32, &nid_r_le, self_node_id, .little);

        var mac_r: [32]u8 = undefined;
        {
            var h = HmacSha256.init(active_secret);
            h.update("ZDB-ENC2-RESP");
            h.update(&role_b);
            h.update(&nid_i_le);
            h.update(&nid_r_le);
            h.update(&pub_i);
            h.update(&nonce_i);
            h.update(&kp.public_key);
            h.update(&nonce_r);
            h.final(&mac_r);
        }

        var hello_r: [handshake_msg_len]u8 = undefined;
        @memcpy(hello_r[0..4], &handshake_magic);
        hello_r[4] = role_b[0];
        @memcpy(hello_r[5..9], &nid_r_le);
        @memcpy(hello_r[9..41], &kp.public_key);
        @memcpy(hello_r[41..57], &nonce_r);
        @memcpy(hello_r[57..89], &mac_r);

        try writeAllStream(stream, io, &hello_r);

        var shared = X25519.scalarmult(kp.secret_key, pub_i) catch return error.KeyExchangeFailed;
        defer std.crypto.secureZero(u8, &shared);
        const keys = deriveDirectionalKeys(active_secret, init_role, &nonce_i, &nonce_r, &shared);

        return .{
            .enabled = true,
            .peer_role = init_role,
            .peer_node_id = peer_node_id,
            .tx_key = keys.r2i,
            .rx_key = keys.i2r,
            .tx_nonce = 0,
            .rx_nonce = 0,
        };
    }

    /// Encrypts `buf` IN-PLACE and writes one framed AEAD record with zero heap allocation.
    /// Caller must serialize concurrent sends on `stream` and tolerate `buf` being overwritten with ciphertext.
    pub fn sendRecordInPlace(
        self: *SecureChannel,
        stream: std.Io.net.Stream,
        io: std.Io,
        buf: []u8,
    ) anyerror!void {
        @setRuntimeSafety(true);
        if (!self.enabled) {
            try writeAllStream(stream, io, buf);
            return;
        }
        if (self.tx_nonce == std.math.maxInt(u64)) return error.NonceOverflow;
        const nonce = makeNonce(self.tx_nonce);
        self.tx_nonce += 1;

        var len_le: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_le, @intCast(buf.len), .little);

        var tag: [tag_len]u8 = undefined;
        ChaCha20Poly1305.encrypt(buf, &tag, buf, &len_le, nonce, self.tx_key);

        var wbuf: [4096]u8 = undefined;
        var w = stream.writer(io, &wbuf);
        try w.interface.writeAll(&len_le);
        if (buf.len > 0) try w.interface.writeAll(buf);
        try w.interface.writeAll(&tag);
        try w.interface.flush();
    }

    /// Encrypts `buf` IN-PLACE and writes one framed AEAD record using non-blocking scatter-gather I/O
    /// bounded by `timeout_ms` and cooperative `stop`. Callers must close the stream on error because
    /// a timed-out write may leave a partial record on the wire.
    pub fn sendRecordInPlaceBounded(
        self: *SecureChannel,
        stream: std.Io.net.Stream,
        io: std.Io,
        buf: []u8,
        timeout_ms: u32,
        stop: ?*const std.atomic.Value(bool),
    ) anyerror!void {
        @setRuntimeSafety(true);
        if (!self.enabled) {
            const iovs = [_]std.posix.iovec_const{.{ .base = buf.ptr, .len = buf.len }};
            try net_util.writeIovecsBoundedWithStop(stream.socket.handle, io, &iovs, timeout_ms, stop);
            return;
        }
        if (self.tx_nonce == std.math.maxInt(u64)) return error.NonceOverflow;
        const nonce = makeNonce(self.tx_nonce);
        self.tx_nonce += 1;

        var len_le: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_le, @intCast(buf.len), .little);

        var tag: [tag_len]u8 = undefined;
        ChaCha20Poly1305.encrypt(buf, &tag, buf, &len_le, nonce, self.tx_key);

        const iovs = [_]std.posix.iovec_const{
            .{ .base = &len_le, .len = len_le.len },
            .{ .base = buf.ptr, .len = buf.len },
            .{ .base = &tag, .len = tag.len },
        };
        try net_util.writeIovecsBoundedWithStop(stream.socket.handle, io, &iovs, timeout_ms, stop);
    }

    /// Encrypts and writes one framed AEAD record using a 4 KiB stack fast-path for small frames.
    /// Caller must serialize concurrent sends on `stream`.
    pub fn sendRecord(
        self: *SecureChannel,
        allocator: Allocator,
        stream: std.Io.net.Stream,
        io: std.Io,
        plaintext_bytes: []const u8,
    ) anyerror!void {
        @setRuntimeSafety(true);
        if (!self.enabled) {
            try writeAllStream(stream, io, plaintext_bytes);
            return;
        }
        if (self.tx_nonce == std.math.maxInt(u64)) return error.NonceOverflow;
        const nonce = makeNonce(self.tx_nonce);
        self.tx_nonce += 1;

        var len_le: [4]u8 = undefined;
        std.mem.writeInt(u32, &len_le, @intCast(plaintext_bytes.len), .little);

        var stack_cipher: [4096]u8 = undefined;
        const heap_cipher: ?[]u8 = if (plaintext_bytes.len > stack_cipher.len)
            try allocator.alloc(u8, plaintext_bytes.len)
        else
            null;
        defer if (heap_cipher) |hc| allocator.free(hc);
        const cipher: []u8 = heap_cipher orelse stack_cipher[0..plaintext_bytes.len];

        var tag: [tag_len]u8 = undefined;
        ChaCha20Poly1305.encrypt(cipher, &tag, plaintext_bytes, &len_le, nonce, self.tx_key);

        var wbuf: [4096]u8 = undefined;
        var w = stream.writer(io, &wbuf);
        try w.interface.writeAll(&len_le);
        if (cipher.len > 0) try w.interface.writeAll(cipher);
        try w.interface.writeAll(&tag);
        try w.interface.flush();
    }

    /// Reads and authenticates/decrypts one AEAD record IN-PLACE into a single allocator-owned slice.
    pub fn recvRecord(
        self: *SecureChannel,
        allocator: Allocator,
        stream: std.Io.net.Stream,
        io: std.Io,
        stop: *const std.atomic.Value(bool),
        max_bytes: usize,
    ) anyerror![]u8 {
        @setRuntimeSafety(true);
        std.debug.assert(self.enabled);
        if (self.rx_nonce == std.math.maxInt(u64)) return error.NonceOverflow;

        var len_le: [4]u8 = undefined;
        try readExactPoll(stream, io, stop, &len_le);
        const plen = std.mem.readInt(u32, &len_le, .little);
        if (plen > max_bytes) return error.FrameTooLarge;

        const buf = try allocator.alloc(u8, plen);
        errdefer allocator.free(buf);
        if (plen > 0) {
            try readExactPoll(stream, io, stop, buf);
        }
        var tag: [tag_len]u8 = undefined;
        try readExactPoll(stream, io, stop, &tag);

        const nonce = makeNonce(self.rx_nonce);
        ChaCha20Poly1305.decrypt(buf, buf, tag, &len_le, nonce, self.rx_key) catch {
            return error.DecryptionFailed;
        };
        self.rx_nonce += 1;
        return buf;
    }
};

fn deriveDirectionalKeys(
    secret: []const u8,
    role: ClusterRole,
    nonce_i: *const [16]u8,
    nonce_r: *const [16]u8,
    shared: *const [32]u8,
) struct { i2r: [32]u8, r2i: [32]u8 } {
    @setRuntimeSafety(true);
    const role_b: [1]u8 = .{@backingInt(role)};
    var salt_hash = HmacSha256.init(secret);
    salt_hash.update(&role_b);
    salt_hash.update(nonce_i);
    salt_hash.update(nonce_r);
    var salt: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &salt);
    salt_hash.final(&salt);

    var prk = HkdfSha256.extract(&salt, shared);
    defer std.crypto.secureZero(u8, &prk);
    var i2r: [32]u8 = undefined;
    var r2i: [32]u8 = undefined;
    var info_i2r: [13]u8 = "zdb-enc2-i2r0".*;
    var info_r2i: [13]u8 = "zdb-enc2-r2i0".*;
    info_i2r[12] = role_b[0];
    info_r2i[12] = role_b[0];
    HkdfSha256.expand(&i2r, &info_i2r, prk);
    HkdfSha256.expand(&r2i, &info_r2i, prk);
    return .{ .i2r = i2r, .r2i = r2i };
}

fn makeNonce(counter: u64) [12]u8 {
    var n: [12]u8 = @splat(0);
    std.mem.writeInt(u64, n[4..12], counter, .little);
    return n;
}

const writeAllStream = net_util.writeStreamAll;
pub const readExactPoll = net_util.readExactPoll;
const readExactPollTimeout = net_util.readExactPollTimeout;

test "SecureChannel X25519 + ChaCha20-Poly1305 mutual auth handshake and wrong-secret rejection" {
    const testing = std.testing;
    const addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(0) };
    var srv = try addr.listen(testing.io, .{ .reuse_address = true });
    defer srv.deinit(testing.io);
    const port = srv.socket.address.getPort();
    const connect_addr = std.Io.net.IpAddress{ .ip4 = std.Io.net.Ip4Address.loopback(port) };

    const secret = "zdb-test-cluster-secret-256bit-key";

    // 1. Valid mutual-auth encrypted roundtrip
    {
        const ServerCtx = struct {
            srv: *std.Io.net.Server,
            io: std.Io,
            alloc: Allocator,
            secret: []const u8,
            ok: bool = false,

            fn run(ctx: *@This()) void {
                const s = ctx.srv.accept(ctx.io) catch return;
                defer s.close(ctx.io);
                var stop = std.atomic.Value(bool).init(false);
                var ch = SecureChannel.handshakeResponder(s, ctx.io, &stop, ctx.secret) catch return;
                const msg = ch.recvRecord(ctx.alloc, s, ctx.io, &stop, 4096) catch return;
                defer ctx.alloc.free(msg);
                if (!std.mem.eql(u8, msg, "hello-raft-encrypted")) return;
                ch.sendRecord(ctx.alloc, s, ctx.io, "ack-from-responder") catch return;
                ctx.ok = true;
            }
        };

        var sctx = ServerCtx{ .srv = &srv, .io = testing.io, .alloc = testing.allocator, .secret = secret };
        const th = try std.Thread.spawn(.{}, ServerCtx.run, .{&sctx});

        const client = try connect_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer client.close(testing.io);
        var ch = try SecureChannel.handshakeInitiator(client, testing.io, secret);
        try ch.sendRecord(testing.allocator, client, testing.io, "hello-raft-encrypted");
        var stop = std.atomic.Value(bool).init(false);
        const reply = try ch.recvRecord(testing.allocator, client, testing.io, &stop, 4096);
        defer testing.allocator.free(reply);
        try testing.expectEqualStrings("ack-from-responder", reply);

        th.join();
        try testing.expect(sctx.ok);
    }

    // 2. Wrong secret is rejected immediately on responder side
    {
        const RejectCtx = struct {
            srv: *std.Io.net.Server,
            io: std.Io,
            secret: []const u8,
            rejected: bool = false,

            fn run(ctx: *@This()) void {
                const s = ctx.srv.accept(ctx.io) catch return;
                defer s.close(ctx.io);
                var stop = std.atomic.Value(bool).init(false);
                _ = SecureChannel.handshakeResponder(s, ctx.io, &stop, ctx.secret) catch |err| {
                    if (err == error.ClusterAuthFailed) ctx.rejected = true;
                    return;
                };
            }
        };

        var rctx = RejectCtx{ .srv = &srv, .io = testing.io, .secret = secret };
        const th = try std.Thread.spawn(.{}, RejectCtx.run, .{&rctx});

        const client = try connect_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer client.close(testing.io);
        const res = SecureChannel.handshakeInitiator(client, testing.io, "wrong-secret-attacker");
        try testing.expectError(error.UnexpectedEof, res);

        th.join();
        try testing.expect(rctx.rejected);
    }

    // 3. Zero-downtime rotation: dual-secret responder accepts both new_secret and old_secret
    {
        const old_secret = "zdb-rotation-old-secret-v1";
        const new_secret = "zdb-rotation-new-secret-v2";

        const RotCtx = struct {
            srv: *std.Io.net.Server,
            io: std.Io,
            alloc: Allocator,
            ok_count: usize = 0,

            fn run(ctx: *@This()) void {
                for (0..2) |_| {
                    const s = ctx.srv.accept(ctx.io) catch return;
                    defer s.close(ctx.io);
                    var stop = std.atomic.Value(bool).init(false);
                    var ch = SecureChannel.handshakeResponderWithRotation(s, ctx.io, &stop, new_secret, old_secret) catch return;
                    const msg = ch.recvRecord(ctx.alloc, s, ctx.io, &stop, 4096) catch return;
                    defer ctx.alloc.free(msg);
                    ch.sendRecord(ctx.alloc, s, ctx.io, msg) catch return;
                    ctx.ok_count += 1;
                }
            }
        };

        var rctx = RotCtx{ .srv = &srv, .io = testing.io, .alloc = testing.allocator };
        const th = try std.Thread.spawn(.{}, RotCtx.run, .{&rctx});

        for ([_][]const u8{ old_secret, new_secret }) |sec| {
            const c = try connect_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
            defer c.close(testing.io);
            var ch = try SecureChannel.handshakeInitiator(c, testing.io, sec);
            try ch.sendRecord(testing.allocator, c, testing.io, "rot-ok");
            var stop = std.atomic.Value(bool).init(false);
            const echo = try ch.recvRecord(testing.allocator, c, testing.io, &stop, 4096);
            defer testing.allocator.free(echo);
            try testing.expectEqualStrings("rot-ok", echo);
        }

        th.join();
        try testing.expectEqual(@as(usize, 2), rctx.ok_count);
    }

    // 4. isLoopbackListen strictly rejects empty strings and spoofed hostnames like 127.example.com
    try testing.expect(!isLoopbackListen(""));
    try testing.expect(!isLoopbackListen("127.example.com:9090"));
    try testing.expect(!isLoopbackListen("0.0.0.0:9090"));
    try testing.expect(isLoopbackListen("127.0.0.1:9090"));
    try testing.expect(isLoopbackListen("localhost:9090"));
    try testing.expect(isLoopbackListen("[::1]:9090"));

    // 5. In-place sendRecordInPlace + recvRecord roundtrip across small (stack) and large (>4 KiB) payloads
    {
        const InPlaceCtx = struct {
            srv: *std.Io.net.Server,
            io: std.Io,
            alloc: Allocator,
            secret: []const u8,
            ok: bool = false,

            fn run(ctx: *@This()) void {
                const s = ctx.srv.accept(ctx.io) catch return;
                defer s.close(ctx.io);
                var stop = std.atomic.Value(bool).init(false);
                var ch = SecureChannel.handshakeResponder(s, ctx.io, &stop, ctx.secret) catch return;
                defer ch.deinit();
                for ([_]usize{ 0, 17, 4096, 8192 }) |sz| {
                    const msg = ch.recvRecord(ctx.alloc, s, ctx.io, &stop, 16384) catch return;
                    defer ctx.alloc.free(msg);
                    if (msg.len != sz) return;
                    ch.sendRecordInPlace(s, ctx.io, msg) catch return;
                }
                ctx.ok = true;
            }
        };

        var ctx = InPlaceCtx{ .srv = &srv, .io = testing.io, .alloc = testing.allocator, .secret = secret };
        const th = try std.Thread.spawn(.{}, InPlaceCtx.run, .{&ctx});
        defer th.join();

        const client = try connect_addr.connect(testing.io, .{ .mode = .stream, .protocol = .tcp });
        defer client.close(testing.io);
        var ch = try SecureChannel.handshakeInitiator(client, testing.io, secret);
        defer ch.deinit();
        var stop = std.atomic.Value(bool).init(false);

        for ([_]usize{ 0, 17, 4096, 8192 }) |sz| {
            const payload = try testing.allocator.alloc(u8, sz);
            defer testing.allocator.free(payload);
            for (payload, 0..) |*b, idx| b.* = @truncate(idx *% 31 +% 7);
            const expected = try testing.allocator.dupe(u8, payload);
            defer testing.allocator.free(expected);

            try ch.sendRecordInPlace(client, testing.io, payload);
            const echoed = try ch.recvRecord(testing.allocator, client, testing.io, &stop, 16384);
            defer testing.allocator.free(echoed);
            try testing.expectEqualSlices(u8, expected, echoed);
        }
        try testing.expect(ctx.ok);
    }
}
