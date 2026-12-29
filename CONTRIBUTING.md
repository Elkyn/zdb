# Contributing to ZDB

Thank you for your interest in contributing to ZDB! This guide covers local setup, build and test workflows, and architectural standards expected on pull requests.

---

## Prerequisites

- **Zig `0.17.1`** — exact toolchain version declared in [`build.zig.zon`](build.zig.zon) (required for the core engine, server, FFI targets, WASM build, and benchmarks).
- **Node.js `22+`** — required for the TypeScript SDK (`sdks/typescript`), React SDK (`sdks/react`), developer CLI (`cli/zdb.mjs`), and documentation verification tests (`docs/snippets/verify_docs.test.ts`).
- **Docker / Docker Compose** *(optional)* — for validating `deploy/docker-compose.yml` and local containerized topologies.

---

## Building & Running Tests

Run the relevant suites before opening a pull request. CI runs these checks on every push to `main` and every pull request.

### Zig Core, Server, FFI, WASM & Benchmarks

```bash
# Check Zig formatting across all source trees
zig fmt --check build.zig build.zig.zon core server ffi bench tests

# Run the full Zig test suite (core, C-ABI, server, Raft, Multi-Raft, black-box & hardening tests)
zig build test

# Build all native, FFI, WebAssembly, and benchmark binaries without executing the full benchmark
zig build server c-abi napi wasm bench-build

# Build and run the full benchmark suite (or use --smoke for a fast CI-friendly run)
zig build server c-abi napi wasm bench
zig build bench -- --smoke
```

You can also run any of the 8 targeted semantic Zig test suites during development:

```bash
zig build test-core       # Canonical model, codecs, I/O, conformance, and core unit tests
zig build test-storage    # Core, server, storage/WAL, engine/query, and security/RLS tests
zig build test-security   # Authentication, RLS, and Gateway/Core cluster security tests
zig build test-realtime   # Realtime Class A/B/C, revocation, and backpressure tests
zig build test-ops        # Online indexing, GC, fulltext, backup, and PITR archive tests
zig build test-raft       # Single-Group Raft consensus and cluster harness tests
zig build test-multiraft  # Multi-Raft routing, migration, scatter-gather, and cluster harness tests
zig build test-server     # HTTP/WS server, Gateway/Core integration, and end-to-end server tests
```

### TypeScript SDK, React SDK, Swift SDK, Kotlin SDK & CLI

The TypeScript/React SDK integration tests exercise `zig-out/bin/zdb-server`, `zig-out/lib/zdb_napi.node`, and `zig-out/bin/zdb_wasm.wasm`, while Swift and Kotlin exercise `zig-out/lib/libzdb.*`:

```bash
zig build server c-abi napi wasm

# TypeScript SDK, React SDK & CLI
node --test sdks/typescript/test/*.test.ts
node --test sdks/react/test/*.test.ts
node --test cli/zdb.test.mjs

# Swift SDK (macOS / Swift toolchain)
(cd sdks/swift && swift test)

# Kotlin SDK standalone C JNI test + Gradle JNI/JUnit suite (Java 17 + Gradle 8 + clang)
clang -O2 -Wall -Wextra -Werror \
  -Iffi/include -Isdks/kotlin/src/test/c/jni_stub \
  sdks/kotlin/src/main/c/zdb_jni.c sdks/kotlin/src/test/c/zdb_jni_test.c \
  zig-out/lib/libzdb.a -o /tmp/zdb_jni_test && /tmp/zdb_jni_test
(cd sdks/kotlin && gradle compileZdbJni test)
```

### Documentation Build & Snippet Verification

```bash
# Verify generated spec pages, internal links, anchors, and stale API guard
node scripts/build_docs.mjs --check

# Verify live documented SDK, RLS, and CLI snippets against zdb-server
zig build server
CI=true node --test docs/snippets/verify_docs.test.ts
```

If you modify markdown specifications under `docs/`, regenerate the HTML spec pages with `node scripts/build_docs.mjs` and commit the updated output.

### Deployment & Installer Validation

```bash
MINIO_ROOT_USER=ci MINIO_ROOT_PASSWORD=cisecret \
  docker compose -f deploy/docker-compose.yml config -q

helm lint deploy/helm/zdb

sh -n scripts/install.sh
bash -n scripts/install.sh
```

---

## Coding Standards & Architectural Invariants

1. **Zero `@cImport` in `core/`**:
   - The `core/` module must remain **100% pure Zig** with zero external dependencies and zero `@cImport` usage so it compiles identically to native binaries, `wasm32-freestanding`, C-ABI, and deterministic simulation harnesses.
   - CI enforces this invariant (`! grep -rn '@cImport' core/`).
2. **Deterministic Simulation Compatibility**:
   - Code in `core/` must route I/O, clocks, and entropy through the injectable interfaces rather than raw OS syscalls so the 1,024-seed DST suites remain fully reproducible.
3. **Security First**:
   - Never weaken RLS pre-`LIMIT` enforcement, RFC 8725 JWT validation, `ZDB-ENC2` role-separated secrets, or non-loopback `--dev` guards.
   - Never commit real secrets, signing keys, or credentials.
4. **Formatting & Clarity**:
   - Format Zig source files with `zig fmt`.
   - Keep commits focused and include regression tests for every bug fix or new feature.

---

## Pull Request Process

1. Fork the repository and create a feature branch from `main`.
2. Make your changes and add or update tests covering the new behavior.
3. Run the verification commands above and confirm everything passes locally.
4. Open a pull request describing the motivation, design trade-offs, and test evidence.

By submitting a contribution, you agree that your work will be licensed under the [Apache License 2.0](LICENSE).
