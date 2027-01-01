#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v blood >/dev/null 2>&1; then
    if [ -x "$HOME/.blood/bin/blood" ]; then
        export PATH="$HOME/.blood/bin:$PATH"
    else
        echo "error: blood compiler not found on PATH or in \$HOME/.blood/bin" >&2
        exit 1
    fi
fi

mkdir -p zig-out/bin zig-out/lib zig-out/include
cp -f ffi/include/zdb.h zig-out/include/zdb.h

OS_NAME="$(uname -s)"
case "$OS_NAME" in
    Darwin)
        DYLIB_EXT="dylib"
        ;;
    Linux)
        DYLIB_EXT="so"
        ;;
    *)
        echo "error: unsupported OS: $OS_NAME" >&2
        exit 1
        ;;
esac

if [ -f "server/main.blood" ]; then
    echo "==> Building zdb-server (zdb_server.main)"
    blood build zdb_server.main --release -o zig-out/bin/zdb-server
fi

if [ -f "bench/main.blood" ]; then
    echo "==> Building zdb-bench (zdb_bench.main)"
    blood build zdb_bench.main --release -o zig-out/bin/zdb-bench
fi

echo "==> Building zdb_cabi staticlib + cdylib"
blood build zdb_cabi --release --emit staticlib -o zig-out/lib/libzdb.a
blood build zdb_cabi --release --emit cdylib -o "zig-out/lib/libzdb.${DYLIB_EXT}"

echo "==> Building zdb_wasm (wasm32-unknown-unknown)"
blood build zdb_wasm --target wasm32-unknown-unknown --emit cdylib --opt s -o zig-out/bin/zdb_wasm.wasm

echo "==> Building zdb_napi addon (zig-out/lib/zdb_napi.node)"
blood build zdb_napi --release --emit staticlib -o zig-out/lib/libzdb_napi.a

CC_BIN="${CC:-cc}"
case "$OS_NAME" in
    Darwin)
        "$CC_BIN" -shared -Wl,-undefined,dynamic_lookup -Wl,-all_load zig-out/lib/libzdb_napi.a -o zig-out/lib/zdb_napi.node
        ;;
    Linux)
        "$CC_BIN" -shared -Wl,--whole-archive zig-out/lib/libzdb_napi.a -Wl,--no-whole-archive -Wl,--allow-shlib-undefined -lpthread -lm -ldl -o zig-out/lib/zdb_napi.node
        ;;
esac

echo "==> Staged artifacts in zig-out/{bin,lib}:"
ls -lh zig-out/bin zig-out/lib
