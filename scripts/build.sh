#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
if ! command -v blood >/dev/null 2>&1; then
    export PATH="$HOME/.blood/bin:$PATH"
fi
if ! command -v blood >/dev/null 2>&1; then
    echo "Install Blood 0.0.28 and add blood to PATH." >&2
    exit 1
fi

case "${1:-all}" in
    all|server|bench|tools|bindings) selection=${1:-all} ;;
    *) echo "Usage: scripts/build.sh [all|server|bench|tools|bindings]" >&2; exit 2 ;;
esac

os=$(uname -s)
arch=$(uname -m)
requested_cpu=${BLOOD_CPU:-}
entry=main
case "$os" in
    Darwin) extension=dylib ;;
    Linux) extension=so ;;
    *) echo "Unsupported build host $os" >&2; exit 1 ;;
esac

# Compile a single CRC provider into the executable. Only select device
# instructions on a host that advertises the required CPU features.
case "$arch" in
    arm64|aarch64)
        if [[ "$os" == Darwin && "$(sysctl -n hw.optional.armv8_crc32 2>/dev/null || true)" == 1 ]]; then
            entry=arm_crc
        elif [[ "$os" == Linux ]] && grep -qw crc32 /proc/cpuinfo; then
            entry=arm_crc
            export BLOOD_CPU=${BLOOD_CPU:-native}
        fi
        ;;
    x86_64|amd64)
        if [[ "$os" == Linux ]] && grep -qw sse4_2 /proc/cpuinfo; then
            entry=sse42
        elif [[ "$os" == Darwin && "$(sysctl -n hw.optional.sse4_2 2>/dev/null || true)" == 1 ]]; then
            entry=sse42
        fi
        if [[ "$entry" == sse42 && "$os" == Linux ]]; then
            for feature in pni ssse3 sse4_1 popcnt cx16 lahf_lm avx avx2 bmi1 bmi2 f16c fma movbe xsave abm; do
                if ! grep -qw "$feature" /proc/cpuinfo; then entry=main; break; fi
            done
            if [[ "$entry" == sse42 ]]; then
                export BLOOD_CPU=${BLOOD_CPU:-x86-64-v3}
            elif [[ "$requested_cpu" == native ]]; then
                entry=sse42
            fi
        elif [[ "$entry" == sse42 ]]; then
            export BLOOD_CPU=${BLOOD_CPU:-native}
        fi
        ;;
esac
case "$requested_cpu" in
    ""|native|generic|none) ;;
    x86-64-v3)
        if [[ "$entry" != sse42 || "$os" != Linux ]]; then
            echo "BLOOD_CPU=x86-64-v3 requires a compatible Linux x86-64 build host." >&2
            exit 1
        fi ;;
    *)
        echo "Unsupported BLOOD_CPU=$requested_cpu. Choose native, generic or x86-64-v3." >&2
        exit 2 ;;
esac
if [[ "$entry" == main || "${BLOOD_CPU:-}" == generic || "${BLOOD_CPU:-}" == none ]]; then
    entry=main
    export BLOOD_CPU=generic
else
    entry="$entry.main"
fi

printf 'Building for %s %s, CPU %s, CRC provider %s\n' "$os" "$arch" "${BLOOD_CPU:-default}" "${entry%.main}"
mkdir -p build/bin
if [[ "$selection" == all || "$selection" == tools || "$selection" == server ]]; then
    blood build "hemefox.$entry" --release -o build/bin/hemefox
    build/bin/hemefox --verify-crc
fi
if [[ "$selection" == all || "$selection" == tools || "$selection" == bench ]]; then
    blood build "zdb_bench.$entry" --release -o build/bin/hemefox-bench
    build/bin/hemefox-bench --verify-crc
fi
if [[ "$selection" == all || "$selection" == bindings ]]; then
    mkdir -p build/lib build/include
    cp ffi/include/zdb.h build/include/zdb.h
    # Library exports have no executable entry at which to select a layer.
    # Specialize the two bindings together in a private build workspace.
    case "$entry" in
        arm_crc.main) provider=ArmCrc; expected=1 ;;
        sse42.main) provider=Sse42; expected=2 ;;
        main) provider=Portable; expected=0 ;;
    esac
    stage=$(mktemp -d "$PWD/build/bindings.XXXXXXXX")
    trap 'rm -rf -- "$stage"' EXIT
    cp -R core core_posix ffi "$stage/"
    echo 'Workspace { members: ["core", "core_posix", "ffi/c_abi", "ffi/napi", "ffi/wasm"] }' > "$stage/workspace.blood"
    sed "s/checksum[.]Portable/checksum.$provider/g" ffi/c_abi/provider.blood > "$stage/ffi/c_abi/provider.blood"
    output=$PWD/build/lib
    (
        cd "$stage"
        blood build zdb_cabi --release --emit staticlib -o "$output/libzdb.a"
        blood build zdb_cabi --release --emit cdylib -o "$output/libzdb.$extension"
        blood build zdb_napi --release --emit staticlib -o "$output/libzdb_napi.a"
    )
    "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Ibuild/include tests/embedded.c build/lib/libzdb.a -lpthread -lm -ldl -o "$stage/check"
    "$stage/check" "$expected" "$stage/database"
    echo "Embedded static C directory ownership and reopen checks passed"
    "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Ibuild/include tests/embedded.c "$output/libzdb.$extension" -Wl,-rpath,"$output" -o "$stage/check-dynamic"
    "$stage/check-dynamic" "$expected" "$stage/dynamic-database"
    echo "Embedded dynamic C directory ownership and reopen checks passed"
    env -u BLOOD_CPU blood build zdb_wasm --target wasm32-unknown-unknown --emit cdylib --opt s -o build/bin/zdb_wasm.wasm
    case "$os" in
        Darwin)
            "${CC:-cc}" -shared -Wl,-undefined,dynamic_lookup -Wl,-all_load build/lib/libzdb_napi.a -o build/lib/zdb_napi.node
            ;;
        Linux)
            "${CC:-cc}" -shared -Wl,--whole-archive build/lib/libzdb_napi.a -Wl,--no-whole-archive -Wl,--allow-shlib-undefined -lpthread -lm -ldl -o build/lib/zdb_napi.node
            ;;
    esac
    node tests/embedded.mjs "$stage/check" "$stage/check-dynamic"
fi
