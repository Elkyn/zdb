#!/usr/bin/env bash
# Run as the benchmark user on a newly provisioned, disposable Debian 12 VM.
set -euo pipefail
test "$(uname -sm)" = "Linux x86_64"
test "$(id -u)" != 0
: "${HEMEFOX_GUEST_NAME:?supply the disposable VM name}"
test "$(curl -fsS -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/name)" = "$HEMEFOX_GUEST_NAME"
[[ "$HEMEFOX_GUEST_NAME" =~ ^hemefox-bench-[a-z0-9-]+$ ]]
dir=$PWD
export DEBIAN_FRONTEND=noninteractive
if [[ ! -f tools/ready ]]; then
  mkdir -p tools
  sudo apt-get -q -o Acquire::Retries=4 update
  sudo env DEBIAN_FRONTEND=noninteractive apt-get -yq --no-install-recommends -o Acquire::Retries=4 install \
    build-essential clang-19 lld-19 curl git ca-certificates xz-utils postgresql-15 redis-server
  # The comparison creates a private cluster and AOF for each run.
  sudo systemctl stop postgresql redis-server
  function unpack_tool() {
    local url=$1 sum=$2 name=$3
    curl --proto '=https' -fsSL --retry 4 "$url" -o "tools/$name.tar.xz"
    echo "$sum  tools/$name.tar.xz" | sha256sum --check -
    mkdir -p "tools/$name"
    tar -xJf "tools/$name.tar.xz" --strip-components=1 -C "tools/$name"
  }
  unpack_tool https://nodejs.org/dist/v26.13.0/node-v26.13.0-linux-x64.tar.xz \
    d28a96af6c38596f6d9d97c0ee531c13d238d757742387d1928de822d959e997 node
  unpack_tool https://ziglang.org/download/0.17.1/zig-x86_64-linux-0.17.1.tar.xz \
    3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a zig
  bash hemefox/scripts/setup_blood.sh "$dir/tools" >tools/blood-path
  touch tools/ready
fi
export PATH="$(cat tools/blood-path):$dir/tools/node/bin:$dir/tools/zig:/usr/lib/postgresql/15/bin:$PATH"
export BLOOD_CC=/usr/bin/clang-19
export BLOOD_GIT=/usr/bin/git
export ZIG_GLOBAL_CACHE_DIR="$dir/zig-cache"
cd "$dir/hemefox"
export TMPDIR="$dir/tmp"
mkdir -p "$TMPDIR" build/reference
node --version
git --version
"$BLOOD_CC" --version
blood --version
zig version
postgres --version
redis-server --version
npm ci --prefix bench/compare --ignore-scripts --no-audit --no-fund
bash scripts/build.sh tools
(
  cd "$dir/reference"
  zig build server -Doptimize=ReleaseFast
  cp zig-out/bin/zdb-server "$dir/hemefox/build/reference/"
)
sha256sum build/bin/hemefox build/bin/hemefox-bench build/reference/zdb-server
export HEMEFOX_STORAGE_DESCRIPTION="50 GiB pd-ssd boot disk"
node bench/cloud/vm.mjs > build/guest.json
node bench/cloud/vm.mjs --verify build/guest.json
sha256sum build/guest.json
