#!/usr/bin/env bash
# Download the compiler used by the release builds. The release tarball
# includes its standard library. No system files or shell profiles change.
set -euo pipefail
version=0.0.28
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64)
    host=macos-arm64
    sha=67037f4b13d6e8eacfd9f320dac2a02f9f6fe393263bed06d02ba281db2d9ee1 ;;
  Linux-x86_64)
    host=linux-x86_64
    sha=6722f48ec0407017595c0539682077132385607710f1657e3766884a6483365b ;;
  Linux-arm64|Linux-aarch64)
    host=linux-arm64
    sha=657610f36a2c0b04148a651f2f1308f58ef304e11f2991a4b7e0ad2207db1bce ;;
  *) echo "No pinned Blood release for this platform" >&2; exit 1 ;;
esac
parent=${1:-"$PWD/.work/toolchains"}
mkdir -p "$parent"
dest=$(mktemp -d "$parent/blood-$version.XXXXXXXX")
archive="$dest/compiler.tar.gz"
trap 'rm -f "$archive"' EXIT
curl -fsSL --retry 3 "https://github.com/anomalyco/blood/releases/download/v$version/blood-$version-$host.tar.gz" -o "$archive"
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$archive")
else
  actual=$(shasum -a 256 "$archive")
fi
if [[ "${actual%% *}" != "$sha" ]]; then
  echo "Blood archive checksum mismatch" >&2
  exit 1
fi
tar -xzf "$archive" -C "$dest"
"$dest/blood" --version >&2
if [[ -n "${GITHUB_PATH:-}" ]]; then printf '%s\n' "$dest" >> "$GITHUB_PATH"; fi
printf '%s\n' "$dest"
