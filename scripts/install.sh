#!/bin/sh
# ZDB one-line installer (POSIX sh)
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/ludoviclafole/zdb/main/scripts/install.sh | sh
#
# Environment variables:
#   ZDB_REPO         GitHub repository slug (default: ludoviclafole/zdb)
#   ZDB_VERSION      Release version tag (e.g. v0.1.0) or "latest" (default: latest)
#   ZDB_INSTALL_DIR  Destination directory for zdb-server (default: $HOME/.local/bin)

set -eu

ZDB_REPO="${ZDB_REPO:-ludoviclafole/zdb}"
ZDB_VERSION="${ZDB_VERSION:-latest}"
ZDB_INSTALL_DIR="${ZDB_INSTALL_DIR:-${HOME}/.local/bin}"

log() {
    printf '[zdb-install] %s\n' "$*"
}

fail() {
    printf '[zdb-install] ERROR: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1
}

download_file() {
    url="$1"
    dest="$2"
    if need_cmd curl; then
        curl -fsSL "$url" -o "$dest"
    elif need_cmd wget; then
        wget -qO "$dest" "$url"
    else
        fail "Neither curl nor wget was found in PATH."
    fi
}

sha256_file() {
    file="$1"
    if need_cmd sha256sum; then
        sha256sum "$file" | awk '{print $1}'
    elif need_cmd shasum; then
        shasum -a 256 "$file" | awk '{print $1}'
    else
        fail "Neither sha256sum nor shasum was found in PATH."
    fi
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"

    case "$os" in
        Linux)
            case "$arch" in
                x86_64|amd64) printf 'x86_64-linux-musl' ;;
                aarch64|arm64) printf 'aarch64-linux-musl' ;;
                *) fail "Unsupported Linux architecture: ${arch}" ;;
            esac
            ;;
        Darwin)
            case "$arch" in
                x86_64|amd64) printf 'x86_64-macos' ;;
                arm64|aarch64) printf 'aarch64-macos' ;;
                *) fail "Unsupported macOS architecture: ${arch}" ;;
            esac
            ;;
        *)
            fail "Unsupported operating system: ${os}"
            ;;
    esac
}

main() {
    need_cmd tar || fail "tar is required to extract release archives."

    target="$(detect_target)"
    asset="zdb-server-${target}.tar.gz"

    if [ "$ZDB_VERSION" = "latest" ]; then
        base_url="https://github.com/${ZDB_REPO}/releases/latest/download"
    else
        case "$ZDB_VERSION" in
            v*) tag="$ZDB_VERSION" ;;
            *) tag="v${ZDB_VERSION}" ;;
        esac
        base_url="https://github.com/${ZDB_REPO}/releases/download/${tag}"
    fi

    tarball_url="${base_url}/${asset}"
    checksums_url="${base_url}/SHA256SUMS.txt"

    tmp_dir="$(mktemp -d 2>/dev/null || mktemp -d -t zdb-install)"
    trap 'rm -rf "$tmp_dir"' EXIT INT TERM

    log "Detected target: ${target}"
    log "Downloading ${tarball_url}"
    download_file "$tarball_url" "${tmp_dir}/${asset}" || fail "Failed to download ${tarball_url}"

    log "Downloading ${checksums_url}"
    download_file "$checksums_url" "${tmp_dir}/SHA256SUMS.txt" || fail "Failed to download ${checksums_url}"

    expected_sha="$(awk -v file="$asset" '$2 == file || $2 == "*" file { print $1; exit }' "${tmp_dir}/SHA256SUMS.txt")"
    [ -n "$expected_sha" ] || fail "Checksum entry for ${asset} not found in SHA256SUMS.txt"

    actual_sha="$(sha256_file "${tmp_dir}/${asset}")"
    if [ "$actual_sha" != "$expected_sha" ]; then
        fail "SHA-256 verification failed for ${asset} (expected ${expected_sha}, got ${actual_sha})"
    fi
    log "Verified SHA-256 checksum (${actual_sha})"

    mkdir -p "${tmp_dir}/extract"
    tar -xzf "${tmp_dir}/${asset}" -C "${tmp_dir}/extract"

    bin_src="${tmp_dir}/extract/zdb-server"
    [ -f "$bin_src" ] || fail "Archive ${asset} did not contain zdb-server binary"

    mkdir -p "$ZDB_INSTALL_DIR"
    tmp_dest="${ZDB_INSTALL_DIR}/.zdb-server.tmp.$$"
    cp "$bin_src" "$tmp_dest"
    chmod 0755 "$tmp_dest"
    mv "$tmp_dest" "${ZDB_INSTALL_DIR}/zdb-server"

    log "Installed zdb-server to ${ZDB_INSTALL_DIR}/zdb-server"

    case ":${PATH}:" in
        *":${ZDB_INSTALL_DIR}:"*)
            ;;
        *)
            log "Add ${ZDB_INSTALL_DIR} to your PATH:"
            printf '  export PATH="%s:$PATH"\n' "$ZDB_INSTALL_DIR"
            ;;
    esac

    log "Quickstart: zdb-server --dev"
}

main "$@"
