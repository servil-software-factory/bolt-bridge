#!/bin/sh
# Install the bolt-bridge release binary for this platform at $HOME/.local/bin/bolt-bridge.
# Usage: curl --proto '=https' --tlsv1.2 -fsSL \
#   https://github.com/servil-software-factory/bolt-bridge/releases/download/<tag>/install.sh | sh
# The release workflow (tools/stamp_install.py) writes the release tag and the digests of the
# three binaries into the seven lines below. The copy in the source tree has empty values.
TAG=''
SHA256_X86_64_LINUX=''
B3_X86_64_LINUX=''
SHA256_AARCH64_LINUX=''
B3_AARCH64_LINUX=''
SHA256_AARCH64_DARWIN=''
B3_AARCH64_DARWIN=''

set -eu
REPO=https://github.com/servil-software-factory/bolt-bridge

say() {
	printf '%s\n' "bolt-bridge: $*" >&2
}

die() {
	say "$*"
	exit 1
}

need() {
	command -v "$1" >/dev/null 2>&1 || die "need $1 on PATH"
}

main() {
	[ $# -eq 0 ] || die "install.sh takes zero arguments"
	[ -n "$TAG" ] || die "this is the source copy of install.sh. Get the script from $REPO/releases or run: cargo install bolt-bridge --locked"
	for tool in uname curl mktemp mkdir chmod mv rm; do
		need "$tool"
	done

	os=$(uname -s)
	cpu=$(uname -m)
	if [ "$os $cpu" = "Darwin x86_64" ] && command -v sysctl >/dev/null 2>&1 &&
		[ "$(sysctl -n sysctl.proc_translated 2>/dev/null)" = 1 ]; then
		cpu=arm64
	fi
	case "$os $cpu" in
	"Linux x86_64")
		asset=bolt-bridge-x86_64-unknown-linux-gnu
		sha256=$SHA256_X86_64_LINUX b3=$B3_X86_64_LINUX
		;;
	"Linux aarch64" | "Linux arm64")
		asset=bolt-bridge-aarch64-unknown-linux-gnu
		sha256=$SHA256_AARCH64_LINUX b3=$B3_AARCH64_LINUX
		;;
	"Darwin arm64" | "Darwin aarch64")
		asset=bolt-bridge-aarch64-apple-darwin
		sha256=$SHA256_AARCH64_DARWIN b3=$B3_AARCH64_DARWIN
		;;
	*) die "unsupported platform: $os $cpu. Run: cargo install bolt-bridge --locked" ;;
	esac
	[ ${#sha256} -eq 64 ] && [ ${#b3} -eq 64 ] || die "the digests in this script must have 64 characters each"
	if command -v sha256sum >/dev/null 2>&1; then
		calc_sha256() { sha256sum; }
	elif command -v shasum >/dev/null 2>&1; then
		calc_sha256() { shasum -a 256; }
	else
		die "need sha256sum or shasum on PATH"
	fi

	case "${HOME:-}" in /*) ;; *) die "HOME must be an absolute path" ;; esac
	dir=$HOME/.local/bin
	mkdir -p "$dir"
	[ ! -d "$dir/bolt-bridge" ] || die "$dir/bolt-bridge is a directory"
	tmp=$(mktemp -d "$dir/.bolt-bridge.XXXXXX")
	trap 'rm -rf "$tmp"' EXIT
	trap 'exit 1' INT TERM HUP
	url=$REPO/releases/download/$TAG/$asset
	curl --proto '=https' --tlsv1.2 -fsSL -o "$tmp/bolt-bridge" "$url" || die "download failed: $url"

	out=$(calc_sha256 <"$tmp/bolt-bridge") || die "SHA-256 verification command failed"
	[ "${out%% *}" = "$sha256" ] || die "SHA-256 mismatch for $asset"
	if command -v b3sum >/dev/null 2>&1; then
		out=$(b3sum <"$tmp/bolt-bridge") || die "b3sum failed"
		[ "${out%% *}" = "$b3" ] || die "BLAKE3 mismatch for $asset"
	else
		say "b3sum is absent from PATH. The SHA-256 digest matched. Install b3sum to add the BLAKE3 check."
	fi

	chmod 755 "$tmp/bolt-bridge"
	"$tmp/bolt-bridge" --version </dev/null >/dev/null || die "the downloaded binary failed to run. Run: cargo install bolt-bridge --locked"
	mv -f "$tmp/bolt-bridge" "$dir/bolt-bridge"

	say "installed $TAG at $dir/bolt-bridge"
	[ "$(command -v bolt-bridge || :)" = "$dir/bolt-bridge" ] ||
		say "put $dir first on PATH"
	say 'See MIGRATION-GUIDE.md to bridge your first SHA-1 <-> SHA-256 repository pair.'
}

main "$@"
