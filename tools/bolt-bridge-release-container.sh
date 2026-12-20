#!/bin/sh
# Run tools/bolt-bridge-release.sh inside the hash-pinned Ubuntu 26.04 container
# named in tools/bolt-bridge-release.toolchain, building both:
#   1. Native static Linux binary (x86_64 or aarch64)
#   2. Cross-compiled reproducible Windows binary (x86_64-pc-windows-gnu.exe)
set -eu
want() { sed -n "s/^$1 //p" tools/bolt-bridge-release.toolchain; }
export DEBIAN_FRONTEND=noninteractive
apt="apt-get -q -o Acquire::Retries=6 -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60"
retry_apt() {
	attempt=1
	delay=5
	while ! "$@"; do
		if [ "$attempt" -ge 5 ]; then
			return 1
		fi
		echo "bolt-bridge-release-container: apt attempt $attempt failed; retrying in ${delay}s..." >&2
		sleep "$delay"
		attempt=$((attempt + 1))
		delay=$((delay * 2))
	done
}
snapshot=$(want apt-snapshot)
libc=$(want libc6-dev)
retry_apt $apt -o APT::Update::Error-Mode=any update
retry_apt $apt install -y --no-install-recommends ca-certificates
retry_apt $apt -o APT::Update::Error-Mode=any update --snapshot "$snapshot"
retry_apt $apt install -y --no-install-recommends --allow-downgrades --snapshot "$snapshot" \
	git curl clang binutils file python3 gcc-mingw-w64-x86-64-win32 \
	"libc6-dev=$libc" "libc-dev-bin=$libc" "libc6=$libc" "libc-bin=$libc"
case "$(uname -m)" in
	x86_64)  rustup_arch=x86_64-unknown-linux-gnu;  rustup_sha=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55 ;;
	aarch64) rustup_arch=aarch64-unknown-linux-gnu; rustup_sha=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282 ;;
	*) echo "bolt-bridge-release-container: unsupported arch $(uname -m)" >&2; exit 1 ;;
esac
curl --proto '=https' --tlsv1.2 -sSfL -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/1.29.3/$rustup_arch/rustup-init"
printf '%s  /tmp/rustup-init\n' "$rustup_sha" | sha256sum -c
chmod +x /tmp/rustup-init
/tmp/rustup-init -y --profile minimal --default-toolchain "$(want rustc)"
rm /tmp/rustup-init
. "$HOME/.cargo/env"
rustup target add x86_64-pc-windows-gnu
git config --global --add safe.directory '*'
sh tools/bolt-bridge-release.sh
sh tools/bolt-bridge-release.sh --target x86_64-pc-windows-gnu
