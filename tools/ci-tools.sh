#!/bin/sh
# Install hash-verified CI binaries (cargo-nextest 0.9.152, cargo-deny 0.22.0)
# into ${DEST:-${CARGO_HOME:-$HOME/.cargo}/bin}.
set -eu
DEST=${DEST:-"${CARGO_HOME:-$HOME/.cargo}/bin"}
if [ "$#" -eq 0 ]; then
  echo "usage: sh tools/ci-tools.sh nextest|cargo-deny ..." >&2
  exit 2
fi

verify_sha256() {
  sha=$1
  file=$2
  sum="$tmp/sum"
  printf '%s  %s\n' "$sha" "$file" > "$sum"
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c "$sum"
  else
    sha256sum -c "$sum"
  fi
}

install_nextest() {
  ver=0.9.152
  case "$(uname -sm)" in
    "Linux x86_64")
      target=x86_64-unknown-linux-gnu
      sha=d039b43c3e0958441b6ad0a39c8884d018b3d2e8fb9928f209074b1100b5e17a
      ;;
    "Linux aarch64")
      target=aarch64-unknown-linux-gnu
      sha=ca1f81a5b86533eb45ab97e0064aa88e925e53aab9a698ca6331a7cad1f85f07
      ;;
    "Darwin arm64"|"Darwin x86_64")
      target=universal-apple-darwin
      sha=2fadf57df4243e691f088ee3bff4f4ab9af16da0c95a1db84b5cb1685e098a76
      ;;
    *) echo "ci-tools: no cargo-nextest binary named for $(uname -sm)" >&2; exit 1 ;;
  esac
  archive="$tmp/cargo-nextest.tar.gz"
  curl --proto '=https' --tlsv1.2 -sSfL -o "$archive" \
    "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${ver}/cargo-nextest-${ver}-${target}.tar.gz"
  verify_sha256 "$sha" "$archive"
  mkdir -p "$DEST"
  tar -xzf "$archive" -C "$DEST" cargo-nextest
  "$DEST/cargo-nextest" --version
}

install_cargo_deny() {
  ver=0.22.0
  case "$(uname -sm)" in
    "Linux x86_64")
      asset=cargo-deny-${ver}-x86_64-unknown-linux-musl.tar.gz
      sha=98c56e6a408bfa5c3c60744b6015aaa6aa08f743fdeb88386d06fca035bb1786
      ;;
    *) echo "ci-tools: no cargo-deny binary named for $(uname -sm)" >&2; exit 1 ;;
  esac
  archive="$tmp/$asset"
  curl --proto '=https' --tlsv1.2 -sSfL -o "$archive" \
    "https://github.com/EmbarkStudios/cargo-deny/releases/download/${ver}/${asset}"
  verify_sha256 "$sha" "$archive"
  mkdir -p "$DEST"
  tar -xzf "$archive" -C "$tmp" --strip-components=1 --wildcards '*/cargo-deny'
  install -m 755 "$tmp/cargo-deny" "$DEST/cargo-deny"
  "$DEST/cargo-deny" --version
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for tool in "$@"; do
  case "$tool" in
    nextest) install_nextest ;;
    cargo-deny) install_cargo_deny ;;
    *) echo "ci-tools: unknown tool $tool" >&2; exit 2 ;;
  esac
done
