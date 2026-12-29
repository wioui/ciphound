#!/usr/bin/env bash
# Build what a release holds for one system, in dist/: an archive, and a package for PyPI.
#
#   tools/package.sh aarch64-apple-darwin
set -euo pipefail

target=$1
cd "$(dirname "$0")/.."
tools/licenses.sh
uvx maturin@1.16.0 build --release --locked --target "$target" --out dist

# On Linux the program holds everything it needs, so it runs on every distribution.
if [[ $target == *-linux-musl ]]; then
  machine=${target%%-*}
  uvx wheel@0.48.0 tags --remove \
    --platform-tag "manylinux_2_17_$machine.manylinux2014_$machine.musllinux_1_2_$machine" dist/*.whl
fi

folder=$(mktemp -d)
trap 'rm -rf "$folder"' EXIT
cp "target/$target/release/ciphound" LICENSE* NOTICE "$folder"
tar -czf "dist/ciphound-$target.tar.gz" -C "$folder" .
