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

# One folder on top, with rights of its own: an archive that holds "." gives the rights of a temporary
# folder to the place where somebody opens it.
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
folder=$(mktemp -d)
trap 'rm -rf "$folder"' EXIT
top="ciphound-$version-$target"
install -d -m 0755 "$folder/$top"
install -m 0755 "target/$target/release/ciphound" "$folder/$top"
install -m 0644 LICENSE* NOTICE "$folder/$top"
# It belongs to root. With the number of the user of the CI, somebody who opens it as root would give the
# program to whoever has this number there.
owner=(--owner=root:0 --group=root:0)
if [[ $(tar --version) == bsdtar* ]]; then
  owner=(--uid 0 --uname root --gid 0 --gname root)
fi
# Without the second files that a Mac adds.
COPYFILE_DISABLE=1 tar -czf "dist/ciphound-$target.tar.gz" "${owner[@]}" -C "$folder" "$top"
