#!/usr/bin/env bash
# Print the Homebrew formula of a version, from the archives of its release.
#
#   tools/formula.sh 0.1.0 dist >ciphound.rb
set -euo pipefail

version=$1
folder=$2
# In a GitHub job, the repository that makes the release. A copy of the project names its own.
repository=${GITHUB_REPOSITORY:-wioui/ciphound}
release="https://github.com/$repository/releases/download/v$version"

sum() { # the SHA-256 of the archive of one system
  local file="$folder/ciphound-$1.tar.gz"
  if command -v sha256sum >/dev/null; then
    sha256sum "$file" | cut -d ' ' -f 1
  else
    shasum -a 256 "$file" | cut -d ' ' -f 1
  fi
}

# Before the text: a missing archive must stop here, and not write half a formula.
mac_arm=$(sum aarch64-apple-darwin)
mac_intel=$(sum x86_64-apple-darwin)
linux_arm=$(sum aarch64-unknown-linux-musl)
linux_intel=$(sum x86_64-unknown-linux-musl)

cat <<EOF
# Written by tools/formula.sh of ciphound, at each release: a change here is lost.
class Ciphound < Formula
  desc "Shows the cryptography you use, the day it stops working, and the change"
  homepage "https://github.com/$repository"
  version "$version"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "$release/ciphound-aarch64-apple-darwin.tar.gz"
      sha256 "$mac_arm"
    end
    on_intel do
      url "$release/ciphound-x86_64-apple-darwin.tar.gz"
      sha256 "$mac_intel"
    end
  end

  on_linux do
    on_arm do
      url "$release/ciphound-aarch64-unknown-linux-musl.tar.gz"
      sha256 "$linux_arm"
    end
    on_intel do
      url "$release/ciphound-x86_64-unknown-linux-musl.tar.gz"
      sha256 "$linux_intel"
    end
  end

  def install
    bin.install "ciphound"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ciphound --version")
  end
end
EOF
