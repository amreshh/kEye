#!/usr/bin/env bash
# Sets the version of the `keye` AUR package: packaging/aur/set-version.sh 1.2.3
#
# The release job runs it for the files it puts in the release. It edits
# .SRCINFO itself, as makepkg, which writes it, is only on Arch.
set -euo pipefail

version=${1:?usage: set-version.sh VERSION}
if [[ ! "$version" =~ ^[0-9]+(\.[0-9]+)+$ ]]; then
  echo "not a release version: $version" >&2
  exit 1
fi
cd "$(dirname "$0")/keye"
sed -i "s/^pkgver=.*/pkgver=$version/; s/^pkgrel=.*/pkgrel=1/" PKGBUILD
sed -i "s/^\tpkgver = .*/\tpkgver = $version/; s/^\tpkgrel = .*/\tpkgrel = 1/; s/#tag=v.*/#tag=v$version/" .SRCINFO
