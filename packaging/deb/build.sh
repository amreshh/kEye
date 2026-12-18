#!/usr/bin/env bash
# Builds keye_<version>_amd64.deb from a built kEye binary, with dpkg-deb.
#
#   packaging/deb/build.sh <binary> <version> <output directory>
#
# Run it from the repository root (it packages README.md and
# keye.example.toml), after `cargo xtask build --release`. The version is
# kEye's: 1.2.3, or 1.2.3-rc1, which becomes 1.2.3~rc1 so that it sorts
# before 1.2.3. MAINTAINER overrides the Maintainer field. Prints the
# package's path.
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "usage: $0 <binary> <version> <output directory>" >&2
  exit 2
fi
bin=$1 version=${2//-/\~} out=$3
here=$(dirname "$0")
maintainer=${MAINTAINER:-kEye maintainers <https://github.com/amreshh/kEye/issues>}
arch=amd64
# The file is named with the version as given: GitHub renames release
# files with a ~ in their name.
deb="$out/keye_${2}_${arch}.deb"

root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 755 "$root"
install -Dm755 "$bin" "$root/usr/bin/keye"
install -Dm644 README.md keye.example.toml -t "$root/usr/share/doc/keye/"
cat > "$root/usr/share/doc/keye/copyright" << 'END'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: kEye
Source: https://github.com/amreshh/kEye

Files: *
Copyright: kEye contributors
License: GPL-2.0-or-later
 This program is free software; you can redistribute it and/or modify it
 under the terms of the GNU General Public License as published by the Free
 Software Foundation; either version 2 of the License, or (at your option)
 any later version.
 .
 On Debian systems, the full text of the GNU General Public License version
 2 is in /usr/share/common-licenses/GPL-2.
END

# The oldest glibc the binary runs with: its newest symbol version.
glibc=$(objdump -T "$bin" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)+' | sed 's/^GLIBC_//' | sort -uV | tail -1)
size=$(du -sk "$root/usr" | cut -f1)
mkdir -p "$root/DEBIAN"
cat > "$root/DEBIAN/control" << END
Package: keye
Version: $version
Architecture: $arch
Maintainer: $maintainer
Installed-Size: $size
Depends: libc6 (>= $glibc), libgcc-s1
Suggests: libcap2-bin
Section: admin
Priority: optional
Homepage: https://github.com/amreshh/kEye
Description: terminal system monitor that uses eBPF to see what /proc misses
 kEye shows CPU, memory, GPU, network, disks and processes on one screen,
 like top or btop. Its eBPF programs add what polling /proc misses:
 processes that live for milliseconds, traffic and disk latency per
 process, connections' protocols and server names, and security alerts:
 file integrity, privilege changes, logins and listening ports. Screens
 for containers, Flatpak sandboxes and AI coding agents show what each one
 does. It is observe-only and never downloads anything.
 .
 The eBPF programs need root or the capabilities cap_bpf, cap_perfmon and
 cap_net_admin; without them kEye runs in /proc-only mode.
END
install -m755 "$here/preinst" "$here/postinst" "$root/DEBIAN/"
(cd "$root" && find usr -type f -print0 | sort -z | xargs -0 md5sum > DEBIAN/md5sums)
mkdir -p "$out"
dpkg-deb --root-owner-group -Zxz --build "$root" "$deb" > /dev/null
echo "$deb"
