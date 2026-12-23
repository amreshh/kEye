# Packages

kEye's packages hold the release build: the binary with its eBPF programs
built in, the README and the example config. None of them sets file
capabilities: whoever installs kEye decides whether it runs with sudo or
with capabilities (see the README's
[Access and permissions](../README.md#access-and-permissions)). An upgrade
writes a new binary, which has none, so each package remembers the
capabilities an admin gave the old one and sets them again.

## Debian and Ubuntu

[`deb/build.sh`](deb/build.sh) makes `keye_<version>_amd64.deb` from a
built binary with `dpkg-deb`:

```sh
cargo xtask build --release
packaging/deb/build.sh target/release/keye 1.2.3 dist/
```

It depends on the glibc the binary needs (its newest symbol version) and
`libgcc-s1`. A version like `1.2.3-rc1` becomes `1.2.3~rc1` inside the
package, so that it sorts before `1.2.3`; the file keeps `-rc1`.
`MAINTAINER` sets the Maintainer field. [`deb/preinst`](deb/preinst) and
[`deb/postinst`](deb/postinst) carry the capabilities over an upgrade.

CI doesn't build it for now: releases have only the binary's tarball.

## Arch Linux (AUR)

- [`aur/keye`](aur/keye): a release, from its tag. The version here is the
  release it was last changed for; each GitHub release has the files with its
  own version set ([`aur/set-version.sh`](aur/set-version.sh)), as
  `keye-<version>-aur.tar.gz`. Publish those.
- [`aur/keye-git`](aur/keye-git): the latest commit on main.

Both build kEye from source with `cargo xtask build`, which needs
`bpf-linker` and `rust-src`, run its tests in `check()`, and install the
same files. `keye.install` prints how to give kEye privileges, and keeps
capabilities over an upgrade.

To publish one, from the release's files or after changing its PKGBUILD:

```sh
cd packaging/aur/keye
makepkg --printsrcinfo > .SRCINFO
makepkg -si                     # build, check and install it locally first
```

then commit `PKGBUILD`, `.SRCINFO` and `keye.install` to the package's AUR
repository (`ssh://aur@aur.archlinux.org/keye.git`).
