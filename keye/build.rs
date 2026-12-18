//! Embeds the eBPF object when `KEYE_EBPF_OBJ` names one, and the release
//! version and commit when CI sets them.
//!
//! `cargo xtask build` compiles keye-ebpf and sets `KEYE_EBPF_OBJ`; a plain
//! `cargo build` leaves it unset and gets a /proc-only binary that says so.
//! `KEYE_VERSION` (default: the Cargo.toml version) and `KEYE_COMMIT` are
//! what `keye --version` reports; the ci workflow sets them for releases.

use std::path::{Path, PathBuf};

fn main() {
    println!("cargo::rustc-check-cfg=cfg(keye_ebpf)");
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=KEYE_EBPF_OBJ");
    println!("cargo::rerun-if-env-changed=KEYE_VERSION");
    println!("cargo::rerun-if-env-changed=KEYE_COMMIT");
    let version = std::env::var("KEYE_VERSION").ok().filter(|v| !v.is_empty());
    let version = version.unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").expect("cargo sets it"));
    println!("cargo::rustc-env=KEYE_VERSION={version}");
    let commit = std::env::var("KEYE_COMMIT").unwrap_or_default();
    println!("cargo::rustc-env=KEYE_COMMIT={}", commit.get(..12).unwrap_or(&commit));

    let Some(src) = std::env::var_os("KEYE_EBPF_OBJ").filter(|s| !s.is_empty()) else { return };
    let src = PathBuf::from(src);
    println!("cargo::rerun-if-changed={}", src.display());
    let out = Path::new(&std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR")).join("keye-ebpf.o");
    if let Err(e) = std::fs::copy(&src, &out) {
        panic!("KEYE_EBPF_OBJ={}: {e} (build it with `cargo xtask build-ebpf`)", src.display());
    }
    println!("cargo::rustc-cfg=keye_ebpf");
}
