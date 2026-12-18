//! Build tasks for kEye: `cargo xtask <command>`.
//!
//! The eBPF programs are a separate crate for the `bpfel-unknown-none`
//! target, built with `-Z build-std=core` and linked by bpf-linker. This
//! builds them, then builds `keye` with the object embedded.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Context, Result, bail};

const USAGE: &str = "\
usage: cargo xtask <command> [options]

commands:
  build-ebpf                  compile the eBPF programs only
  build [--release]           eBPF programs, then keye with them embedded
  run [--release] [--sudo] [-- KEYE_ARGS]
                              build, then run keye (with sudo if asked)
  setcap [--release]          give the built binary the capabilities it
                              needs to run without sudo (asks for sudo)
  install [--prefix DIR]      release build, installed to DIR/bin
                              (default /usr/local) with the capabilities

--locked (any command that builds) passes --locked to cargo, as CI does.

needs bpf-linker and the rust-src component; no nightly toolchain.";

/// `cap_bpf,cap_perfmon,cap_net_admin+ep`: what the eBPF programs need,
/// from the list kEye's own messages use.
fn caps() -> String {
    let names: Vec<String> = keye_common::caps::NEEDED.iter().map(|c| c.name.to_lowercase()).collect();
    format!("{}+ep", names.join(","))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().unwrap_or_default();
    let mut release = false;
    let mut locked = false;
    let mut sudo = false;
    let mut prefix = PathBuf::from("/usr/local");
    let mut passthrough = Vec::new();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--release" | "-r" => release = true,
            "--locked" => locked = true,
            "--sudo" if cmd == "run" => sudo = true,
            "--prefix" if cmd == "install" => prefix = args.next().context("--prefix needs a directory")?.into(),
            "--" => passthrough.extend(args.by_ref()),
            _ => bail!("unknown option {a:?} for {cmd:?}\n\n{USAGE}"),
        }
    }
    let mut ws = Workspace::find()?;
    ws.locked = locked;
    match cmd.as_str() {
        "build-ebpf" => {
            ws.build_ebpf()?;
        }
        "build" => {
            ws.build(release)?;
        }
        "run" => {
            let bin = ws.build(release)?;
            let mut c = if sudo {
                let mut c = Command::new("sudo");
                c.arg(&bin);
                c
            } else {
                Command::new(&bin)
            };
            c.args(&passthrough);
            status(&mut c)?;
        }
        "setcap" => {
            let bin = ws.binary(release);
            if !bin.exists() {
                bail!("{} does not exist: run `cargo xtask build{}` first", bin.display(), flag(release));
            }
            setcap(&bin)?;
        }
        "install" => {
            let bin = ws.build(true)?;
            let dest = prefix.join("bin/keye");
            println!("installing {} (sudo)", dest.display());
            status(Command::new("sudo").arg("install").arg("-Dm755").arg(&bin).arg(&dest))?;
            setcap(&dest)?;
        }
        "" | "help" | "-h" | "--help" => println!("{USAGE}"),
        _ => bail!("unknown command {cmd:?}\n\n{USAGE}"),
    }
    Ok(())
}

fn flag(release: bool) -> &'static str {
    if release { " --release" } else { "" }
}

fn setcap(bin: &Path) -> Result<()> {
    let caps = caps();
    println!("setcap {caps} {} (sudo)", bin.display());
    status(Command::new("sudo").args(["setcap", &caps]).arg(bin))?;
    status(Command::new("getcap").arg(bin))
}

fn status(c: &mut Command) -> Result<()> {
    let s = c.status().with_context(|| format!("running {:?}", c.get_program()))?;
    if !s.success() {
        bail!("{:?} failed ({s})", c.get_program());
    }
    Ok(())
}

struct Workspace {
    root: PathBuf,
    target: PathBuf,
    cargo: String,
    /// Build exactly what the lock files say (`cargo --locked`).
    locked: bool,
}

impl Workspace {
    fn find() -> Result<Self> {
        let root =
            Path::new(env!("CARGO_MANIFEST_DIR")).parent().context("xtask has no parent directory")?.to_path_buf();
        let target = match std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()) {
            Some(t) => root.join(t),
            None => root.join("target"),
        };
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        Ok(Workspace { root, target, cargo, locked: false })
    }

    fn binary(&self, release: bool) -> PathBuf {
        self.target.join(if release { "release" } else { "debug" }).join("keye")
    }

    /// Compiles keye-ebpf and returns the object's path.
    fn build_ebpf(&self) -> Result<PathBuf> {
        check_tools()?;
        let target_dir = self.target.join("ebpf");
        let mut c = Command::new(&self.cargo);
        c.current_dir(self.root.join("keye-ebpf"))
            .args(["build", "--release", "--target-dir"])
            .arg(&target_dir)
            // Cargo and rustc accept the unstable `-Z build-std` (and the
            // target's inline asm) on a stable toolchain with this set. It
            // applies to this build only.
            .env("RUSTC_BOOTSTRAP", "1")
            // Settings meant for the host build must not leak into the
            // BPF one.
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env_remove("RUSTC_WORKSPACE_WRAPPER")
            .env_remove("CARGO_TARGET_DIR");
        if self.locked {
            c.arg("--locked");
        }
        status(&mut c).context("building the eBPF programs")?;
        let obj = target_dir.join("bpfel-unknown-none/release/keye");
        if !obj.exists() {
            bail!("the eBPF build did not produce {}", obj.display());
        }
        Ok(obj)
    }

    /// Builds the eBPF programs and keye with them; returns the binary.
    fn build(&self, release: bool) -> Result<PathBuf> {
        let obj = self.build_ebpf()?;
        let mut c = Command::new(&self.cargo);
        c.current_dir(&self.root).args(["build", "--package", "keye"]).env("KEYE_EBPF_OBJ", &obj);
        if release {
            c.arg("--release");
        }
        if self.locked {
            c.arg("--locked");
        }
        status(&mut c).context("building keye")?;
        let bin = self.binary(release);
        println!("built {} with eBPF", bin.display());
        Ok(bin)
    }
}

/// bpf-linker and rust-src, with install hints when missing.
fn check_tools() -> Result<()> {
    let linker = Command::new("bpf-linker").arg("--version").output();
    if !linker.is_ok_and(|o| o.status.success()) {
        bail!(
            "bpf-linker not found. Install it: `pacman -S bpf-linker` on Arch, otherwise a release \
             binary from https://github.com/aya-rs/bpf-linker/releases"
        );
    }
    let sysroot = Command::new(std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into()))
        .args(["--print", "sysroot"])
        .output()
        .context("running rustc")?;
    let sysroot = String::from_utf8_lossy(&sysroot.stdout).trim().to_string();
    let src = Path::new(&sysroot).join("lib/rustlib/src/rust/library/core");
    if !src.exists() {
        bail!(
            "the Rust standard library source is missing ({} not found). Install it: \
             `pacman -S rust-src` on Arch, or `rustup component add rust-src`",
            src.display()
        );
    }
    Ok(())
}
