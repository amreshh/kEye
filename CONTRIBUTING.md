# Contributing to kEye

## Building

The build needs Rust, `rust-src` and bpf-linker: see
[Run it](README.md#run-it) in the README.

## Checks

```sh
cargo test --workspace                  # unit tests
# what kEye writes under sudo; run it after changing any code that writes files
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=sudo cargo test -p keye -- --ignored as_root
KEYE_FUZZ=20000000 cargo test --release -p keye no_bytes_make   # the parsers of network data, for longer
cargo xtask build                       # debug build with the eBPF programs
cargo xtask run --sudo -- --check       # build, load them, run the self-test
cargo fmt --all && (cd keye-ebpf && cargo fmt)   # formatting, as CI checks it
cargo llvm-cov -p keye -p keye-common --open      # coverage, as in a pull request's comment
```

The coverage needs [cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov)
and `llvm-tools-preview`. CI also runs a spell check
([typos](https://github.com/crate-ci/typos), set up in
[`typos.toml`](typos.toml)): run `typos` before pushing to catch what it
would flag.

Recordings hold the snapshot (`keye/src/state.rs`) without its field names,
so a change to its layout is a new recording format. A test fails when that
happens and says what to update.

## Pull requests

The [pull request template](.github/pull_request_template.md) asks what
changes, why, and how you tested it. Merging into `main` releases the next
version, unless only the docs and `.github/` (other than `ci.yaml`) changed.

CI and the release process are described at the top of
[`.github/workflows/ci.yaml`](.github/workflows/ci.yaml), and the packages
in [`packaging/README.md`](packaging/README.md).
