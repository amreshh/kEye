# Contributing to kEye

## Building

The build needs Rust, `rust-src` and bpf-linker: see
[Run it](README.md#run-it) in the README.

## Checks

```sh
cargo test --workspace                  # unit tests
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

## Pull requests

The [pull request template](.github/pull_request_template.md) asks what
changes, why, and how you tested it. Merging into `main` releases the next
version.

CI and the release process are described at the top of
[`.github/workflows/ci.yaml`](.github/workflows/ci.yaml), and the packages
in [`packaging/README.md`](packaging/README.md).
