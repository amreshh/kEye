<!--
Merging into main releases the next patch version, unless only the docs and
.github/ (other than ci.yaml) changed. For a minor or major release, see
"Version on main" at the top of .github/workflows/ci.yaml.
-->

## What and why

<!-- What changes, and the problem it solves. "Fixes #123" closes an issue. -->

## Testing

<!-- What you checked beyond CI (which runs the tests, lint, security and
dependency review, builds kEye with its eBPF programs, and runs
`sudo keye --check` and the UI on the runner's kernel): commands, what you
tried in the app, on which kernel and distribution. -->

## Checklist

- [ ] README and comments match the new behaviour
- [ ] eBPF changes: `sudo keye --check` passes on your machine too (CI's kernel is Ubuntu's)
- [ ] New privileges: added to the README's capability table and `cargo xtask setcap`
- [ ] New settings: in `keye.example.toml` with their defaults (a test checks it parses to them)
- [ ] Bypasses added to `.github/dependency-review.yaml` say why, and when to look at them again
