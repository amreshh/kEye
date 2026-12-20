# Screenshots

The README's screenshots: `keye --demo` in a detached tmux session at
160×48, each screen captured with its colours (`tmux capture-pane -e`),
drawn as SVG by [`ansi2svg.py`](ansi2svg.py) and rendered to PNG. To take
them again after a change to the UI:

```sh
cargo build --release
assets/screenshots/capture.sh
```

It needs tmux, python3, `rsvg-convert` (librsvg), ImageMagick and the
JetBrains Mono Nerd Font; another monospace font works, with different
glyphs. Each tmux server is its own, so it leaves yours alone.
