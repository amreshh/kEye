#!/usr/bin/env bash
# Takes the README's screenshots: kEye --demo in a detached tmux session,
# each screen captured with its colours, drawn as SVG (ansi2svg.py) and
# rendered to PNG. Needs tmux, python3, rsvg-convert, ImageMagick, and the JetBrains Mono
# font (any monospace font works, the glyphs just differ).
#
#   cargo build --release
#   assets/screenshots/capture.sh [path/to/keye]
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bin=${1:-$here/../../target/release/keye}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# <name> <theme> <keys…>: starts the demo with that theme on a solid
# background, presses the keys, and saves <name>.png.
shot() {
    local name=$1 theme=$2
    shift 2
    printf '[ui]\ntheme = "%s"\nbackground = "solid"\n' "$theme" > "$work/keye.toml"
    # A tmux server of its own for each, out of the way of the user's.
    local sock=keye-shot-$$-$name
    tmux -L "$sock" new-session -d -s shot -x 160 -y 48 \
        env COLORTERM=truecolor TERM=xterm-256color "$bin" --demo --config "$work/keye.toml"
    sleep 2
    for k in "$@"; do
        tmux -L "$sock" send-keys -t shot "$k"
        sleep 0.4
    done
    # The footer's messages fade after 4 s; the clock keeps ticking.
    sleep 1
    tmux -L "$sock" capture-pane -t shot -e -p > "$work/$name.ansi"
    tmux -L "$sock" kill-server
    python3 -I "$here/ansi2svg.py" "$work/$name.ansi" "$work/$name.svg" --title "kEye: $name"
    rsvg-convert -z 1.25 "$work/$name.svg" -o "$work/$name.png"
    # 256 colours are plenty for a terminal: a third of the size.
    magick "$work/$name.png" -strip -dither None -colors 256 "PNG8:$here/$name.png"
    echo "$here/$name.png"
}

shot main default
shot detail default Enter
shot security default X
shot themes catppuccin-mocha T Down Down Down Down
shot gruvbox-light gruvbox-light
shot nord nord
