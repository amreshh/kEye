#!/usr/bin/env python3
"""Turns a terminal screen captured with colours into an SVG.

    tmux capture-pane -e -p -t SESSION > screen.ansi
    ansi2svg.py screen.ansi screen.svg [--bg RRGGBB] [--font NAME]

Each cell sits at its column and row, so the grid holds in any monospace
font. Box-drawing and block characters are drawn as shapes, so frames join
with no gaps between rows. Cells with no background of their own get --bg.
See assets/screenshots/README.md.
"""

import argparse
import html
import re
import sys
import unicodedata
from collections import Counter

FONT_SIZE = 14
CW = FONT_SIZE * 0.6  # JetBrains Mono's advance: 600/1000 em
CH = FONT_SIZE * 1.3
BASE = FONT_SIZE * 1.02

ANSI16 = [
    (0, 0, 0), (205, 49, 49), (13, 188, 121), (229, 229, 16),
    (36, 114, 200), (188, 63, 188), (17, 168, 205), (229, 229, 229),
    (102, 102, 102), (241, 76, 76), (35, 209, 139), (245, 245, 67),
    (59, 142, 234), (214, 112, 214), (41, 184, 219), (255, 255, 255),
]


def xterm256(n):
    if n < 16:
        return ANSI16[n]
    if n < 232:
        n -= 16
        lv = [0, 95, 135, 175, 215, 255]
        return (lv[n // 36], lv[n // 6 % 6], lv[n % 6])
    v = 8 + 10 * (n - 232)
    return (v, v, v)


def hexc(c):
    return "#%02x%02x%02x" % c


def width(ch):
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def parse(text, fg0):
    """Rows of cells: (char, fg, bg or None, bold, dim)."""
    rows = []
    sgr = re.compile(r"\x1b\[([0-9;]*)m")
    # tmux sends a colour only when it changes: it carries over lines.
    fg, bg, bold, dimmed, rev = fg0, None, False, False, False
    for line in text.split("\n"):
        cells = []
        i = 0
        while i < len(line):
            m = sgr.match(line, i)
            if m:
                codes = [int(c) if c else 0 for c in m.group(1).split(";")]
                j = 0
                while j < len(codes):
                    c = codes[j]
                    if c == 0:
                        fg, bg, bold, dimmed, rev = fg0, None, False, False, False
                    elif c == 1:
                        bold = True
                    elif c == 2:
                        dimmed = True
                    elif c == 22:
                        bold = dimmed = False
                    elif c == 7:
                        rev = True
                    elif c == 27:
                        rev = False
                    elif c in (38, 48) and j + 1 < len(codes):
                        if codes[j + 1] == 2 and j + 4 < len(codes):
                            col = tuple(codes[j + 2:j + 5])
                            j += 4
                        elif codes[j + 1] == 5 and j + 2 < len(codes):
                            col = xterm256(codes[j + 2])
                            j += 2
                        else:
                            col = None
                        if c == 38:
                            fg = col or fg0
                        else:
                            bg = col
                    elif c == 39:
                        fg = fg0
                    elif c == 49:
                        bg = None
                    elif 30 <= c <= 37:
                        fg = ANSI16[c - 30]
                    elif 90 <= c <= 97:
                        fg = ANSI16[c - 90 + 8]
                    elif 40 <= c <= 47:
                        bg = ANSI16[c - 40]
                    elif 100 <= c <= 107:
                        bg = ANSI16[c - 100 + 8]
                    j += 1
                i = m.end()
                continue
            if line[i] == "\x1b":  # another escape: skip it
                m = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]").match(line, i)
                i = m.end() if m else i + 1
                continue
            ch = line[i]
            w = width(ch)
            if w == 0 and cells:
                cells[-1] = (cells[-1][0] + ch,) + cells[-1][1:]
            else:
                f, b = (bg or (0, 0, 0), fg) if rev else (fg, bg)
                cells.append((ch, f, b, bold, dimmed))
                if w == 2:
                    cells.append(("", f, b, bold, dimmed))
            i += 1
        rows.append(cells)
    while rows and not rows[-1]:
        rows.pop()
    return rows


# Box drawing: which arms a character has (up, right, down, left), and
# whether they are heavy or double (drawn the same, thicker).
LIGHT = {
    "─": "-r-l", "│": "u-d-", "┌": "-rd-", "┐": "--dl", "└": "ur--", "┘": "u--l",
    "├": "urd-", "┤": "u-dl", "┬": "-rdl", "┴": "ur-l", "┼": "urdl",
    "╭": "-rd-", "╮": "--dl", "╰": "ur--", "╯": "u--l", "╴": "---l", "╶": "-r--",
    "╵": "u---", "╷": "--d-",
}
HEAVY = {
    "━": "-r-l", "┃": "u-d-", "┏": "-rd-", "┓": "--dl", "┗": "ur--", "┛": "u--l",
    "═": "-r-l", "║": "u-d-", "╔": "-rd-", "╗": "--dl", "╚": "ur--", "╝": "u--l",
}
ROUND = set("╭╮╰╯")


def box(ch, x, y, color):
    arms = LIGHT.get(ch) or HEAVY.get(ch)
    if arms is None:
        return None
    t = 2.2 if ch in HEAVY else 1.1
    cx, cy = x + CW / 2, y + CH / 2
    if ch in ROUND:
        # A quarter circle between the two arms.
        r = CW / 2
        sx, sy = (cx, y) if "u" in arms else (cx, y + CH)
        ex, ey = (x + CW, cy) if "r" in arms else (x, cy)
        vx = cx
        vy = cy - r if "u" in arms else cy + r
        hx = cx + r if "r" in arms else cx - r
        sweep = {"ur": 0, "ul": 1, "dr": 1, "dl": 0}[("u" if "u" in arms else "d") + ("r" if "r" in arms else "l")]
        return (f'<path d="M{sx:.2f},{sy:.2f} L{vx:.2f},{vy:.2f} A{r:.2f},{r:.2f} 0 0 {sweep} {hx:.2f},{cy:.2f} '
                f'L{ex:.2f},{ey:.2f}" fill="none" stroke="{color}" stroke-width="{t}"/>')
    parts = []
    if "u" in arms:
        parts.append((cx, y, cx, cy))
    if "d" in arms:
        parts.append((cx, cy, cx, y + CH))
    if "l" in arms:
        parts.append((x, cy, cx, cy))
    if "r" in arms:
        parts.append((cx, cy, x + CW, cy))
    return "".join(
        f'<line x1="{a:.2f}" y1="{b:.2f}" x2="{c:.2f}" y2="{d:.2f}" stroke="{color}" stroke-width="{t}" '
        f'stroke-linecap="square"/>' for a, b, c, d in parts)


def block(ch, x, y, color):
    """Block elements as rectangles: eighths, halves and shades."""
    o = ord(ch)
    if 0x2581 <= o <= 0x2588:  # lower eighths, full block
        h = CH * (o - 0x2580) / 8
        return f'<rect x="{x:.2f}" y="{y + CH - h:.2f}" width="{CW + 0.3:.2f}" height="{h + 0.3:.2f}" fill="{color}"/>'
    if 0x2589 <= o <= 0x258F:  # left eighths
        w = CW * (0x2590 - o) / 8
        return f'<rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{CH + 0.3:.2f}" fill="{color}"/>'
    if ch == "▀":
        return f'<rect x="{x:.2f}" y="{y:.2f}" width="{CW + 0.3:.2f}" height="{CH / 2:.2f}" fill="{color}"/>'
    if ch == "▐":
        return f'<rect x="{x + CW / 2:.2f}" y="{y:.2f}" width="{CW / 2:.2f}" height="{CH + 0.3:.2f}" fill="{color}"/>'
    if ch == "▔":
        return f'<rect x="{x:.2f}" y="{y:.2f}" width="{CW + 0.3:.2f}" height="{CH / 8:.2f}" fill="{color}"/>'
    if ch in "░▒▓":
        op = {"░": 0.25, "▒": 0.5, "▓": 0.75}[ch]
        return (f'<rect x="{x:.2f}" y="{y:.2f}" width="{CW + 0.3:.2f}" height="{CH + 0.3:.2f}" fill="{color}" '
                f'fill-opacity="{op}"/>')
    if 0x1FB82 <= o <= 0x1FB86:  # upper eighths 2..7 (Unicode 13)
        h = CH * {0x1FB82: 2, 0x1FB83: 3, 0x1FB84: 5, 0x1FB85: 6, 0x1FB86: 7}[o] / 8
        return f'<rect x="{x:.2f}" y="{y:.2f}" width="{CW + 0.3:.2f}" height="{h:.2f}" fill="{color}"/>'
    return None


def braille(ch, x, y, color):
    o = ord(ch)
    if not 0x2800 <= o <= 0x28FF:
        return None
    bits = o - 0x2800
    # Dot n's column and row: 1-3 and 7 on the left, 4-6 and 8 on the right.
    pos = [(0, 0), (0, 1), (0, 2), (1, 0), (1, 1), (1, 2), (0, 3), (1, 3)]
    r = CW * 0.16
    out = []
    for n, (c, rw) in enumerate(pos):
        if bits >> n & 1:
            dx = x + CW * (0.3 + 0.4 * c)
            dy = y + CH * (0.14 + 0.24 * rw)
            out.append(f'<circle cx="{dx:.2f}" cy="{dy:.2f}" r="{r:.2f}" fill="{color}"/>')
    return "".join(out)


def svg(rows, bg, font, title):
    cols = max((len(r) for r in rows), default=0)
    W, H = cols * CW, len(rows) * CH
    pad = 12
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W + 2 * pad:.0f}" height="{H + 2 * pad:.0f}" '
        f'viewBox="{-pad} {-pad} {W + 2 * pad:.2f} {H + 2 * pad:.2f}" role="img">',
        f"<title>{html.escape(title)}</title>",
        f'<rect x="{-pad}" y="{-pad}" width="{W + 2 * pad:.2f}" height="{H + 2 * pad:.2f}" fill="{hexc(bg)}" rx="8"/>',
    ]
    texts = []
    for r, cells in enumerate(rows):
        y = r * CH
        # Backgrounds, in runs.
        c = 0
        while c < len(cells):
            b = cells[c][2]
            e = c
            while e < len(cells) and cells[e][2] == b:
                e += 1
            if b is not None and b != bg:
                out.append(f'<rect x="{c * CW:.2f}" y="{y:.2f}" width="{(e - c) * CW + 0.3:.2f}" '
                           f'height="{CH + 0.3:.2f}" fill="{hexc(b)}"/>')
            c = e
        # Glyphs: shapes where we draw them, text runs for the rest.
        c = 0
        while c < len(cells):
            ch, fg, _, bold, dimmed = cells[c]
            x = c * CW
            color = hexc(fg)
            shape = (box(ch, x, y, color) or block(ch, x, y, color) or braille(ch, x, y, color)) if len(ch) == 1 else None
            if shape is not None or ch in ("", " "):
                if shape:
                    out.append(shape)
                c += 1
                continue
            # A run of plain characters with the same style.
            e = c
            run = ""
            while e < len(cells):
                ch2, fg2, _, b2, d2 = cells[e]
                if (fg2, b2, d2) != (fg, bold, dimmed):
                    break
                if len(ch2) == 1 and (ch2 in LIGHT or ch2 in HEAVY or block(ch2, 0, 0, "") or braille(ch2, 0, 0, "")):
                    break
                run += ch2
                e += 1
            attrs = ' font-weight="bold"' if bold else ""
            if dimmed:
                attrs += ' fill-opacity="0.6"'
            # Trailing spaces drawn as nothing: the run ends at its last glyph.
            text = run.rstrip()
            if text.strip():
                cells_w = sum(max(width(ch3[0]), 1) if ch3 else 0 for ch3 in text)
                texts.append(f'<text x="{x:.2f}" y="{y + BASE:.2f}" fill="{color}"{attrs} '
                             f'textLength="{cells_w * CW:.2f}" lengthAdjust="spacingAndGlyphs">'
                             f"{html.escape(text)}</text>")
            c = e
    out.append(f'<g font-family="{html.escape(font)}, monospace" font-size="{FONT_SIZE}" xml:space="preserve">')
    out.extend(t for t in texts if t)
    out.append("</g></svg>")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input")
    ap.add_argument("output")
    ap.add_argument("--bg", default="auto", help="background of cells without one (hex); auto: the screen's most common")
    ap.add_argument("--fg", default="c9d6df", help="text colour of cells without one (hex)")
    ap.add_argument("--font", default="JetBrainsMono Nerd Font Mono")
    ap.add_argument("--title", default="kEye")
    a = ap.parse_args()
    fg = tuple(int(a.fg[i:i + 2], 16) for i in (0, 2, 4))
    with open(a.input, encoding="utf-8") as f:
        rows = parse(f.read(), fg)
    if a.bg == "auto":
        seen = Counter(c[2] for r in rows for c in r if c[2] is not None)
        bg = seen.most_common(1)[0][0] if seen else (0x1F, 0x3A, 0x4B)
    else:
        bg = tuple(int(a.bg[i:i + 2], 16) for i in (0, 2, 4))
    with open(a.output, "w", encoding="utf-8") as f:
        f.write(svg(rows, bg, a.font, a.title))


if __name__ == "__main__":
    sys.exit(main())
