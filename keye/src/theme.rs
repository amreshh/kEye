//! Colours: the dashboard palette, converted for the terminal.
//!
//! Colour has one meaning everywhere: blue is in or read, orange out or
//! write, green CPU, purple memory, amber attention, red alarm. Nothing is
//! coloured for decoration, and zeros are dim.
//!
//! Besides kEye's own three palettes there are well-known schemes. They keep
//! their colours for those meanings (Dracula has no blue, so its cyan is in
//! and read), and a colour too faint for text on the scheme's background is
//! lightened (or darkened, on a light one) until it reads at 4.5:1.

use std::env;

use ratatui::style::{Color, Modifier, Style};

use crate::config::{Background, ThemeName};

/// An sRGB colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

/// Every colour role the UI uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    /// The screen, with `background = "solid"`.
    pub bg: Rgb,
    /// Inside panels, with `background = "solid"`.
    pub panel_bg: Rgb,
    pub fg: Rgb,
    /// Headline numbers and names that should stand out.
    pub bright: Rgb,
    /// Labels, units and zeros.
    pub dim: Rgb,
    /// Empty bar tracks and idle baselines: fainter than the frames.
    pub track: Rgb,
    /// Panel titles, key hints, the focused frame.
    pub accent: Rgb,
    /// CPU user time (and the CPU's colour in general).
    pub green: Rgb,
    /// CPU system time, under user: the same hue, darker.
    pub green_dim: Rgb,
    /// Attention: warnings, the clock, hot-CPU markers.
    pub yellow: Rgb,
    /// Out and write.
    pub orange: Rgb,
    /// In and read, and iowait.
    pub blue: Rgb,
    /// The mirrored graphs' rows, from the centre line out.
    pub orange_shades: [Rgb; 3],
    pub blue_shades: [Rgb; 3],
    /// Memory used.
    pub magenta: Rgb,
    /// Memory's cache, under the used magenta: the same hue, darker.
    pub magenta_dim: Rgb,
    pub red: Rgb,
    pub border: Rgb,
    pub border_focus: Rgb,
    pub alert_border: Rgb,
    pub sel_bg: Rgb,
    pub sel_fg: Rgb,
    pub alert_sel_bg: Rgb,
    pub footer_bg: Rgb,
    pub badge_bg: Rgb,
    pub badge_fg: Rgb,
    pub banner_bg: Rgb,
    /// The CPU heatmap's steps, from low load to high.
    pub heat: [Rgb; 8],
}

/// The CPU heatmap's ramp: from the panel background to the CPU green,
/// with a gamma of 1.4, so light load all but disappears and the busy
/// CPUs stand out. Below 5% nothing is drawn at all.
pub const HEAT: [Rgb; 8] = [
    Rgb(0x20, 0x3c, 0x47),
    Rgb(0x29, 0x4c, 0x4d),
    Rgb(0x34, 0x5f, 0x55),
    Rgb(0x41, 0x75, 0x5e),
    Rgb(0x4e, 0x8d, 0x68),
    Rgb(0x5d, 0xa7, 0x72),
    Rgb(0x6d, 0xc3, 0x7e),
    Rgb(0x7e, 0xe0, 0x8a),
];

/// [`HEAT`] in 256 colours: a dark grey for light load, then the colour
/// cube's greens with lightness rising. The nearest colour of each step
/// would turn the darker ones grey.
const HEAT_256: [u8; 8] = [236, 22, 28, 34, 71, 40, 77, 114];

/// The dashboard's colours, for dark backgrounds.
pub const DEFAULT_PALETTE: Palette = Palette {
    bg: Rgb(0x1f, 0x3a, 0x4b),
    panel_bg: Rgb(0x1b, 0x33, 0x43),
    fg: Rgb(0xc9, 0xd6, 0xdf),
    bright: Rgb(0xee, 0xf4, 0xf7),
    dim: Rgb(0x8a, 0xa3, 0xb3),
    track: Rgb(0x2f, 0x4f, 0x63),
    accent: Rgb(0x5c, 0xcf, 0xe6),
    green: Rgb(0x7e, 0xe0, 0x8a),
    green_dim: Rgb(0x3f, 0x9a, 0x5c),
    yellow: Rgb(0xe5, 0xc0, 0x7b),
    orange: Rgb(0xe5, 0x8c, 0x45),
    blue: Rgb(0x61, 0xaf, 0xef),
    orange_shades: [Rgb(0x9a, 0x62, 0x38), Rgb(0xb8, 0x72, 0x3f), Rgb(0xe5, 0x8c, 0x45)],
    blue_shades: [Rgb(0x46, 0x7b, 0xa6), Rgb(0x4f, 0x8f, 0xc4), Rgb(0x61, 0xaf, 0xef)],
    magenta: Rgb(0xc2, 0x9c, 0xf5),
    magenta_dim: Rgb(0x7a, 0x62, 0xa3),
    red: Rgb(0xf2, 0x8b, 0x82),
    border: Rgb(0x35, 0x5a, 0x6e),
    border_focus: Rgb(0x5c, 0xcf, 0xe6),
    alert_border: Rgb(0x9a, 0x4a, 0x48),
    sel_bg: Rgb(0x2b, 0x50, 0x68),
    sel_fg: Rgb(0xee, 0xf4, 0xf7),
    alert_sel_bg: Rgb(0x4a, 0x2c, 0x33),
    footer_bg: Rgb(0x1b, 0x33, 0x43),
    badge_bg: Rgb(0x9c, 0x2f, 0x36),
    badge_fg: Rgb(0xff, 0xff, 0xff),
    banner_bg: Rgb(0x3a, 0x34, 0x24),
    heat: HEAT,
};

/// The heatmap on a light background: light load near white, full load
/// dark green.
pub const HEAT_LIGHT: [Rgb; 8] = [
    Rgb(0xf0, 0xf7, 0xf1),
    Rgb(0xd2, 0xeb, 0xd6),
    Rgb(0xa8, 0xd8, 0xb0),
    Rgb(0x7c, 0xc4, 0x89),
    Rgb(0x4f, 0xab, 0x61),
    Rgb(0x2d, 0x8a, 0x43),
    Rgb(0x1a, 0x6b, 0x30),
    Rgb(0x0d, 0x4d, 0x1f),
];

/// For terminals with a light background.
pub const LIGHT_PALETTE: Palette = Palette {
    bg: Rgb(0xff, 0xff, 0xff),
    panel_bg: Rgb(0xf6, 0xf8, 0xfa),
    fg: Rgb(0x1f, 0x23, 0x28),
    bright: Rgb(0x00, 0x00, 0x00),
    dim: Rgb(0x59, 0x63, 0x6e),
    track: Rgb(0xd8, 0xde, 0xe4),
    accent: Rgb(0x0b, 0x6a, 0x7c),
    green: Rgb(0x11, 0x63, 0x29),
    green_dim: Rgb(0x4a, 0xc2, 0x6b),
    yellow: Rgb(0x8a, 0x5a, 0x00),
    orange: Rgb(0xbc, 0x4c, 0x00),
    blue: Rgb(0x05, 0x50, 0xae),
    orange_shades: [Rgb(0xe8, 0x9a, 0x5e), Rgb(0xd4, 0x70, 0x26), Rgb(0xbc, 0x4c, 0x00)],
    blue_shades: [Rgb(0x6e, 0x9f, 0xd8), Rgb(0x36, 0x76, 0xc6), Rgb(0x05, 0x50, 0xae)],
    magenta: Rgb(0x82, 0x50, 0xdf),
    magenta_dim: Rgb(0xc8, 0xb2, 0xf0),
    red: Rgb(0xcf, 0x22, 0x2e),
    border: Rgb(0x8c, 0x95, 0x9f),
    border_focus: Rgb(0x0b, 0x6a, 0x7c),
    alert_border: Rgb(0xd1, 0x24, 0x2f),
    sel_bg: Rgb(0xdd, 0xf4, 0xff),
    sel_fg: Rgb(0x1f, 0x23, 0x28),
    alert_sel_bg: Rgb(0xff, 0xeb, 0xe9),
    footer_bg: Rgb(0xf6, 0xf8, 0xfa),
    badge_bg: Rgb(0xcf, 0x22, 0x2e),
    badge_fg: Rgb(0xff, 0xff, 0xff),
    banner_bg: Rgb(0xff, 0xf8, 0xc5),
    heat: HEAT_LIGHT,
};

/// Brighter text and frames on black, for low vision or a washed-out
/// screen.
pub const CONTRAST_PALETTE: Palette = Palette {
    bg: Rgb(0x00, 0x00, 0x00),
    panel_bg: Rgb(0x00, 0x00, 0x00),
    fg: Rgb(0xff, 0xff, 0xff),
    bright: Rgb(0xff, 0xff, 0xff),
    dim: Rgb(0xc8, 0xc8, 0xc8),
    track: Rgb(0x50, 0x50, 0x50),
    accent: Rgb(0x3d, 0xe8, 0xff),
    green: Rgb(0x5c, 0xff, 0x6e),
    green_dim: Rgb(0x2f, 0xb0, 0x3c),
    yellow: Rgb(0xff, 0xd2, 0x3f),
    orange: Rgb(0xff, 0x8c, 0x1a),
    blue: Rgb(0xa8, 0xd8, 0xff),
    orange_shades: [Rgb(0xa8, 0x5c, 0x12), Rgb(0xd4, 0x74, 0x16), Rgb(0xff, 0x8c, 0x1a)],
    blue_shades: [Rgb(0x5a, 0x8f, 0xbf), Rgb(0x7f, 0xb4, 0xe6), Rgb(0xa8, 0xd8, 0xff)],
    magenta: Rgb(0xe6, 0xbc, 0xff),
    magenta_dim: Rgb(0x9a, 0x7c, 0xc0),
    red: Rgb(0xff, 0x6b, 0x6b),
    border: Rgb(0xa0, 0xa0, 0xa0),
    border_focus: Rgb(0x3d, 0xe8, 0xff),
    alert_border: Rgb(0xff, 0x6b, 0x6b),
    sel_bg: Rgb(0x00, 0x50, 0xa0),
    sel_fg: Rgb(0xff, 0xff, 0xff),
    alert_sel_bg: Rgb(0x5a, 0x00, 0x00),
    footer_bg: Rgb(0x1a, 0x1a, 0x1a),
    badge_bg: Rgb(0xc0, 0x00, 0x00),
    badge_fg: Rgb(0xff, 0xff, 0xff),
    banner_bg: Rgb(0x4a, 0x3a, 0x00),
    heat: HEAT,
};

/// WCAG relative luminance.
fn luminance(c: Rgb) -> f32 {
    let lin = |v: u8| {
        let v = v as f32 / 255.0;
        if v <= 0.039_28 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    };
    0.2126 * lin(c.0) + 0.7152 * lin(c.1) + 0.0722 * lin(c.2)
}

/// WCAG contrast ratio, 1 to 21.
fn contrast(a: Rgb, b: Rgb) -> f32 {
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

/// `a` blended `t` of the way to `b`.
fn mix(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Rgb(m(a.0, b.0), m(a.1, b.1), m(a.2, b.2))
}

/// `c`, moved towards `to` just far enough to read at `ratio` on every one
/// of `bgs`.
fn legible(c: Rgb, bgs: [Rgb; 2], to: Rgb, ratio: f32) -> Rgb {
    (0..=40).map(|i| mix(c, to, i as f32 / 40.0)).find(|m| bgs.iter().all(|b| contrast(*m, *b) >= ratio)).unwrap_or(to)
}

/// A well-known scheme's own colours; [`Scheme::palette`] works out the
/// rest.
struct Scheme {
    bg: Rgb,
    panel_bg: Rgb,
    fg: Rgb,
    bright: Rgb,
    dim: Rgb,
    border: Rgb,
    accent: Rgb,
    green: Rgb,
    yellow: Rgb,
    orange: Rgb,
    blue: Rgb,
    magenta: Rgb,
    red: Rgb,
    sel_bg: Rgb,
}

impl Scheme {
    fn palette(&self) -> Palette {
        let dark = luminance(self.bg) < 0.2;
        let away = if dark { Rgb(0xff, 0xff, 0xff) } else { Rgb(0, 0, 0) };
        let text = |c: Rgb| legible(c, [self.bg, self.panel_bg], away, 4.5);
        let (orange, blue, magenta) = (text(self.orange), text(self.blue), text(self.magenta));
        // Alert and ok differ in lightness too, not only in hue. Made to
        // read, they can end up alike, so ok goes a step lighter on a dark
        // background and alert a step darker on a light one.
        let (green, red) = match dark {
            true => (legible(text(self.green), [text(self.red); 2], away, 1.25), text(self.red)),
            false => (text(self.green), legible(text(self.red), [text(self.green); 2], away, 1.25)),
        };
        let accent = text(self.accent);
        // The mirrored graphs fade into the panel towards their centre line.
        let shades = |c: Rgb| [mix(c, self.panel_bg, 0.4), mix(c, self.panel_bg, 0.2), c];
        // Like HEAT: from the panel to the CPU green, with a gamma of 1.4.
        let heat = std::array::from_fn(|i| mix(self.panel_bg, green, ((i + 1) as f32 / 8.0).powf(1.4)));
        Palette {
            bg: self.bg,
            panel_bg: self.panel_bg,
            fg: text(self.fg),
            bright: text(self.bright),
            dim: text(self.dim),
            track: mix(self.border, self.panel_bg, 0.5),
            accent,
            green,
            green_dim: mix(green, self.bg, 0.45),
            yellow: text(self.yellow),
            orange,
            blue,
            orange_shades: shades(orange),
            blue_shades: shades(blue),
            magenta,
            magenta_dim: mix(magenta, self.bg, 0.45),
            red,
            border: self.border,
            border_focus: accent,
            alert_border: mix(red, self.bg, 0.35),
            sel_bg: self.sel_bg,
            sel_fg: self.bright,
            alert_sel_bg: mix(red, self.bg, 0.8),
            footer_bg: self.panel_bg,
            // Red reads on the background, so the background reads on red.
            badge_bg: red,
            badge_fg: self.bg,
            banner_bg: mix(self.yellow, self.bg, 0.8),
            heat,
        }
    }
}

const fn hex(v: u32) -> Rgb {
    Rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

/// Whether the palette is for a light background.
pub fn is_light(p: &Palette) -> bool {
    luminance(p.bg) >= 0.2
}

/// The palette a theme name stands for.
pub fn palette(name: ThemeName) -> Palette {
    let s = match name {
        ThemeName::Default => return DEFAULT_PALETTE,
        ThemeName::Light => return LIGHT_PALETTE,
        ThemeName::Contrast => return CONTRAST_PALETTE,
        ThemeName::CatppuccinMocha => Scheme {
            bg: hex(0x1e1e2e),
            panel_bg: hex(0x181825),
            fg: hex(0xbac2de),
            bright: hex(0xcdd6f4),
            dim: hex(0x9399b2),
            border: hex(0x45475a),
            accent: hex(0x74c7ec),
            green: hex(0xa6e3a1),
            yellow: hex(0xf9e2af),
            orange: hex(0xfab387),
            blue: hex(0x89b4fa),
            magenta: hex(0xcba6f7),
            red: hex(0xf38ba8),
            sel_bg: hex(0x313244),
        },
        ThemeName::CatppuccinLatte => Scheme {
            bg: hex(0xeff1f5),
            panel_bg: hex(0xe6e9ef),
            fg: hex(0x4c4f69),
            bright: hex(0x303446),
            dim: hex(0x6c6f85),
            border: hex(0xacb0be),
            accent: hex(0x209fb5),
            green: hex(0x40a02b),
            yellow: hex(0xdf8e1d),
            orange: hex(0xfe640b),
            blue: hex(0x1e66f5),
            magenta: hex(0x8839ef),
            red: hex(0xd20f39),
            sel_bg: hex(0xccd0da),
        },
        ThemeName::Dracula => Scheme {
            bg: hex(0x282a36),
            panel_bg: hex(0x21222c),
            fg: hex(0xf8f8f2),
            bright: hex(0xffffff),
            dim: hex(0x6272a4),
            border: hex(0x44475a),
            accent: hex(0xbd93f9),
            green: hex(0x50fa7b),
            yellow: hex(0xf1fa8c),
            orange: hex(0xffb86c),
            blue: hex(0x8be9fd),
            magenta: hex(0xff79c6),
            red: hex(0xff5555),
            sel_bg: hex(0x44475a),
        },
        ThemeName::Nord => Scheme {
            bg: hex(0x2e3440),
            panel_bg: hex(0x292e39),
            fg: hex(0xd8dee9),
            bright: hex(0xeceff4),
            dim: hex(0x7b88a1),
            border: hex(0x4c566a),
            accent: hex(0x88c0d0),
            green: hex(0xa3be8c),
            yellow: hex(0xebcb8b),
            orange: hex(0xd08770),
            blue: hex(0x81a1c1),
            magenta: hex(0xb48ead),
            red: hex(0xbf616a),
            sel_bg: hex(0x434c5e),
        },
        ThemeName::GruvboxDark => Scheme {
            bg: hex(0x282828),
            panel_bg: hex(0x1d2021),
            fg: hex(0xebdbb2),
            bright: hex(0xfbf1c7),
            dim: hex(0xa89984),
            border: hex(0x504945),
            accent: hex(0x8ec07c),
            green: hex(0xb8bb26),
            yellow: hex(0xfabd2f),
            orange: hex(0xfe8019),
            blue: hex(0x83a598),
            magenta: hex(0xd3869b),
            red: hex(0xfb4934),
            sel_bg: hex(0x3c3836),
        },
        ThemeName::GruvboxLight => Scheme {
            bg: hex(0xfbf1c7),
            panel_bg: hex(0xf2e5bc),
            fg: hex(0x3c3836),
            bright: hex(0x282828),
            dim: hex(0x7c6f64),
            border: hex(0xbdae93),
            accent: hex(0x427b58),
            green: hex(0x79740e),
            yellow: hex(0xb57614),
            orange: hex(0xaf3a03),
            blue: hex(0x076678),
            magenta: hex(0x8f3f71),
            red: hex(0x9d0006),
            sel_bg: hex(0xebdbb2),
        },
        ThemeName::TokyoNight => Scheme {
            bg: hex(0x1a1b26),
            panel_bg: hex(0x16161e),
            fg: hex(0xa9b1d6),
            bright: hex(0xc0caf5),
            dim: hex(0x737aa2),
            border: hex(0x3b4261),
            accent: hex(0x7dcfff),
            green: hex(0x9ece6a),
            yellow: hex(0xe0af68),
            orange: hex(0xff9e64),
            blue: hex(0x7aa2f7),
            magenta: hex(0xbb9af7),
            red: hex(0xf7768e),
            sel_bg: hex(0x283457),
        },
        ThemeName::OneDark => Scheme {
            bg: hex(0x282c34),
            panel_bg: hex(0x21252b),
            fg: hex(0xabb2bf),
            bright: hex(0xdcdfe4),
            dim: hex(0x7f848e),
            border: hex(0x4b5263),
            accent: hex(0x56b6c2),
            green: hex(0x98c379),
            yellow: hex(0xe5c07b),
            orange: hex(0xd19a66),
            blue: hex(0x61afef),
            magenta: hex(0xc678dd),
            red: hex(0xe06c75),
            sel_bg: hex(0x3e4451),
        },
        ThemeName::SolarizedDark => Scheme {
            bg: hex(0x002b36),
            panel_bg: hex(0x00212b),
            fg: hex(0x93a1a1),
            bright: hex(0xeee8d5),
            dim: hex(0x839496),
            border: hex(0x2c4f5a),
            accent: hex(0x2aa198),
            green: hex(0x859900),
            yellow: hex(0xb58900),
            orange: hex(0xcb4b16),
            blue: hex(0x268bd2),
            magenta: hex(0x6c71c4),
            red: hex(0xdc322f),
            sel_bg: hex(0x073642),
        },
        ThemeName::SolarizedLight => Scheme {
            bg: hex(0xfdf6e3),
            panel_bg: hex(0xeee8d5),
            fg: hex(0x586e75),
            bright: hex(0x073642),
            dim: hex(0x657b83),
            border: hex(0x93a1a1),
            accent: hex(0x2aa198),
            green: hex(0x859900),
            yellow: hex(0xb58900),
            orange: hex(0xcb4b16),
            blue: hex(0x268bd2),
            magenta: hex(0x6c71c4),
            red: hex(0xdc322f),
            sel_bg: hex(0xeee8d5),
        },
        ThemeName::Kanagawa => Scheme {
            bg: hex(0x1f1f28),
            panel_bg: hex(0x16161d),
            fg: hex(0xdcd7ba),
            bright: hex(0xf2ecbc),
            dim: hex(0x727169),
            border: hex(0x54546d),
            accent: hex(0x7fb4ca),
            green: hex(0x98bb6c),
            yellow: hex(0xe6c384),
            orange: hex(0xffa066),
            blue: hex(0x7e9cd8),
            magenta: hex(0x957fb8),
            red: hex(0xe46876),
            sel_bg: hex(0x2d4f67),
        },
        ThemeName::Everforest => Scheme {
            bg: hex(0x2d353b),
            panel_bg: hex(0x232a2e),
            fg: hex(0xd3c6aa),
            bright: hex(0xfdf6e3),
            dim: hex(0x9da9a0),
            border: hex(0x4f585e),
            accent: hex(0x83c092),
            green: hex(0xa7c080),
            yellow: hex(0xdbbc7f),
            orange: hex(0xe69875),
            blue: hex(0x7fbbb3),
            magenta: hex(0xd699b6),
            red: hex(0xe67e80),
            sel_bg: hex(0x475258),
        },
    };
    s.palette()
}

/// How many colours the terminal can show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorDepth {
    TrueColor,
    Ansi256,
}

impl ColorDepth {
    /// Truecolour unless the environment says otherwise. `COLORTERM` is the
    /// usual signal, but `sudo` drops it, so a missing `COLORTERM` alone does
    /// not mean 256 colours; only a `TERM` known to be limited does.
    /// `KEYE_COLORS=256` or `KEYE_COLORS=truecolor` overrides the guess.
    pub fn detect() -> Self {
        if let Ok(v) = env::var("KEYE_COLORS") {
            match v.as_str() {
                "256" => return Self::Ansi256,
                "truecolor" | "24bit" => return Self::TrueColor,
                _ => {}
            }
        }
        let colorterm = env::var("COLORTERM").unwrap_or_default();
        if colorterm.contains("truecolor") || colorterm.contains("24bit") {
            return Self::TrueColor;
        }
        let term = env::var("TERM").unwrap_or_default();
        let limited = term == "linux"
            || term == "dumb"
            || term.starts_with("vt")
            || term.ends_with("-16color")
            || term.ends_with("-88color")
            || term.ends_with("-8color");
        if limited { Self::Ansi256 } else { Self::TrueColor }
    }
}

/// Nearest entry of the xterm 256-colour palette (cube or grey ramp).
pub fn to_ansi256(c: Rgb) -> u8 {
    const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
    let nearest = |v: u8| {
        LEVELS.iter().enumerate().min_by_key(|(_, l)| (**l as i32 - v as i32).abs()).map(|(i, _)| i).unwrap_or(0)
    };
    let (ri, gi, bi) = (nearest(c.0), nearest(c.1), nearest(c.2));
    let cube = Rgb(LEVELS[ri], LEVELS[gi], LEVELS[bi]);
    let avg = (c.0 as u32 + c.1 as u32 + c.2 as u32) / 3;
    let step = (avg.saturating_sub(3) / 10).min(23);
    let grey_v = (8 + 10 * step) as u8;
    let grey = Rgb(grey_v, grey_v, grey_v);
    let dist = |a: Rgb| {
        let d = |x: u8, y: u8| (x as i32 - y as i32).pow(2);
        d(a.0, c.0) + d(a.1, c.1) + d(a.2, c.2)
    };
    if dist(grey) < dist(cube) { 232 + step as u8 } else { 16 + 36 * ri as u8 + 6 * gi as u8 + bi as u8 }
}

/// The palette converted to terminal colours.
#[derive(Clone, Debug)]
pub struct Theme {
    /// The screen's background: `Color::Reset` (the terminal's own) unless
    /// the config asks for the theme's.
    pub bg: Color,
    /// Inside panels: `Color::Reset` too unless the background is solid.
    pub panel_bg: Color,
    pub fg: Color,
    pub bright: Color,
    pub dim: Color,
    pub track: Color,
    pub accent: Color,
    pub green: Color,
    pub green_dim: Color,
    pub yellow: Color,
    pub orange: Color,
    pub blue: Color,
    pub orange_shades: [Color; 3],
    pub blue_shades: [Color; 3],
    pub magenta: Color,
    pub magenta_dim: Color,
    pub red: Color,
    pub border: Color,
    pub border_focus: Color,
    pub alert_border: Color,
    pub sel_bg: Color,
    pub sel_fg: Color,
    pub alert_sel_bg: Color,
    pub footer_bg: Color,
    pub badge_bg: Color,
    pub badge_fg: Color,
    pub banner_bg: Color,
    pub heat: [Color; 8],
}

impl Theme {
    pub fn new(p: Palette, depth: ColorDepth, background: Background) -> Self {
        let c = |rgb: Rgb| match depth {
            ColorDepth::TrueColor => Color::Rgb(rgb.0, rgb.1, rgb.2),
            ColorDepth::Ansi256 => Color::Indexed(to_ansi256(rgb)),
        };
        // On the terminal's background, the footer has none of its own either.
        let painted = |rgb: Rgb| match background {
            Background::Terminal => Color::Reset,
            Background::Solid => c(rgb),
        };
        Theme {
            // The screen in the panels' colour: the one-column gaps between
            // panels in another were stripes, worst on light themes.
            bg: painted(p.panel_bg),
            panel_bg: painted(p.panel_bg),
            fg: c(p.fg),
            bright: c(p.bright),
            dim: c(p.dim),
            track: c(p.track),
            accent: c(p.accent),
            green: c(p.green),
            green_dim: c(p.green_dim),
            yellow: c(p.yellow),
            orange: c(p.orange),
            blue: c(p.blue),
            orange_shades: p.orange_shades.map(c),
            blue_shades: p.blue_shades.map(c),
            magenta: c(p.magenta),
            magenta_dim: c(p.magenta_dim),
            red: c(p.red),
            border: c(p.border),
            border_focus: c(p.border_focus),
            alert_border: c(p.alert_border),
            sel_bg: c(p.sel_bg),
            sel_fg: c(p.sel_fg),
            alert_sel_bg: c(p.alert_sel_bg),
            footer_bg: painted(p.footer_bg),
            badge_bg: c(p.badge_bg),
            badge_fg: c(p.badge_fg),
            banner_bg: c(p.banner_bg),
            heat: match depth {
                ColorDepth::Ansi256 if p.heat == HEAT => HEAT_256.map(Color::Indexed),
                _ => p.heat.map(c),
            },
        }
    }

    /// The theme `[ui]` asks for.
    pub fn from_config(depth: ColorDepth, ui: &crate::config::Ui) -> Self {
        Self::new(palette(ui.theme), depth, ui.background)
    }

    /// Plain text style on the theme background.
    pub fn base(&self) -> Style {
        Style::new().fg(self.fg).bg(self.bg)
    }

    pub fn fg(&self, c: Color) -> Style {
        Style::new().fg(c)
    }

    pub fn bold(&self, c: Color) -> Style {
        Style::new().fg(c).add_modifier(Modifier::BOLD)
    }

    /// A CPU's colour by load: dim green when nearly idle, green, amber,
    /// then orange from 75%.
    pub fn tone(&self, pct: f32) -> Color {
        if pct >= 75.0 {
            self.orange
        } else if pct >= 40.0 {
            self.yellow
        } else if pct >= 10.0 {
            self.green
        } else {
            self.green_dim
        }
    }

    /// The mirrored graphs' colour for row `r` of `rows` counted out from
    /// the centre line: dimmer near the centre, full at the edge.
    pub fn shade(&self, shades: &[Color; 3], r: usize, rows: usize) -> Color {
        let i = ((r + 1) * 3).div_ceil(rows.max(1)).clamp(1, 3) - 1;
        shades[i]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every theme's palette, by its name in keye.toml.
    fn all() -> Vec<(&'static str, Palette)> {
        ThemeName::ALL.iter().map(|n| (n.key(), palette(*n))).collect()
    }

    #[test]
    fn text_is_readable_on_the_background() {
        for (name, p) in all() {
            for c in [p.fg, p.dim, p.accent, p.green, p.yellow, p.orange, p.blue, p.magenta, p.red] {
                assert!(contrast(c, p.bg) >= 4.5, "{name}: {c:?}");
                // Text sits on the footer and the selection too.
                assert!(contrast(c, p.footer_bg) >= 4.0, "{name}: {c:?} on the footer");
            }
            assert!(contrast(p.sel_fg, p.sel_bg) >= 7.0, "{name}");
            assert!(contrast(p.badge_fg, p.badge_bg) >= 4.5, "{name}");
        }
        // The contrast theme is a step up from the default.
        assert!(contrast(CONTRAST_PALETTE.dim, CONTRAST_PALETTE.bg) >= 7.0);
    }

    #[test]
    fn paired_colours_differ_in_lightness() {
        for (name, p) in all() {
            // Alert and ok must not rely on hue alone. In and out need not:
            // the mirrored graphs put them on either side of a line, with
            // arrows, and tables in their own columns.
            assert!(contrast(p.red, p.green) >= 1.25, "{name}");
            assert!(contrast(p.green, p.green_dim) >= 1.5, "{name}: CPU user and system");
            assert!(contrast(p.magenta, p.magenta_dim) >= 1.5, "{name}: memory used and cache");
        }
    }

    #[test]
    fn graph_shades_fade_towards_the_centre() {
        for (name, p) in all() {
            for shades in [p.blue_shades, p.orange_shades] {
                for pair in shades.windows(2) {
                    assert!(contrast(pair[1], p.panel_bg) > contrast(pair[0], p.panel_bg), "{name}: {pair:?}");
                }
            }
            assert_eq!((p.blue_shades[2], p.orange_shades[2]), (p.blue, p.orange), "{name}");
        }
        let t = Theme::new(DEFAULT_PALETTE, ColorDepth::TrueColor, Background::Terminal);
        let rows: Vec<Color> = (0..4).map(|r| t.shade(&t.blue_shades, r, 4)).collect();
        assert_eq!(rows, [t.blue_shades[0], t.blue_shades[1], t.blue, t.blue]);
        assert_eq!(t.shade(&t.blue_shades, 0, 1), t.blue);
    }

    #[test]
    fn light_heat_darkens_with_load() {
        for pair in HEAT_LIGHT.windows(2) {
            assert!(luminance(pair[1]) < luminance(pair[0]) / 1.1, "{pair:?}");
        }
        assert!(contrast(HEAT_LIGHT[0], LIGHT_PALETTE.bg) < 1.2);
        assert!(contrast(HEAT_LIGHT[7], LIGHT_PALETTE.bg) > 9.0);
    }

    /// The xterm colour cube's value for a 256-colour index (16–231).
    fn cube(i: u8) -> Rgb {
        const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
        let i = (i - 16) as usize;
        Rgb(LEVELS[i / 36], LEVELS[i / 6 % 6], LEVELS[i % 6])
    }

    /// The xterm grey ramp's value for a 256-colour index (232–255).
    fn grey(i: u8) -> Rgb {
        let v = 8 + 10 * (i - 232);
        Rgb(v, v, v)
    }

    #[test]
    fn heat_rises_from_the_background() {
        // Truecolour steps are even; the colour cube has fewer greens, so
        // 256 colours only promise lightness that rises.
        let ansi = HEAT_256.map(|i| if i >= 232 { grey(i) } else { cube(i) });
        for (ramp, factor) in [(HEAT, 1.1), (ansi, 1.0)] {
            for pair in ramp.windows(2) {
                assert!(luminance(pair[1]) > luminance(pair[0]) * factor, "{pair:?}");
            }
        }
        // Light load nearly disappears into the panel; full load is the
        // CPU's green.
        let p = DEFAULT_PALETTE;
        assert!(contrast(HEAT[0], p.panel_bg) < 1.2);
        assert_eq!(HEAT[7], p.green);
    }

    #[test]
    fn frames_are_faint_but_visible() {
        for (name, p) in all() {
            // Frames stay quieter than dim text, and the focused one stands
            // out: 3:1, the usual floor for a control's outline. The default
            // theme's resting frames are faint on purpose (the handoff's
            // #355a6e); the contrast theme keeps them at 3:1 too.
            assert!(contrast(p.border, p.bg) >= 1.5, "{name}");
            assert!(contrast(p.border, p.bg) < contrast(p.dim, p.bg), "{name}");
            assert!(contrast(p.border_focus, p.bg) >= 3.0, "{name}");
            assert!(contrast(p.track, p.panel_bg) < contrast(p.border, p.panel_bg) + 0.5, "{name}");
        }
        assert!(contrast(CONTRAST_PALETTE.border, CONTRAST_PALETTE.bg) >= 3.0);
    }

    #[test]
    fn the_config_picks_the_palette() {
        let pick = |toml: &str| {
            let cfg = crate::config::parse(toml).expect("parses");
            Theme::from_config(ColorDepth::TrueColor, &cfg.ui).fg
        };
        let rgb = |c: Rgb| Color::Rgb(c.0, c.1, c.2);
        assert_eq!(pick(""), rgb(DEFAULT_PALETTE.fg));
        assert_eq!(pick("[ui]\ntheme = \"dark\""), rgb(DEFAULT_PALETTE.fg));
        assert_eq!(pick("[ui]\ntheme = \"light\""), rgb(LIGHT_PALETTE.fg));
        assert_eq!(pick("[ui]\ntheme = \"contrast\""), rgb(CONTRAST_PALETTE.fg));
        assert_eq!(pick("[ui]\ntheme = \"high-contrast\""), rgb(CONTRAST_PALETTE.fg));
        assert!(crate::config::parse("[ui]\ntheme = \"purple\"").is_err());
    }

    #[test]
    fn ansi256_mapping() {
        assert_eq!(to_ansi256(Rgb(0, 0, 0)), 16);
        assert_eq!(to_ansi256(Rgb(255, 255, 255)), 231);
        assert!((232..=255).contains(&to_ansi256(Rgb(0x80, 0x80, 0x80))));
    }
}
