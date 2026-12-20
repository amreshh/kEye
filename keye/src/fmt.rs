//! Number, time and text formatting in the mockup's styles.

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

#[cfg(test)]
const KIB: f64 = 1024.0;
#[cfg(test)]
const MIB: f64 = 1024.0 * 1024.0;
#[cfg(test)]
const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

/// An amount in 1024-based units: the number, and which unit (0 for
/// bytes, 1 for K, …). A unit takes over from 0.9 of it, so a number has at
/// most three digits (`921 KB`, then `0.9 MB`), with one decimal below 10.
fn scaled(n: f64) -> (String, usize) {
    const NEXT: f64 = 0.9 * 1024.0;
    let mut v = n;
    let mut unit = 0;
    while v >= NEXT && unit < 4 {
        v /= 1024.0;
        unit += 1;
    }
    let text = if unit == 0 {
        format!("{v:.0}")
    } else if v < 9.95 {
        format!("{v:.1}")
    } else {
        format!("{v:.0}")
    };
    (text, unit)
}

/// An amount of bytes, as tables and rates show it: `0 B`, `512 B`,
/// `4.2 KB`, `48 KB`, `0.9 MB`, `1.5 GB`.
pub fn bytes(n: f64) -> String {
    if !n.is_finite() || n < 0.5 {
        return "0 B".into();
    }
    let (v, unit) = scaled(n);
    format!("{v} {}", ["B", "KB", "MB", "GB", "TB"][unit])
}

/// A rate: [`bytes`] per second, `0 B/s`, `4.2 KB/s`, `0.9 MB/s`, `42 MB/s`.
pub fn rate(bps: f64) -> String {
    format!("{}/s", bytes(bps))
}

/// A size, compact: `0`, `512B`, `8.3M`, `372M`, `1.2G`. Rates never use
/// this style; they carry `B/s`.
pub fn size(n: u64) -> String {
    if n == 0 {
        return "0".into();
    }
    let (v, unit) = scaled(n as f64);
    format!("{v}{}", ["B", "K", "M", "G", "T"][unit])
}

/// A rate in a table cell: `·` when it is zero, `–` when kEye can't read
/// it (no permission, no eBPF), else `1.1 MB`. The column header says `/s`.
pub fn rate_cell(bps: Option<f64>) -> String {
    match bps {
        None => "–".into(),
        Some(b) if b < 0.5 => "·".into(),
        Some(b) => bytes(b),
    }
}

/// A rate graph's scale: `64KB/s`, `1MB/s`.
pub fn scale_rate_label(n: f64) -> String {
    format!("{}/s", scale_label(n))
}

/// A scale's top: `64KB`, `1MB`, `64MB`, for the label of a graph whose
/// scale is a power of two.
pub fn scale_label(n: f64) -> String {
    let (v, unit) = scaled(n.max(1.0));
    let v = v.strip_suffix(".0").unwrap_or(&v);
    format!("{v}{}", ["B", "KB", "MB", "GB", "TB"][unit])
}

/// A span of time for axes and cursors: `45s`, `2m`, `10m`, `1h`.
pub fn span(secs: u64) -> String {
    if secs < 120 {
        format!("{secs}s")
    } else if secs < 7200 {
        format!("{}m", secs / 60)
    } else {
        format!("{}h", secs / 3600)
    }
}

/// How long ago, or for how long, in one unit: `45s`, `12m`, `5h`, `3d`.
pub fn age(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m", secs / 60),
        3600..86_400 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86_400),
    }
}

/// Header uptime: `3d 04:17`, or `04:17` under a day.
pub fn uptime(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60);
    if d > 0 { format!("{d}d {h:02}:{m:02}") } else { format!("{h:02}:{m:02}") }
}

/// A short lifetime: `2ms`, `31ms`, `1.2s`, `45s`, `3m`.
pub fn lifetime_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else if ms < 10_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else if ms < 60_000 {
        format!("{}s", ms / 1000)
    } else {
        format!("{}m", ms / 60_000)
    }
}

/// Microseconds as `92µs`, `1.8ms`, `12ms`.
pub fn micros(us: f64) -> String {
    if us < 999.5 {
        format!("{us:.0}µs")
    } else if us < 9_950.0 {
        format!("{:.1}ms", us / 1000.0)
    } else {
        format!("{:.0}ms", us / 1000.0)
    }
}

/// Counts as `210`, `1.9k`, `84k`, `1.2M`.
pub fn count(n: u64) -> String {
    let f = n as f64;
    if n < 1000 {
        n.to_string()
    } else if f < 9_950.0 {
        format!("{:.1}k", f / 1000.0)
    } else if f < 999_500.0 {
        format!("{:.0}k", f / 1000.0)
    } else {
        format!("{:.1}M", f / 1e6)
    }
}

/// A count with thousands separators: `1,204`.
pub fn thousands(n: u64) -> String {
    let d = n.to_string();
    let mut out = String::with_capacity(d.len() + d.len() / 3);
    for (i, c) in d.chars().enumerate() {
        if i > 0 && (d.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Local wall-clock time as `14:32:07`.
pub fn clock(epoch_secs: i64) -> String {
    let (h, m, s) = local_hms(epoch_secs);
    format!("{h:02}:{m:02}:{s:02}")
}

/// Local hours and minutes as `09:12`.
pub fn hhmm(epoch_secs: i64) -> String {
    let (h, m, _) = local_hms(epoch_secs);
    format!("{h:02}:{m:02}")
}

/// Local date and time for file names, `20261218-143207`.
pub fn stamp(epoch_secs: i64) -> String {
    let tm = local_tm(epoch_secs);
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// Local date and time, `2026-12-18 14:32:07`.
pub fn datetime(epoch_secs: i64) -> String {
    let tm = local_tm(epoch_secs);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// RFC 3339 local time with its offset: `2026-12-18T14:32:07+01:00`.
pub fn rfc3339(epoch_secs: i64) -> String {
    let tm = local_tm(epoch_secs);
    let off = tm.tm_gmtoff;
    let sign = if off < 0 { '-' } else { '+' };
    let off = off.unsigned_abs();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{sign}{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        off / 3600,
        off / 60 % 60
    )
}

/// The syslog (RFC 3164) time: `Dec 18 14:32:07`, the day space-padded.
pub fn syslog_time(epoch_secs: i64) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let tm = local_tm(epoch_secs);
    format!(
        "{} {:>2} {:02}:{:02}:{:02}",
        MONTHS[tm.tm_mon.clamp(0, 11) as usize],
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// Local midnight at the start of the day `epoch_secs` falls in.
pub fn midnight(epoch_secs: i64) -> i64 {
    let tm = local_tm(epoch_secs);
    epoch_secs - i64::from(tm.tm_hour) * 3600 - i64::from(tm.tm_min) * 60 - i64::from(tm.tm_sec)
}

/// `s` as a JSON string, quotes included.
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn local_tm(epoch_secs: i64) -> libc::tm {
    let t = epoch_secs as libc::time_t;
    // SAFETY: tm is plain data; localtime_r only writes into it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the call.
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        // Out of range: the epoch itself, as UTC.
        let s = epoch_secs.rem_euclid(86_400) as i32;
        tm.tm_year = 70;
        tm.tm_mday = 1;
        (tm.tm_hour, tm.tm_min, tm.tm_sec) = (s / 3600, s / 60 % 60, s % 60);
    }
    tm
}

fn local_hms(epoch_secs: i64) -> (i32, i32, i32) {
    let tm = local_tm(epoch_secs);
    (tm.tm_hour, tm.tm_min, tm.tm_sec)
}

/// Reads the time zone so `localtime_r` uses it. Call once at startup.
pub fn init_timezone() {
    unsafe extern "C" {
        fn tzset();
    }
    // SAFETY: tzset only reads TZ and /etc/localtime.
    unsafe { tzset() };
}

pub fn now_epoch() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// `s` cut in the middle to `w` columns, keeping its start and its end:
/// `/tmp/…/rules/*.yaml: missing`.
pub fn elide(s: &str, w: usize) -> String {
    if width(s) <= w {
        return s.to_string();
    }
    if w < 8 {
        return fit(s, w).trim_end().to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    // The first folder, if short, then the end.
    let head_len = match s.char_indices().filter(|(_, c)| *c == '/').nth(1) {
        Some((i, _)) if s[..=i].chars().count() <= w / 3 => s[..=i].chars().count(),
        _ => (w / 3).min(chars.len()),
    };
    let head: String = chars[..head_len].iter().collect();
    let room = w.saturating_sub(width(&head) + 1);
    let mut tail = String::new();
    for c in chars[head_len..].iter().rev() {
        let mut next = String::with_capacity(tail.len() + 4);
        next.push(*c);
        next.push_str(&tail);
        if width(&next) > room {
            break;
        }
        tail = next;
    }
    // Start the tail at a folder boundary when one is near.
    if let Some(i) = tail.find('/')
        && i < tail.len() / 3
    {
        tail = tail[i..].to_string();
    }
    format!("{head}…{tail}")
}

/// A process's name for a label: without the hash cargo appends to test
/// and build binaries (`keye-76d74108a6` → `keye`), and `(self)` after
/// kEye's own.
pub fn proc_label(comm: &str, pid: Option<u32>) -> String {
    let name = match comm.rsplit_once('-') {
        Some((base, hash))
            if !base.is_empty()
                && (8..=16).contains(&hash.len())
                && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && hash.bytes().any(|b| b.is_ascii_digit()) =>
        {
            base
        }
        _ => comm,
    };
    if pid == Some(std::process::id()) { format!("{name} (self)") } else { name.to_string() }
}

/// A short name cut in the middle to `w` columns, where its end tells
/// names apart: `systemd-resolve` → `sys…olve`. Not padded.
pub fn middle(s: &str, w: usize) -> String {
    if width(s) <= w {
        return s.to_string();
    }
    if w < 4 {
        return fit(s, w).trim_end().to_string();
    }
    let head_w = (w - 1) / 2;
    let tail_w = w - 1 - head_w;
    let mut head = String::new();
    for c in s.chars() {
        if width(&head) + c.width().unwrap_or(0) > head_w {
            break;
        }
        head.push(c);
    }
    let mut tail: Vec<char> = Vec::new();
    for c in s.chars().rev() {
        if tail.iter().map(|c| c.width().unwrap_or(0)).sum::<usize>() + c.width().unwrap_or(0) > tail_w {
            break;
        }
        tail.push(c);
    }
    tail.reverse();
    format!("{head}…{}", tail.into_iter().collect::<String>())
}

/// `s` broken at spaces into lines of at most `w` columns, like [`wrap`],
/// but a word longer than a line goes on over the next ones: a command
/// line's paths stay whole.
pub fn wrap_words(s: &str, w: usize) -> Vec<String> {
    let w = w.max(1);
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    for word in s.split_whitespace() {
        let need = if cur.is_empty() { width(word) } else { width(&cur) + 1 + width(word) };
        if need <= w {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(word);
            continue;
        }
        if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        for c in word.chars() {
            if width(&cur) + c.width().unwrap_or(0) > w {
                out.push(std::mem::take(&mut cur));
            }
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// `s` broken at spaces into lines of at most `w` columns; a word longer
/// than a line is cut.
pub fn wrap(s: &str, w: usize) -> Vec<String> {
    let w = w.max(1);
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    for word in s.split_whitespace() {
        let need = if cur.is_empty() { width(word) } else { width(&cur) + 1 + width(word) };
        if need <= w {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(word);
            continue;
        }
        if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        if width(word) <= w {
            cur.push_str(word);
        } else {
            out.push(fit(word, w).trim_end().to_string());
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Standard base64 with padding, for OSC 52.
pub fn base64(data: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ABC[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Terminal display width of `s`.
pub fn width(s: &str) -> usize {
    UnicodeWidthStr::width(s)
}

/// Pads `s` on the right to `w` columns, cutting it with `…` if it is wider.
pub fn fit(s: &str, w: usize) -> String {
    let sw = width(s);
    if sw <= w {
        let mut out = String::with_capacity(s.len() + w - sw);
        out.push_str(s);
        out.extend(std::iter::repeat_n(' ', w - sw));
        return out;
    }
    if w == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut used = 0;
    for c in s.chars() {
        let cw = c.width().unwrap_or(0);
        if used + cw > w - 1 {
            break;
        }
        out.push(c);
        used += cw;
    }
    out.push('…');
    used += 1;
    out.extend(std::iter::repeat_n(' ', w.saturating_sub(used)));
    out
}

/// Pads `s` on the left to `w` columns; cuts from the left with `…` if wider.
pub fn rfit(s: &str, w: usize) -> String {
    let sw = width(s);
    if sw <= w {
        let mut out = " ".repeat(w - sw);
        out.push_str(s);
        return out;
    }
    fit(s, w)
}

/// Replaces control characters (newlines, escapes, ...) so text taken from
/// processes cannot move the cursor or change terminal state.
pub fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

/// Spreads `left`, `mid` and `right` over `w` columns:
/// `-60s        total cpu        now`.
pub fn spread(left: &str, mid: &str, right: &str, w: usize) -> String {
    let used = width(left) + width(mid) + width(right);
    if used + 2 > w {
        return fit(&format!("{left} {right}"), w);
    }
    let gap = w - used;
    let (g1, g2) = (gap / 2, gap - gap / 2);
    format!("{left}{}{mid}{}{right}", " ".repeat(g1), " ".repeat(g2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_cells_tell_zero_from_unknown() {
        assert_eq!(rate_cell(None), "–");
        assert_eq!(rate_cell(Some(0.0)), "·");
        assert_eq!(rate_cell(Some(0.4)), "·");
        assert_eq!(rate_cell(Some(731.0)), bytes(731.0));
        assert_eq!(scale_rate_label(32.0 * 1024.0 * 1024.0), "32MB/s");
    }

    #[test]
    fn proc_labels_drop_cargo_hashes() {
        assert_eq!(proc_label("keye-76d74108a6", Some(1)), "keye");
        assert_eq!(proc_label("keye-76d74108a6b2c3d4", None), "keye");
        assert_eq!(proc_label("systemd-resolve", None), "systemd-resolve");
        // Hex-looking words without a digit are names, not hashes.
        assert_eq!(proc_label("x-deadbeef", None), "x-deadbeef");
        assert_eq!(proc_label("cargo", Some(std::process::id())), "cargo (self)");
    }

    #[test]
    fn middle_keeps_both_ends() {
        assert_eq!(middle("systemd-resolve", 8), "sys…olve");
        assert_eq!(width(&middle("systemd-resolve", 8)), 8);
        assert_eq!(middle("root", 8), "root");
        assert_eq!(middle("postgres", 8), "postgres");
        assert_eq!(middle("abcdefgh", 3), "ab…");
        assert_eq!(middle("uosserver-daemon", 12), "uosse…daemon");
    }

    #[test]
    fn json_strings_are_escaped() {
        assert_eq!(json_str("a\"b\\c\nd\u{1}é"), "\"a\\\"b\\\\c\\nd\\u0001é\"");
    }

    #[test]
    fn times_for_logs() {
        let t = 1_797_598_408;
        let r = rfc3339(t);
        assert_eq!(r.len(), 25, "{r}");
        assert!(r.contains('T') && (r[19..].starts_with('+') || r[19..].starts_with('-')), "{r}");
        let s = syslog_time(t);
        assert_eq!(s.len(), 15, "{s}");
        let m = midnight(t);
        assert!(m <= t && t - m < 86_400 && clock(m) == "00:00:00", "{}", clock(m));
    }

    #[test]
    fn elides_the_middle() {
        assert_eq!(elide("/short/path", 20), "/short/path");
        let e = elide("/tmp/keye-1000/session-906646875727/rules/*.yaml", 32);
        assert!(width(&e) <= 32, "{e}");
        assert!(e.starts_with("/tmp/…") && e.ends_with("/rules/*.yaml"), "{e}");
        assert!(width(&elide("abcdefghijklmnopqrstuvwxyz", 10)) <= 10);
    }

    #[test]
    fn thousands_and_ages() {
        assert_eq!(
            [thousands(0), thousands(999), thousands(1204), thousands(1_234_567)],
            ["0", "999", "1,204", "1,234,567"]
        );
        assert_eq!([age(45), age(720), age(18_000), age(259_200)], ["45s", "12m", "5h", "3d"]);
    }

    #[test]
    fn one_style_for_bytes() {
        assert_eq!(bytes(0.0), "0 B");
        assert_eq!(bytes(0.4), "0 B");
        assert_eq!(bytes(f64::NAN), "0 B");
        assert_eq!(bytes(512.0), "512 B");
        assert_eq!(bytes(921.0), "921 B");
        assert_eq!(bytes(1000.0), "1.0 KB");
        assert_eq!(bytes(4.2 * KIB), "4.2 KB");
        assert_eq!(bytes(48.0 * KIB), "48 KB");
        assert_eq!(bytes(921.0 * KIB), "921 KB");
        // A unit takes over from 0.9 of it.
        assert_eq!(bytes(0.9 * MIB), "0.9 MB");
        assert_eq!(bytes(662.0 * MIB), "662 MB");
        assert_eq!(bytes(1.5 * GIB), "1.5 GB");
        assert_eq!(bytes(62.0 * GIB), "62 GB");
        assert_eq!(bytes(5000.0 * GIB), "4.9 TB");
        assert_eq!(rate(0.0), "0 B/s");
        assert_eq!(rate(4.2 * KIB), "4.2 KB/s");
        assert_eq!(rate(0.9 * MIB), "0.9 MB/s");
        assert_eq!(rate(42.0 * MIB), "42 MB/s");
        assert_eq!(rate(9.96 * KIB), "10 KB/s");
        // At most six columns, so table cells keep their widths.
        for e in 0..60 {
            let n = 1.7f64.powi(e);
            assert!(width(&bytes(n)) <= 6, "{n}: {}", bytes(n));
            assert!(width(&size(n as u64)) <= 4, "{n}: {}", size(n as u64));
        }
    }

    #[test]
    fn sizes_are_compact() {
        assert_eq!(size(0), "0");
        assert_eq!(size(512), "512B");
        assert_eq!(size(372 * 1024 * 1024), "372M");
        assert_eq!(size((1.2 * GIB) as u64), "1.2G");
        assert_eq!(size((8.3 * MIB) as u64), "8.3M");
        assert_eq!(size((62.0 * GIB) as u64), "62G");
        assert_eq!(scale_label(64.0 * KIB), "64KB");
        assert_eq!(scale_label(MIB), "1MB");
        assert_eq!(scale_label(64.0 * MIB), "64MB");
    }

    #[test]
    fn times() {
        assert_eq!(uptime(3 * 86_400 + 4 * 3600 + 17 * 60 + 5), "3d 04:17");
        assert_eq!(uptime(4 * 3600 + 17 * 60), "04:17");
        assert_eq!(lifetime_ms(2), "2ms");
        assert_eq!(lifetime_ms(1200), "1.2s");
        assert_eq!(lifetime_ms(45_000), "45s");
        assert_eq!(lifetime_ms(180_000), "3m");
        assert_eq!(micros(92.0), "92µs");
        assert_eq!(micros(1800.0), "1.8ms");
        assert_eq!(micros(12_000.0), "12ms");
    }

    #[test]
    fn spans() {
        assert_eq!(span(60), "60s");
        assert_eq!(span(119), "119s");
        assert_eq!(span(300), "5m");
        assert_eq!(span(7200), "2h");
    }

    #[test]
    fn counts() {
        assert_eq!(count(210), "210");
        assert_eq!(count(1900), "1.9k");
        assert_eq!(count(84_000), "84k");
        assert_eq!(count(1_200_000), "1.2M");
    }

    #[test]
    fn fitting_text() {
        assert_eq!(fit("abc", 5), "abc  ");
        assert_eq!(fit("abcdef", 4), "abc…");
        assert_eq!(fit("abc", 0), "");
        assert_eq!(rfit("42", 5), "   42");
        // Wide characters count as two columns.
        assert_eq!(width(&fit("日本語テキスト", 6)), 6);
        assert_eq!(sanitize("a\nb\x1b[2Jc"), "a b [2Jc");
    }

    #[test]
    fn spreading() {
        assert_eq!(spread("-60s", "cpu", "now", 15), "-60s  cpu   now");
        assert_eq!(width(&spread("-60s", "total cpu", "now", 8)), 8);
    }
    #[test]
    fn wrapping() {
        assert_eq!(
            wrap("started with --unshare-net, but pid 12210 called setns()", 24),
            vec!["started with", "--unshare-net, but pid", "12210 called setns()"]
        );
        assert_eq!(wrap("", 10), Vec::<String>::new());
        assert_eq!(wrap("abcdefghij", 4), vec!["abc…"]);
        // A command line: at spaces, and a long path goes on, whole.
        assert_eq!(
            wrap_words("/usr/lib/systemd/systemd --switched-root --system --deserialize=60", 24),
            vec!["/usr/lib/systemd/systemd", "--switched-root --system", "--deserialize=60"]
        );
        assert_eq!(wrap_words("run /a/very/long/path/x", 8), vec!["run", "/a/very/", "long/pat", "h/x"]);
    }
    #[test]
    fn base64_like_the_rfc() {
        // RFC 4648's test vectors: each prefix of "foobar".
        let want = ["", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"];
        for (n, enc) in want.into_iter().enumerate() {
            assert_eq!(base64(&b"foobar"[..n]), enc);
        }
    }
}
