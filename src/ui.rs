//! Widget dasar & helper tema yang meniru desain OpenCode TUI.
use crate::models::{Theme, DARK, LIGHT, Rgb};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use unicode_width::UnicodeWidthStr;

pub fn fg(c: Rgb) -> Color {
    Color::Rgb(c.0, c.1, c.2)
}

pub fn bg(c: Rgb) -> Color {
    Color::Rgb(c.0, c.1, c.2)
}

pub fn st(c: Rgb) -> Style {
    Style::default().fg(fg(c))
}

pub fn st_bold(c: Rgb) -> Style {
    Style::default().fg(fg(c)).add_modifier(Modifier::BOLD)
}

pub fn theme(dark: bool) -> Theme {
    if dark {
        DARK
    } else {
        LIGHT
    }
}

pub fn width(s: &str) -> usize {
    UnicodeWidthStr::width(s)
}

pub fn truncate(s: &str, w: usize) -> String {
    if w == 0 {
        return String::new();
    }
    if width(s) <= w {
        return s.to_string();
    }
    let mut out = String::new();
    let mut cur = 0usize;
    for ch in s.chars() {
        let cw = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
        if cur + cw + 1 > w {
            break;
        }
        out.push(ch);
        cur += cw;
    }
    format!("{}…", out)
}

pub const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub fn spinner(tick: u64) -> &'static str {
    SPINNER[(tick as usize / 4) % SPINNER.len()]
}

/// Glyph block 3-baris untuk wordmark OPENWALLET.
fn glyph(c: char, row: usize) -> &'static str {
    match (c, row) {
        ('O', 0) => "█▀█", ('O', 1) => "█ █", ('O', 2) => "▀▀▀",
        ('P', 0) => "█▀█", ('P', 1) => "█▀▀", ('P', 2) => "▀  ",
        ('E', 0) => "█▀▀", ('E', 1) => "█▀▀", ('E', 2) => "▀▀▀",
        ('N', 0) => "█▄█", ('N', 1) => "█ █", ('N', 2) => "▀ ▀",
        ('W', 0) => "█ █ █", ('W', 1) => "█ ▄ █", ('W', 2) => "▀   ▀",
        ('A', 0) => "█▀█", ('A', 1) => "█▀█", ('A', 2) => "▀ ▀",
        ('L', 0) => "█  ", ('L', 1) => "█  ", ('L', 2) => "▀▀▀",
        ('T', 0) => "▀█▀", ('T', 1) => " █ ", ('T', 2) => " ▀ ",
        _ => " ",
    }
}

fn word(chars: &str, row: usize) -> String {
    let mut s = String::new();
    for (i, c) in chars.chars().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(glyph(c, row));
    }
    s
}

/// Logo OpenWallet; lebar penuh butuh ~40 kolom, versi sempit menampilkan "OW".
pub fn logo_lines(t: &Theme, max_width: usize) -> Vec<Line<'static>> {
    let mut out = Vec::new();
    let narrow = max_width < 24;
    for row in 0..3 {
        if narrow {
            out.push(Line::from(Span::styled(word("OW", row), st_bold(t.text))));
        } else {
            out.push(Line::from(vec![
                Span::styled(word("OPEN", row), st(t.muted)),
                Span::raw("  "),
                Span::styled(word("WALLET", row), st_bold(t.text)),
            ]));
        }
    }
    out
}

pub fn hline(t: &Theme, w: usize) -> Line<'static> {
    Line::from(Span::styled("─".repeat(w), st(t.border)))
}

pub fn key_hint(t: &Theme, key: &str, label: &str) -> Vec<Span<'static>> {
    vec![
        Span::styled(key.to_string(), st(t.text)),
        Span::raw(" "),
        Span::styled(label.to_string(), st(t.muted)),
    ]
}
