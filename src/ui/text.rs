//! Small text helpers shared by the tools.

use std::time::Duration;

use ratatui::{
    style::Style,
    text::{Line, Span},
};

/// Hard-wraps on char boundaries: record values, headers and JSON rarely
/// have helpful spaces, and every character matters.
pub fn wrap(s: &str, width: usize) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    if width == 0 || chars.is_empty() {
        return vec![s.to_string()];
    }
    chars.chunks(width).map(|c| c.iter().collect()).collect()
}

/// Wraps prose at spaces; words longer than `width` are hard-wrapped.
pub fn wrap_words(s: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return vec![s.to_string()];
    }
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in s.split_whitespace() {
        let (wl, ll) = (word.chars().count(), line.chars().count());
        if ll > 0 && ll + 1 + wl <= width {
            line.push(' ');
            line.push_str(word);
            continue;
        }
        if ll > 0 {
            lines.push(std::mem::take(&mut line));
        }
        if wl <= width {
            line.push_str(word);
        } else {
            let mut pieces = wrap(word, width);
            line = pieces.pop().unwrap_or_default();
            lines.extend(pieces);
        }
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

/// "12.3 ms" below 100 ms, "245 ms" below 10 s, then "12.5 s".
pub fn ms(d: Duration) -> String {
    let ms = d.as_secs_f64() * 1000.0;
    if ms < 100.0 {
        format!("{ms:.1} ms")
    } else if ms < 10_000.0 {
        format!("{ms:.0} ms")
    } else {
        format!("{:.1} s", d.as_secs_f64())
    }
}

/// "1 record", "2 records".
pub fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A `key  value` line with the key padded to `width`, the value wrapped to
/// the remaining width and continuation lines indented under it.
pub fn field(
    key: &str,
    value: &str,
    width: usize,
    key_width: usize,
    key_style: Style,
    value_style: Style,
) -> Vec<Line<'static>> {
    let indent = key_width + 3;
    let chunks = wrap(value, width.saturating_sub(indent).max(8));
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, chunk)| {
            let lead = if i == 0 {
                Span::styled(format!(" {key:<key_width$}  "), key_style)
            } else {
                Span::raw(" ".repeat(indent))
            };
            Line::from(vec![lead, Span::styled(chunk, value_style)])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_keeps_every_char() {
        let s = "v=spf1 include:_spf.example.com ~all";
        let parts = wrap(s, 10);
        assert!(parts.iter().all(|p| p.chars().count() <= 10));
        assert_eq!(parts.concat(), s);
    }

    #[test]
    fn wrap_words_breaks_at_spaces() {
        assert_eq!(
            wrap_words("one two three four", 9),
            ["one two", "three", "four"]
        );
        assert_eq!(wrap_words("abcdefghij xy", 4), ["abcd", "efgh", "ij", "xy"]);
        assert_eq!(wrap_words("", 5), [""]);
    }

    #[test]
    fn ms_formats() {
        assert_eq!(ms(Duration::from_micros(12_345)), "12.3 ms");
        assert_eq!(ms(Duration::from_millis(245)), "245 ms");
        assert_eq!(ms(Duration::from_millis(12_500)), "12.5 s");
    }

    #[test]
    fn field_wraps_under_value_column() {
        let lines = field("server", &"x".repeat(30), 20, 6, Style::new(), Style::new());
        assert_eq!(lines.len(), 3);
        assert!(lines[1].spans[0].content.chars().all(|c| c == ' '));
    }
}
