//! Copying text to the system clipboard.
//!
//! The OS clipboard (via `arboard`: Wayland data-control where available,
//! otherwise X11, which GNOME bridges to Wayland apps) is tried first. If
//! that isn't available (a terminal over SSH, say), the terminal is asked to
//! copy with an OSC 52 escape sequence, which many terminals honour.

use std::io::Write;
use std::sync::{LazyLock, Mutex};

/// On X11 the clipboard's contents are served by whoever owns them, so the
/// handle is kept for the life of the app.
static CLIPBOARD: LazyLock<Mutex<Option<arboard::Clipboard>>> =
    LazyLock::new(|| Mutex::new(arboard::Clipboard::new().ok()));

/// Copies `text`; returns how, for the confirmation message.
pub fn copy(text: &str) -> &'static str {
    if let Ok(mut guard) = CLIPBOARD.lock()
        && let Some(clipboard) = guard.as_mut()
        && clipboard.set_text(text).is_ok()
    {
        return "clipboard";
    }
    let mut out = std::io::stdout();
    let _ = write!(out, "\x1b]52;c;{}\x07", base64(text.as_bytes()));
    let _ = out.flush();
    "terminal (OSC 52)"
}

fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_rfc4648_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }
}
