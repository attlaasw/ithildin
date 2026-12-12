//! Terminal setup (raw mode, alternate screen, mouse, bracketed paste) and,
//! more importantly, teardown.
//!
//! The terminal is restored on every exit path:
//! * normal return: [`TerminalGuard`]'s `Drop`;
//! * panic (any thread): the hook installed by [`install_panic_hook`];
//! * SIGINT/SIGTERM/SIGHUP: turned into a graceful quit by `signals`, which
//!   then unwinds through the guard.
//!
//! [`restore`] is idempotent, so overlapping paths are harmless.
//! Phase 6 (system lockdown) hooks its firewall restore in next to it.

use std::io::{self, Stdout, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use crossterm::{
    cursor::Show,
    event::{DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{Terminal, backend::CrosstermBackend};

pub type Tui = Terminal<CrosstermBackend<Stdout>>;

/// Whether we currently own the terminal (raw mode / alt screen / mouse).
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Restores the terminal on drop.
pub struct TerminalGuard {
    pub terminal: Tui,
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore();
    }
}

/// Enters raw mode, the alternate screen, mouse capture and bracketed paste.
pub fn init() -> io::Result<TerminalGuard> {
    install_panic_hook();

    enable_raw_mode()?;
    ACTIVE.store(true, Ordering::SeqCst);
    let mut stdout = io::stdout();
    if let Err(e) = execute!(
        stdout,
        EnterAlternateScreen,
        EnableMouseCapture,
        EnableBracketedPaste
    ) {
        restore();
        return Err(e);
    }
    match Terminal::new(CrosstermBackend::new(stdout)) {
        Ok(terminal) => Ok(TerminalGuard { terminal }),
        Err(e) => {
            restore();
            Err(e)
        }
    }
}

/// Puts the terminal back the way we found it. Safe to call more than once
/// and from a panic hook; errors are ignored because there is nowhere left to
/// report them.
pub fn restore() {
    if ACTIVE.swap(false, Ordering::SeqCst) {
        let mut stdout = io::stdout();
        let _ = execute!(
            stdout,
            DisableBracketedPaste,
            DisableMouseCapture,
            LeaveAlternateScreen,
            Show
        );
        let _ = disable_raw_mode();
        let _ = stdout.flush();
    }
}

/// Any panic — on the UI thread or in a tool's task — is fatal: restore the
/// terminal first so the message is readable, print it, and exit.
fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore();
        default_hook(info);
        std::process::exit(101);
    }));
}
