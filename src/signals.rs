//! Termination signals become an ordinary "quit" message on the app channel,
//! so shutdown always runs through the same graceful path.
//!
//! In raw mode Ctrl+C arrives as a key event, not SIGINT; this covers signals
//! sent from outside (`kill`, a closing terminal, a service manager).

use tokio::sync::mpsc::UnboundedSender;

use crate::app::AppMsg;

/// A termination signal that stopped the app.
#[derive(Debug, Clone, Copy)]
pub struct Signal {
    pub name: &'static str,
    /// Conventional exit status: 128 + signal number.
    pub exit_code: i32,
}

pub fn spawn_listener(tx: UnboundedSender<AppMsg>) {
    tokio::spawn(async move {
        let signal = wait().await;
        let _ = tx.send(AppMsg::Quit(signal));
    });
}

#[cfg(unix)]
async fn wait() -> Signal {
    use tokio::signal::unix::{SignalKind, signal};

    let (Ok(mut int), Ok(mut term), Ok(mut hup)) = (
        signal(SignalKind::interrupt()),
        signal(SignalKind::terminate()),
        signal(SignalKind::hangup()),
    ) else {
        // Registration fails only if the runtime's signal driver can't start.
        // Never resolve rather than quit at once; the quit keys still work.
        return std::future::pending().await;
    };
    tokio::select! {
        _ = int.recv() => Signal { name: "SIGINT", exit_code: 130 },
        _ = term.recv() => Signal { name: "SIGTERM", exit_code: 143 },
        _ = hup.recv() => Signal { name: "SIGHUP", exit_code: 129 },
    }
}

#[cfg(not(unix))]
async fn wait() -> Signal {
    match tokio::signal::ctrl_c().await {
        Ok(()) => Signal {
            name: "Ctrl+C",
            exit_code: 130,
        },
        Err(_) => std::future::pending().await,
    }
}
