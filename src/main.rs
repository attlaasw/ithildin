//! ithildin — a privacy-oriented OSINT & network toolkit for the terminal.

mod app;
mod clipboard;
mod config;
mod custom;
mod geo;
mod icmp;
mod lockdown;
mod net;
mod privacy;
mod privilege;
mod select;
mod signals;
mod terminal;
mod theme;
mod tools;
mod ui;

use std::time::Duration;

use anyhow::Result;
use crossterm::event::EventStream;
use futures::StreamExt;
use tokio::sync::mpsc::{self, UnboundedReceiver};

use app::{App, AppMsg};
use terminal::Tui;
use theme::Theme;

/// Redraw cadence when nothing else happens (spinners, elapsed times).
const TICK: Duration = Duration::from_millis(100);

#[tokio::main]
async fn main() -> Result<()> {
    // `sudo -n ithildin __lockdown-helper`: the root half of system
    // lockdown. No TUI in this mode.
    #[cfg(target_os = "linux")]
    if std::env::args().nth(1).as_deref() == Some(lockdown::helper::ARG) {
        std::process::exit(lockdown::helper::main().await);
    }

    let (tx, mut rx) = mpsc::unbounded_channel();
    signals::spawn_listener(tx.clone());

    // Loads cached geolocation databases; never touches the network.
    geo::init();
    // Looks for a local Tor SOCKS port; nothing leaves the machine.
    privacy::check_tor();
    let mut app = App::new(Theme::detect(), tx);
    let result = {
        let mut guard = terminal::init()?;
        run(&mut guard.terminal, &mut app, &mut rx).await
        // `guard` drops here and restores the terminal, error or not.
    };
    // Stop the Tor ithildin started (it would also exit on its own, as it
    // watches this process).
    privacy::shutdown();
    // Restore the firewall if lockdown is on. (Had we crashed instead, the
    // helper would restore by itself when our pipe to it closed.)
    if lockdown::active() {
        eprintln!("ithildin: restoring the firewall…");
    }
    lockdown::shutdown().await;

    if let Some(signal) = app.quit_signal() {
        result?;
        eprintln!("ithildin: stopped by {}", signal.name);
        std::process::exit(signal.exit_code);
    }
    result
}

/// The single event loop: terminal input, the redraw tick, and messages from
/// running tools and signal handlers. Nothing in here awaits network I/O.
async fn run(terminal: &mut Tui, app: &mut App, rx: &mut UnboundedReceiver<AppMsg>) -> Result<()> {
    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        terminal.draw(|frame| ui::draw(frame, app))?;

        tokio::select! {
            event = events.next() => match event {
                Some(Ok(event)) => app.handle_event(event),
                Some(Err(e)) => return Err(e.into()),
                None => break,
            },
            Some(msg) = rx.recv() => app.handle_msg(msg),
            _ = tick.tick() => {}
        }

        if app.should_quit() {
            break;
        }
    }
    Ok(())
}
