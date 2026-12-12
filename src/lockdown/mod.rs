//! System lockdown (tier 2): transparent Tor for the whole machine. Linux
//! with nftables and sudo only; other platforms get tier 1 (Ctrl+P).
//!
//! This side runs in the app. It starts the root helper (`helper.rs`)
//! through `sudo -n` once the user has unlocked sudo, sends it `start` and
//! `stop`, and turns its messages into [`State`] for the UI. If the app
//! exits for any reason the helper's stdin closes and it restores the
//! firewall by itself.

pub mod rules;

#[cfg(target_os = "linux")]
pub mod helper;

use std::process::Stdio;
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin};

#[derive(Debug, Clone, PartialEq)]
pub enum State {
    Inactive,
    Starting {
        percent: Option<u8>,
    },
    Active {
        since: Instant,
        socks: u16,
        tor_user: String,
    },
    /// Tor died while the rules were in place: everything is blocked.
    TorLost(String),
    Stopping,
    Failed(String),
}

/// The result of checking that ordinary (non-proxied) traffic now leaves
/// through Tor.
#[derive(Debug, Clone, PartialEq)]
pub enum Check {
    Checking,
    Tor { ip: String },
    NotTor { ip: String },
    Failed(String),
}

struct Shared {
    state: State,
    log: Vec<(Instant, String)>,
    check: Option<Check>,
}

static SHARED: LazyLock<RwLock<Shared>> = LazyLock::new(|| {
    RwLock::new(Shared {
        state: State::Inactive,
        log: Vec::new(),
        check: None,
    })
});

/// The running helper: its process and the pipe we command it through.
static HELPER: LazyLock<tokio::sync::Mutex<Option<(Child, ChildStdin)>>> =
    LazyLock::new(|| tokio::sync::Mutex::new(None));

fn update(f: impl FnOnce(&mut Shared)) {
    if let Ok(mut s) = SHARED.write() {
        f(&mut s);
    }
}

fn log(text: impl Into<String>) {
    update(|s| s.log.push((Instant::now(), text.into())));
}

pub fn state() -> State {
    SHARED
        .read()
        .map(|s| s.state.clone())
        .unwrap_or(State::Inactive)
}

pub fn check() -> Option<Check> {
    SHARED.read().ok().and_then(|s| s.check.clone())
}

/// The helper's messages, oldest first, with when they arrived.
pub fn log_lines() -> Vec<(Instant, String)> {
    SHARED.read().map(|s| s.log.clone()).unwrap_or_default()
}

/// True while the firewall is locked (including after Tor died: then
/// everything is blocked).
pub fn active() -> bool {
    matches!(state(), State::Active { .. } | State::TorLost(_))
}

/// The lockdown Tor's SOCKS port, for the app's own HTTP while active.
pub fn socks_port() -> Option<u16> {
    match state() {
        State::Active { socks, .. } => Some(socks),
        _ => None,
    }
}

/// What's needed, and whether this machine has it: (what, Ok(detail) or
/// Err(how to get it)).
pub fn requirements() -> Vec<(&'static str, Result<String, String>)> {
    if !cfg!(target_os = "linux") {
        return vec![(
            "Linux",
            Err("system lockdown is Linux-only for now; use app-level Tor (ctrl+p)".into()),
        )];
    }
    let find = |name: &str| {
        std::env::var_os("PATH").and_then(|p| {
            std::env::split_paths(&p)
                .chain(["/usr/sbin".into(), "/sbin".into()])
                .map(|d| d.join(name))
                .find(|f| f.is_file())
        })
    };
    let tor_user = std::fs::read_to_string("/etc/passwd").ok().and_then(|p| {
        ["toranon", "debian-tor", "tor", "_tor"]
            .into_iter()
            .find(|u| p.lines().any(|l| l.starts_with(&format!("{u}:"))))
    });
    vec![
        (
            "nftables",
            find("nft")
                .map(|p| p.display().to_string())
                .ok_or_else(|| "install nftables (sudo dnf install nftables)".to_string()),
        ),
        (
            "tor",
            find("tor")
                .map(|p| p.display().to_string())
                .ok_or_else(|| crate::privacy::install_hint().to_string()),
        ),
        (
            "tor account",
            tor_user
                .map(|u| format!("{u} (Tor runs as this account)"))
                .ok_or_else(|| "no Tor system account; installing tor creates it".to_string()),
        ),
        (
            "sudo",
            if crate::privilege::sudo_available() {
                Ok("asks for your password when you start".into())
            } else {
                Err("sudo isn't installed".into())
            },
        ),
    ]
}

/// A previous session's lockdown that wasn't cleaned up (Tor's directory
/// is still there).
pub fn leftover() -> bool {
    #[cfg(target_os = "linux")]
    {
        HELPER.try_lock().is_ok_and(|h| h.is_none())
            && std::path::Path::new(helper::RUN_DIR).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Starts the helper (sudo must already be unlocked) and sends `command`.
pub fn launch(command: &'static str) {
    if command == "start" {
        update(|s| {
            s.state = State::Starting { percent: None };
            s.check = None;
        });
        // ithildin's own private Tor would end up tunnelled through the
        // lockdown Tor (Tor over Tor); the lockdown Tor's SOCKS port takes
        // over for the app's own requests.
        crate::privacy::shutdown();
    }
    tokio::spawn(async move {
        if let Err(e) = run_helper(command).await {
            update(|s| s.state = State::Failed(e.clone()));
            log(e);
        }
    });
}

async fn run_helper(command: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("can't find ithildin's binary: {e}"))?;
    let mut helper = HELPER.lock().await;
    if helper.is_none() {
        #[cfg(target_os = "linux")]
        let arg = helper::ARG;
        #[cfg(not(target_os = "linux"))]
        let arg = "";
        let mut child = tokio::process::Command::new("sudo")
            .arg("-n")
            .arg(&exe)
            .arg(arg)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("could not start the lockdown helper: {e}"))?;
        let stdin = child.stdin.take().ok_or("no pipe to the helper")?;
        let stdout = child.stdout.take().ok_or("no pipe from the helper")?;
        tokio::spawn(read_helper(stdout));
        *helper = Some((child, stdin));
    }
    if let Some((_, stdin)) = helper.as_mut() {
        stdin
            .write_all(format!("{command}\n").as_bytes())
            .await
            .map_err(|e| format!("the lockdown helper isn't responding: {e}"))?;
    }
    Ok(())
}

async fn read_helper(stdout: tokio::process::ChildStdout) {
    let mut lines = BufReader::new(stdout).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let (kind, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
        match kind {
            "log" => log(rest),
            "progress" => {
                let percent = rest.parse().ok();
                update(|s| s.state = State::Starting { percent });
            }
            "active" => {
                let (socks, user) = rest.split_once(' ').unwrap_or((rest, "tor"));
                let socks = socks.parse().unwrap_or(0);
                update(|s| {
                    s.state = State::Active {
                        since: Instant::now(),
                        socks,
                        tor_user: user.to_string(),
                    }
                });
                verify();
            }
            "error" => {
                log(format!("error: {rest}"));
                update(|s| {
                    if !matches!(s.state, State::Active { .. }) {
                        s.state = State::Failed(rest.to_string());
                    }
                });
            }
            "tor-exited" => {
                log(format!(
                    "Tor stopped ({rest}); traffic stays blocked until you stop lockdown"
                ));
                update(|s| s.state = State::TorLost(rest.to_string()));
            }
            "stopped" => update(|s| {
                s.state = State::Inactive;
                s.check = None;
            }),
            _ => log(line.clone()),
        }
    }
    // The helper exited. Normally after "stopped"; otherwise it was killed
    // or sudo refused, and the firewall may still be locked.
    let mut helper = HELPER.lock().await;
    *helper = None;
    update(|s| {
        if matches!(s.state, State::Active { .. } | State::TorLost(_)) {
            s.state = State::Failed(format!(
                "the lockdown helper ended unexpectedly; if the internet stays blocked, run: sudo nft delete table {}",
                rules::TABLE
            ));
        } else if matches!(s.state, State::Starting { .. }) {
            s.state = State::Failed("sudo refused to start the lockdown helper".into());
        }
    });
}

/// Restores the firewall and stops Tor.
pub fn stop() {
    update(|s| s.state = State::Stopping);
    launch("stop");
}

/// Called when ithildin exits: asks the helper to restore and waits for it
/// (it would also restore on its own once our pipe closes).
pub async fn shutdown() {
    let mut helper = HELPER.lock().await;
    if let Some((mut child, mut stdin)) = helper.take() {
        let _ = stdin.write_all(b"stop\n").await;
        drop(stdin);
        let _ = tokio::time::timeout(Duration::from_secs(15), child.wait()).await;
    }
}

/// Checks that ordinary traffic (no proxy configured) now exits through
/// Tor, by asking check.torproject.org without the app's proxy.
pub fn verify() {
    update(|s| s.check = Some(Check::Checking));
    tokio::spawn(async {
        let result = async {
            let client = reqwest::Client::builder()
                .user_agent(crate::net::USER_AGENT)
                .timeout(Duration::from_secs(60))
                .no_proxy()
                .build()
                .map_err(|e| e.to_string())?;
            let json: serde_json::Value = client
                .get("https://check.torproject.org/api/ip")
                .send()
                .await
                .map_err(|e| format!("check failed: {e}"))?
                .json()
                .await
                .map_err(|e| format!("unexpected answer: {e}"))?;
            let ip = json["IP"].as_str().unwrap_or("unknown").to_string();
            Ok::<_, String>(if json["IsTor"].as_bool() == Some(true) {
                Check::Tor { ip }
            } else {
                Check::NotTor { ip }
            })
        }
        .await;
        update(|s| s.check = Some(result.unwrap_or_else(Check::Failed)));
    });
}
