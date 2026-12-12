//! App-level privacy (tier 1): route ithildin's own HTTP through Tor's SOCKS
//! port, or a proxy the user sets. No root needed.
//!
//! Tor is the default, and it fails closed: when the proxy can't be
//! reached, requests fail with an explanation; they never fall back to a
//! direct connection. The choice is saved in the config file.
//!
//! What can't go through a proxy (ICMP, raw DNS queries, port scans) is
//! never silently sent direct: those tools ask for confirmation in proxied
//! modes (see `tools::common::DirectGuard`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};

/// Tor's usual SOCKS port (the system service).
pub const SYSTEM_TOR: &str = "127.0.0.1:9050";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Tor,
    /// A proxy URL, e.g. `socks5h://127.0.0.1:1080`.
    Proxy(String),
    Direct,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TorStatus {
    Checking,
    /// A SOCKS port answers; `own` if it's the instance ithildin started.
    Running {
        addr: SocketAddr,
        own: bool,
    },
    NotRunning,
    Starting {
        percent: u8,
    },
    Failed(String),
}

/// The result of asking check.torproject.org about our exit.
#[derive(Debug, Clone, PartialEq)]
pub enum Verify {
    Checking,
    Tor { ip: String },
    NotTor { ip: String },
    Failed(String),
}

struct State {
    mode: Mode,
    tor: TorStatus,
    verify: Option<Verify>,
}

static STATE: LazyLock<RwLock<State>> = LazyLock::new(|| {
    RwLock::new(State {
        mode: load_mode().unwrap_or(Mode::Tor),
        tor: TorStatus::Checking,
        verify: None,
    })
});

/// The Tor process ithildin started, if any.
static OWN_TOR: LazyLock<Mutex<Option<tokio::process::Child>>> = LazyLock::new(|| Mutex::new(None));

fn read<T>(f: impl FnOnce(&State) -> T) -> Option<T> {
    STATE.read().ok().map(|s| f(&s))
}

fn write(f: impl FnOnce(&mut State)) {
    if let Ok(mut s) = STATE.write() {
        f(&mut s);
    }
}

pub fn mode() -> Mode {
    read(|s| s.mode.clone()).unwrap_or(Mode::Tor)
}

pub fn tor_status() -> TorStatus {
    read(|s| s.tor.clone()).unwrap_or(TorStatus::Checking)
}

pub fn verify_status() -> Option<Verify> {
    read(|s| s.verify.clone()).flatten()
}

/// True when HTTP goes through a proxy (Tor or custom). While system
/// lockdown is on everything goes through Tor, so this is false: nothing
/// needs the "connect directly?" confirmation.
pub fn proxied() -> bool {
    mode() != Mode::Direct && !crate::lockdown::active()
}

pub fn set_mode(mode: Mode) {
    write(|s| {
        s.mode = mode.clone();
        s.verify = None;
    });
    save_mode(&mode);
}

/// The proxy for HTTP clients, or `None` for direct. In Tor mode this is
/// the running instance's port (the system's 9050 until one is known), with
/// `socks5h` so host names are resolved by Tor, not locally.
pub fn proxy_url() -> Option<String> {
    // Under system lockdown the app talks to the lockdown Tor's SOCKS port
    // (names resolved by Tor); anything else would be Tor over Tor.
    if let Some(port) = crate::lockdown::socks_port() {
        return Some(format!("socks5h://127.0.0.1:{port}"));
    }
    match mode() {
        Mode::Direct => None,
        Mode::Proxy(url) => Some(url),
        Mode::Tor => {
            let addr = match tor_status() {
                TorStatus::Running { addr, .. } => addr.to_string(),
                _ => SYSTEM_TOR.to_string(),
            };
            Some(format!("socks5h://{addr}"))
        }
    }
}

/// Short label for the status line.
pub fn label() -> String {
    match crate::lockdown::state() {
        crate::lockdown::State::Active { .. } => return "lockdown ✓".into(),
        crate::lockdown::State::TorLost(_) => return "lockdown ✗ blocked".into(),
        _ => {}
    }
    match (mode(), tor_status()) {
        (Mode::Direct, _) => "direct".into(),
        (Mode::Proxy(_), _) => "proxy".into(),
        (Mode::Tor, TorStatus::Running { .. }) => "tor ✓".into(),
        (Mode::Tor, TorStatus::Starting { percent }) => format!("tor {percent}%"),
        (Mode::Tor, TorStatus::Checking) => "tor …".into(),
        (Mode::Tor, _) => "tor ✗ not running".into(),
    }
}

/// One line for tool tabs: where their HTTP goes.
pub fn route_note() -> String {
    if crate::lockdown::active() {
        return "Goes through Tor (system lockdown is on).".into();
    }
    match (mode(), tor_status()) {
        (Mode::Direct, _) => {
            "Goes directly from your connection (privacy: direct, ctrl+p to change).".into()
        }
        (Mode::Proxy(url), _) => format!("Goes through your proxy {url}."),
        (Mode::Tor, TorStatus::Running { .. }) => "Goes through Tor.".into(),
        (Mode::Tor, _) => {
            "Goes through Tor, which isn't running: requests will fail until it is (ctrl+p).".into()
        }
    }
}

/// Explains a failed request, pointing at the proxy when that's the cause.
pub fn explain(err: &reqwest::Error) -> Option<String> {
    if !(err.is_connect() || err.is_timeout()) {
        return None;
    }
    match mode() {
        Mode::Tor if !matches!(tor_status(), TorStatus::Running { .. }) => Some(
            "Tor isn't running, so nothing was sent (ithildin never falls back to a direct \
             connection). Press ctrl+p to start Tor or change the privacy setting."
                .into(),
        ),
        Mode::Proxy(url) => Some(format!(
            "could not get through the proxy {url}. Check that it's running, or change the \
             privacy setting with ctrl+p."
        )),
        _ => None,
    }
}

/// The tor executable on `$PATH`.
pub fn tor_binary() -> Option<PathBuf> {
    let name = if cfg!(windows) { "tor.exe" } else { "tor" };
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// How to install Tor on this platform.
pub fn install_hint() -> &'static str {
    if cfg!(target_os = "macos") {
        "brew install tor"
    } else if cfg!(windows) {
        "install the Tor Expert Bundle from torproject.org"
    } else {
        "sudo dnf install tor   ·   sudo apt install tor   ·   sudo pacman -S tor"
    }
}

/// Looks for a running Tor (ours, or the system's on 9050). Local only.
pub fn check_tor() {
    if matches!(tor_status(), TorStatus::Starting { .. }) {
        return;
    }
    tokio::spawn(async {
        if let Ok(mut own) = OWN_TOR.lock()
            && let Some(child) = own.as_mut()
            && matches!(child.try_wait(), Ok(None))
        {
            return; // our instance is alive; its status is current
        }
        let addr: SocketAddr = match SYSTEM_TOR.parse() {
            Ok(a) => a,
            Err(_) => return,
        };
        let up = tokio::time::timeout(Duration::from_secs(1), tokio::net::TcpStream::connect(addr))
            .await
            .is_ok_and(|r| r.is_ok());
        write(|s| {
            s.tor = if up {
                TorStatus::Running { addr, own: false }
            } else {
                TorStatus::NotRunning
            }
        });
    });
}

/// Starts a private Tor for ithildin: runs as the user, keeps its state in
/// the data directory, and exits by itself if ithildin dies
/// (`__OwningControllerProcess`), so it can't outlive the app.
pub fn start_tor() {
    if matches!(
        tor_status(),
        TorStatus::Starting { .. } | TorStatus::Running { .. }
    ) {
        return;
    }
    write(|s| s.tor = TorStatus::Starting { percent: 0 });
    tokio::spawn(async {
        if let Err(e) = run_tor().await {
            write(|s| s.tor = TorStatus::Failed(e));
        }
    });
}

async fn run_tor() -> Result<(), String> {
    let tor = tor_binary().ok_or_else(|| format!("tor isn't installed ({})", install_hint()))?;
    let dir = crate::geo::data_dir()
        .ok_or("no user data directory available")?
        .join("tor");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).map_err(|e| format!("cannot create {}: {e}", data.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Tor refuses a data directory others can read.
        let _ = std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700));
    }
    // A free local port, so this never collides with a system Tor.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map_err(|e| format!("no free local port: {e}"))?
        .port();
    let torrc = dir.join("torrc");
    let config = format!(
        "DataDirectory {}\nSocksPort 127.0.0.1:{port}\n__OwningControllerProcess {}\nLog notice stdout\nAvoidDiskWrites 1\n",
        data.display(),
        std::process::id()
    );
    std::fs::write(&torrc, config).map_err(|e| format!("cannot write {}: {e}", torrc.display()))?;

    let mut child = tokio::process::Command::new(tor)
        .arg("-f")
        .arg(&torrc)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("could not start tor: {e}"))?;
    let stdout = child.stdout.take().ok_or("tor has no output")?;
    if let Ok(mut own) = OWN_TOR.lock() {
        *own = Some(child);
    }

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut last = String::new();
    let mut lines = BufReader::new(stdout).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if let Some(pct) = bootstrap_percent(&line) {
            write(|s| {
                s.tor = if pct >= 100 {
                    TorStatus::Running { addr, own: true }
                } else {
                    TorStatus::Starting { percent: pct }
                }
            });
        }
        if line.contains("[warn]") || line.contains("[err]") {
            last = line.split("] ").nth(1).unwrap_or(&line).to_string();
        }
    }
    // Output ended: tor exited.
    write(|s| {
        s.tor = TorStatus::Failed(if last.is_empty() {
            "tor exited".into()
        } else {
            format!("tor exited: {last}")
        })
    });
    Ok(())
}

/// "... Bootstrapped 45% (loading_descriptors): ..." → 45.
fn bootstrap_percent(line: &str) -> Option<u8> {
    let rest = line.split("Bootstrapped ").nth(1)?;
    rest.split('%').next()?.trim().parse().ok()
}

/// Stops the Tor ithildin started. Called on exit.
pub fn shutdown() {
    if let Ok(mut own) = OWN_TOR.lock()
        && let Some(mut child) = own.take()
    {
        let _ = child.start_kill();
    }
}

/// Asks check.torproject.org, through the current setting, what our exit
/// address is and whether it's a Tor exit.
pub fn verify() {
    write(|s| s.verify = Some(Verify::Checking));
    tokio::spawn(async {
        let result = async {
            let client = crate::net::http_client(reqwest::redirect::Policy::limited(3))?;
            let response = client
                .get("https://check.torproject.org/api/ip")
                .send()
                .await
                .map_err(|e| explain(&e).unwrap_or_else(|| format!("check failed: {e}")))?;
            let json: serde_json::Value = response
                .json()
                .await
                .map_err(|e| format!("unexpected answer: {e}"))?;
            let ip = json["IP"].as_str().unwrap_or("unknown").to_string();
            Ok::<_, String>(if json["IsTor"].as_bool() == Some(true) {
                Verify::Tor { ip }
            } else {
                Verify::NotTor { ip }
            })
        }
        .await;
        write(|s| s.verify = Some(result.unwrap_or_else(Verify::Failed)));
    });
}

/// Checks a custom proxy URL; warns about schemes that resolve names
/// locally (a DNS leak).
pub fn check_proxy_url(url: &str) -> Result<Option<&'static str>, String> {
    let parsed = reqwest::Url::parse(url.trim())
        .map_err(|_| "enter a proxy URL like socks5h://127.0.0.1:1080".to_string())?;
    if parsed.host_str().is_none() || parsed.port_or_known_default().is_none() {
        return Err("the proxy URL needs a host and port".into());
    }
    match parsed.scheme() {
        "socks5h" | "socks4a" | "http" | "https" => Ok(None),
        "socks5" | "socks4" => Ok(Some(
            "this scheme resolves host names locally (a DNS leak); socks5h:// resolves them through the proxy",
        )),
        other => Err(format!("unsupported proxy scheme {other}")),
    }
}

fn load_mode() -> Option<Mode> {
    crate::config::load().privacy
}

fn save_mode(mode: &Mode) {
    let mode = mode.clone();
    let _ = crate::config::update(|c| c.privacy = Some(mode));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_lines() {
        let line = "Dec 11 17:00:01.000 [notice] Bootstrapped 45% (loading_descriptors): Loading relay descriptors";
        assert_eq!(bootstrap_percent(line), Some(45));
        assert_eq!(
            bootstrap_percent("Bootstrapped 100% (done): Done"),
            Some(100)
        );
        assert_eq!(bootstrap_percent("[notice] Opening Socks listener"), None);
    }

    #[test]
    fn proxy_urls() {
        assert_eq!(check_proxy_url("socks5h://127.0.0.1:1080"), Ok(None));
        assert!(
            check_proxy_url("socks5://127.0.0.1:1080")
                .unwrap()
                .is_some()
        );
        assert!(check_proxy_url("ftp://x:1").is_err());
        assert!(check_proxy_url("nonsense").is_err());
    }
}
