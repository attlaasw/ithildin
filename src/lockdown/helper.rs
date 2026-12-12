//! The root half of system lockdown: ithildin starts its own binary as
//! `sudo -n ithildin __lockdown-helper`, and this runs instead of the TUI.
//!
//! It does everything that needs root, so the password is asked for once:
//! saves the firewall ruleset, starts Tor as Tor's own system account,
//! applies the rules once Tor is ready, and restores the firewall.
//!
//! It restores on `stop`, and also when its stdin closes, which happens
//! whenever ithildin exits for any reason (quit, panic, a signal, even
//! `kill -9`), and on SIGTERM/SIGINT/SIGHUP. If Tor dies while the rules
//! are in place, the rules stay: traffic is blocked, never leaked.
//!
//! Protocol, one line each. In: `start`, `stop`, `cleanup`.
//! Out: `log <text>`, `progress <percent>`, `active <socks port> <tor user>`,
//! `error <text>`, `tor-exited <text>`, `stopped`.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::signal::unix::{SignalKind, signal};

use super::rules::{self, Ports, TABLE};

/// The command-line argument that selects helper mode.
pub const ARG: &str = "__lockdown-helper";
/// Where Tor's config and state live while lockdown is on (tmpfs; root).
pub const RUN_DIR: &str = "/run/ithildin-lockdown";
/// Accounts distributions create for Tor, in the order they're tried.
const TOR_USERS: [&str; 4] = ["toranon", "debian-tor", "tor", "_tor"];
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(120);

fn say(line: &str) {
    let mut out = std::io::stdout();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// Runs a command, returning its stdout, or its stderr as the error.
async fn run(program: &str, args: &[&str], input: Option<&str>) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin
            .write_all(text.as_bytes())
            .await
            .map_err(|e| format!("{program}: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

async fn table_exists() -> bool {
    let (family, name) = TABLE.split_once(' ').unwrap_or(("inet", TABLE));
    run("nft", &["list", "table", family, name], None)
        .await
        .is_ok()
}

async fn delete_table() -> Result<(), String> {
    let (family, name) = TABLE.split_once(' ').unwrap_or(("inet", TABLE));
    run("nft", &["delete", "table", family, name], None)
        .await
        .map(|_| ())
}

/// The account Tor runs as: (name, uid, gid).
fn tor_account() -> Option<(String, u32, u32)> {
    TOR_USERS.iter().find_map(|name| {
        let cname = std::ffi::CString::new(*name).ok()?;
        // SAFETY: getpwnam with a valid C string; the returned record is
        // read immediately, before any other passwd call can reuse it.
        let pw = unsafe { libc::getpwnam(cname.as_ptr()) };
        if pw.is_null() {
            return None;
        }
        // SAFETY: non-null, so it points to a valid passwd record.
        let (uid, gid) = unsafe { ((*pw).pw_uid, (*pw).pw_gid) };
        Some((name.to_string(), uid, gid))
    })
}

/// Free local ports for TransPort, DNSPort and SocksPort.
fn free_ports() -> Result<Ports, String> {
    let tcp = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .map(|a| a.port())
    };
    let udp = std::net::UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .map(|a| a.port());
    match (tcp(), udp, tcp()) {
        (Ok(trans), Ok(dns), Ok(socks)) if trans != socks => Ok(Ports { trans, dns, socks }),
        _ => Err("no free local ports for Tor".into()),
    }
}

fn bootstrap_percent(line: &str) -> Option<u8> {
    let rest = line.split("Bootstrapped ").nth(1)?;
    rest.split('%').next()?.trim().parse().ok()
}

#[derive(Default)]
struct Helper {
    /// `nft list ruleset` before lockdown.
    saved: Option<String>,
    tor: Option<Child>,
    active: bool,
}

impl Helper {
    async fn start(&mut self) -> Result<(u16, String), String> {
        let (user, uid, gid) =
            tor_account().ok_or("Tor's system account wasn't found (is tor installed?)")?;
        run("nft", &["--version"], None)
            .await
            .map_err(|_| "nftables (nft) isn't installed".to_string())?;

        // A table left by a session that couldn't clean up: remove it so
        // the saved ruleset is the real one.
        if table_exists().await {
            delete_table().await?;
            say("log removed rules left over from an earlier session");
        }
        let saved = run("nft", &["list", "ruleset"], None).await?;
        say(&format!(
            "log saved the current firewall ruleset ({} lines)",
            saved.lines().count()
        ));

        let ports = free_ports()?;
        let run_dir = Path::new(RUN_DIR);
        let data = run_dir.join("tor");
        std::fs::create_dir_all(&data).map_err(|e| format!("{RUN_DIR}: {e}"))?;
        std::fs::set_permissions(run_dir, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("{RUN_DIR}: {e}"))?;
        // A root-only copy, for recovery by hand if ever needed.
        let backup = run_dir.join("saved-ruleset.nft");
        std::fs::write(&backup, &saved).map_err(|e| format!("{}: {e}", backup.display()))?;
        std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("{}: {e}", backup.display()))?;
        // Tor insists its data directory belongs to it and is private.
        std::os::unix::fs::chown(&data, Some(uid), Some(gid))
            .map_err(|e| format!("{}: {e}", data.display()))?;
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{}: {e}", data.display()))?;
        let torrc = run_dir.join("torrc");
        let config = format!(
            "DataDirectory {data}\nPidFile {data}/tor.pid\n\
             SocksPort 127.0.0.1:{socks}\nTransPort 127.0.0.1:{trans}\nDNSPort 127.0.0.1:{dns}\n\
             VirtualAddrNetworkIPv4 {net}\nAutomapHostsOnResolve 1\nLog notice stdout\n",
            data = data.display(),
            socks = ports.socks,
            trans = ports.trans,
            dns = ports.dns,
            net = rules::VIRTUAL_NET,
        );
        std::fs::write(&torrc, config).map_err(|e| format!("{}: {e}", torrc.display()))?;
        std::fs::set_permissions(&torrc, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("{}: {e}", torrc.display()))?;
        say(&format!(
            "log starting Tor as {user} (TransPort {}, DNSPort {}, SocksPort {})",
            ports.trans, ports.dns, ports.socks
        ));

        let mut child = Command::new("tor")
            .arg("-f")
            .arg(&torrc)
            .current_dir(&data)
            .env("HOME", &data)
            .uid(uid)
            .gid(gid)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("could not start tor: {e}"))?;
        let stdout = child.stdout.take().ok_or("tor has no output")?;
        self.tor = Some(child);

        // Rules go on only once Tor works, so there's no window where
        // traffic is redirected to nothing.
        let mut lines = BufReader::new(stdout).lines();
        let mut last_problem = String::new();
        let ready = tokio::time::timeout(BOOTSTRAP_TIMEOUT, async {
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(pct) = bootstrap_percent(&line) {
                    say(&format!("progress {pct}"));
                    if pct >= 100 {
                        return true;
                    }
                }
                if line.contains("[warn]") || line.contains("[err]") {
                    last_problem = line.split("] ").nth(1).unwrap_or(&line).to_string();
                }
            }
            false
        })
        .await;
        if ready != Ok(true) {
            self.stop_tor().await;
            let _ = std::fs::remove_dir_all(RUN_DIR);
            return Err(match ready {
                Err(_) => "Tor didn't connect within 2 minutes".into(),
                _ if last_problem.is_empty() => "tor exited while starting".into(),
                _ => format!("tor exited while starting: {last_problem}"),
            });
        }
        // Keep reading so Tor never blocks on a full pipe.
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

        if let Err(e) = run("nft", &["-f", "-"], Some(&rules::ruleset(uid, ports))).await {
            self.stop_tor().await;
            let _ = std::fs::remove_dir_all(RUN_DIR);
            // nft applies a file as one transaction: nothing was applied.
            return Err(format!(
                "the firewall rules were refused (nothing changed): {e}"
            ));
        }
        if !table_exists().await {
            self.stop_tor().await;
            return Err("the firewall rules didn't take effect".into());
        }
        self.saved = Some(saved);
        self.active = true;
        say("log firewall locked: all TCP and DNS now go through Tor, everything else is blocked");
        Ok((ports.socks, user))
    }

    async fn stop_tor(&mut self) {
        if let Some(mut child) = self.tor.take() {
            if let Some(pid) = child.id().and_then(|p| i32::try_from(p).ok()) {
                // SAFETY: kill(2) on our own child's pid.
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
            if tokio::time::timeout(Duration::from_secs(5), child.wait())
                .await
                .is_err()
            {
                let _ = child.kill().await;
            }
        }
    }

    /// Removes our table (restoring the previous ruleset), stops Tor and
    /// deletes its files.
    async fn stop(&mut self) {
        if self.active || table_exists().await {
            match delete_table().await {
                Ok(()) => say("log firewall rules removed"),
                Err(e) => say(&format!(
                    "error could not remove the firewall rules: {e}. Remove them with: sudo nft delete table {TABLE}"
                )),
            }
        }
        self.active = false;
        if let Some(saved) = self.saved.take() {
            match run("nft", &["list", "ruleset"], None).await {
                Ok(now) if rules::same_ruleset(&saved, &now) => {
                    say("log firewall restored exactly as it was");
                }
                Ok(_) => say(
                    "log note: the firewall now differs from the saved copy; something else \
                     (e.g. firewalld) changed its own rules during lockdown. ithildin's rules are gone.",
                ),
                Err(e) => say(&format!("log could not re-read the ruleset: {e}")),
            }
        }
        self.stop_tor().await;
        let _ = std::fs::remove_dir_all(RUN_DIR);
        say("log Tor stopped");
    }

    /// Cleans up after a session that ended without restoring.
    async fn cleanup(&mut self) {
        if table_exists().await {
            match delete_table().await {
                Ok(()) => say("log removed the leftover firewall rules"),
                Err(e) => say(&format!("error could not remove the leftover rules: {e}")),
            }
        }
        let pidfile = Path::new(RUN_DIR).join("tor/tor.pid");
        if let Some(pid) = std::fs::read_to_string(&pidfile)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
        {
            // SAFETY: kill(2) on the pid our own Tor wrote.
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            say("log stopped the leftover Tor");
        }
        let _ = std::fs::remove_dir_all(RUN_DIR);
    }
}

/// Last resort: if the helper itself panics, take the rules down so the
/// machine isn't left locked.
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let (family, name) = TABLE.split_once(' ').unwrap_or(("inet", TABLE));
        let _ = std::process::Command::new("nft")
            .args(["delete", "table", family, name])
            .status();
        say(&format!(
            "error lockdown helper crashed ({info}); firewall rules removed"
        ));
    }));
}

/// Helper mode's entry point. Returns the process exit code.
pub async fn main() -> i32 {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        say("error the lockdown helper must run as root");
        return 1;
    }
    install_panic_hook();
    let (Ok(mut term), Ok(mut int), Ok(mut hup)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
        signal(SignalKind::hangup()),
    ) else {
        say("error could not set up signal handling");
        return 1;
    };

    let mut helper = Helper::default();
    let mut stdin = BufReader::new(tokio::io::stdin()).lines();
    loop {
        tokio::select! {
            line = stdin.next_line() => match line {
                Ok(Some(cmd)) => match cmd.trim() {
                    "start" => match helper.start().await {
                        Ok((socks, user)) => say(&format!("active {socks} {user}")),
                        Err(e) => say(&format!("error {e}")),
                    },
                    "stop" => break,
                    "cleanup" => {
                        helper.cleanup().await;
                        say("stopped");
                        return 0;
                    }
                    other => say(&format!("error unknown command {other:?}")),
                },
                // EOF or a broken pipe: ithildin is gone. Restore.
                _ => break,
            },
            _ = term.recv() => break,
            _ = int.recv() => break,
            _ = hup.recv() => break,
            status = async {
                match helper.tor.as_mut() {
                    Some(child) => child.wait().await,
                    None => std::future::pending().await,
                }
            }, if helper.tor.is_some() => {
                helper.tor = None;
                let detail = status.map(|s| s.to_string()).unwrap_or_else(|e| e.to_string());
                // The rules stay: without Tor, traffic is blocked, not leaked.
                say(&format!("tor-exited {detail}"));
            }
        }
    }
    helper.stop().await;
    say("stopped");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_lines() {
        assert_eq!(
            bootstrap_percent("[notice] Bootstrapped 45% (loading_descriptors): Loading"),
            Some(45)
        );
        assert_eq!(bootstrap_percent("[notice] Opening Socks listener"), None);
    }

    #[test]
    fn free_ports_differ() {
        let p = free_ports().unwrap();
        assert!(p.trans != p.socks && p.trans > 0 && p.dns > 0);
    }
}
