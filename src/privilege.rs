//! Asking for root only when a feature needs it (nmap OS detection now,
//! system lockdown in phase 6).
//!
//! ithildin never keeps the password. It's handed once to `sudo -v`, which
//! validates it and refreshes sudo's own cached login; the buffer is then
//! overwritten. Commands that need root run through `sudo -n` (never
//! prompts), which uses that cached login and fails cleanly if it expired.

use std::process::Stdio;

use tokio::io::AsyncWriteExt;

/// Whether `sudo` exists here.
pub fn sudo_available() -> bool {
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|d| d.join("sudo").is_file()))
}

/// True if sudo would run a command now without asking (cached login or
/// NOPASSWD).
pub async fn cached() -> bool {
    tokio::process::Command::new("sudo")
        .args(["-n", "-v"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
}

/// Validates `password` with `sudo -v`, then wipes it.
pub async fn authenticate(password: String) -> Result<(), String> {
    let mut secret = password.into_bytes();
    secret.push(b'\n');
    let result = run_validate(&secret).await;
    wipe(&mut secret);
    result
}

async fn run_validate(secret: &[u8]) -> Result<(), String> {
    let mut child = tokio::process::Command::new("sudo")
        // -S: read the password from stdin; -p '': no prompt text;
        // -k would forget the cache, which is the opposite of what we want.
        .args(["-S", "-p", "", "-v"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("could not run sudo: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(secret)
            .await
            .map_err(|e| format!("could not talk to sudo: {e}"))?;
        // Dropping stdin closes it, so a wrong password fails instead of
        // waiting for another attempt.
    }
    let output = child
        .wait_with_output()
        .await
        .map_err(|e| format!("sudo failed: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&output.stderr);
    if err.contains("not in the sudoers") || err.contains("may not run sudo") {
        Err("your user isn't allowed to use sudo".into())
    } else {
        Err("sudo didn't accept that password".into())
    }
}

/// Overwrites a secret in place, in a way the optimizer won't drop.
fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, exclusive reference to a byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_zeroes() {
        let mut secret = b"hunter2\n".to_vec();
        wipe(&mut secret);
        assert!(secret.iter().all(|&b| b == 0));
    }
}
