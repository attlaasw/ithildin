//! The settings file, `~/.config/ithildin/config.json` (platform
//! equivalent elsewhere). Written readable by the user
//! only.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::privacy::Mode;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privacy: Option<Mode>,
}

fn path() -> Option<PathBuf> {
    directories::ProjectDirs::from("", "", "ithildin").map(|d| d.config_dir().join("config.json"))
}

pub fn load() -> Config {
    path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Reads the file, applies `change`, writes it back.
pub fn update(change: impl FnOnce(&mut Config)) -> Result<(), String> {
    let path = path().ok_or("no config directory available")?;
    let mut config = load();
    change(&mut config);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let text = serde_json::to_string_pretty(&config).map_err(|e| e.to_string())?;
    write_private(&path, &text).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

#[cfg(unix)]
fn write_private(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    // An existing file keeps its old mode on open; tighten it too.
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    file.write_all(text.as_bytes())
}

#[cfg(not(unix))]
fn write_private(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    std::fs::write(path, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for mode in [Mode::Tor, Mode::Direct, Mode::Proxy("socks5h://h:1".into())] {
            let config = Config {
                privacy: Some(mode.clone()),
            };
            let text = serde_json::to_string(&config).unwrap();
            let back: Config = serde_json::from_str(&text).unwrap();
            assert_eq!(back.privacy, Some(mode));
        }
        // Keys this version doesn't know are ignored.
        let old: Config =
            serde_json::from_str(r#"{"privacy":"direct","radar_token":"x"}"#).unwrap();
        assert_eq!(old.privacy, Some(Mode::Direct));
    }
}
