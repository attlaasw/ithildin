//! Offline IP geolocation and ASN lookups from the DB-IP Lite databases
//! (CC BY 4.0, <https://db-ip.com>).
//!
//! Nothing here touches the network at startup: existing databases are
//! loaded from the user data directory, and the download (≈65 MB) only
//! starts when the user asks for it from a tool tab. Lookups are local
//! memory-mapped reads, so geolocating an address never phones out.

use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::write::GzDecoder;
use futures::StreamExt;
use maxminddb::{Mmap, Reader, geoip2};

/// Required attribution for DB-IP Lite data.
pub const ATTRIBUTION: &str = "IP geolocation by DB-IP (db-ip.com), CC BY 4.0";

const CITY_FILE: &str = "dbip-city-lite.mmdb";
const ASN_FILE: &str = "dbip-asn-lite.mmdb";

/// Where the databases live and what's currently happening with them.
#[derive(Debug, Clone)]
pub enum Status {
    /// No databases yet; a download is needed.
    Missing,
    Downloading {
        file: &'static str,
        done: u64,
        total: Option<u64>,
    },
    Ready {
        /// The DB-IP release, e.g. "2026-12".
        release: String,
    },
    Failed(String),
}

/// What the databases know about an address.
#[derive(Debug, Clone, Default)]
pub struct GeoInfo {
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
}

impl GeoInfo {
    /// "Paris, Île-de-France, France" with whatever parts are known.
    pub fn place(&self) -> Option<String> {
        let parts: Vec<&str> = [&self.city, &self.region, &self.country]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        (!parts.is_empty()).then(|| parts.join(", "))
    }

    /// "Paris, FR" for compact tables.
    pub fn short_place(&self) -> Option<String> {
        match (&self.city, &self.country_code) {
            (Some(city), Some(cc)) => Some(format!("{city}, {cc}")),
            (None, Some(cc)) => Some(cc.clone()),
            (Some(city), None) => Some(city.clone()),
            (None, None) => None,
        }
    }

    pub fn coords(&self) -> Option<(f64, f64)> {
        Some((self.lat?, self.lon?))
    }
}

struct Databases {
    city: Reader<Mmap>,
    asn: Reader<Mmap>,
}

struct State {
    status: Status,
    dbs: Option<Arc<Databases>>,
}

static STATE: LazyLock<RwLock<State>> = LazyLock::new(|| {
    RwLock::new(State {
        status: Status::Missing,
        dbs: None,
    })
});

pub fn status() -> Status {
    match STATE.read() {
        Ok(s) => s.status.clone(),
        Err(_) => Status::Failed("internal error".into()),
    }
}

fn set_status(status: Status) {
    if let Ok(mut s) = STATE.write() {
        s.status = status;
    }
}

/// `~/.local/share/ithildin` on Linux (and the platform equivalent).
pub fn data_dir() -> Option<PathBuf> {
    directories::ProjectDirs::from("", "", "ithildin").map(|d| d.data_dir().to_path_buf())
}

/// Loads previously downloaded databases, if any. No network access.
pub fn init() {
    let Some(dir) = data_dir() else {
        set_status(Status::Failed("no user data directory available".into()));
        return;
    };
    if !dir.join(CITY_FILE).exists() || !dir.join(ASN_FILE).exists() {
        return;
    }
    match open(&dir) {
        Ok(dbs) => install(dbs, &dir),
        Err(e) => set_status(Status::Failed(e)),
    }
}

fn open(dir: &Path) -> Result<Databases, String> {
    // SAFETY: the files are only ever replaced by renaming a new file over
    // them (see `download_one`), never modified in place, so the mapped
    // contents can't change underneath the reader.
    let city = unsafe { Reader::open_mmap(dir.join(CITY_FILE)) }
        .map_err(|e| format!("city database unreadable: {e}"))?;
    let asn = unsafe { Reader::open_mmap(dir.join(ASN_FILE)) }
        .map_err(|e| format!("ASN database unreadable: {e}"))?;
    Ok(Databases { city, asn })
}

fn install(dbs: Databases, dir: &Path) {
    let release = fs::read_to_string(dir.join("release"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());
    if let Ok(mut s) = STATE.write() {
        s.dbs = Some(Arc::new(dbs));
        s.status = Status::Ready { release };
    }
}

/// Looks up `ip` offline. `None` if the databases aren't loaded.
pub fn lookup(ip: IpAddr) -> Option<GeoInfo> {
    let dbs = STATE.read().ok()?.dbs.clone()?;
    let mut info = GeoInfo::default();
    if let Ok(result) = dbs.city.lookup(ip)
        && let Ok(Some(city)) = result.decode::<geoip2::City>()
    {
        info.country = city.country.names.english.map(String::from);
        info.country_code = city.country.iso_code.map(String::from);
        info.region = city
            .subdivisions
            .first()
            .and_then(|s| s.names.english)
            .map(String::from);
        info.city = city.city.names.english.map(String::from);
        info.lat = city.location.latitude;
        info.lon = city.location.longitude;
    }
    if let Ok(result) = dbs.asn.lookup(ip)
        && let Ok(Some(asn)) = result.decode::<geoip2::Asn>()
    {
        info.asn = asn.autonomous_system_number;
        info.as_org = asn.autonomous_system_organization.map(String::from);
    }
    Some(info)
}

/// Starts downloading the databases in the background, unless a download
/// is already running. Progress shows up in [`status`].
pub fn start_download() {
    if let Ok(mut s) = STATE.write() {
        if matches!(s.status, Status::Downloading { .. }) {
            return;
        }
        s.status = Status::Downloading {
            file: "starting",
            done: 0,
            total: None,
        };
    }
    tokio::spawn(async {
        match download().await {
            Ok(()) => {}
            Err(e) => set_status(Status::Failed(e)),
        }
    });
}

async fn download() -> Result<(), String> {
    let dir = data_dir().ok_or("no user data directory available")?;
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let client = crate::net::http_client(reqwest::redirect::Policy::limited(5))?;

    // DB-IP publishes monthly; early in a month the new file may not be up
    // yet, so fall back to last month's.
    let (y, m) = year_month(SystemTime::now());
    let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    let mut last_error = String::new();
    for release in [format!("{y:04}-{m:02}"), format!("{py:04}-{pm:02}")] {
        match download_release(&client, &dir, &release).await {
            Ok(()) => {
                fs::write(dir.join("release"), &release)
                    .map_err(|e| format!("cannot write release note: {e}"))?;
                let dbs = open(&dir)?;
                install(dbs, &dir);
                return Ok(());
            }
            Err(e) => last_error = e,
        }
    }
    Err(last_error)
}

async fn download_release(
    client: &reqwest::Client,
    dir: &Path,
    release: &str,
) -> Result<(), String> {
    for (kind, file, label) in [
        ("asn", ASN_FILE, "ASN database"),
        ("city", CITY_FILE, "city database"),
    ] {
        let url = format!("https://download.db-ip.com/free/dbip-{kind}-lite-{release}.mmdb.gz");
        download_one(client, &url, &dir.join(file), label).await?;
    }
    Ok(())
}

/// Streams a gzipped file to `<dest>.part`, checks that it opens as a
/// database, then renames it into place.
async fn download_one(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    label: &'static str,
) -> Result<(), String> {
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|e| crate::net::request_error("download", &e))?;
    if !response.status().is_success() {
        return Err(format!(
            "download failed: {url} returned {}",
            response.status()
        ));
    }
    let total = response.content_length();
    let part = dest.with_extension("mmdb.part");
    let file = File::create(&part).map_err(|e| format!("cannot write {}: {e}", part.display()))?;
    let mut gunzip = GzDecoder::new(file);
    let mut done = 0u64;
    let mut body = response.bytes_stream();
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(|e| format!("download interrupted: {e}"))?;
        gunzip
            .write_all(&chunk)
            .map_err(|e| format!("cannot unpack {label}: {e}"))?;
        done += chunk.len() as u64;
        set_status(Status::Downloading {
            file: label,
            done,
            total,
        });
    }
    let file = gunzip
        .finish()
        .map_err(|e| format!("cannot unpack {label}: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("cannot write {label}: {e}"))?;
    drop(file);

    // Refuse to install anything that isn't a readable database.
    // SAFETY: `part` is complete and nothing writes to it any more.
    unsafe { Reader::open_mmap(&part) }.map_err(|e| {
        let _ = fs::remove_file(&part);
        format!("downloaded {label} is not a valid database: {e}")
    })?;
    fs::rename(&part, dest).map_err(|e| format!("cannot install {label}: {e}"))
}

/// The current UTC (year, month), from days since the epoch (Howard
/// Hinnant's civil-from-days algorithm).
fn year_month(now: SystemTime) -> (i64, u32) {
    let secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn civil_dates() {
        let at = |secs: u64| year_month(UNIX_EPOCH + Duration::from_secs(secs));
        assert_eq!(at(0), (1970, 1));
        assert_eq!(at(951_782_400), (2000, 2)); // 2000-02-29
        assert_eq!(at(1_798_675_200), (2026, 12)); // 2026-12-31
        assert_eq!(at(1_798_761_600), (2027, 1)); // 2027-01-01
    }

    #[test]
    fn place_formatting() {
        let info = GeoInfo {
            city: Some("Paris".into()),
            country: Some("France".into()),
            country_code: Some("FR".into()),
            ..GeoInfo::default()
        };
        assert_eq!(info.place().as_deref(), Some("Paris, France"));
        assert_eq!(info.short_place().as_deref(), Some("Paris, FR"));
        assert_eq!(GeoInfo::default().place(), None);
    }
}
