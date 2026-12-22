//! Remote `GeoIP.mmdb` and `geosite.dat` updater with HTTP redirect following,
//! ETag (`304 Not Modified`) caching, integrity validation, and atomic writes.

use std::path::Path;
use std::time::Duration;

use nebula_config::GeoDataConfig;
use nebula_core::Result;
use nebula_router::{GeoIpDb, GeoSiteDb};
use serde::{Deserialize, Serialize};

use crate::fetcher::{FetchOutcome, atomic_write, fetch_bytes_with_etag};

/// Summary returned after running [`update_geodata`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoUpdateSummary {
    /// Target directory containing `GeoIP.mmdb` and `geosite.dat`.
    pub dir: String,
    /// Whether `GeoIP.mmdb` was updated with fresh bytes.
    pub geoip_updated: bool,
    /// Size of the newly written `GeoIP.mmdb` bytes (0 if unchanged/skipped).
    pub geoip_bytes: usize,
    /// Whether `geosite.dat` was updated with fresh bytes.
    pub geosite_updated: bool,
    /// Size of the newly written `geosite.dat` bytes (0 if unchanged/skipped).
    pub geosite_bytes: usize,
}

/// Downloads, validates, and atomically persists `GeoIP.mmdb` and `geosite.dat` into `dir`.
///
/// Corrupt or truncated responses fail validation and never overwrite existing database files.
pub async fn update_geodata(dir: &Path, cfg: &GeoDataConfig) -> Result<GeoUpdateSummary> {
    std::fs::create_dir_all(dir)?;
    let wait = Duration::from_secs(cfg.timeout_secs.max(5));

    let (geoip_updated, geoip_bytes) = if cfg.geoip_url.trim().is_empty() {
        (false, 0)
    } else {
        update_one(
            dir.join("GeoIP.mmdb").as_path(),
            &cfg.geoip_url,
            wait,
            |b| GeoIpDb::from_bytes(b.to_vec()).map(|_| ()),
        )
        .await?
    };

    let (geosite_updated, geosite_bytes) = if cfg.geosite_url.trim().is_empty() {
        (false, 0)
    } else {
        update_one(
            dir.join("geosite.dat").as_path(),
            &cfg.geosite_url,
            wait,
            |b| GeoSiteDb::from_dat_bytes(b).map(|_| ()),
        )
        .await?
    };

    Ok(GeoUpdateSummary {
        dir: dir.display().to_string(),
        geoip_updated,
        geoip_bytes,
        geosite_updated,
        geosite_bytes,
    })
}

async fn update_one<F>(
    target: &Path,
    url: &str,
    wait: Duration,
    validate: F,
) -> Result<(bool, usize)>
where
    F: FnOnce(&[u8]) -> Result<()>,
{
    let etag_path = target.with_extension(format!(
        "{}.etag",
        target.extension().and_then(|s| s.to_str()).unwrap_or("dat")
    ));
    let stored_etag = if target.exists() && etag_path.exists() {
        std::fs::read_to_string(&etag_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    match fetch_bytes_with_etag(url, stored_etag.as_deref(), false, wait).await? {
        FetchOutcome::NotModified => Ok((false, 0)),
        FetchOutcome::Updated { bytes, etag } => {
            validate(&bytes)?;
            atomic_write(target, &bytes)?;
            if let Some(tag) = etag {
                let _ = atomic_write(&etag_path, tag.as_bytes());
            }
            Ok((true, bytes.len()))
        }
    }
}
