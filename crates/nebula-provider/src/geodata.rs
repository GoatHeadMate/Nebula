//! Remote `GeoIP.mmdb` and `geosite.dat` updater with HTTP redirect following,
//! ETag (`304 Not Modified`) caching, integrity validation, and atomic writes.

use std::path::Path;
use std::time::Duration;

use nebula_config::GeoDataConfig;
use nebula_core::Result;
use nebula_router::GeoIpDb;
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
    tokio::fs::create_dir_all(dir).await?;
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
            validate_geosite_dat_wire,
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

/// Lightweight protobuf wire validation for `geosite.dat` without compiling every regex/trie.
fn validate_geosite_dat_wire(bytes: &[u8]) -> Result<()> {
    fn read_varint(buf: &[u8], cur: &mut usize) -> Result<u64> {
        let mut val = 0u64;
        let mut shift = 0u32;
        loop {
            let b = *buf
                .get(*cur)
                .ok_or_else(|| nebula_core::NebulaError::Route("truncated geosite.dat".into()))?;
            *cur += 1;
            val |= u64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(val);
            }
            shift += 7;
            if shift >= 64 {
                return Err(nebula_core::NebulaError::Route(
                    "invalid varint in geosite.dat".into(),
                ));
            }
        }
    }

    if bytes.is_empty() {
        return Err(nebula_core::NebulaError::Route("empty geosite.dat".into()));
    }
    let mut cur = 0usize;
    let mut entries = 0usize;
    while cur < bytes.len() {
        let tag = read_varint(bytes, &mut cur)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match wire {
            0 => {
                let _ = read_varint(bytes, &mut cur)?;
            }
            1 => {
                cur = cur.checked_add(8).filter(|&e| e <= bytes.len()).ok_or_else(|| {
                    nebula_core::NebulaError::Route("truncated fixed64 in geosite.dat".into())
                })?;
            }
            2 => {
                let len = usize::try_from(read_varint(bytes, &mut cur)?).map_err(|_| {
                    nebula_core::NebulaError::Route("length overflow in geosite.dat".into())
                })?;
                cur = cur.checked_add(len).filter(|&e| e <= bytes.len()).ok_or_else(|| {
                    nebula_core::NebulaError::Route("truncated field in geosite.dat".into())
                })?;
                if field == 1 {
                    entries += 1;
                }
            }
            5 => {
                cur = cur.checked_add(4).filter(|&e| e <= bytes.len()).ok_or_else(|| {
                    nebula_core::NebulaError::Route("truncated fixed32 in geosite.dat".into())
                })?;
            }
            _ => {
                return Err(nebula_core::NebulaError::Route(format!(
                    "invalid protobuf wire type {wire} in geosite.dat"
                )));
            }
        }
    }
    if entries == 0 {
        return Err(nebula_core::NebulaError::Route(
            "geosite.dat contains no site entries".into(),
        ));
    }
    Ok(())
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
        tokio::fs::read_to_string(&etag_path)
            .await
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
            atomic_write(target, &bytes).await?;
            if let Some(tag) = etag {
                let _ = atomic_write(&etag_path, tag.as_bytes()).await;
            }
            Ok((true, bytes.len()))
        }
    }
}
