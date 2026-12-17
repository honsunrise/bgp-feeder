use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::prefix::PrefixSet;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("snapshot IO error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("snapshot JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("snapshot blocking task failed: {0}")]
    Task(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskSnapshot {
    pub updated_unix: u64,
    #[serde(default)]
    pub policy_fingerprint: String,
    pub prefixes: PrefixSet,
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub async fn load_snapshot(path: &Path) -> Result<Option<DiskSnapshot>, SnapshotError> {
    let raw = match tokio::fs::read_to_string(path).await {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(SnapshotError::Io {
                path: path.display().to_string(),
                source,
            });
        },
    };
    let snap: DiskSnapshot = serde_json::from_str(&raw)?;
    Ok(Some(snap))
}

pub async fn save_snapshot(
    path: &Path,
    prefixes: &PrefixSet,
    policy_fingerprint: &str,
) -> Result<(), SnapshotError> {
    let snap = DiskSnapshot {
        updated_unix: now_unix(),
        policy_fingerprint: policy_fingerprint.to_string(),
        prefixes: prefixes.clone(),
    };
    let body = serde_json::to_vec(&snap)?;
    let path = path.to_path_buf();

    tokio::task::spawn_blocking(move || save_snapshot_blocking(&path, &body))
        .await
        .map_err(|err| SnapshotError::Task(err.to_string()))?
}

fn save_snapshot_blocking(path: &Path, body: &[u8]) -> Result<(), SnapshotError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent).map_err(|source| SnapshotError::Io {
        path: parent.display().to_string(),
        source,
    })?;

    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("snapshot");
    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = parent.join(format!(".{file_name}.{pid}.{nanos}.{seq}.tmp"));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(body)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(source) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(SnapshotError::Io {
            path: tmp.display().to_string(),
            source,
        });
    }

    if let Err(source) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(SnapshotError::Io {
            path: path.display().to_string(),
            source,
        });
    }

    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SourceStatus {
    pub ok: bool,
    pub ipv4_count: usize,
    pub ipv6_count: usize,
    pub asn_count: usize,
    pub last_updated_unix: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PeerStatus {
    pub state: String,
    pub remote_addr: String,
    pub remote_asn: u32,
    pub advertised_ipv4: usize,
    pub advertised_ipv6: usize,
    pub last_transition_unix: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct StreamStatus {
    pub enabled: bool,
    pub connected: bool,
    pub subscribed: bool,
    pub tracked_asns: usize,
    pub overlay_ipv4: usize,
    pub overlay_ipv6: usize,
    pub messages_received: u64,
    pub announcements_applied: u64,
    pub withdrawals_applied: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FeederStatus {
    pub active_ipv4: usize,
    pub active_ipv6: usize,
    pub last_recompute_unix: u64,
    pub last_recompute_error: Option<String>,
    pub sources: BTreeMap<String, SourceStatus>,
    pub peers: BTreeMap<String, PeerStatus>,
    pub stream: StreamStatus,
}
