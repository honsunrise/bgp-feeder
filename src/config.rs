use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;
use tokio::sync::Semaphore;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid config: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub bgp: BgpConfig,
    #[serde(default)]
    pub safety: SafetyConfig,
    #[serde(default)]
    pub snapshot: SnapshotConfig,
    #[serde(default)]
    pub http: HttpConfig,
    pub sources: Vec<SourceConfig>,
    #[serde(default)]
    pub stream: Option<RisLiveConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BgpConfig {
    pub router_id: Ipv4Addr,
    pub local_asn: u32,
    #[serde(default = "default_hold_time")]
    pub hold_time_secs: u16,
    #[serde(default)]
    pub listen: Option<SocketAddr>,
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
    #[serde(default)]
    pub dynamic_peers: Vec<DynamicPeerConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    pub name: String,
    pub remote_addr: SocketAddr,
    /// In passive mode, 0 accepts any valid non-zero eBGP ASN advertised in BGP OPEN.
    #[serde(default)]
    pub remote_asn: u32,
    #[serde(default)]
    pub mode: PeerMode,
    #[serde(default)]
    pub ipv4_next_hop: Option<Ipv4Addr>,
    #[serde(default)]
    pub ipv6_next_hop: Option<Ipv6Addr>,
    #[serde(default = "default_families")]
    pub families: Vec<AddressFamily>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicPeerConfig {
    pub name: String,
    pub allowed_cidrs: Vec<IpNet>,
    /// 0 accepts any valid non-zero eBGP ASN advertised in BGP OPEN.
    #[serde(default)]
    pub remote_asn: u32,
    #[serde(default)]
    pub ipv4_next_hop: Option<Ipv4Addr>,
    #[serde(default)]
    pub ipv6_next_hop: Option<Ipv6Addr>,
    #[serde(default = "default_families")]
    pub families: Vec<AddressFamily>,
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerMode {
    #[default]
    Active,
    Passive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    #[default]
    Include,
    Exclude,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceConfig {
    pub name: String,
    pub action: RuleAction,
    pub refresh_interval_secs: u64,
    pub kind: SourceKind,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SourceKind {
    Apnic {
        url: String,
        country: String,
        include_ipv4: bool,
        include_ipv6: bool,
    },
    CidrList {
        url: String,
    },
    Inline {
        prefixes: Vec<IpNet>,
    },
}

// Explicit tagged enum avoids #[serde(flatten)] so deny_unknown_fields catches typos cleanly.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum RawSourceConfig {
    Apnic {
        name: String,
        #[serde(default)]
        action: RuleAction,
        #[serde(default = "default_refresh_secs")]
        refresh_interval_secs: u64,
        url: String,
        country: String,
        #[serde(default = "default_true")]
        include_ipv4: bool,
        #[serde(default = "default_true")]
        include_ipv6: bool,
    },
    CidrList {
        name: String,
        #[serde(default)]
        action: RuleAction,
        #[serde(default = "default_refresh_secs")]
        refresh_interval_secs: u64,
        url: String,
    },
    Inline {
        name: String,
        #[serde(default)]
        action: RuleAction,
        #[serde(default = "default_refresh_secs")]
        refresh_interval_secs: u64,
        prefixes: Vec<IpNet>,
    },
}

impl<'de> Deserialize<'de> for SourceConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawSourceConfig::deserialize(deserializer)?;
        Ok(match raw {
            RawSourceConfig::Apnic {
                name,
                action,
                refresh_interval_secs,
                url,
                country,
                include_ipv4,
                include_ipv6,
            } => Self {
                name,
                action,
                refresh_interval_secs,
                kind: SourceKind::Apnic {
                    url,
                    country,
                    include_ipv4,
                    include_ipv6,
                },
            },
            RawSourceConfig::CidrList {
                name,
                action,
                refresh_interval_secs,
                url,
            } => Self {
                name,
                action,
                refresh_interval_secs,
                kind: SourceKind::CidrList { url },
            },
            RawSourceConfig::Inline {
                name,
                action,
                refresh_interval_secs,
                prefixes,
            } => Self {
                name,
                action,
                refresh_interval_secs,
                kind: SourceKind::Inline { prefixes },
            },
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RisLiveConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_ris_live_url")]
    pub url: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub path_regex: Option<String>,
    #[serde(default)]
    pub asns: Vec<u32>,
    #[serde(default)]
    pub use_apnic_asns_from: Option<String>,
    #[serde(default)]
    pub exclude_asns: Vec<u32>,
    #[serde(default)]
    pub trusted_transit_asns: Vec<u32>,
    #[serde(default)]
    pub prefixes: Vec<String>,
    #[serde(default)]
    pub allow_withdrawals: bool,
    #[serde(default = "default_debounce_secs")]
    pub debounce_secs: u64,
    #[serde(default = "default_overlay_ttl_secs")]
    pub overlay_ttl_secs: u64,
    #[serde(default = "default_max_overlay_prefixes")]
    pub max_overlay_prefixes: usize,
}

impl RisLiveConfig {
    pub fn has_allow_list(&self) -> bool {
        !self.asns.is_empty() || self.use_apnic_asns_from.is_some()
    }

    pub fn has_asn_filter(&self) -> bool {
        self.has_allow_list() || !self.exclude_asns.is_empty() || !self.trusted_transit_asns.is_empty()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyConfig {
    #[serde(default = "default_true")]
    pub reject_default: bool,
    #[serde(default = "default_true")]
    pub reject_bogon: bool,
    #[serde(default)]
    pub min_ipv4_prefixes: usize,
    #[serde(default)]
    pub min_ipv6_prefixes: usize,
    #[serde(default = "default_max_v4_len")]
    pub max_ipv4_prefix_len: u8,
    #[serde(default = "default_max_v6_len")]
    pub max_ipv6_prefix_len: u8,
    #[serde(default)]
    pub exclude_cidrs: Vec<IpNet>,
}

impl Default for SafetyConfig {
    fn default() -> Self {
        Self {
            reject_default: true,
            reject_bogon: true,
            min_ipv4_prefixes: 0,
            min_ipv6_prefixes: 0,
            max_ipv4_prefix_len: default_max_v4_len(),
            max_ipv6_prefix_len: default_max_v6_len(),
            exclude_cidrs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotConfig {
    #[serde(default = "default_snapshot_path")]
    pub path: PathBuf,
}

impl Default for SnapshotConfig {
    fn default() -> Self {
        Self {
            path: default_snapshot_path(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    #[serde(default)]
    pub listen: Option<SocketAddr>,
}

fn default_hold_time() -> u16 {
    90
}

fn default_families() -> Vec<AddressFamily> {
    vec![AddressFamily::Ipv4, AddressFamily::Ipv6]
}

fn default_max_sessions() -> usize {
    64
}

fn default_refresh_secs() -> u64 {
    21_600
}

fn default_true() -> bool {
    true
}

fn default_ris_live_url() -> String {
    "wss://ris-live.ripe.net/v1/ws/?client=bgp-feeder".to_string()
}

fn default_debounce_secs() -> u64 {
    5
}

fn default_overlay_ttl_secs() -> u64 {
    86_400
}

fn default_max_overlay_prefixes() -> usize {
    4096
}

fn default_max_v4_len() -> u8 {
    24
}

fn default_max_v6_len() -> u8 {
    48
}

fn default_snapshot_path() -> PathBuf {
    PathBuf::from("/data/snapshot.json")
}

pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

impl Config {
    pub async fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = tokio::fs::read_to_string(path)
            .await
            .map_err(|source| ConfigError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        let cfg: Self = toml::from_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn policy_fingerprint(&self) -> String {
        let stream_fp = self.stream.as_ref().filter(|s| s.enabled).map(|s| {
            serde_json::json!({
                "host": s.host,
                "path_regex": s.path_regex,
                "asns": s.asns,
                "use_apnic_asns_from": s.use_apnic_asns_from,
                "exclude_asns": s.exclude_asns,
                "trusted_transit_asns": s.trusted_transit_asns,
                "prefixes": s.prefixes,
            })
        });
        let payload = serde_json::json!({
            "sources": self.sources,
            "safety": self.safety,
            "stream": stream_fp,
        });
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        fnv1a_128_hex(&bytes)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.bgp.local_asn == 0 {
            return Err(ConfigError::Validation("bgp.local_asn must be non-zero".into()));
        }
        if self.bgp.hold_time_secs != 0 && self.bgp.hold_time_secs < 3 {
            return Err(ConfigError::Validation("bgp.hold_time_secs must be 0 or >= 3".into()));
        }
        if self.bgp.peers.is_empty() && self.bgp.dynamic_peers.is_empty() {
            return Err(ConfigError::Validation(
                "at least one entry in bgp.peers or bgp.dynamic_peers is required".into(),
            ));
        }
        let has_passive =
            self.bgp.peers.iter().any(|p| p.mode == PeerMode::Passive) || !self.bgp.dynamic_peers.is_empty();
        if has_passive && self.bgp.listen.is_none() {
            return Err(ConfigError::Validation(
                "bgp.listen is required when passive or dynamic peers are configured".into(),
            ));
        }

        let mut peer_names = HashSet::new();
        let mut passive_ips = HashSet::new();
        for peer in &self.bgp.peers {
            if peer.name.trim().is_empty() {
                return Err(ConfigError::Validation("peer name must not be empty".into()));
            }
            if !peer_names.insert(peer.name.clone()) {
                return Err(ConfigError::Validation(format!("duplicate peer name '{}'", peer.name)));
            }
            if peer.mode == PeerMode::Active && peer.remote_asn == 0 {
                return Err(ConfigError::Validation(format!(
                    "active peer '{}' remote_asn must be non-zero",
                    peer.name
                )));
            }
            if peer.remote_asn == self.bgp.local_asn {
                return Err(ConfigError::Validation(format!(
                    "peer '{}' remote_asn ({}) matches bgp.local_asn; only eBGP is supported",
                    peer.name, peer.remote_asn
                )));
            }
            if peer.mode == PeerMode::Passive {
                let ip = canonical_ip(peer.remote_addr.ip());
                if !passive_ips.insert(ip) {
                    return Err(ConfigError::Validation(format!(
                        "duplicate static passive peer IP '{ip}' on peer '{}'",
                        peer.name
                    )));
                }
            }
            validate_families_and_next_hops(
                &peer.name,
                &peer.families,
                peer.ipv4_next_hop,
                peer.ipv6_next_hop,
            )?;
        }

        for group in &self.bgp.dynamic_peers {
            if group.name.trim().is_empty() {
                return Err(ConfigError::Validation("dynamic peer group name must not be empty".into()));
            }
            if !peer_names.insert(group.name.clone()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate peer/dynamic_peer name '{}'",
                    group.name
                )));
            }
            if group.remote_asn == self.bgp.local_asn {
                return Err(ConfigError::Validation(format!(
                    "dynamic peer '{}' remote_asn ({}) matches bgp.local_asn; only eBGP is supported",
                    group.name, group.remote_asn
                )));
            }
            if group.allowed_cidrs.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "dynamic peer '{}' allowed_cidrs must not be empty",
                    group.name
                )));
            }
            if group.max_sessions == 0 || group.max_sessions > Semaphore::MAX_PERMITS {
                return Err(ConfigError::Validation(format!(
                    "dynamic peer '{}' max_sessions must be in 1..={}",
                    group.name,
                    Semaphore::MAX_PERMITS
                )));
            }
            validate_families_and_next_hops(
                &group.name,
                &group.families,
                group.ipv4_next_hop,
                group.ipv6_next_hop,
            )?;
        }

        if self.sources.is_empty() {
            return Err(ConfigError::Validation("sources must not be empty".into()));
        }
        let mut source_names = HashSet::new();
        for src in &self.sources {
            if src.name.trim().is_empty() {
                return Err(ConfigError::Validation("source name must not be empty".into()));
            }
            if !source_names.insert(src.name.clone()) {
                return Err(ConfigError::Validation(format!("duplicate source name '{}'", src.name)));
            }
        }

        if self.safety.max_ipv4_prefix_len > 32 {
            return Err(ConfigError::Validation("safety.max_ipv4_prefix_len must be <= 32".into()));
        }
        if self.safety.max_ipv6_prefix_len > 128 {
            return Err(ConfigError::Validation("safety.max_ipv6_prefix_len must be <= 128".into()));
        }
        if let Some(stream) = &self.stream
            && stream.enabled
        {
            if let Some(src_name) = &stream.use_apnic_asns_from {
                let found = self
                    .sources
                    .iter()
                    .any(|s| s.name == *src_name && matches!(s.kind, SourceKind::Apnic { .. }));
                if !found {
                    return Err(ConfigError::Validation(format!(
                        "stream.use_apnic_asns_from references unknown apnic source '{src_name}'"
                    )));
                }
            }
            if !stream.trusted_transit_asns.is_empty() && !stream.has_allow_list() {
                return Err(ConfigError::Validation(
                    "stream.trusted_transit_asns requires stream.asns or stream.use_apnic_asns_from".into(),
                ));
            }
        }
        Ok(())
    }
}

fn validate_families_and_next_hops(
    name: &str,
    families: &[AddressFamily],
    ipv4_next_hop: Option<Ipv4Addr>,
    ipv6_next_hop: Option<Ipv6Addr>,
) -> Result<(), ConfigError> {
    if families.is_empty() {
        return Err(ConfigError::Validation(format!(
            "peer '{name}' must enable at least one address family"
        )));
    }
    if families.contains(&AddressFamily::Ipv4) && ipv4_next_hop.is_none() {
        return Err(ConfigError::Validation(format!(
            "peer '{name}' enables ipv4 but ipv4_next_hop is unset"
        )));
    }
    if families.contains(&AddressFamily::Ipv6) && ipv6_next_hop.is_none() {
        return Err(ConfigError::Validation(format!(
            "peer '{name}' enables ipv6 but ipv6_next_hop is unset"
        )));
    }
    Ok(())
}

fn fnv1a_128_hex(data: &[u8]) -> String {
    const OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let mut hash = OFFSET;
    for &b in data {
        hash ^= u128::from(b);
        hash = hash.wrapping_mul(PRIME);
    }
    format!("{hash:032x}")
}
