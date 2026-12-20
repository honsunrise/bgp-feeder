use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use ipnet::IpNet;

use crate::config::{
    AddressFamily,
    BgpConfig,
    Config,
    ConfigError,
    DynamicPeerConfig,
    HttpConfig,
    RuleAction,
    SafetyConfig,
    SnapshotConfig,
    SourceConfig,
    SourceKind,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresetKind {
    RouterOs,
    Frr,
    Bird,
    OpenWrt,
    Minimal,
}

impl PresetKind {
    pub const ALL: [Self; 5] = [
        Self::RouterOs,
        Self::Frr,
        Self::Bird,
        Self::OpenWrt,
        Self::Minimal,
    ];
}

pub fn render_preset(preset: PresetKind) -> &'static str {
    match preset {
        PresetKind::RouterOs => PRESET_ROUTEROS,
        PresetKind::Frr => PRESET_FRR,
        PresetKind::Bird => PRESET_BIRD,
        PresetKind::OpenWrt => PRESET_OPENWRT,
        PresetKind::Minimal => PRESET_MINIMAL,
    }
}

pub struct QuickstartParams {
    pub local_asn: u32,
    pub router_id: Ipv4Addr,
    pub ipv4_next_hop: Option<Ipv4Addr>,
    pub ipv6_next_hop: Option<Ipv6Addr>,
    pub listen: SocketAddr,
    pub allowed_cidrs: Vec<IpNet>,
    pub remote_asn: u32,
    pub country: String,
    pub http_listen: Option<SocketAddr>,
    pub snapshot_path: PathBuf,
    pub refresh_interval_secs: u64,
    pub max_sessions: usize,
    pub min_ipv4_prefixes: usize,
    pub min_ipv6_prefixes: usize,
}

pub fn build_quickstart_config(params: QuickstartParams) -> Result<Config, ConfigError> {
    let mut families = Vec::new();
    if params.ipv4_next_hop.is_some() {
        families.push(AddressFamily::Ipv4);
    }
    if params.ipv6_next_hop.is_some() {
        families.push(AddressFamily::Ipv6);
    }
    let country = params.country.trim().to_ascii_uppercase();
    if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(ConfigError::Validation(format!(
            "quickstart country must be a 2-letter ISO code, got '{}'",
            params.country
        )));
    }

    let allowed_cidrs = if params.allowed_cidrs.is_empty() {
        let mut defaults = Vec::new();
        if params.ipv4_next_hop.is_some() {
            defaults.push("0.0.0.0/0".parse().expect("valid ipv4 default"));
        }
        if params.ipv6_next_hop.is_some() {
            defaults.push("::/0".parse().expect("valid ipv6 default"));
        }
        defaults
    } else {
        params.allowed_cidrs
    };

    let sources = vec![SourceConfig {
        name: format!("apnic-{}", country.to_ascii_lowercase()),
        action: RuleAction::Include,
        refresh_interval_secs: params.refresh_interval_secs,
        kind: SourceKind::Apnic {
            url: "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest".into(),
            country,
            include_ipv4: params.ipv4_next_hop.is_some(),
            include_ipv6: params.ipv6_next_hop.is_some(),
        },
    }];

    let cfg = Config {
        bgp: BgpConfig {
            router_id: params.router_id,
            local_asn: params.local_asn,
            hold_time_secs: 90,
            listen: Some(params.listen),
            peers: Vec::new(),
            dynamic_peers: vec![DynamicPeerConfig {
                name: "quickstart".into(),
                allowed_cidrs,
                remote_asn: params.remote_asn,
                ipv4_next_hop: params.ipv4_next_hop,
                ipv6_next_hop: params.ipv6_next_hop,
                families,
                max_sessions: params.max_sessions,
            }],
        },
        safety: SafetyConfig {
            min_ipv4_prefixes: params.min_ipv4_prefixes,
            min_ipv6_prefixes: params.min_ipv6_prefixes,
            ..SafetyConfig::default()
        },
        snapshot: SnapshotConfig {
            path: params.snapshot_path,
        },
        http: HttpConfig {
            listen: params.http_listen,
        },
        sources,
        stream: None,
    };

    cfg.validate()?;
    Ok(cfg)
}

const PRESET_ROUTEROS: &str = r#"# bgp-feeder preset: RouterOS v7 (dual-stack active eBGP + RIPE RIS Live)
#
# Matching RouterOS v7 snippet:
#   /routing/filter/rule/add chain=cn-v4-in rule="if (dst == 0.0.0.0/0 || dst-len > 24) { reject; } set gw pppoe-out1; accept;"
#   /routing/filter/rule/add chain=cn-v6-in rule="if (dst == ::/0 || dst-len > 48) { reject; } set gw pppoe-out1; accept;"
#   /routing/bgp/connection/add name=cn-bgp-v4 instance=default local.role=ebgp-peer \
#     remote.address=192.0.2.2 remote.as=64563 routing-table=main afi=ip input.filter=cn-v4-in
#   /routing/bgp/connection/add name=cn-bgp-v6 instance=default local.role=ebgp-peer \
#     remote.address=2001:db8::2 remote.as=64563 routing-table=main afi=ipv6 input.filter=cn-v6-in

[bgp]
router_id = "192.0.2.2"
local_asn = 64563
hold_time_secs = 90

[[bgp.peers]]
name = "routeros-v4"
remote_addr = "192.0.2.1:179"
remote_asn = 64561
mode = "active"
ipv4_next_hop = "192.0.2.2"
families = ["ipv4"]

[[bgp.peers]]
name = "routeros-v6"
remote_addr = "[2001:db8::1]:179"
remote_asn = 64561
mode = "active"
ipv6_next_hop = "2001:db8::2"
families = ["ipv6"]

[safety]
reject_default = true
reject_bogon = true
min_ipv4_prefixes = 3000
min_ipv6_prefixes = 800
max_ipv4_prefix_len = 24
max_ipv6_prefix_len = 48

[snapshot]
path = "/data/snapshot.json"

[http]
listen = "0.0.0.0:8080"

[[sources]]
name = "apnic-cn"
type = "apnic"
action = "include"
url = "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest"
country = "CN"
include_ipv4 = false
include_ipv6 = false
refresh_interval_secs = 21600

[[sources]]
name = "metacubex-cn"
type = "cidr_list"
action = "include"
url = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.list"
refresh_interval_secs = 21600

[stream]
enabled = true
url = "wss://ris-live.ripe.net/v1/ws/?client=bgp-feeder"
host = "rrc00.ripe.net"
use_apnic_asns_from = "apnic-cn"
exclude_asns = [45102, 142111]
trusted_transit_asns = [
  4134, 4809, 4812, 4847, 23724,
  4837, 9929, 4808, 17621, 17622, 17623, 17816,
  9808, 9394, 24400, 56040, 56041, 56042, 56044, 56046, 56047, 56048,
  4538, 23910, 23911,
  7497,
]
allow_withdrawals = false
debounce_secs = 10
overlay_ttl_secs = 86400
max_overlay_prefixes = 4096
"#;

const PRESET_FRR: &str = r#"# bgp-feeder preset: FRRouting (dynamic passive listener accepting any ASN in allowed_cidrs)
#
# Matching FRR snippet:
#   router bgp 64561
#    bgp router-id 192.0.2.1
#    neighbor 192.0.2.2 remote-as 64563
#    address-family ipv4 unicast
#     neighbor 192.0.2.2 activate
#    exit-address-family

[bgp]
router_id = "192.0.2.2"
local_asn = 64563
hold_time_secs = 90
listen = "[::]:179"

[[bgp.dynamic_peers]]
name = "frr-clients"
allowed_cidrs = ["192.0.2.0/24", "2001:db8::/32"]
remote_asn = 0
ipv4_next_hop = "192.0.2.2"
ipv6_next_hop = "2001:db8::2"
families = ["ipv4", "ipv6"]
max_sessions = 32

[safety]
reject_default = true
reject_bogon = true
min_ipv4_prefixes = 3000
min_ipv6_prefixes = 800
max_ipv4_prefix_len = 24
max_ipv6_prefix_len = 48

[snapshot]
path = "/data/snapshot.json"

[http]
listen = "0.0.0.0:8080"

[[sources]]
name = "apnic-cn"
type = "apnic"
action = "include"
url = "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest"
country = "CN"
include_ipv4 = true
include_ipv6 = true
refresh_interval_secs = 21600
"#;

const PRESET_BIRD: &str = r#"# bgp-feeder preset: BIRD 2 (passive eBGP speaker)
#
# Matching BIRD 2 snippet:
#   protocol bgp cn_feeder {
#       local as 64561;
#       neighbor 192.0.2.2 as 64563;
#       ipv4 { import all; export none; };
#       ipv6 { import all; export none; };
#   }

[bgp]
router_id = "192.0.2.2"
local_asn = 64563
hold_time_secs = 90
listen = "0.0.0.0:179"

[[bgp.peers]]
name = "bird-router"
remote_addr = "192.0.2.1:179"
remote_asn = 64561
mode = "passive"
ipv4_next_hop = "192.0.2.2"
ipv6_next_hop = "2001:db8::2"
families = ["ipv4", "ipv6"]

[safety]
reject_default = true
reject_bogon = true
min_ipv4_prefixes = 3000
min_ipv6_prefixes = 800
max_ipv4_prefix_len = 24
max_ipv6_prefix_len = 48

[snapshot]
path = "/data/snapshot.json"

[http]
listen = "0.0.0.0:8080"

[[sources]]
name = "apnic-cn"
type = "apnic"
action = "include"
url = "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest"
country = "CN"
include_ipv4 = true
include_ipv6 = true
refresh_interval_secs = 21600
"#;

const PRESET_OPENWRT: &str = r#"# bgp-feeder preset: OpenWrt (FRR / BIRD2 peer over LAN)

[bgp]
router_id = "192.0.2.2"
local_asn = 64563
hold_time_secs = 90
listen = "0.0.0.0:179"

[[bgp.dynamic_peers]]
name = "openwrt-lan"
allowed_cidrs = ["192.0.2.0/24"]
remote_asn = 0
ipv4_next_hop = "192.0.2.2"
families = ["ipv4"]
max_sessions = 16

[safety]
reject_default = true
reject_bogon = true
min_ipv4_prefixes = 3000
max_ipv4_prefix_len = 24

[snapshot]
path = "/data/snapshot.json"

[http]
listen = "0.0.0.0:8080"

[[sources]]
name = "metacubex-cn"
type = "cidr_list"
action = "include"
url = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.list"
refresh_interval_secs = 21600
"#;

const PRESET_MINIMAL: &str = r#"# bgp-feeder preset: minimal dynamic passive IPv4 feeder

[bgp]
router_id = "192.0.2.2"
local_asn = 64563
listen = "0.0.0.0:179"

[[bgp.dynamic_peers]]
name = "any-peer"
allowed_cidrs = ["0.0.0.0/0"]
remote_asn = 0
ipv4_next_hop = "192.0.2.2"
families = ["ipv4"]

[safety]
reject_default = true
reject_bogon = true
min_ipv4_prefixes = 100
max_ipv4_prefix_len = 24

[snapshot]
path = "/tmp/bgp-feeder-snapshot.json"

[[sources]]
name = "apnic-cn"
type = "apnic"
action = "include"
url = "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest"
country = "CN"
include_ipv4 = true
include_ipv6 = false
"#;
