use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bgp_feeder::bgp::spawn_bgp_peers;
use bgp_feeder::config::{Config, SourceConfig};
use bgp_feeder::http::spawn_http_server;
use bgp_feeder::prefix::{AsnSet, PrefixSet};
use bgp_feeder::preset::{PresetKind, QuickstartParams, build_quickstart_config, render_preset};
use bgp_feeder::rules::{RuleLayer, apply_safety, evaluate_rules};
use bgp_feeder::sources::{SourceData, fetch_source};
use bgp_feeder::state::{FeederStatus, SourceStatus, load_snapshot, now_unix, save_snapshot};
use bgp_feeder::stream::{AsnFilter, LiveOverlay, run_ris_live};
use bgp_feeder::tls::{build_http_client, install_default_crypto_provider};
use clap::{Args, Parser, Subcommand, ValueEnum};
use ipnet::IpNet;
use tokio::sync::{RwLock, mpsc, watch};
use tracing::{error, info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "bgp-feeder",
    version,
    about = "Lightweight unidirectional BGP-4/MP-BGP route feeder"
)]
struct Cli {
    #[arg(short, long, default_value = "/config/config.toml")]
    config: PathBuf,
    #[arg(long, global = true, help = "Validate config and exit")]
    check_config: bool,
    #[arg(
        long,
        global = true,
        help = "Fetch sources once, save snapshot, print summary, and exit"
    )]
    once: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a starter configuration file for a router platform
    Init(InitArgs),
    /// Run a dynamic passive BGP feeder directly from CLI flags without a TOML file
    Quickstart(QuickstartArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliPreset {
    Routeros,
    Frr,
    Bird,
    Openwrt,
    Minimal,
}

impl From<CliPreset> for PresetKind {
    fn from(value: CliPreset) -> Self {
        match value {
            CliPreset::Routeros => Self::RouterOs,
            CliPreset::Frr => Self::Frr,
            CliPreset::Bird => Self::Bird,
            CliPreset::Openwrt => Self::OpenWrt,
            CliPreset::Minimal => Self::Minimal,
        }
    }
}

#[derive(Debug, Args)]
struct InitArgs {
    #[arg(short, long, value_enum, default_value_t = CliPreset::Routeros)]
    preset: CliPreset,
    #[arg(short, long, help = "Write generated config to a file instead of stdout")]
    output: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct QuickstartArgs {
    #[arg(short = 'a', long, help = "Local BGP ASN")]
    asn: u32,
    #[arg(short = 'i', long, help = "Local BGP router ID (IPv4)")]
    router_id: Ipv4Addr,
    #[arg(short = 'n', long, help = "IPv4 NEXT_HOP advertised to peers")]
    next_hop: Option<Ipv4Addr>,
    #[arg(long, help = "Optional IPv6 NEXT_HOP advertised to peers")]
    ipv6_next_hop: Option<Ipv6Addr>,
    #[arg(
        short = 'l',
        long,
        default_value = "0.0.0.0:179",
        help = "Passive BGP listen address"
    )]
    listen: SocketAddr,
    #[arg(
        long = "allow",
        value_name = "CIDR",
        help = "Allowed peer CIDR (repeatable; defaults to any matching enabled family)"
    )]
    allowed_cidrs: Vec<IpNet>,
    #[arg(
        long,
        default_value_t = 0,
        help = "Expected eBGP peer ASN (0 accepts any non-zero ASN != local ASN)"
    )]
    remote_asn: u32,
    #[arg(long, default_value = "CN", help = "2-letter APNIC country code")]
    country: String,
    #[arg(long, help = "Optional HTTP status listen address (e.g. 0.0.0.0:8080)")]
    http: Option<SocketAddr>,
    #[arg(long, default_value = "/tmp/bgp-feeder-snapshot.json")]
    snapshot: PathBuf,
    #[arg(
        short = 't',
        long,
        default_value_t = 21600,
        help = "Source refresh interval in seconds"
    )]
    refresh_secs: u64,
    #[arg(long, default_value_t = 64, help = "Maximum concurrent dynamic BGP sessions")]
    max_sessions: usize,
    #[arg(long, help = "Minimum IPv4 prefix count safety floor")]
    min_ipv4: Option<usize>,
    #[arg(long, help = "Minimum IPv6 prefix count safety floor")]
    min_ipv6: Option<usize>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    install_default_crypto_provider();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Some(Command::Init(args)) => {
            if cli.check_config || cli.once {
                return Err("--check-config and --once cannot be combined with 'init'".into());
            }
            let content = render_preset(args.preset.into());
            if let Some(path) = args.output {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    tokio::fs::create_dir_all(parent).await?;
                }
                tokio::fs::write(&path, content).await?;
                info!(path = %path.display(), "wrote starter config");
            } else {
                print!("{content}");
            }
            Ok(())
        },
        Some(Command::Quickstart(args)) => {
            let is_cn = args.country.trim().eq_ignore_ascii_case("CN");
            let min_ipv4_prefixes = args.min_ipv4.unwrap_or(match args.next_hop {
                Some(_) if is_cn => 100,
                Some(_) => 1,
                None => 0,
            });
            let min_ipv6_prefixes = args.min_ipv6.unwrap_or(match args.ipv6_next_hop {
                Some(_) if is_cn => 10,
                Some(_) => 1,
                None => 0,
            });
            let cfg = build_quickstart_config(QuickstartParams {
                local_asn: args.asn,
                router_id: args.router_id,
                ipv4_next_hop: args.next_hop,
                ipv6_next_hop: args.ipv6_next_hop,
                listen: args.listen,
                allowed_cidrs: args.allowed_cidrs,
                remote_asn: args.remote_asn,
                country: args.country,
                http_listen: args.http,
                snapshot_path: args.snapshot,
                refresh_interval_secs: args.refresh_secs,
                max_sessions: args.max_sessions,
                min_ipv4_prefixes,
                min_ipv6_prefixes,
            })?;
            if cli.check_config {
                info!("quickstart config validation passed");
                return Ok(());
            }
            run_feeder(cfg, cli.once).await
        },
        None => {
            let cfg = Config::load(&cli.config).await?;
            if cli.check_config {
                info!(path = %cli.config.display(), "config validation passed");
                return Ok(());
            }
            run_feeder(cfg, cli.once).await
        },
    }
}

async fn run_feeder(cfg: Config, once: bool) -> Result<(), Box<dyn std::error::Error>> {
    let client = build_http_client(Duration::from_secs(60))?;

    let policy_fp = cfg.policy_fingerprint();
    let status = Arc::new(RwLock::new(FeederStatus::default()));
    let source_store: Arc<RwLock<BTreeMap<String, SourceData>>> = Arc::new(RwLock::new(BTreeMap::new()));
    let live_overlay = Arc::new(RwLock::new(LiveOverlay::default()));

    // Bootstrap from persisted disk snapshot only when policy fingerprint matches and current
    // safety rules pass.
    let initial_prefixes = match load_snapshot(&cfg.snapshot.path).await {
        Ok(Some(snap)) => {
            if snap.policy_fingerprint != policy_fp {
                warn!(
                    path = %cfg.snapshot.path.display(),
                    "ignoring cached snapshot: policy fingerprint changed"
                );
                PrefixSet::default()
            } else {
                match apply_safety(snap.prefixes, &cfg.safety) {
                    Ok(validated) => {
                        info!(
                            path = %cfg.snapshot.path.display(),
                            v4 = validated.v4.len(),
                            v6 = validated.v6.len(),
                            "loaded validated route snapshot"
                        );
                        validated
                    },
                    Err(err) => {
                        warn!(%err, "ignoring cached snapshot failing current safety policy");
                        PrefixSet::default()
                    },
                }
            }
        },
        Ok(None) => PrefixSet::default(),
        Err(err) => {
            warn!(%err, "failed to load cached snapshot; starting empty");
            PrefixSet::default()
        },
    };

    if once {
        for src in &cfg.sources {
            let data = fetch_source(&client, src).await?;
            info!(
                source = %src.name,
                v4 = data.prefixes.v4.len(),
                v6 = data.prefixes.v6.len(),
                asns = data.asns.len(),
                "fetched source"
            );
            source_store.write().await.insert(src.name.clone(), data);
        }
        let merged = recompute(&cfg, &source_store, &live_overlay, &status).await?;
        save_snapshot(&cfg.snapshot.path, &merged, &policy_fp).await?;
        info!(
            v4 = merged.v4.len(),
            v6 = merged.v6.len(),
            snapshot = %cfg.snapshot.path.display(),
            "one-shot build complete"
        );
        return Ok(());
    }

    {
        let mut st = status.write().await;
        st.active_ipv4 = initial_prefixes.v4.len();
        st.active_ipv6 = initial_prefixes.v6.len();
    }

    let (routes_tx, routes_rx) = watch::channel(Arc::new(initial_prefixes));
    let empty_sources = BTreeMap::new();
    let initial_filter = cfg
        .stream
        .as_ref()
        .map_or_else(AsnFilter::disabled, |s| build_stream_filter(s, &empty_sources));
    let (asn_tx, asn_rx) = watch::channel(Arc::new(initial_filter));
    let (recompute_tx, mut recompute_rx) = mpsc::channel::<()>(16);

    if let Some(http_addr) = cfg.http.listen {
        spawn_http_server(http_addr, Arc::clone(&status)).await?;
    }

    let _bound_bgp = spawn_bgp_peers(cfg.bgp.clone(), routes_rx, Arc::clone(&status)).await?;

    for src in cfg.sources.clone() {
        tokio::spawn(run_source_refresher(
            client.clone(),
            src,
            Arc::clone(&source_store),
            recompute_tx.clone(),
            Arc::clone(&status),
        ));
    }

    if let Some(stream_cfg) = cfg.stream.clone()
        && stream_cfg.enabled
    {
        tokio::spawn(run_ris_live(
            stream_cfg,
            cfg.safety.clone(),
            Arc::clone(&live_overlay),
            asn_rx,
            recompute_tx.clone(),
            Arc::clone(&status),
        ));
    }

    loop {
        tokio::select! {
            Some(()) = recompute_rx.recv() => {
                // Always refresh tracked ASN filter as soon as the referenced APNIC source lands.
                if let Some(stream_cfg) = &cfg.stream {
                    let guard = source_store.read().await;
                    let filter = build_stream_filter(stream_cfg, &guard);
                    drop(guard);
                    let _ = asn_tx.send(Arc::new(filter));
                }

                // Wait until every configured source has succeeded at least once before publishing,
                // preventing partial tables (e.g. include loaded before exclude) from leaking.
                let all_ready = {
                    let guard = source_store.read().await;
                    cfg.sources.iter().all(|s| guard.contains_key(&s.name))
                };
                if !all_ready {
                    info!("waiting for all configured sources to complete initial fetch before publishing");
                    continue;
                }

                match recompute(&cfg, &source_store, &live_overlay, &status).await {
                    Ok(merged) => {
                        if let Err(err) = save_snapshot(&cfg.snapshot.path, &merged, &policy_fp).await {
                            warn!(%err, "failed to save route snapshot");
                        }
                        let changed = **routes_tx.borrow() != merged;
                        if changed {
                            info!(v4 = merged.v4.len(), v6 = merged.v6.len(), "publishing updated prefix set");
                            let _ = routes_tx.send(Arc::new(merged));
                        }
                    }
                    Err(err) => {
                        warn!(%err, "skipping route publish due to rule safety check");
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {
                info!("received shutdown signal");
                break;
            }
        }
    }

    Ok(())
}

fn build_stream_filter(
    stream_cfg: &bgp_feeder::config::RisLiveConfig,
    store: &BTreeMap<String, SourceData>,
) -> AsnFilter {
    if !stream_cfg.has_asn_filter() {
        return AsnFilter::disabled();
    }
    let allow = stream_cfg.has_allow_list().then(|| {
        let mut combined: AsnSet = stream_cfg.asns.iter().copied().collect();
        if let Some(apnic_name) = &stream_cfg.use_apnic_asns_from
            && let Some(data) = store.get(apnic_name)
        {
            combined.extend_set(&data.asns);
        }
        combined
    });
    let exclude: AsnSet = stream_cfg.exclude_asns.iter().copied().collect();
    let trusted_transit: AsnSet = stream_cfg.trusted_transit_asns.iter().copied().collect();
    AsnFilter::new(allow, exclude, trusted_transit)
}

async fn run_source_refresher(
    client: reqwest::Client,
    src: SourceConfig,
    store: Arc<RwLock<BTreeMap<String, SourceData>>>,
    recompute_tx: mpsc::Sender<()>,
    status: Arc<RwLock<FeederStatus>>,
) {
    let interval = Duration::from_secs(src.refresh_interval_secs.max(60));
    loop {
        match fetch_source(&client, &src).await {
            Ok(data) => {
                let v4 = data.prefixes.v4.len();
                let v6 = data.prefixes.v6.len();
                let asns = data.asns.len();
                store.write().await.insert(src.name.clone(), data);
                status.write().await.sources.insert(
                    src.name.clone(),
                    SourceStatus {
                        ok: true,
                        ipv4_count: v4,
                        ipv6_count: v6,
                        asn_count: asns,
                        last_updated_unix: now_unix(),
                        last_error: None,
                    },
                );
                info!(source = %src.name, v4, v6, asns, "source refreshed");
                let _ = recompute_tx.try_send(());
                tokio::time::sleep(interval).await;
            },
            Err(err) => {
                error!(source = %src.name, %err, "source refresh failed");
                let mut st = status.write().await;
                let entry = st.sources.entry(src.name.clone()).or_default();
                entry.ok = false;
                entry.last_error = Some(err.to_string());
                drop(st);
                tokio::time::sleep(Duration::from_secs(60)).await;
            },
        }
    }
}

async fn recompute(
    cfg: &Config,
    store: &Arc<RwLock<BTreeMap<String, SourceData>>>,
    live_overlay: &Arc<RwLock<LiveOverlay>>,
    status: &Arc<RwLock<FeederStatus>>,
) -> Result<PrefixSet, String> {
    let store_guard = store.read().await;
    let overlay_set = live_overlay.read().await.to_prefix_set();

    let mut layers = Vec::with_capacity(cfg.sources.len());
    for src in &cfg.sources {
        if let Some(data) = store_guard.get(&src.name) {
            layers.push(RuleLayer {
                action: src.action,
                prefixes: &data.prefixes,
                has_default_v4: data.has_default_v4,
                has_default_v6: data.has_default_v6,
            });
        }
    }

    let result = evaluate_rules(&layers, &overlay_set, &cfg.safety);
    let mut st = status.write().await;
    st.last_recompute_unix = now_unix();
    match result {
        Ok(merged) => {
            st.active_ipv4 = merged.v4.len();
            st.active_ipv6 = merged.v6.len();
            st.last_recompute_error = None;
            Ok(merged)
        },
        Err(err) => {
            let msg = err.to_string();
            st.last_recompute_error = Some(msg.clone());
            Err(msg)
        },
    }
}
