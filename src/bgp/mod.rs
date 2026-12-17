pub mod codec;
pub mod session;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, Semaphore, mpsc, watch};
use tracing::{info, warn};

use crate::bgp::session::{LocalBgpParams, run_active_peer, run_dynamic_peer_session, run_passive_peer};
use crate::config::{BgpConfig, DynamicPeerConfig, PeerConfig, PeerMode, canonical_ip};
use crate::prefix::PrefixSet;
use crate::state::FeederStatus;

struct DynamicPeerGroup {
    cfg: DynamicPeerConfig,
    semaphore: Arc<Semaphore>,
}

impl DynamicPeerGroup {
    fn matches(&self, ip: IpAddr) -> bool {
        self.cfg.allowed_cidrs.iter().any(|cidr| cidr.contains(&ip))
    }

    fn build_peer_config(&self, remote_addr: SocketAddr) -> PeerConfig {
        PeerConfig {
            name: format!("{}@{remote_addr}", self.cfg.name),
            remote_addr,
            remote_asn: self.cfg.remote_asn,
            mode: PeerMode::Passive,
            ipv4_next_hop: self.cfg.ipv4_next_hop,
            ipv6_next_hop: self.cfg.ipv6_next_hop,
            families: self.cfg.families.clone(),
        }
    }
}

pub async fn spawn_bgp_peers(
    cfg: BgpConfig,
    routes_rx: watch::Receiver<Arc<PrefixSet>>,
    status: Arc<RwLock<FeederStatus>>,
) -> Result<Option<SocketAddr>, std::io::Error> {
    let local = Arc::new(LocalBgpParams {
        router_id: cfg.router_id,
        local_asn: cfg.local_asn,
        hold_time_secs: cfg.hold_time_secs,
    });

    let mut passive_senders: HashMap<IpAddr, mpsc::Sender<TcpStream>> = HashMap::new();

    for peer in cfg.peers {
        match peer.mode {
            PeerMode::Active => {
                tokio::spawn(run_active_peer(
                    Arc::clone(&local),
                    peer,
                    routes_rx.clone(),
                    Arc::clone(&status),
                ));
            },
            PeerMode::Passive => {
                let (tx, rx) = mpsc::channel(2);
                passive_senders.insert(canonical_ip(peer.remote_addr.ip()), tx);
                tokio::spawn(run_passive_peer(
                    Arc::clone(&local),
                    peer,
                    rx,
                    routes_rx.clone(),
                    Arc::clone(&status),
                ));
            },
        }
    }

    let dynamic_groups: Vec<DynamicPeerGroup> = cfg
        .dynamic_peers
        .into_iter()
        .map(|group| {
            let semaphore = Arc::new(Semaphore::new(group.max_sessions));
            DynamicPeerGroup {
                cfg: group,
                semaphore,
            }
        })
        .collect();

    if (passive_senders.is_empty() && dynamic_groups.is_empty()) || cfg.listen.is_none() {
        return Ok(None);
    }

    let listen_addr = cfg.listen.expect("checked above");
    let listener = TcpListener::bind(listen_addr).await?;
    let bound_addr = listener.local_addr()?;
    info!(
        addr = %bound_addr,
        static_passive = passive_senders.len(),
        dynamic_groups = dynamic_groups.len(),
        "BGP passive listener bound"
    );

    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, addr)) => {
                    let peer_ip = canonical_ip(addr.ip());
                    if let Some(tx) = passive_senders.get(&peer_ip) {
                        let _ = tx.try_send(stream);
                        continue;
                    }
                    let Some(group) = dynamic_groups.iter().find(|g| g.matches(peer_ip)) else {
                        warn!(remote = %addr, "rejected BGP TCP connection from unknown peer");
                        continue;
                    };
                    let Ok(permit) = Arc::clone(&group.semaphore).try_acquire_owned() else {
                        warn!(
                            remote = %addr,
                            group = %group.cfg.name,
                            max_sessions = group.cfg.max_sessions,
                            "rejected dynamic BGP connection: max_sessions reached"
                        );
                        continue;
                    };
                    let peer_cfg = group.build_peer_config(addr);
                    tokio::spawn(run_dynamic_peer_session(
                        Arc::clone(&local),
                        peer_cfg,
                        stream,
                        routes_rx.clone(),
                        Arc::clone(&status),
                        permit,
                    ));
                },
                Err(err) => {
                    warn!(%err, "BGP listener accept error");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                },
            }
        }
    });

    Ok(Some(bound_addr))
}
