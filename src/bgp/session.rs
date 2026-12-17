use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, RwLock, mpsc, watch};
use tracing::{debug, info, warn};

use crate::bgp::codec::{
    AFI_IPV4,
    AFI_IPV6,
    BgpFrameReader,
    BgpMessage,
    SAFI_UNICAST,
    encode_end_of_rib_v4,
    encode_end_of_rib_v6,
    encode_ipv4_announce_updates,
    encode_ipv4_withdraw_updates,
    encode_ipv6_announce_updates,
    encode_ipv6_withdraw_updates,
    encode_keepalive,
    encode_notification,
    encode_open,
};
use crate::config::{AddressFamily, PeerConfig};
use crate::prefix::PrefixSet;
use crate::state::{FeederStatus, PeerStatus, now_unix};

const BGP_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const BGP_NOTIFY_TIMEOUT: Duration = Duration::from_secs(2);
const BACKOFF_RESET_UPTIME: Duration = Duration::from_secs(10);

pub struct LocalBgpParams {
    pub router_id: Ipv4Addr,
    pub local_asn: u32,
    pub hold_time_secs: u16,
}

struct SessionOutcome {
    established_at: Option<Instant>,
    error: Option<String>,
}

pub async fn run_active_peer(
    local: Arc<LocalBgpParams>,
    peer: PeerConfig,
    routes_rx: watch::Receiver<Arc<PrefixSet>>,
    status: Arc<RwLock<FeederStatus>>,
) {
    let mut backoff = Duration::from_secs(2);
    let max_backoff = Duration::from_secs(30);

    loop {
        update_peer_state(&status, &peer, peer.remote_asn, "Connect", 0, 0, None).await;
        match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(peer.remote_addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                info!(peer = %peer.name, addr = %peer.remote_addr, "TCP connected to BGP peer");
                let outcome = drive_session(stream, &local, &peer, routes_rx.clone(), &status).await;
                if outcome
                    .established_at
                    .is_some_and(|t| t.elapsed() >= BACKOFF_RESET_UPTIME)
                {
                    backoff = Duration::from_secs(2);
                }
                if let Some(err) = outcome.error {
                    warn!(peer = %peer.name, %err, "BGP session terminated");
                    update_peer_state(&status, &peer, peer.remote_asn, "Idle", 0, 0, Some(err)).await;
                } else {
                    update_peer_state(&status, &peer, peer.remote_asn, "Idle", 0, 0, None).await;
                }
            },
            Ok(Err(err)) => {
                warn!(peer = %peer.name, %err, "TCP connect failed");
                update_peer_state(&status, &peer, peer.remote_asn, "Idle", 0, 0, Some(err.to_string())).await;
            },
            Err(_) => {
                warn!(peer = %peer.name, "TCP connect timed out");
                update_peer_state(
                    &status,
                    &peer,
                    peer.remote_asn,
                    "Idle",
                    0,
                    0,
                    Some("connect timeout".into()),
                )
                .await;
            },
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(max_backoff);
    }
}

pub async fn run_passive_peer(
    local: Arc<LocalBgpParams>,
    peer: PeerConfig,
    mut incoming_rx: mpsc::Receiver<TcpStream>,
    routes_rx: watch::Receiver<Arc<PrefixSet>>,
    status: Arc<RwLock<FeederStatus>>,
) {
    update_peer_state(&status, &peer, peer.remote_asn, "Listen", 0, 0, None).await;
    let mut pending = incoming_rx.recv().await;

    while let Some(stream) = pending.take() {
        let _ = stream.set_nodelay(true);
        info!(peer = %peer.name, "accepted passive BGP TCP connection");

        // Preempt an active/half-open session immediately if the same peer reconnects.
        let session_fut = drive_session(stream, &local, &peer, routes_rx.clone(), &status);
        tokio::pin!(session_fut);

        tokio::select! {
            outcome = &mut session_fut => {
                if let Some(err) = outcome.error {
                    warn!(peer = %peer.name, %err, "passive BGP session terminated");
                    update_peer_state(&status, &peer, peer.remote_asn, "Listen", 0, 0, Some(err)).await;
                } else {
                    update_peer_state(&status, &peer, peer.remote_asn, "Listen", 0, 0, None).await;
                }
                pending = incoming_rx.recv().await;
            }
            next_stream = incoming_rx.recv() => {
                match next_stream {
                    Some(new_stream) => {
                        warn!(peer = %peer.name, "replacing existing passive BGP session with new TCP connection");
                        pending = Some(new_stream);
                    }
                    None => break,
                }
            }
        }
    }
}

pub async fn run_dynamic_peer_session(
    local: Arc<LocalBgpParams>,
    peer: PeerConfig,
    stream: TcpStream,
    routes_rx: watch::Receiver<Arc<PrefixSet>>,
    status: Arc<RwLock<FeederStatus>>,
    _permit: OwnedSemaphorePermit,
) {
    let _ = stream.set_nodelay(true);
    info!(peer = %peer.name, addr = %peer.remote_addr, "accepted dynamic passive BGP connection");
    let outcome = drive_session(stream, &local, &peer, routes_rx, &status).await;
    if let Some(err) = outcome.error {
        warn!(peer = %peer.name, %err, "dynamic BGP session terminated");
    } else {
        info!(peer = %peer.name, "dynamic BGP session closed");
    }
    status.write().await.peers.remove(&peer.name);
}

async fn write_all_timeout(stream: &mut TcpStream, data: &[u8], label: &str) -> Result<(), String> {
    tokio::time::timeout(BGP_WRITE_TIMEOUT, stream.write_all(data))
        .await
        .map_err(|_| format!("{label}: write timed out"))?
        .map_err(|e| format!("{label}: {e}"))
}

async fn flush_timeout(stream: &mut TcpStream, label: &str) -> Result<(), String> {
    tokio::time::timeout(BGP_WRITE_TIMEOUT, stream.flush())
        .await
        .map_err(|_| format!("{label}: flush timed out"))?
        .map_err(|e| format!("{label}: {e}"))
}

async fn send_notification_best_effort(stream: &mut TcpStream, code: u8, subcode: u8) {
    let frame = encode_notification(code, subcode);
    let _ = tokio::time::timeout(BGP_NOTIFY_TIMEOUT, stream.write_all(&frame)).await;
}

async fn drive_session(
    mut stream: TcpStream,
    local: &LocalBgpParams,
    peer: &PeerConfig,
    mut routes_rx: watch::Receiver<Arc<PrefixSet>>,
    status: &Arc<RwLock<FeederStatus>>,
) -> SessionOutcome {
    let mut established_at = None;
    let res =
        drive_session_inner(&mut stream, local, peer, &mut routes_rx, status, &mut established_at).await;
    SessionOutcome {
        established_at,
        error: res.err(),
    }
}

async fn drive_session_inner(
    stream: &mut TcpStream,
    local: &LocalBgpParams,
    peer: &PeerConfig,
    routes_rx: &mut watch::Receiver<Arc<PrefixSet>>,
    status: &Arc<RwLock<FeederStatus>>,
    established_at: &mut Option<Instant>,
) -> Result<(), String> {
    let want_v4 = peer.families.contains(&AddressFamily::Ipv4);
    let want_v6 = peer.families.contains(&AddressFamily::Ipv6);
    let mut reader = BgpFrameReader::new();

    let open_bytes = encode_open(local.local_asn, local.hold_time_secs, local.router_id, want_v4, want_v6);
    write_all_timeout(stream, &open_bytes, "send OPEN").await?;
    update_peer_state(status, peer, peer.remote_asn, "OpenSent", 0, 0, None).await;

    let remote_open = match tokio::time::timeout(Duration::from_secs(15), reader.next_message(stream)).await {
        Ok(Ok(msg)) => msg,
        Ok(Err(err)) => {
            if let Some((code, subcode)) = err.notification_code() {
                send_notification_best_effort(stream, code, subcode).await;
            }
            return Err(format!("read OPEN: {err}"));
        },
        Err(_) => {
            send_notification_best_effort(stream, 4, 0).await;
            return Err("timed out waiting for peer OPEN".into());
        },
    };

    let remote = match remote_open {
        BgpMessage::Open(open) => open,
        BgpMessage::Notification { code, subcode, .. } => {
            return Err(format!("peer NOTIFICATION {code}/{subcode} during OPEN"));
        },
        other => {
            send_notification_best_effort(stream, 5, 0).await;
            return Err(format!("expected OPEN, got {other:?}"));
        },
    };

    if remote.hold_time == 1 || remote.hold_time == 2 {
        send_notification_best_effort(stream, 2, 6).await;
        return Err(format!("peer advertised invalid hold time {}", remote.hold_time));
    }
    if remote.asn == 0 || remote.asn == local.local_asn {
        send_notification_best_effort(stream, 2, 2).await;
        return Err(format!("peer advertised unacceptable ASN {}", remote.asn));
    }
    if peer.remote_asn != 0 && remote.asn != peer.remote_asn {
        send_notification_best_effort(stream, 2, 2).await;
        return Err(format!("peer ASN mismatch: expected {}, got {}", peer.remote_asn, remote.asn));
    }

    let neg_hold = local.hold_time_secs.min(remote.hold_time);
    let neg_v4 = want_v4 && remote.supports_ipv4;
    let neg_v6 = want_v6 && remote.supports_ipv6;
    let four_byte_asn = remote.supports_four_byte_asn;

    write_all_timeout(stream, &encode_keepalive(), "send initial KEEPALIVE").await?;
    update_peer_state(status, peer, remote.asn, "OpenConfirm", 0, 0, None).await;

    let confirm = match tokio::time::timeout(Duration::from_secs(15), reader.next_message(stream)).await {
        Ok(Ok(msg)) => msg,
        Ok(Err(err)) => {
            if let Some((code, subcode)) = err.notification_code() {
                send_notification_best_effort(stream, code, subcode).await;
            }
            return Err(format!("read OpenConfirm: {err}"));
        },
        Err(_) => {
            send_notification_best_effort(stream, 4, 0).await;
            return Err("timed out waiting for peer KEEPALIVE".into());
        },
    };

    match confirm {
        BgpMessage::Keepalive => {},
        BgpMessage::Notification { code, subcode, .. } => {
            return Err(format!("peer NOTIFICATION {code}/{subcode} during OpenConfirm"));
        },
        other => {
            send_notification_best_effort(stream, 5, 0).await;
            return Err(format!("expected KEEPALIVE in OpenConfirm, got {other:?}"));
        },
    }

    *established_at = Some(Instant::now());
    info!(
        peer = %peer.name,
        remote_asn = remote.asn,
        hold_secs = neg_hold,
        ipv4 = neg_v4,
        ipv6 = neg_v6,
        four_byte_asn,
        "BGP session Established"
    );

    let initial = routes_rx.borrow_and_update().clone();
    send_full_table(stream, &initial, local.local_asn, peer, neg_v4, neg_v6, four_byte_asn).await?;
    let mut advertised = initial;
    update_peer_state(
        status,
        peer,
        remote.asn,
        "Established",
        if neg_v4 { advertised.v4.len() } else { 0 },
        if neg_v6 { advertised.v6.len() } else { 0 },
        None,
    )
    .await;

    let keepalive_dur = if neg_hold == 0 {
        Duration::from_secs(3600)
    } else {
        Duration::from_secs(u64::from((neg_hold / 3).max(1)))
    };
    let hold_dur = if neg_hold == 0 {
        Duration::from_secs(86_400 * 365)
    } else {
        Duration::from_secs(u64::from(neg_hold))
    };

    let mut ka_timer = tokio::time::interval(keepalive_dur);
    ka_timer.tick().await;
    let hold_sleep = tokio::time::sleep(hold_dur);
    tokio::pin!(hold_sleep);

    loop {
        tokio::select! {
            msg_res = reader.next_message(stream) => {
                match msg_res {
                    Ok(BgpMessage::Keepalive) => {
                        debug!(peer = %peer.name, "received KEEPALIVE");
                        hold_sleep.as_mut().reset(tokio::time::Instant::now() + hold_dur);
                    }
                    Ok(BgpMessage::Update(_)) => {
                        hold_sleep.as_mut().reset(tokio::time::Instant::now() + hold_dur);
                    }
                    Ok(BgpMessage::RouteRefresh { afi, safi }) => {
                        hold_sleep.as_mut().reset(tokio::time::Instant::now() + hold_dur);
                        if safi == SAFI_UNICAST {
                            let refresh_v4 = neg_v4 && afi == AFI_IPV4;
                            let refresh_v6 = neg_v6 && afi == AFI_IPV6;
                            if refresh_v4 || refresh_v6 {
                                info!(peer = %peer.name, afi, "re-advertising RIB on ROUTE_REFRESH");
                                send_full_table(
                                    stream,
                                    &advertised,
                                    local.local_asn,
                                    peer,
                                    refresh_v4,
                                    refresh_v6,
                                    four_byte_asn,
                                ).await?;
                            }
                        }
                    }
                    Ok(BgpMessage::Notification { code, subcode, .. }) => {
                        return Err(format!("peer NOTIFICATION {code}/{subcode}"));
                    }
                    Ok(BgpMessage::Open(_)) => {
                        send_notification_best_effort(stream, 5, 0).await;
                        return Err("unexpected OPEN in Established".into());
                    }
                    Ok(BgpMessage::Unknown { msg_type, .. }) => {
                        send_notification_best_effort(stream, 1, 3).await;
                        return Err(format!("unknown BGP message type {msg_type}"));
                    }
                    Err(err) => {
                        if let Some((code, subcode)) = err.notification_code() {
                            send_notification_best_effort(stream, code, subcode).await;
                        }
                        return Err(format!("read error: {err}"));
                    }
                }
            }
            changed = routes_rx.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                let next = routes_rx.borrow_and_update().clone();
                let diff = PrefixSet::diff(&advertised, &next);
                if !diff.is_empty() {
                    if neg_v4 {
                        for frame in encode_ipv4_withdraw_updates(&diff.removed_v4) {
                            write_all_timeout(stream, &frame, "write v4 withdraw").await?;
                        }
                        if let Some(nh) = peer.ipv4_next_hop {
                            for frame in encode_ipv4_announce_updates(&diff.added_v4, local.local_asn, nh, four_byte_asn) {
                                write_all_timeout(stream, &frame, "write v4 announce").await?;
                            }
                        }
                    }
                    if neg_v6 {
                        for frame in encode_ipv6_withdraw_updates(&diff.removed_v6) {
                            write_all_timeout(stream, &frame, "write v6 withdraw").await?;
                        }
                        if let Some(nh) = peer.ipv6_next_hop {
                            for frame in encode_ipv6_announce_updates(&diff.added_v6, local.local_asn, nh, four_byte_asn) {
                                write_all_timeout(stream, &frame, "write v6 announce").await?;
                            }
                        }
                    }
                    flush_timeout(stream, "flush delta").await?;
                    info!(
                        peer = %peer.name,
                        add_v4 = diff.added_v4.len(),
                        del_v4 = diff.removed_v4.len(),
                        add_v6 = diff.added_v6.len(),
                        del_v6 = diff.removed_v6.len(),
                        "pushed incremental BGP UPDATE"
                    );
                    advertised = next;
                    update_peer_state(
                        status,
                        peer,
                        remote.asn,
                        "Established",
                        if neg_v4 { advertised.v4.len() } else { 0 },
                        if neg_v6 { advertised.v6.len() } else { 0 },
                        None,
                    )
                    .await;
                }
            }
            _ = ka_timer.tick(), if neg_hold > 0 => {
                write_all_timeout(stream, &encode_keepalive(), "send KEEPALIVE").await?;
            }
            _ = &mut hold_sleep, if neg_hold > 0 => {
                send_notification_best_effort(stream, 4, 0).await;
                return Err("hold timer expired".into());
            }
        }
    }
}

async fn send_full_table(
    stream: &mut TcpStream,
    set: &PrefixSet,
    local_asn: u32,
    peer: &PeerConfig,
    send_v4: bool,
    send_v6: bool,
    four_byte_asn: bool,
) -> Result<(), String> {
    if send_v4 {
        if let Some(nh) = peer.ipv4_next_hop {
            for frame in encode_ipv4_announce_updates(&set.v4, local_asn, nh, four_byte_asn) {
                write_all_timeout(stream, &frame, "send v4 rib").await?;
            }
        }
        write_all_timeout(stream, &encode_end_of_rib_v4(), "send v4 EoR").await?;
    }
    if send_v6 {
        if let Some(nh) = peer.ipv6_next_hop {
            for frame in encode_ipv6_announce_updates(&set.v6, local_asn, nh, four_byte_asn) {
                write_all_timeout(stream, &frame, "send v6 rib").await?;
            }
        }
        write_all_timeout(stream, &encode_end_of_rib_v6(), "send v6 EoR").await?;
    }
    flush_timeout(stream, "flush rib").await?;
    Ok(())
}

async fn update_peer_state(
    status: &Arc<RwLock<FeederStatus>>,
    peer: &PeerConfig,
    remote_asn: u32,
    state: &str,
    adv_v4: usize,
    adv_v6: usize,
    err: Option<String>,
) {
    let mut st = status.write().await;
    st.peers.insert(
        peer.name.clone(),
        PeerStatus {
            state: state.to_string(),
            remote_addr: peer.remote_addr.to_string(),
            remote_asn,
            advertised_ipv4: adv_v4,
            advertised_ipv6: adv_v6,
            last_transition_unix: now_unix(),
            last_error: err,
        },
    );
}
