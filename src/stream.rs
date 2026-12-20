use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{RwLock, mpsc, watch};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};

use crate::config::{RisLiveConfig, SafetyConfig};
use crate::prefix::{AsnSet, PrefixSet, bogon_prefixes};
use crate::state::{FeederStatus, now_unix};

const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);
const WS_PING_INTERVAL: Duration = Duration::from_secs(30);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AsnFilter {
    pub allow: Option<AsnSet>,
    pub exclude: AsnSet,
    pub trusted_transit: AsnSet,
}

impl AsnFilter {
    pub fn disabled() -> Self {
        Self::default()
    }

    pub fn allow_set(allow: AsnSet) -> Self {
        Self {
            allow: Some(allow),
            exclude: AsnSet::default(),
            trusted_transit: AsnSet::default(),
        }
    }

    pub fn new(allow: Option<AsnSet>, exclude: AsnSet, trusted_transit: AsnSet) -> Self {
        Self {
            allow,
            exclude,
            trusted_transit,
        }
    }

    pub fn is_disabled(&self) -> bool {
        self.allow.is_none() && self.exclude.is_empty() && self.trusted_transit.is_empty()
    }

    pub fn tracked_count(&self) -> usize {
        self.allow.as_ref().map_or(0, AsnSet::len)
    }

    pub fn matches_path(&self, path: &[serde_json::Value]) -> bool {
        if self.is_disabled() {
            return true;
        }
        let Some(origin_raw) = path.last() else {
            return false;
        };
        let Some(origins) = extract_hop_asns(origin_raw) else {
            return false;
        };
        if origins.iter().any(|&asn| self.exclude.contains(asn)) {
            return false;
        }
        if let Some(allow) = &self.allow
            && !origins.iter().all(|&asn| allow.contains(asn))
        {
            return false;
        }
        if self.trusted_transit.is_empty() {
            return true;
        }
        if origins.iter().any(|&asn| self.trusted_transit.contains(asn)) {
            return true;
        }
        let Some(allow) = &self.allow else {
            return false;
        };
        // Walk backwards from origin across consecutive allowed, non-excluded hops
        // until a trusted domestic transit ASN is reached.
        for hop_raw in path[..path.len() - 1].iter().rev() {
            let Some(hop) = extract_hop_asns(hop_raw) else {
                return false;
            };
            if hop.iter().any(|&asn| self.exclude.contains(asn)) {
                return false;
            }
            if !hop
                .iter()
                .all(|&asn| allow.contains(asn) || self.trusted_transit.contains(asn))
            {
                return false;
            }
            if hop.iter().any(|&asn| self.trusted_transit.contains(asn)) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Default)]
pub struct LiveOverlay {
    /// Maps normalized prefix -> (observer_id -> last_seen_unix).
    observations: BTreeMap<IpNet, BTreeMap<String, u64>>,
}

impl LiveOverlay {
    pub fn apply_announcement(
        &mut self,
        net: IpNet,
        observer: &str,
        now: u64,
        max_entries: usize,
        safety: &SafetyConfig,
        bogons: &PrefixSet,
    ) -> bool {
        if safety.reject_default && net.prefix_len() == 0 {
            return false;
        }
        match net {
            IpNet::V4(n) if n.prefix_len() > safety.max_ipv4_prefix_len => return false,
            IpNet::V6(n) if n.prefix_len() > safety.max_ipv6_prefix_len => return false,
            _ => {},
        }
        let normalized = net.trunc();
        if safety.reject_bogon && bogons.contains_fully(normalized) {
            return false;
        }
        let existed = self.observations.contains_key(&normalized);
        if !existed && self.observations.len() >= max_entries {
            return false;
        }
        self.observations
            .entry(normalized)
            .or_default()
            .insert(observer.to_string(), now);
        !existed
    }

    pub fn apply_withdrawal(&mut self, net: IpNet, observer: &str) -> bool {
        let normalized = net.trunc();
        let Some(peers) = self.observations.get_mut(&normalized) else {
            return false;
        };
        peers.remove(observer);
        if peers.is_empty() {
            self.observations.remove(&normalized);
            return true;
        }
        false
    }

    pub fn prune_expired(&mut self, now: u64, ttl_secs: u64) -> bool {
        if ttl_secs == 0 {
            return false;
        }
        let before = self.observations.len();
        self.observations.retain(|_, peers| {
            peers.retain(|_, ts| now.saturating_sub(*ts) < ttl_secs);
            !peers.is_empty()
        });
        self.observations.len() != before
    }

    pub fn to_prefix_set(&self) -> PrefixSet {
        PrefixSet::from_iter(self.observations.keys().copied())
    }
}

#[derive(Debug, Deserialize)]
struct RisEnvelope {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    data: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct RisUpdateData {
    #[serde(rename = "type", default)]
    msg_type: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    peer: String,
    #[serde(default)]
    path: Vec<serde_json::Value>,
    #[serde(default)]
    announcements: Vec<RisAnnouncement>,
    #[serde(default)]
    withdrawals: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RisAnnouncement {
    #[serde(default)]
    prefixes: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RisEvent {
    SubscribeOk,
    Error(String),
    Update {
        observer: String,
        announced: Vec<IpNet>,
        withdrawn: Vec<IpNet>,
    },
    Other,
}

pub fn build_subscribe_payload(cfg: &RisLiveConfig) -> serde_json::Value {
    let mut data = serde_json::Map::new();
    data.insert("type".to_string(), json!("UPDATE"));
    if let Some(host) = &cfg.host {
        data.insert("host".to_string(), json!(host));
    }
    if let Some(path) = &cfg.path_regex {
        data.insert("path".to_string(), json!(path));
    }
    if !cfg.prefixes.is_empty() {
        data.insert("prefix".to_string(), json!(cfg.prefixes));
    }
    data.insert("socketOptions".to_string(), json!({ "acknowledge": true }));
    json!({
        "type": "ris_subscribe",
        "data": data,
    })
}

fn extract_hop_asns(hop: &serde_json::Value) -> Option<Vec<u32>> {
    if let Some(n) = hop.as_u64() {
        return u32::try_from(n).ok().map(|v| vec![v]);
    }
    let arr = hop.as_array()?;
    if arr.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let n = v.as_u64()?;
        out.push(u32::try_from(n).ok()?);
    }
    Some(out)
}

pub fn parse_ris_message(text: &str, filter: &AsnFilter) -> RisEvent {
    let Ok(env) = serde_json::from_str::<RisEnvelope>(text) else {
        return RisEvent::Other;
    };
    match env.kind.as_str() {
        "ris_subscribe_ok" => RisEvent::SubscribeOk,
        "ris_error" => {
            let msg = env
                .data
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown ris_error")
                .to_string();
            RisEvent::Error(msg)
        },
        "ris_message" => {
            let Ok(update) = serde_json::from_value::<RisUpdateData>(env.data) else {
                return RisEvent::Other;
            };
            if update.msg_type != "UPDATE" {
                return RisEvent::Other;
            }
            let observer = if update.host.is_empty() && update.peer.is_empty() {
                "default".to_string()
            } else {
                format!("{}/{}", update.host, update.peer)
            };

            let mut announced = Vec::new();
            if !update.announcements.is_empty() && filter.matches_path(&update.path) {
                for ann in &update.announcements {
                    for raw in &ann.prefixes {
                        if let Ok(net) = raw.parse::<IpNet>() {
                            announced.push(net);
                        }
                    }
                }
            }

            let mut withdrawn = Vec::new();
            for raw in &update.withdrawals {
                if let Ok(net) = raw.parse::<IpNet>() {
                    withdrawn.push(net);
                }
            }

            if announced.is_empty() && withdrawn.is_empty() {
                RisEvent::Other
            } else {
                RisEvent::Update {
                    observer,
                    announced,
                    withdrawn,
                }
            }
        },
        _ => RisEvent::Other,
    }
}

pub async fn run_ris_live(
    cfg: RisLiveConfig,
    safety: SafetyConfig,
    overlay: Arc<RwLock<LiveOverlay>>,
    asn_rx: watch::Receiver<Arc<AsnFilter>>,
    recompute_tx: mpsc::Sender<()>,
    status: Arc<RwLock<FeederStatus>>,
) {
    {
        let mut st = status.write().await;
        st.stream.enabled = true;
    }

    // Prune expired overlay entries independently of WebSocket connectivity so stale
    // prefixes are still withdrawn during prolonged disconnects.
    if cfg.overlay_ttl_secs > 0 {
        let ttl_secs = cfg.overlay_ttl_secs;
        let prune_interval = Duration::from_secs(cfg.debounce_secs.max(1));
        let ov_ref = Arc::clone(&overlay);
        let st_ref = Arc::clone(&status);
        let tx_ref = recompute_tx.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(prune_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let now = now_unix();
                let pruned_set = {
                    let mut ov = ov_ref.write().await;
                    if ov.prune_expired(now, ttl_secs) {
                        Some(ov.to_prefix_set())
                    } else {
                        None
                    }
                };
                if let Some(set) = pruned_set {
                    let mut st = st_ref.write().await;
                    st.stream.overlay_ipv4 = set.v4.len();
                    st.stream.overlay_ipv6 = set.v6.len();
                    drop(st);
                    let _ = tx_ref.try_send(());
                }
            }
        });
    }

    let bogons = bogon_prefixes();
    let mut backoff = Duration::from_secs(2);
    let max_backoff = Duration::from_secs(60);

    loop {
        info!(url = %cfg.url, "connecting to RIS Live stream");
        let conn = tokio::time::timeout(WS_CONNECT_TIMEOUT, connect_async(&cfg.url)).await;
        match conn {
            Ok(Ok((mut ws, _))) => {
                let sub = build_subscribe_payload(&cfg);
                let send_res =
                    tokio::time::timeout(WS_SEND_TIMEOUT, ws.send(Message::Text(sub.to_string().into())))
                        .await;
                match send_res {
                    Ok(Ok(())) => {},
                    Ok(Err(err)) => {
                        warn!(%err, "failed to send ris_subscribe");
                        set_stream_disconnected(&status, err.to_string()).await;
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(max_backoff);
                        continue;
                    },
                    Err(_) => {
                        warn!("timed out sending ris_subscribe");
                        set_stream_disconnected(&status, "subscribe send timeout".into()).await;
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(max_backoff);
                        continue;
                    },
                }

                {
                    let mut st = status.write().await;
                    st.stream.connected = true;
                    st.stream.subscribed = false;
                }
                info!("RIS Live connected, awaiting subscription acknowledgement");

                let connected_at = Instant::now();
                let mut dirty = false;
                let mut debounce = tokio::time::interval(Duration::from_secs(cfg.debounce_secs.max(1)));
                debounce.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut ping_timer = tokio::time::interval(WS_PING_INTERVAL);
                ping_timer.tick().await;
                let idle_sleep = tokio::time::sleep(WS_IDLE_TIMEOUT);
                tokio::pin!(idle_sleep);

                loop {
                    tokio::select! {
                        maybe_msg = ws.next() => {
                            let Some(msg_res) = maybe_msg else {
                                warn!("RIS Live stream ended");
                                set_stream_disconnected(&status, "stream closed".into()).await;
                                break;
                            };
                            idle_sleep.as_mut().reset(tokio::time::Instant::now() + WS_IDLE_TIMEOUT);
                            match msg_res {
                                Ok(Message::Text(text)) => {
                                    let filter = asn_rx.borrow().clone();
                                    {
                                        let mut st = status.write().await;
                                        st.stream.messages_received += 1;
                                        st.stream.tracked_asns = filter.tracked_count();
                                    }

                                    match parse_ris_message(&text, &filter) {
                                        RisEvent::SubscribeOk => {
                                            info!("RIS Live subscription acknowledged");
                                            let mut st = status.write().await;
                                            st.stream.subscribed = true;
                                            st.stream.last_error = None;
                                            backoff = Duration::from_secs(2);
                                        }
                                        RisEvent::Error(err_msg) => {
                                            warn!(error = %err_msg, "RIS Live server returned ris_error");
                                            set_stream_disconnected(&status, format!("ris_error: {err_msg}")).await;
                                            break;
                                        }
                                        RisEvent::Update { observer, announced, withdrawn } => {
                                            let now = now_unix();
                                            let mut ov = overlay.write().await;
                                            let mut ann_applied = 0u64;
                                            let mut wd_applied = 0u64;
                                            for net in announced {
                                                if ov.apply_announcement(
                                                    net,
                                                    &observer,
                                                    now,
                                                    cfg.max_overlay_prefixes,
                                                    &safety,
                                                    &bogons,
                                                ) {
                                                    ann_applied += 1;
                                                    dirty = true;
                                                }
                                            }
                                            if cfg.allow_withdrawals {
                                                for net in withdrawn {
                                                    if ov.apply_withdrawal(net, &observer) {
                                                        wd_applied += 1;
                                                        dirty = true;
                                                    }
                                                }
                                            }
                                            if ann_applied > 0 || wd_applied > 0 {
                                                let set = ov.to_prefix_set();
                                                drop(ov);
                                                let mut st = status.write().await;
                                                st.stream.subscribed = true;
                                                st.stream.last_error = None;
                                                st.stream.announcements_applied += ann_applied;
                                                st.stream.withdrawals_applied += wd_applied;
                                                st.stream.overlay_ipv4 = set.v4.len();
                                                st.stream.overlay_ipv6 = set.v6.len();
                                                if connected_at.elapsed() >= Duration::from_secs(10) {
                                                    backoff = Duration::from_secs(2);
                                                }
                                            }
                                        }
                                        RisEvent::Other => {}
                                    }
                                }
                                Ok(Message::Ping(payload)) => {
                                    let pong = tokio::time::timeout(
                                        WS_SEND_TIMEOUT,
                                        ws.send(Message::Pong(payload)),
                                    )
                                    .await;
                                    if !matches!(pong, Ok(Ok(()))) {
                                        warn!("failed to reply RIS Live pong");
                                        set_stream_disconnected(&status, "pong send failed".into()).await;
                                        break;
                                    }
                                }
                                Ok(Message::Pong(_)) => {}
                                Ok(Message::Close(_)) => {
                                    warn!("RIS Live peer sent close");
                                    set_stream_disconnected(&status, "remote close".into()).await;
                                    break;
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    warn!(%err, "RIS Live read error");
                                    set_stream_disconnected(&status, err.to_string()).await;
                                    break;
                                }
                            }
                        }
                        _ = debounce.tick() => {
                            if dirty {
                                dirty = false;
                                debug!("triggering recompute from RIS Live delta");
                                let _ = recompute_tx.try_send(());
                            }
                        }
                        _ = ping_timer.tick() => {
                            let ping = tokio::time::timeout(
                                WS_SEND_TIMEOUT,
                                ws.send(Message::Ping(Vec::new().into())),
                            )
                            .await;
                            if !matches!(ping, Ok(Ok(()))) {
                                warn!("RIS Live keepalive ping failed");
                                set_stream_disconnected(&status, "ping send failed".into()).await;
                                break;
                            }
                        }
                        _ = &mut idle_sleep => {
                            warn!("RIS Live stream idle timeout; reconnecting");
                            set_stream_disconnected(&status, "stream idle timeout".into()).await;
                            break;
                        }
                    }
                }
            },
            Ok(Err(err)) => {
                warn!(%err, "failed to connect RIS Live");
                set_stream_disconnected(&status, err.to_string()).await;
            },
            Err(_) => {
                warn!("RIS Live connect timed out");
                set_stream_disconnected(&status, "connect timeout".into()).await;
            },
        }

        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(max_backoff);
    }
}

async fn set_stream_disconnected(status: &Arc<RwLock<FeederStatus>>, err: String) {
    let mut st = status.write().await;
    st.stream.connected = false;
    st.stream.subscribed = false;
    st.stream.last_error = Some(err);
}
