use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bgp_feeder::bgp::codec::{
    AFI_IPV4,
    BgpMessage,
    MSG_KEEPALIVE,
    MSG_OPEN,
    MSG_ROUTE_REFRESH,
    SAFI_UNICAST,
    decode_open,
    decode_update,
    encode_ipv4_announce_updates,
    encode_keepalive,
    encode_open,
    read_message,
};
use bgp_feeder::bgp::spawn_bgp_peers;
use bgp_feeder::config::{
    AddressFamily,
    BgpConfig,
    Config,
    DynamicPeerConfig,
    PeerConfig,
    PeerMode,
    RisLiveConfig,
    RuleAction,
    SafetyConfig,
    SourceConfig,
    SourceKind,
};
use bgp_feeder::http::spawn_http_server;
use bgp_feeder::prefix::{AsnSet, PrefixSet, bogon_prefixes};
use bgp_feeder::preset::{PresetKind, QuickstartParams, build_quickstart_config, render_preset};
use bgp_feeder::rules::{RuleError, RuleLayer, apply_safety, evaluate_rules};
use bgp_feeder::sources::{SourceData, SourceError, fetch_source, fetch_source_with_limit};
use bgp_feeder::state::{FeederStatus, load_snapshot, save_snapshot};
use bgp_feeder::stream::{AsnFilter, LiveOverlay, RisEvent, parse_ris_message, run_ris_live};
use bgp_feeder::tls::build_http_client;
use futures_util::{SinkExt, StreamExt};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, Semaphore, mpsc, watch};
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

async fn spawn_static_http(body: String) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let payload = body.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn sources_rule_engine_and_snapshot_e2e() {
    let apnic_body = "\
# APNIC sample
apnic|CN|ipv4|1.0.1.0|256|20110414|allocated
apnic|CN|ipv4|1.0.2.0|512|20110414|allocated
apnic|CN|ipv4|10.0.0.0|65536|20110414|allocated
apnic|US|ipv4|8.8.8.0|256|20110414|allocated
apnic|CN|ipv6|2400:3200::|32|20110414|allocated
apnic|CN|asn|4134|5000|20110414|allocated
"
    .to_string();

    let cidr_body = "\
# CIDR list sample
1.0.4.0/22
IP-CIDR,203.119.213.0/24,no-resolve
0.0.0.0/0
2401:b180::/32
"
    .to_string();

    let apnic_addr = spawn_static_http(apnic_body).await;
    let cidr_addr = spawn_static_http(cidr_body).await;

    let client = build_http_client(Duration::from_secs(10)).expect("http client");
    let apnic_src = SourceConfig {
        name: "apnic-cn".into(),
        action: RuleAction::Include,
        refresh_interval_secs: 3600,
        kind: SourceKind::Apnic {
            url: format!("http://{apnic_addr}/apnic"),
            country: "CN".into(),
            include_ipv4: true,
            include_ipv6: true,
        },
    };
    let cidr_src = SourceConfig {
        name: "metacubex-cn".into(),
        action: RuleAction::Include,
        refresh_interval_secs: 3600,
        kind: SourceKind::CidrList {
            url: format!("http://{cidr_addr}/cn.list"),
        },
    };
    let exclude_src = SourceConfig {
        name: "exclude-one".into(),
        action: RuleAction::Exclude,
        refresh_interval_secs: 3600,
        kind: SourceKind::Inline {
            prefixes: vec!["1.0.2.0/24".parse::<IpNet>().unwrap()],
        },
    };

    let apnic_data = fetch_source(&client, &apnic_src).await.expect("fetch apnic");
    let cidr_data = fetch_source(&client, &cidr_src).await.expect("fetch cidr");
    let exclude_data = fetch_source(&client, &exclude_src).await.expect("fetch inline");

    // R18: full ASN block > 4096 must not be truncated.
    assert!(apnic_data.asns.contains(4134));
    assert!(apnic_data.asns.contains(4134 + 4999));
    assert!(!apnic_data.asns.contains(4134 + 5000));
    assert_eq!(apnic_data.asns.len(), 5000);

    let safety = SafetyConfig {
        reject_default: true,
        reject_bogon: true,
        min_ipv4_prefixes: 2,
        min_ipv6_prefixes: 2,
        max_ipv4_prefix_len: 24,
        max_ipv6_prefix_len: 48,
        exclude_cidrs: vec!["203.119.213.128/25".parse::<IpNet>().unwrap()],
    };

    let layers = [
        RuleLayer {
            action: RuleAction::Include,
            prefixes: &apnic_data.prefixes,
            has_default_v4: apnic_data.has_default_v4,
            has_default_v6: apnic_data.has_default_v6,
        },
        RuleLayer {
            action: RuleAction::Include,
            prefixes: &cidr_data.prefixes,
            has_default_v4: cidr_data.has_default_v4,
            has_default_v6: cidr_data.has_default_v6,
        },
        RuleLayer {
            action: RuleAction::Exclude,
            prefixes: &exclude_data.prefixes,
            has_default_v4: exclude_data.has_default_v4,
            has_default_v6: exclude_data.has_default_v6,
        },
    ];
    let merged = evaluate_rules(&layers, &PrefixSet::default(), &safety).expect("rules pass");

    let expected_v4: Vec<Ipv4Net> = vec![
        "1.0.1.0/24".parse().unwrap(),
        "1.0.3.0/24".parse().unwrap(),
        "1.0.4.0/22".parse().unwrap(),
    ];
    assert_eq!(merged.v4, expected_v4);
    assert_eq!(
        merged.v6,
        vec![
            "2400:3200::/32".parse::<Ipv6Net>().unwrap(),
            "2401:b180::/32".parse::<Ipv6Net>().unwrap(),
        ]
    );

    // Safety floor must reject undersized prefix sets.
    let strict_safety = SafetyConfig {
        min_ipv4_prefixes: 100,
        ..safety
    };
    assert!(matches!(
        evaluate_rules(&layers, &PrefixSet::default(), &strict_safety),
        Err(RuleError::Ipv4BelowMinimum { actual: 3, min: 100 })
    ));

    // R14: Snapshot persistence round-trip including a .tmp target name.
    let dir = tempfile::tempdir().expect("tempdir");
    let snap_path = dir.path().join("routes.tmp");
    save_snapshot(&snap_path, &merged, "fp-v1")
        .await
        .expect("save snapshot");
    let loaded = load_snapshot(&snap_path)
        .await
        .expect("load snapshot")
        .expect("exists");
    assert_eq!(loaded.prefixes, merged);
    assert_eq!(loaded.policy_fingerprint, "fp-v1");
}

#[tokio::test]
async fn bgp_active_session_chunked_rib_and_incremental_updates() {
    let peer_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind bgp peer");
    let peer_addr = peer_listener.local_addr().expect("peer addr");

    let mut init_v4 = Vec::new();
    for i in 0u32..1200 {
        let octet2 = ((i * 2) / 256) as u8;
        let octet3 = ((i * 2) % 256) as u8;
        init_v4.push(Ipv4Net::new(Ipv4Addr::new(11, octet2, octet3, 0), 24).unwrap());
    }
    let mut init_v6 = Vec::new();
    for i in 0u16..300 {
        init_v6.push(Ipv6Net::new(Ipv6Addr::new(0x2401, 0xb180, i * 2, 0, 0, 0, 0, 0), 48).unwrap());
    }
    let initial_set = PrefixSet::from_parts(init_v4.clone(), init_v6.clone());

    let (routes_tx, routes_rx) = watch::channel(Arc::new(initial_set.clone()));
    let status = Arc::new(RwLock::new(FeederStatus::default()));

    let bgp_cfg = BgpConfig {
        router_id: Ipv4Addr::new(192, 0, 2, 2),
        local_asn: 64563,
        hold_time_secs: 30,
        listen: None,
        peers: vec![PeerConfig {
            name: "test-router".into(),
            remote_addr: peer_addr,
            remote_asn: 64561,
            mode: PeerMode::Active,
            ipv4_next_hop: Some(Ipv4Addr::new(192, 0, 2, 2)),
            ipv6_next_hop: Some("2001:db8::2".parse().unwrap()),
            families: vec![AddressFamily::Ipv4, AddressFamily::Ipv6],
        }],
        dynamic_peers: Vec::new(),
    };

    spawn_bgp_peers(bgp_cfg, routes_rx, Arc::clone(&status))
        .await
        .expect("spawn bgp");

    let (mut sock, _) = tokio::time::timeout(Duration::from_secs(5), peer_listener.accept())
        .await
        .expect("peer accept timeout")
        .expect("peer accept");

    let feeder_open = read_message(&mut sock).await.expect("read OPEN");
    match feeder_open {
        BgpMessage::Open(o) => {
            assert_eq!(o.asn, 64563);
            assert!(o.supports_ipv4 && o.supports_ipv6 && o.supports_four_byte_asn);
        },
        other => panic!("expected OPEN, got {other:?}"),
    }
    sock.write_all(&encode_open(64561, 30, Ipv4Addr::new(192, 0, 2, 1), true, true))
        .await
        .unwrap();
    sock.write_all(&encode_keepalive()).await.unwrap();

    let ka = read_message(&mut sock).await.expect("read KEEPALIVE");
    assert_eq!(ka, BgpMessage::Keepalive);

    let mut recv_v4 = HashSet::new();
    let mut recv_v6 = HashSet::new();
    let mut eor_v4 = false;
    let mut eor_v6 = false;
    let mut update_frames = 0usize;

    while !(eor_v4 && eor_v6) {
        let msg = tokio::time::timeout(Duration::from_secs(5), read_message(&mut sock))
            .await
            .expect("rib timeout")
            .expect("read update");
        if let BgpMessage::Update(body) = msg {
            update_frames += 1;
            let dec = decode_update(&body).expect("decode update");
            recv_v4.extend(dec.announced_v4);
            recv_v6.extend(dec.announced_v6);
            if dec.is_end_of_rib_v4 {
                eor_v4 = true;
            }
            if dec.is_end_of_rib_v6 {
                eor_v6 = true;
            }
        }
    }

    assert!(update_frames > 3, "expected chunked UPDATE frames, got {update_frames}");
    assert_eq!(recv_v4.len(), 1200);
    assert_eq!(recv_v6.len(), 300);

    // R1 regression: send fragmented KEEPALIVE across a concurrent route change to prove cancel-safety.
    let ka_bytes = encode_keepalive();
    sock.write_all(&ka_bytes[..10]).await.unwrap();
    sock.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let removed_v4 = init_v4[0];
    let added_v4: Ipv4Net = "203.119.213.0/24".parse().unwrap();
    let removed_v6 = init_v6[0];
    let added_v6: Ipv6Net = "2408:4001:f10::/48".parse().unwrap();

    let mut next_v4 = init_v4[1..].to_vec();
    next_v4.push(added_v4);
    let mut next_v6 = init_v6[1..].to_vec();
    next_v6.push(added_v6);
    routes_tx
        .send(Arc::new(PrefixSet::from_parts(next_v4, next_v6)))
        .unwrap();

    // Deliver the remaining 9 bytes of the fragmented KEEPALIVE after delta triggered select!.
    tokio::time::sleep(Duration::from_millis(30)).await;
    sock.write_all(&ka_bytes[10..]).await.unwrap();
    sock.flush().await.unwrap();

    let mut saw_wd_v4 = false;
    let mut saw_add_v4 = false;
    let mut saw_wd_v6 = false;
    let mut saw_add_v6 = false;

    for _ in 0..4 {
        let msg = tokio::time::timeout(Duration::from_secs(5), read_message(&mut sock))
            .await
            .expect("delta timeout")
            .expect("read delta");
        if let BgpMessage::Update(body) = msg {
            let dec = decode_update(&body).expect("decode delta");
            if dec.withdrawn_v4.contains(&removed_v4) {
                saw_wd_v4 = true;
            }
            if dec.announced_v4.contains(&added_v4) {
                saw_add_v4 = true;
            }
            if dec.withdrawn_v6.contains(&removed_v6) {
                saw_wd_v6 = true;
            }
            if dec.announced_v6.contains(&added_v6) {
                saw_add_v6 = true;
            }
        }
    }
    assert!(saw_wd_v4 && saw_add_v4 && saw_wd_v6 && saw_add_v6);

    // Session must remain intact and answer ROUTE_REFRESH after the fragmented KEEPALIVE.
    let mut rr = vec![0xFFu8; 16];
    rr.extend_from_slice(&23u16.to_be_bytes());
    rr.push(MSG_ROUTE_REFRESH);
    rr.extend_from_slice(&AFI_IPV4.to_be_bytes());
    rr.push(0);
    rr.push(SAFI_UNICAST);
    sock.write_all(&rr).await.unwrap();

    let mut refreshed_v4 = HashSet::new();
    let mut refreshed_eor = false;
    while !refreshed_eor {
        let msg = tokio::time::timeout(Duration::from_secs(5), read_message(&mut sock))
            .await
            .expect("refresh timeout")
            .expect("read refresh");
        if let BgpMessage::Update(body) = msg {
            let dec = decode_update(&body).unwrap();
            refreshed_v4.extend(dec.announced_v4);
            if dec.is_end_of_rib_v4 {
                refreshed_eor = true;
            }
        }
    }
    assert_eq!(refreshed_v4.len(), 1200);
    assert!(refreshed_v4.contains(&added_v4));
    assert!(!refreshed_v4.contains(&removed_v4));
}

#[tokio::test]
async fn ris_live_websocket_stream_and_http_status_e2e() {
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
    let ws_addr = ws_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (tcp, _) = ws_listener.accept().await.unwrap();
        let mut ws = accept_async(tcp).await.unwrap();
        let sub = ws.next().await.unwrap().unwrap();
        let sub_text = sub.into_text().unwrap();
        assert!(sub_text.contains("ris_subscribe"));

        ws.send(Message::Text(r#"{"type":"ris_subscribe_ok","data":{}}"#.into()))
            .await
            .unwrap();

        let cn_msg = r#"{"type":"ris_message","data":{"type":"UPDATE","host":"rrc00","peer":"192.0.2.50","path":[3356,4134],"announcements":[{"prefixes":["114.114.114.0/24","240e:100::/32"]}]}}"#;
        let cn_customer_msg = r#"{"type":"ris_message","data":{"type":"UPDATE","host":"rrc00","peer":"192.0.2.50","path":[3356,4134,24429],"announcements":[{"prefixes":["114.115.115.0/24"]}]}}"#;
        let excluded_origin_msg = r#"{"type":"ris_message","data":{"type":"UPDATE","host":"rrc00","peer":"192.0.2.51","path":[3356,4134,45102],"announcements":[{"prefixes":["47.87.40.0/24"]}]}}"#;
        let overseas_transit_msg = r#"{"type":"ris_message","data":{"type":"UPDATE","host":"rrc00","peer":"192.0.2.51","path":[3356,21859,24429],"announcements":[{"prefixes":["43.109.9.0/24"]}]}}"#;
        let us_msg = r#"{"type":"ris_message","data":{"type":"UPDATE","host":"rrc00","peer":"192.0.2.51","path":[15169],"announcements":[{"prefixes":["8.8.8.0/24"]}]}}"#;
        ws.send(Message::Text(cn_msg.into())).await.unwrap();
        ws.send(Message::Text(cn_customer_msg.into())).await.unwrap();
        ws.send(Message::Text(excluded_origin_msg.into())).await.unwrap();
        ws.send(Message::Text(overseas_transit_msg.into())).await.unwrap();
        ws.send(Message::Text(us_msg.into())).await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let overlay = Arc::new(RwLock::new(LiveOverlay::default()));
    let mut allowed = AsnSet::default();
    allowed.insert(4134);
    allowed.insert(24429);
    allowed.insert(45102);
    let mut excluded = AsnSet::default();
    excluded.insert(45102);
    let mut trusted = AsnSet::default();
    trusted.insert(4134);
    let (_asn_tx, asn_rx) = watch::channel(Arc::new(AsnFilter::new(Some(allowed), excluded, trusted)));
    let (recompute_tx, mut recompute_rx) = mpsc::channel(4);
    let status = Arc::new(RwLock::new(FeederStatus::default()));

    let http_addr = spawn_http_server("127.0.0.1:0".parse().unwrap(), Arc::clone(&status))
        .await
        .expect("spawn http");

    let stream_cfg = RisLiveConfig {
        enabled: true,
        url: format!("ws://{ws_addr}/v1/ws/"),
        host: None,
        path_regex: None,
        asns: vec![4134, 24429, 45102],
        use_apnic_asns_from: None,
        exclude_asns: vec![45102],
        trusted_transit_asns: vec![4134],
        prefixes: Vec::new(),
        allow_withdrawals: false,
        debounce_secs: 1,
        overlay_ttl_secs: 3600,
        max_overlay_prefixes: 100,
    };

    let handle = tokio::spawn(run_ris_live(
        stream_cfg,
        SafetyConfig::default(),
        Arc::clone(&overlay),
        asn_rx,
        recompute_tx,
        Arc::clone(&status),
    ));

    tokio::time::timeout(Duration::from_secs(5), recompute_rx.recv())
        .await
        .expect("ris live recompute timeout")
        .expect("channel open");

    let set = overlay.read().await.to_prefix_set();
    assert_eq!(
        set.v4,
        vec![
            "114.114.114.0/24".parse::<Ipv4Net>().unwrap(),
            "114.115.115.0/24".parse::<Ipv4Net>().unwrap(),
        ]
    );
    assert_eq!(set.v6, vec!["240e:100::/32".parse::<Ipv6Net>().unwrap()]);

    // Verify HTTP /healthz and /status endpoints, plus R12 fragmented HTTP request.
    let mut frag = TcpStream::connect(http_addr).await.unwrap();
    frag.write_all(b"GET /hea").await.unwrap();
    frag.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    frag.write_all(b"lthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    frag.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
    assert!(resp.ends_with("ok\n"));

    let client = build_http_client(Duration::from_secs(10)).expect("http client");
    let st_raw = client
        .get(format!("http://{http_addr}/status"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let st_json: serde_json::Value = serde_json::from_str(&st_raw).unwrap();
    assert_eq!(st_json["stream"]["connected"], true);
    assert_eq!(st_json["stream"]["subscribed"], true);
    assert_eq!(st_json["stream"]["overlay_ipv4"], 2);
    assert_eq!(st_json["stream"]["overlay_ipv6"], 1);
    assert_eq!(st_json["stream"]["announcements_applied"], 3);

    handle.abort();
}

async fn connect_and_receive_rib(
    addr: SocketAddr,
    peer_asn: u32,
    expect_v6: bool,
) -> (TcpStream, HashSet<Ipv4Net>, HashSet<Ipv6Net>) {
    let mut sock = TcpStream::connect(addr).await.expect("connect dynamic bgp");
    let feeder_open = tokio::time::timeout(Duration::from_secs(5), read_message(&mut sock))
        .await
        .expect("read OPEN timeout")
        .expect("read OPEN");
    match feeder_open {
        BgpMessage::Open(o) => assert_eq!(o.asn, 64563),
        other => panic!("expected OPEN, got {other:?}"),
    }
    sock.write_all(&encode_open(peer_asn, 30, Ipv4Addr::new(192, 0, 2, 10), true, expect_v6))
        .await
        .unwrap();
    sock.write_all(&encode_keepalive()).await.unwrap();

    let ka = tokio::time::timeout(Duration::from_secs(5), read_message(&mut sock))
        .await
        .expect("read KEEPALIVE timeout")
        .expect("read KEEPALIVE");
    assert_eq!(ka, BgpMessage::Keepalive);

    let mut recv_v4 = HashSet::new();
    let mut recv_v6 = HashSet::new();
    let mut eor_v4 = false;
    let mut eor_v6 = !expect_v6;
    while !(eor_v4 && eor_v6) {
        let msg = tokio::time::timeout(Duration::from_secs(5), read_message(&mut sock))
            .await
            .expect("dynamic rib timeout")
            .expect("read dynamic update");
        if let BgpMessage::Update(body) = msg {
            let dec = decode_update(&body).expect("decode dynamic update");
            recv_v4.extend(dec.announced_v4);
            recv_v6.extend(dec.announced_v6);
            if dec.is_end_of_rib_v4 {
                eor_v4 = true;
            }
            if dec.is_end_of_rib_v6 {
                eor_v6 = true;
            }
        }
    }
    (sock, recv_v4, recv_v6)
}

#[tokio::test]
async fn bgp_dynamic_passive_peers_cidr_wildcard_asn_and_limits() {
    let prefixes = PrefixSet::from_parts(
        vec!["1.0.1.0/24".parse().unwrap(), "203.119.213.0/24".parse().unwrap()],
        vec!["2400:3200::/32".parse().unwrap()],
    );
    let (_routes_tx, routes_rx) = watch::channel(Arc::new(prefixes));
    let status = Arc::new(RwLock::new(FeederStatus::default()));

    let bgp_cfg = BgpConfig {
        router_id: Ipv4Addr::new(192, 0, 2, 2),
        local_asn: 64563,
        hold_time_secs: 30,
        listen: Some("127.0.0.1:0".parse().unwrap()),
        peers: Vec::new(),
        dynamic_peers: vec![DynamicPeerConfig {
            name: "dyn-lan".into(),
            allowed_cidrs: vec!["127.0.0.0/8".parse().unwrap()],
            remote_asn: 0,
            ipv4_next_hop: Some(Ipv4Addr::new(192, 0, 2, 2)),
            ipv6_next_hop: Some("2001:db8::2".parse().unwrap()),
            families: vec![AddressFamily::Ipv4, AddressFamily::Ipv6],
            max_sessions: 1,
        }],
    };

    let bound_addr = spawn_bgp_peers(bgp_cfg, routes_rx.clone(), Arc::clone(&status))
        .await
        .expect("spawn dynamic bgp")
        .expect("listener bound");

    // 1. First dynamic peer connects with a 4-byte ASN (wildcard remote_asn=0).
    let (sock1, v4_1, v6_1) = connect_and_receive_rib(bound_addr, 4_200_000_123, true).await;
    assert_eq!(v4_1.len(), 2);
    assert_eq!(v6_1.len(), 1);
    {
        let st = status.read().await;
        assert_eq!(st.peers.len(), 1);
        let entry = st.peers.values().next().unwrap();
        assert_eq!(entry.state, "Established");
        assert_eq!(entry.remote_asn, 4_200_000_123);
    }

    // 2. Second concurrent peer must be rejected while max_sessions=1 is occupied.
    let mut rejected = TcpStream::connect(bound_addr).await.expect("connect second");
    let mut buf = [0u8; 32];
    let n = tokio::time::timeout(Duration::from_secs(3), rejected.read(&mut buf))
        .await
        .expect("reject read timeout")
        .expect("reject read");
    assert_eq!(n, 0, "expected EOF when max_sessions limit is reached");

    // 3. Closing first peer frees the slot and removes its ephemeral status entry.
    drop(sock1);
    let mut cleared = false;
    for _ in 0..40 {
        if status.read().await.peers.is_empty() {
            cleared = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(cleared, "ephemeral dynamic peer status entry should be removed on disconnect");

    // 4. R9: same-AS (iBGP) peer must be rejected with NOTIFICATION(2, 2).
    let mut same_as = TcpStream::connect(bound_addr).await.expect("connect same-as");
    let _ = read_message(&mut same_as).await.unwrap();
    same_as
        .write_all(&encode_open(64563, 30, Ipv4Addr::new(192, 0, 2, 11), true, true))
        .await
        .unwrap();
    let notif = read_message(&mut same_as).await.expect("read notification");
    assert!(matches!(
        notif,
        BgpMessage::Notification {
            code: 2,
            subcode: 2,
            ..
        }
    ));
    drop(same_as);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 5. R15: invalid hold_time=2 must be rejected with NOTIFICATION(2, 6).
    let mut bad_hold = TcpStream::connect(bound_addr).await.expect("connect bad hold");
    let _ = read_message(&mut bad_hold).await.unwrap();
    bad_hold
        .write_all(&encode_open(65100, 2, Ipv4Addr::new(192, 0, 2, 12), true, true))
        .await
        .unwrap();
    let notif = read_message(&mut bad_hold).await.expect("read notification");
    assert!(matches!(
        notif,
        BgpMessage::Notification {
            code: 2,
            subcode: 6,
            ..
        }
    ));
    drop(bad_hold);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 6. Another valid eBGP peer with a different ASN can connect cleanly.
    let (sock2, v4_2, v6_2) = connect_and_receive_rib(bound_addr, 65100, true).await;
    assert_eq!(v4_2.len(), 2);
    assert_eq!(v6_2.len(), 1);
    {
        let st = status.read().await;
        let entry = st.peers.values().next().unwrap();
        assert_eq!(entry.remote_asn, 65100);
    }
    drop(sock2);

    // 7. Dynamic group excluding 127.0.0.1 must reject loopback connections immediately.
    let deny_cfg = BgpConfig {
        router_id: Ipv4Addr::new(192, 0, 2, 2),
        local_asn: 64563,
        hold_time_secs: 30,
        listen: Some("127.0.0.1:0".parse().unwrap()),
        peers: Vec::new(),
        dynamic_peers: vec![DynamicPeerConfig {
            name: "deny-loopback".into(),
            allowed_cidrs: vec!["198.51.100.0/24".parse().unwrap()],
            remote_asn: 0,
            ipv4_next_hop: Some(Ipv4Addr::new(192, 0, 2, 2)),
            ipv6_next_hop: None,
            families: vec![AddressFamily::Ipv4],
            max_sessions: 4,
        }],
    };
    let deny_addr = spawn_bgp_peers(deny_cfg, routes_rx, Arc::new(RwLock::new(FeederStatus::default())))
        .await
        .expect("spawn deny bgp")
        .expect("deny bound");
    let mut denied = TcpStream::connect(deny_addr).await.expect("connect denied");
    let n = tokio::time::timeout(Duration::from_secs(3), denied.read(&mut buf))
        .await
        .expect("deny read timeout")
        .expect("deny read");
    assert_eq!(n, 0, "expected EOF for IP outside allowed_cidrs");
}

#[tokio::test]
async fn static_passive_peer_preempts_half_open_session_and_rejects_bad_frames() {
    let prefixes = PrefixSet::from_parts(vec!["1.0.1.0/24".parse().unwrap()], Vec::new());
    let (_routes_tx, routes_rx) = watch::channel(Arc::new(prefixes));
    let status = Arc::new(RwLock::new(FeederStatus::default()));

    let bgp_cfg = BgpConfig {
        router_id: Ipv4Addr::new(192, 0, 2, 2),
        local_asn: 64563,
        hold_time_secs: 90,
        listen: Some("127.0.0.1:0".parse().unwrap()),
        peers: vec![PeerConfig {
            name: "static-passive".into(),
            remote_addr: "127.0.0.1:179".parse().unwrap(),
            remote_asn: 64561,
            mode: PeerMode::Passive,
            ipv4_next_hop: Some(Ipv4Addr::new(192, 0, 2, 2)),
            ipv6_next_hop: None,
            families: vec![AddressFamily::Ipv4],
        }],
        dynamic_peers: Vec::new(),
    };

    let bound_addr = spawn_bgp_peers(bgp_cfg, routes_rx, Arc::clone(&status))
        .await
        .expect("spawn passive")
        .expect("bound");

    // 1. Establish initial session and leave socket open (simulating half-open after router reboot).
    let (_half_open, v4_old, _) = connect_and_receive_rib(bound_addr, 64561, false).await;
    assert_eq!(v4_old.len(), 1);

    // 2. R7: Reconnect immediately without closing _half_open; feeder must preempt old session!
    let (mut sock_new, v4_new, _) = connect_and_receive_rib(bound_addr, 64561, false).await;
    assert_eq!(v4_new.len(), 1);

    // 3. R15: Non-empty KEEPALIVE (length=20) must be rejected with NOTIFICATION(1, 2).
    let mut bad_ka = vec![0xFFu8; 16];
    bad_ka.extend_from_slice(&20u16.to_be_bytes());
    bad_ka.push(MSG_KEEPALIVE);
    bad_ka.push(0x00);
    sock_new.write_all(&bad_ka).await.unwrap();
    let notif = tokio::time::timeout(Duration::from_secs(3), read_message(&mut sock_new))
        .await
        .expect("notif timeout")
        .expect("read notif");
    assert!(matches!(
        notif,
        BgpMessage::Notification {
            code: 1,
            subcode: 2,
            ..
        }
    ));
}

#[tokio::test]
async fn review_regressions_rules_sources_ris_and_bgp_codec() {
    // R9: 4-byte ASN to 2-byte peer must emit AS4_PATH per RFC 6793.
    let frames = encode_ipv4_announce_updates(
        &["1.0.1.0/24".parse().unwrap()],
        70_000,
        Ipv4Addr::new(192, 0, 2, 2),
        false,
    );
    let body = &frames[0][19..];
    let dec = decode_update(body).expect("decode update with AS4_PATH");
    assert_eq!(dec.as4_path, vec![70_000]);

    // R15: RFC 9072 Extended Optional Parameters OPEN decoding.
    let mut ext_open = vec![4u8];
    ext_open.extend_from_slice(&23456u16.to_be_bytes());
    ext_open.extend_from_slice(&90u16.to_be_bytes());
    ext_open.extend_from_slice(&Ipv4Addr::new(192, 0, 2, 1).octets());
    ext_open.push(255); // non-extended opt len == 255
    ext_open.push(255); // RFC 9072 extended marker
    let cap_payload: [u8; 12] = [
        1, 4, 0, 1, 0, 1, // MP-BGP IPv4 unicast
        65, 4, 0, 1, 0x11, 0x70, // 4-byte ASN = 70000
    ];
    let ext_opt_len = (3 + cap_payload.len()) as u16;
    ext_open.extend_from_slice(&ext_opt_len.to_be_bytes());
    ext_open.push(2); // param type = capability
    ext_open.extend_from_slice(&(cap_payload.len() as u16).to_be_bytes());
    ext_open.extend_from_slice(&cap_payload);
    let parsed_open = decode_open(&ext_open).expect("decode RFC 9072 OPEN");
    assert_eq!(parsed_open.asn, 70_000);
    assert!(parsed_open.supports_ipv4 && parsed_open.supports_four_byte_asn);
    let _ = MSG_OPEN;

    // R4 & R13: HTTP 200 HTML error page and oversized responses must fail fetch_source.
    let html_addr = spawn_static_http("<html><body>503 Maintenance</body></html>".into()).await;
    let client = build_http_client(Duration::from_secs(10)).expect("http client");
    let html_src = SourceConfig {
        name: "bad-html".into(),
        action: RuleAction::Exclude,
        refresh_interval_secs: 3600,
        kind: SourceKind::CidrList {
            url: format!("http://{html_addr}/list"),
        },
    };
    assert!(matches!(
        fetch_source(&client, &html_src).await,
        Err(SourceError::InvalidFormat { .. })
    ));

    let big_addr = spawn_static_http("1.0.1.0/24\n".repeat(1000)).await;
    let big_src = SourceConfig {
        name: "too-big".into(),
        action: RuleAction::Include,
        refresh_interval_secs: 3600,
        kind: SourceKind::CidrList {
            url: format!("http://{big_addr}/big"),
        },
    };
    assert!(matches!(
        fetch_source_with_limit(&client, &big_src, 512).await,
        Err(SourceError::TooLarge { .. })
    ));

    // R10: Inline source with 0.0.0.0/0 + 8.8.8.0/24 must preserve 8.8.8.0/24 under reject_default=true.
    let inline_with_default = SourceData::from_raw_nets([
        "0.0.0.0/0".parse::<IpNet>().unwrap(),
        "8.8.8.0/24".parse::<IpNet>().unwrap(),
    ]);
    let res = evaluate_rules(
        &[RuleLayer {
            action: RuleAction::Include,
            prefixes: &inline_with_default.prefixes,
            has_default_v4: inline_with_default.has_default_v4,
            has_default_v6: inline_with_default.has_default_v6,
        }],
        &PrefixSet::default(),
        &SafetyConfig::default(),
    )
    .expect("inline eval");
    assert_eq!(res.v4, vec!["8.8.8.0/24".parse::<Ipv4Net>().unwrap()]);

    // R10: CIDR exclude with 0.0.0.0/0 must clear IPv4 even when reject_default=true.
    let cidr_exclude_all = SourceData::from_raw_nets(["0.0.0.0/0".parse::<IpNet>().unwrap()]);
    let res_cleared = evaluate_rules(
        &[
            RuleLayer {
                action: RuleAction::Include,
                prefixes: &inline_with_default.prefixes,
                has_default_v4: false,
                has_default_v6: false,
            },
            RuleLayer {
                action: RuleAction::Exclude,
                prefixes: &cidr_exclude_all.prefixes,
                has_default_v4: cidr_exclude_all.has_default_v4,
                has_default_v6: false,
            },
        ],
        &PrefixSet::default(),
        &SafetyConfig::default(),
    )
    .expect("exclude /0");
    assert!(res_cleared.v4.is_empty());

    // R10: Ordered layers [Exclude X, Include Y] must keep X when static, while still blocking X from overlay.
    let excl = SourceData::from_raw_nets(["1.0.2.0/24".parse::<IpNet>().unwrap()]);
    let incl = SourceData::from_raw_nets(["1.0.2.0/23".parse::<IpNet>().unwrap()]);
    let ordered = evaluate_rules(
        &[
            RuleLayer::from_prefix_set(RuleAction::Exclude, &excl.prefixes),
            RuleLayer::from_prefix_set(RuleAction::Include, &incl.prefixes),
        ],
        &PrefixSet::default(),
        &SafetyConfig::default(),
    )
    .expect("ordered static");
    assert_eq!(ordered.v4, vec!["1.0.2.0/23".parse::<Ipv4Net>().unwrap()]);

    // R5: apply_safety rejects stale snapshot entries forbidden by updated exclude_cidrs.
    let stale_safety = SafetyConfig {
        exclude_cidrs: vec!["8.8.8.0/24".parse::<IpNet>().unwrap()],
        ..SafetyConfig::default()
    };
    let filtered = apply_safety(res, &stale_safety).expect("safety filter");
    assert!(filtered.v4.is_empty());

    // R3 & R11: Empty AllowSet must fail-closed; multi-observer withdrawal & bogon quota protection.
    let msg = r#"{"type":"ris_message","data":{"type":"UPDATE","host":"rrc00","peer":"192.0.2.9","path":[15169],"announcements":[{"prefixes":["8.8.8.0/24"]}]}}"#;
    let empty_filter = AsnFilter::allow_set(AsnSet::default());
    assert_eq!(parse_ris_message(msg, &empty_filter), RisEvent::Other);
    assert!(matches!(
        parse_ris_message(msg, &AsnFilter::disabled()),
        RisEvent::Update { announced, .. } if announced.len() == 1
    ));
    let err_msg = r#"{"type":"ris_error","data":{"message":"invalid regex"}}"#;
    assert_eq!(
        parse_ris_message(err_msg, &empty_filter),
        RisEvent::Error("invalid regex".into())
    );

    let mut ov = LiveOverlay::default();
    let safety = SafetyConfig::default();
    let bogons = bogon_prefixes();
    // Bogon must not consume max_entries=1 quota.
    assert!(!ov.apply_announcement("10.0.0.0/8".parse().unwrap(), "rrc00/p1", 100, 1, &safety, &bogons));
    assert!(ov.apply_announcement("1.0.1.0/24".parse().unwrap(), "rrc00/p1", 100, 1, &safety, &bogons));
    // Second observer announces same prefix (no new quota consumed).
    assert!(!ov.apply_announcement("1.0.1.0/24".parse().unwrap(), "rrc01/p2", 100, 1, &safety, &bogons));
    // First observer withdraws -> prefix must stay active until second observer also withdraws.
    assert!(!ov.apply_withdrawal("1.0.1.0/24".parse().unwrap(), "rrc00/p1"));
    assert_eq!(ov.to_prefix_set().v4.len(), 1);
    assert!(ov.apply_withdrawal("1.0.1.0/24".parse().unwrap(), "rrc01/p2"));
    assert!(ov.to_prefix_set().v4.is_empty());
}

#[test]
fn presets_quickstart_and_strict_config_validation() {
    for preset in PresetKind::ALL {
        let raw = render_preset(preset);
        let cfg: Config =
            toml::from_str(raw).unwrap_or_else(|e| panic!("preset {preset:?} parse failed: {e}"));
        cfg.validate()
            .unwrap_or_else(|e| panic!("preset {preset:?} validation failed: {e}"));
    }

    // R8: Unknown config fields (e.g. typo `remote_as` or `[saftey]`) must be rejected.
    let typo_asn = r#"
[bgp]
router_id = "192.0.2.2"
local_asn = 64563
listen = "0.0.0.0:179"

[[bgp.dynamic_peers]]
name = "lan"
allowed_cidrs = ["192.0.2.0/24"]
remote_as = 64561
ipv4_next_hop = "192.0.2.2"
families = ["ipv4"]

[[sources]]
name = "inline"
type = "inline"
prefixes = ["1.0.1.0/24"]
"#;
    assert!(toml::from_str::<Config>(typo_asn).is_err());

    // R13: Duplicate source names must be rejected.
    let dup_source = r#"
[bgp]
router_id = "192.0.2.2"
local_asn = 64563
listen = "0.0.0.0:179"

[[bgp.dynamic_peers]]
name = "lan"
allowed_cidrs = ["192.0.2.0/24"]
ipv4_next_hop = "192.0.2.2"
families = ["ipv4"]

[[sources]]
name = "same"
type = "inline"
prefixes = ["1.0.1.0/24"]

[[sources]]
name = "same"
type = "inline"
prefixes = ["1.0.2.0/24"]
"#;
    let parsed_dup: Config = toml::from_str(dup_source).expect("parses");
    assert!(parsed_dup.validate().is_err());

    // R17: max_sessions > Semaphore::MAX_PERMITS must be rejected.
    let bad_qs = build_quickstart_config(QuickstartParams {
        local_asn: 64563,
        router_id: Ipv4Addr::new(192, 0, 2, 2),
        ipv4_next_hop: Some(Ipv4Addr::new(192, 0, 2, 2)),
        ipv6_next_hop: None,
        listen: "0.0.0.0:179".parse().unwrap(),
        allowed_cidrs: Vec::new(),
        remote_asn: 0,
        country: "CN".into(),
        http_listen: None,
        snapshot_path: "/tmp/bgp-feeder-test.json".into(),
        refresh_interval_secs: 21600,
        max_sessions: Semaphore::MAX_PERMITS + 1,
        min_ipv4_prefixes: 100,
        min_ipv6_prefixes: 0,
    });
    assert!(bad_qs.is_err());

    // Valid quickstart config + policy fingerprint stability check.
    let qs_v4 = build_quickstart_config(QuickstartParams {
        local_asn: 64563,
        router_id: Ipv4Addr::new(192, 0, 2, 2),
        ipv4_next_hop: Some(Ipv4Addr::new(192, 0, 2, 2)),
        ipv6_next_hop: None,
        listen: "0.0.0.0:179".parse().unwrap(),
        allowed_cidrs: Vec::new(),
        remote_asn: 0,
        country: "cn".into(),
        http_listen: Some("0.0.0.0:8080".parse().unwrap()),
        snapshot_path: "/tmp/bgp-feeder-test.json".into(),
        refresh_interval_secs: 21600,
        max_sessions: 32,
        min_ipv4_prefixes: 100,
        min_ipv6_prefixes: 0,
    })
    .expect("quickstart ipv4 valid");
    assert_eq!(qs_v4.safety.min_ipv4_prefixes, 100);
    let fp1 = qs_v4.policy_fingerprint();
    let mut qs_v4_modified = qs_v4.clone();
    qs_v4_modified
        .safety
        .exclude_cidrs
        .push("8.8.8.0/24".parse().unwrap());
    assert_ne!(fp1, qs_v4_modified.policy_fingerprint());
}

#[test]
fn stream_exclude_asns_and_trusted_transit_validation_and_matching() {
    let allow: AsnSet = [4134, 4809, 4812, 24429, 37963, 45102].into_iter().collect();
    let exclude: AsnSet = [45102, 142_111].into_iter().collect();
    let trusted: AsnSet = [4134, 4809, 4812].into_iter().collect();
    let filter = AsnFilter::new(Some(allow), exclude.clone(), trusted.clone());

    let mk = |path: &str, prefix: &str| {
        format!(
            r#"{{"type":"ris_message","data":{{"type":"UPDATE","host":"rrc00","peer":"192.0.2.1","path":{path},"announcements":[{{"prefixes":["{prefix}"]}}]}}}}"#
        )
    };

    // Valid mainland routes: carrier origin, domestic customer, prepending, multi-hop CN, AS_SET.
    for path in [
        "[3356, 4134]",
        "[3356, 4134, 24429]",
        "[3356, 4134, 24429, 24429]",
        "[3356, 4809, 4812, 37963]",
        "[3356, 4134, [24429, 37963]]",
    ] {
        assert!(
            matches!(
                parse_ris_message(&mk(path, "1.0.2.0/24"), &filter),
                RisEvent::Update { announced, .. } if announced.len() == 1
            ),
            "expected path {path} to be accepted"
        );
    }

    // Rejected routes: excluded origin, excluded transit hop, overseas transit, foreign hop in middle,
    // empty/malformed path, AS_SET containing foreign or excluded ASN.
    for path in [
        "[3356, 4134, 45102]",
        "[3356, 4134, 45102, 24429]",
        "[3356, 21859, 24429]",
        "[3333, 6453, 4780, 24429]",
        "[3356, 4134, 174, 24429]",
        "[3356, [4134, 174], 24429]",
        "[3356, 4134, [24429, 45102]]",
        "[3356, 4134, []]",
        "[]",
    ] {
        assert_eq!(
            parse_ris_message(&mk(path, "47.87.40.0/24"), &filter),
            RisEvent::Other,
            "expected path {path} to be rejected"
        );
    }

    // Empty allow set fails closed even when origin is in trusted_transit_asns (startup before APNIC loads).
    let pre_apnic = AsnFilter::new(Some(AsnSet::default()), exclude, trusted);
    assert_eq!(
        parse_ris_message(&mk("[3356, 4134]", "1.0.2.0/24"), &pre_apnic),
        RisEvent::Other
    );

    // Config validation: trusted_transit_asns without allow list must be rejected.
    let invalid_stream = r#"
[bgp]
router_id = "192.0.2.2"
local_asn = 64563
listen = "0.0.0.0:179"

[[bgp.dynamic_peers]]
name = "any"
allowed_cidrs = ["192.0.2.0/24"]
remote_asn = 0
ipv4_next_hop = "192.0.2.2"
families = ["ipv4"]

[[sources]]
name = "static"
type = "inline"
prefixes = ["1.0.2.0/24"]

[stream]
enabled = true
trusted_transit_asns = [4134]
"#;
    let parsed_invalid: Config = toml::from_str(invalid_stream).expect("toml parses");
    assert!(parsed_invalid.validate().is_err());

    // policy_fingerprint must change when stream exclude_asns or trusted_transit_asns changes.
    let mut valid_cfg: Config = toml::from_str(render_preset(PresetKind::RouterOs)).expect("preset parses");
    valid_cfg.validate().expect("routeros preset valid");
    let fp_base = valid_cfg.policy_fingerprint();
    valid_cfg.stream.as_mut().unwrap().exclude_asns.push(132_203);
    let fp_after_exclude = valid_cfg.policy_fingerprint();
    assert_ne!(fp_base, fp_after_exclude);
    valid_cfg.stream.as_mut().unwrap().trusted_transit_asns.push(7641);
    assert_ne!(fp_after_exclude, valid_cfg.policy_fingerprint());
}
