<p align="center">
  <img src="assets/hero.jpg" alt="bgp-feeder — Rust BGP-4 / MP-BGP Route Feeder" width="100%" />
</p>

<h1 align="center">bgp-feeder</h1>

<p align="center">
  Lightweight unidirectional BGP-4 / MP-BGP route feeder written in Rust.
</p>

<p align="center">
  <a href="https://github.com/honsunrise/bgp-feeder/actions/workflows/ci.yml"><img src="https://github.com/honsunrise/bgp-feeder/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/honsunrise/bgp-feeder/actions/workflows/release.yml"><img src="https://github.com/honsunrise/bgp-feeder/actions/workflows/release.yml/badge.svg" alt="Release" /></a>
  <a href="https://github.com/honsunrise/bgp-feeder/releases"><img src="https://img.shields.io/github/v/release/honsunrise/bgp-feeder?sort=semver" alt="Latest Release" /></a>
  <a href="https://github.com/honsunrise/bgp-feeder/pkgs/container/bgp-feeder"><img src="https://img.shields.io/badge/ghcr.io-linux%2Famd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white" alt="GHCR Multi-Arch" /></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License: MIT OR Apache-2.0" /></a>
</p>

---

`bgp-feeder` compiles IPv4 and IPv6 prefix tables from RIR delegated files, CIDR lists, inline rules, and optional real-time RIPE RIS Live BGP updates, validates them against safety invariants, and advertises minimal aggregated routes over eBGP-4 / MP-BGP to edge routers. It ships as a ~2 MB static `musl` binary packaged `FROM scratch`.

## Architecture

```mermaid
flowchart LR
    subgraph Sources["Route Sources"]
        S1["RIR Delegated\n(e.g. APNIC by country)"]
        S2["CIDR / Clash Lists\n(HTTP/S or local file)"]
        S3["Inline Prefixes"]
        S4["RIPE RIS Live WS\n(origin ASN filtered)"]
    end

    subgraph Engine["Rule Engine & Safety Gate"]
        E1["Ordered Include / Exclude\nExact Interval Subtraction"]
        E2["Minimal CIDR Aggregation\nDefault & Bogon Strip"]
        E3["Prefix-Length Caps &\nMinimum Count Floor"]
        E4["Policy-Fingerprinted\nAtomic Disk Snapshot"]
    end

    subgraph Output["BGP Speaker & Observability"]
        B1["eBGP-4 / MP-BGP\nActive · Static Passive · Dynamic Passive"]
        H1["HTTP API\n/healthz · /status"]
    end

    subgraph Routers["Edge Routers"]
        R1["MikroTik RouterOS"]
        R2["FRRouting / BIRD 2 / OpenWrt"]
    end

    S1 & S2 & S3 --> E1
    S4 --> E2
    E1 --> E2 --> E3 --> E4
    E3 --> B1
    E3 --> H1
    B1 --> R1 & R2
```

## Features

| Area | Details |
| --- | --- |
| **Multi-source pipeline** | Fetches and parses RIR delegated files (e.g. `delegated-apnic-latest`, extracting both prefixes and ASNs by country), plain or Clash-formatted CIDR lists, and inline prefix rules, with bounded reads and corrupt/empty payload rejection. |
| **RIPE RIS Live overlay** | Subscribes to `wss://ris-live.ripe.net/v1/ws/`, filters announcements by explicit or APNIC-derived origin ASNs (fail-closed when ASN data is unavailable), isolates state per observer, enforces bogon/length/quota limits, and debounces deltas. |
| **Exact prefix engine** | Evaluates ordered `include` / `exclude` layers via exact IPv4/IPv6 interval subtraction and minimal CIDR aggregation, strips default routes (`/0`) and bogons, and enforces prefix-length caps and minimum prefix count floors. |
| **Native eBGP speaker** | Implements RFC 4271, RFC 4760 (IPv4/IPv6 Unicast), RFC 6793 (4-byte ASN + `AS4_PATH`), RFC 9072 (Extended Optional Parameters), End-of-RIB, and Route Refresh across active, static passive, and dynamic passive peers. |
| **Startup resilience** | Persists validated prefix sets atomically to disk with a policy fingerprint and re-validates safety thresholds on load so routers receive compliant routes immediately after restart. |
| **Tiny static image** | Single static `musl` binary `FROM scratch` with embedded `webpki-roots` TLS trust store (~2 MB compressed image, multi-arch `linux/amd64` and `linux/arm64`). |

## Quickstart

### 1. Run Directly via Docker (Zero Config)

Start a dynamic passive IPv4 feeder accepting any eBGP router in `192.0.2.0/24` with any non-zero ASN:

```sh
docker run --rm --net=host ghcr.io/honsunrise/bgp-feeder:latest \
  quickstart \
    --asn 64563 \
    --router-id 192.0.2.2 \
    --next-hop 192.0.2.2 \
    --listen 0.0.0.0:179 \
    --allow 192.0.2.0/24 \
    --country CN \
    --http 0.0.0.0:8080
```

Validate quickstart arguments without binding sockets:

```sh
bgp-feeder --check-config quickstart \
  --asn 64563 \
  --router-id 192.0.2.2 \
  --next-hop 192.0.2.2
```

### 2. Generate a Starter Config by Platform

```sh
bgp-feeder init --preset routeros --output config.toml
```

| Preset | Target Platform | Highlights |
| --- | --- | --- |
| `routeros` | MikroTik RouterOS 7 | Passive listener + `config.toml` tuned for `/container` deployment |
| `frr` | FRRouting | Dual-stack dynamic passive group with `/status` observability |
| `bird` | BIRD 2 | Dual-stack peering template with explicit next hops |
| `openwrt` | OpenWrt | Lightweight IPv4/IPv6 feed with conservative memory footprint |
| `minimal` | Custom setups | Minimal valid template with `[safety]` floor enabled |

Run with a config file:

```sh
bgp-feeder --config /config/config.toml --check-config
bgp-feeder --config /config/config.toml --once
bgp-feeder --config /config/config.toml
```

## Container Images & RouterOS Import

Multi-architecture (`linux/amd64`, `linux/arm64`) `FROM scratch` images are published to GitHub Container Registry:

| Tag | Source |
| --- | --- |
| `ghcr.io/honsunrise/bgp-feeder:latest` | Latest semver release (`v*`) |
| `ghcr.io/honsunrise/bgp-feeder:<x.y.z>` / `:<x.y>` | Pinned release version |
| `ghcr.io/honsunrise/bgp-feeder:edge` | Latest `main` branch build |
| `ghcr.io/honsunrise/bgp-feeder:sha-<short>` | Immutable commit build |

```sh
docker pull ghcr.io/honsunrise/bgp-feeder:latest
```

### RouterOS Offline `.tar` Archives

Every tagged [GitHub Release](https://github.com/honsunrise/bgp-feeder/releases) attaches RouterOS-compatible single-architecture Docker archives and checksums:

- `bgp-feeder-<tag>-linux-amd64.tar`
- `bgp-feeder-<tag>-linux-arm64.tar`
- `SHA256SUMS`

Verify and import on RouterOS:

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

```routeros
/container/add file=bgp-feeder-v0.1.0-linux-arm64.tar interface=veth-bgp mounts=bgp-config root-dir=containers/bgp-feeder start-on-boot=yes
```

To build a local archive manually:

```sh
docker build --platform linux/amd64 -t bgp-feeder:latest .
docker save bgp-feeder:latest -o bgp-feeder.tar
```

## Configuration

See [config.example.toml](config.example.toml) for a full annotated configuration. Unknown keys are rejected at parse time (`deny_unknown_fields`) to catch typos before deployment.

### Stream ASN & Transit Filtering

When `[stream]` is enabled, announcements from RIPE RIS Live can be constrained client-side with three composable controls:

- `asns` / `use_apnic_asns_from`: allowed origin ASNs (fail-closed until populated).
- `exclude_asns`: ASNs rejected as either origin or domestic transit hop (for example global cloud ASNs such as `45102` and `142111` registered under a domestic RIR country code).
- `trusted_transit_asns`: requires a continuous suffix of allowed, non-excluded ASNs from the origin back to a trusted transit carrier ASN, filtering out overseas PoP announcements advertised solely through foreign transits.

### Dynamic Passive Peers

Configure `[[bgp.dynamic_peers]]` to accept inbound eBGP connections from routers within `allowed_cidrs`. Setting `remote_asn = 0` accepts any valid non-zero ASN distinct from `local_asn`:

```toml
[bgp]
router_id = "192.0.2.2"
local_asn = 64563
listen = "[::]:179"

[[bgp.dynamic_peers]]
name = "lan-routers"
allowed_cidrs = ["192.0.2.0/24", "2001:db8::/32"]
remote_asn = 0
ipv4_next_hop = "192.0.2.2"
ipv6_next_hop = "2001:db8::2"
families = ["ipv4", "ipv6"]
max_sessions = 32
```

## HTTP Observability

When `[http]` `listen` is configured, `bgp-feeder` exposes two read-only endpoints with bounded concurrency and request timeouts:

- `GET /healthz` — returns `200 OK` once a validated prefix table is active, or `503 Service Unavailable` before initial readiness.
- `GET /status` — returns JSON containing active IPv4/IPv6 prefix counts, per-source fetch status, RIPE RIS Live subscription state, and live BGP peer sessions.

## Development

Development uses `devenv` with pinned stable Rust (`1.100.1`), nightly `rustfmt` (via `RUSTFMT`), `taplo`, `cmake`, and `just`:

```sh
devenv shell -- just fmt
devenv shell -- rust-check
devenv shell -- just ci-check
devenv shell -- just ci-lint
devenv shell -- just test
```

TLS crypto provider features (`aws-lc` is enabled by default):

```sh
# Default: aws-lc-rs
cargo build --release

# Alternative: ring
cargo build --release --no-default-features --features ring
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
