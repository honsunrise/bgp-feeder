use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use thiserror::Error;
use tokio::io::AsyncReadExt;

use crate::config::{SourceConfig, SourceKind};
use crate::prefix::{AsnSet, PrefixSet};

pub const MAX_SOURCE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum SourceError {
    #[error("HTTP request to {url} failed: {source}")]
    Http {
        url: String,
        #[source]
        source: reqwest::Error,
    },
    #[error("HTTP status {status} from {url}")]
    HttpStatus { url: String, status: u16 },
    #[error("failed to read local source {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("source {location} exceeds size limit of {limit} bytes")]
    TooLarge { location: String, limit: usize },
    #[error("source {location} returned invalid or empty data: {reason}")]
    InvalidFormat { location: String, reason: String },
}

#[derive(Debug, Clone, Default)]
pub struct SourceData {
    /// Collapsed non-default prefixes (`prefix_len > 0`).
    pub prefixes: PrefixSet,
    /// Preserved separately so `/0` never swallows specific prefixes before `reject_default`
    /// and can express full-family exclusion in `Exclude` layers.
    pub has_default_v4: bool,
    pub has_default_v6: bool,
    pub asns: AsnSet,
}

impl SourceData {
    pub fn from_raw_nets(nets: impl IntoIterator<Item = IpNet>) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut has_default_v4 = false;
        let mut has_default_v6 = false;
        for net in nets {
            match net {
                IpNet::V4(n) if n.prefix_len() == 0 => has_default_v4 = true,
                IpNet::V6(n) if n.prefix_len() == 0 => has_default_v6 = true,
                IpNet::V4(n) => v4.push(n.trunc()),
                IpNet::V6(n) => v6.push(n.trunc()),
            }
        }
        Self {
            prefixes: PrefixSet::from_parts(v4, v6),
            has_default_v4,
            has_default_v6,
            asns: AsnSet::default(),
        }
    }
}

pub async fn fetch_source(
    client: &reqwest::Client,
    source: &SourceConfig,
) -> Result<SourceData, SourceError> {
    fetch_source_with_limit(client, source, MAX_SOURCE_BYTES).await
}

pub async fn fetch_source_with_limit(
    client: &reqwest::Client,
    source: &SourceConfig,
    max_bytes: usize,
) -> Result<SourceData, SourceError> {
    match &source.kind {
        SourceKind::Apnic {
            url,
            country,
            include_ipv4,
            include_ipv6,
        } => {
            let body = fetch_text_bounded(client, url, max_bytes).await?;
            parse_apnic_delegated(&body, country, *include_ipv4, *include_ipv6).map_err(|reason| {
                SourceError::InvalidFormat {
                    location: url.clone(),
                    reason,
                }
            })
        },
        SourceKind::CidrList { url } => {
            let body = fetch_text_bounded(client, url, max_bytes).await?;
            parse_cidr_list(&body).map_err(|reason| SourceError::InvalidFormat {
                location: url.clone(),
                reason,
            })
        },
        SourceKind::Inline { prefixes } => Ok(SourceData::from_raw_nets(prefixes.iter().copied())),
    }
}

async fn fetch_text_bounded(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<String, SourceError> {
    if !url.starts_with("http://") && !url.starts_with("https://") {
        let path_str = url.strip_prefix("file://").unwrap_or(url);
        let file = tokio::fs::File::open(Path::new(path_str))
            .await
            .map_err(|source| SourceError::Io {
                path: path_str.to_string(),
                source,
            })?;
        let mut buf = Vec::new();
        let limit = (max_bytes as u64).saturating_add(1);
        file.take(limit)
            .read_to_end(&mut buf)
            .await
            .map_err(|source| SourceError::Io {
                path: path_str.to_string(),
                source,
            })?;
        if buf.len() > max_bytes {
            return Err(SourceError::TooLarge {
                location: path_str.to_string(),
                limit: max_bytes,
            });
        }
        return String::from_utf8(buf).map_err(|err| SourceError::InvalidFormat {
            location: path_str.to_string(),
            reason: format!("invalid UTF-8: {err}"),
        });
    }

    let mut resp = client.get(url).send().await.map_err(|source| SourceError::Http {
        url: url.to_string(),
        source,
    })?;
    let status = resp.status();
    if !status.is_success() {
        return Err(SourceError::HttpStatus {
            url: url.to_string(),
            status: status.as_u16(),
        });
    }
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(SourceError::TooLarge {
            location: url.to_string(),
            limit: max_bytes,
        });
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|source| SourceError::Http {
        url: url.to_string(),
        source,
    })? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(SourceError::TooLarge {
                location: url.to_string(),
                limit: max_bytes,
            });
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|err| SourceError::InvalidFormat {
        location: url.to_string(),
        reason: format!("invalid UTF-8: {err}"),
    })
}

pub fn parse_apnic_delegated(
    raw: &str,
    country: &str,
    include_ipv4: bool,
    include_ipv6: bool,
) -> Result<SourceData, String> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut has_default_v4 = false;
    let mut has_default_v6 = false;
    let mut asns = AsnSet::default();
    let mut valid_delegated_lines = 0usize;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split('|');
        let Some(_registry) = parts.next() else {
            continue;
        };
        let Some(cc) = parts.next() else {
            continue;
        };
        let Some(kind) = parts.next() else {
            continue;
        };
        let Some(start) = parts.next() else {
            continue;
        };
        let Some(value) = parts.next() else {
            continue;
        };
        let Some(_date) = parts.next() else {
            continue;
        };
        let Some(status) = parts.next() else {
            continue;
        };
        if matches!(kind, "ipv4" | "ipv6" | "asn") {
            valid_delegated_lines += 1;
        }
        if !cc.eq_ignore_ascii_case(country) {
            continue;
        }
        if status != "allocated" && status != "assigned" {
            continue;
        }

        match kind {
            "ipv4" if include_ipv4 => {
                let (Ok(ip), Ok(count)) = (start.parse::<Ipv4Addr>(), value.parse::<u32>()) else {
                    continue;
                };
                if count == 0 {
                    continue;
                }
                push_v4_range(u32::from(ip), count, &mut v4, &mut has_default_v4);
            },
            "ipv6" if include_ipv6 => {
                let (Ok(ip), Ok(prefix_len)) = (start.parse::<Ipv6Addr>(), value.parse::<u8>()) else {
                    continue;
                };
                if prefix_len == 0 {
                    has_default_v6 = true;
                } else if let Ok(net) = Ipv6Net::new(ip, prefix_len) {
                    v6.push(net.trunc());
                }
            },
            "asn" => {
                let (Ok(first), Ok(count)) = (start.parse::<u32>(), value.parse::<u32>()) else {
                    continue;
                };
                if count == 0 {
                    continue;
                }
                let end = first.saturating_add(count - 1);
                asns.insert_range(first, end);
            },
            _ => {},
        }
    }

    if valid_delegated_lines == 0 {
        return Err("no valid RIR delegated records found".into());
    }

    Ok(SourceData {
        prefixes: PrefixSet::from_parts(v4, v6),
        has_default_v4,
        has_default_v6,
        asns,
    })
}

fn push_v4_range(mut start: u32, count: u32, out: &mut Vec<Ipv4Net>, has_default: &mut bool) {
    let end = u64::from(start)
        .saturating_add(u64::from(count) - 1)
        .min(u64::from(u32::MAX)) as u32;
    if start == 0 && end == u32::MAX {
        *has_default = true;
        return;
    }
    loop {
        let mut bits = if start == 0 { 32 } else { start.trailing_zeros() };
        let remaining = u64::from(end) - u64::from(start) + 1;
        while bits > 0 && (1u64 << bits) > remaining {
            bits -= 1;
        }
        let prefix_len = (32 - bits) as u8;
        if prefix_len == 0 {
            *has_default = true;
        } else if let Ok(net) = Ipv4Net::new(Ipv4Addr::from(start), prefix_len) {
            out.push(net);
        }
        let next = u64::from(start) + (1u64 << bits);
        if next > u64::from(end) {
            break;
        }
        start = next as u32;
    }
}

pub fn parse_cidr_list(raw: &str) -> Result<SourceData, String> {
    let mut nets = Vec::new();
    let mut non_comment_lines = 0usize;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        non_comment_lines += 1;
        let candidate = if let Some(rest) = trimmed
            .strip_prefix("IP-CIDR,")
            .or_else(|| trimmed.strip_prefix("IP-CIDR6,"))
        {
            rest.split(',').next().unwrap_or("").trim()
        } else {
            trimmed.split_whitespace().next().unwrap_or("")
        };
        if let Ok(net) = candidate.parse::<IpNet>() {
            nets.push(net);
        }
    }

    if non_comment_lines > 0 && nets.is_empty() {
        return Err(format!("found {non_comment_lines} non-comment lines but 0 valid CIDR entries"));
    }

    Ok(SourceData::from_raw_nets(nets))
}
