use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const BGP_HEADER_LEN: usize = 19;
pub const BGP_MAX_MSG_LEN: usize = 4096;
pub const AS_TRANS: u16 = 23456;

pub const MSG_OPEN: u8 = 1;
pub const MSG_UPDATE: u8 = 2;
pub const MSG_NOTIFICATION: u8 = 3;
pub const MSG_KEEPALIVE: u8 = 4;
pub const MSG_ROUTE_REFRESH: u8 = 5;

pub const AFI_IPV4: u16 = 1;
pub const AFI_IPV6: u16 = 2;
pub const SAFI_UNICAST: u8 = 1;

const CAP_MP_BGP: u8 = 1;
const CAP_ROUTE_REFRESH: u8 = 2;
const CAP_FOUR_OCTET_ASN: u8 = 65;

const ATTR_ORIGIN: u8 = 1;
const ATTR_AS_PATH: u8 = 2;
const ATTR_NEXT_HOP: u8 = 3;
const ATTR_MP_REACH_NLRI: u8 = 14;
const ATTR_MP_UNREACH_NLRI: u8 = 15;
const ATTR_AS4_PATH: u8 = 17;

#[derive(Debug, Error)]
pub enum BgpCodecError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid BGP marker")]
    InvalidMarker,
    #[error("invalid BGP message length {0}")]
    InvalidLength(u16),
    #[error("unsupported BGP version {0}")]
    UnsupportedVersion(u8),
    #[error("malformed BGP message: {0}")]
    Malformed(String),
}

impl BgpCodecError {
    pub fn notification_code(&self) -> Option<(u8, u8)> {
        match self {
            Self::Io(_) => None,
            Self::InvalidMarker => Some((1, 1)),
            Self::InvalidLength(_) => Some((1, 2)),
            Self::UnsupportedVersion(_) => Some((2, 1)),
            Self::Malformed(_) => Some((2, 0)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BgpOpen {
    pub version: u8,
    pub asn: u32,
    pub hold_time: u16,
    pub router_id: Ipv4Addr,
    pub supports_ipv4: bool,
    pub supports_ipv6: bool,
    pub supports_four_byte_asn: bool,
    pub supports_route_refresh: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BgpMessage {
    Open(BgpOpen),
    Update(Vec<u8>),
    Notification { code: u8, subcode: u8, data: Vec<u8> },
    Keepalive,
    RouteRefresh { afi: u16, safi: u8 },
    Unknown { msg_type: u8, body: Vec<u8> },
}

/// Cancel-safe BGP stream frame reader holding unread bytes across `tokio::select!` polls.
#[derive(Debug, Default)]
pub struct BgpFrameReader {
    buf: Vec<u8>,
}

impl BgpFrameReader {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(BGP_MAX_MSG_LEN),
        }
    }

    pub async fn next_message<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<BgpMessage, BgpCodecError> {
        loop {
            if let Some(msg) = self.try_decode_frame()? {
                return Ok(msg);
            }
            let mut chunk = [0u8; BGP_MAX_MSG_LEN];
            let n = reader.read(&mut chunk).await?;
            if n == 0 {
                return Err(BgpCodecError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "peer closed BGP stream",
                )));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn try_decode_frame(&mut self) -> Result<Option<BgpMessage>, BgpCodecError> {
        if self.buf.len() < BGP_HEADER_LEN {
            return Ok(None);
        }
        if self.buf[..16] != [0xFFu8; 16] {
            return Err(BgpCodecError::InvalidMarker);
        }
        let length = u16::from_be_bytes([self.buf[16], self.buf[17]]);
        let total = usize::from(length);
        if !(BGP_HEADER_LEN..=BGP_MAX_MSG_LEN).contains(&total) {
            return Err(BgpCodecError::InvalidLength(length));
        }
        if self.buf.len() < total {
            return Ok(None);
        }

        let msg_type = self.buf[18];
        let body = self.buf[BGP_HEADER_LEN..total].to_vec();
        self.buf.drain(..total);

        decode_frame_body(msg_type, length, body).map(Some)
    }
}

pub async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<BgpMessage, BgpCodecError> {
    let mut header = [0u8; BGP_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    if header[..16] != [0xFFu8; 16] {
        return Err(BgpCodecError::InvalidMarker);
    }
    let length = u16::from_be_bytes([header[16], header[17]]);
    if usize::from(length) < BGP_HEADER_LEN || usize::from(length) > BGP_MAX_MSG_LEN {
        return Err(BgpCodecError::InvalidLength(length));
    }
    let msg_type = header[18];
    let body_len = usize::from(length) - BGP_HEADER_LEN;
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        reader.read_exact(&mut body).await?;
    }
    decode_frame_body(msg_type, length, body)
}

fn decode_frame_body(msg_type: u8, length: u16, body: Vec<u8>) -> Result<BgpMessage, BgpCodecError> {
    match msg_type {
        MSG_OPEN => Ok(BgpMessage::Open(decode_open(&body)?)),
        MSG_UPDATE => {
            if body.len() < 4 {
                return Err(BgpCodecError::InvalidLength(length));
            }
            Ok(BgpMessage::Update(body))
        },
        MSG_NOTIFICATION => {
            if body.len() < 2 {
                return Err(BgpCodecError::InvalidLength(length));
            }
            Ok(BgpMessage::Notification {
                code: body[0],
                subcode: body[1],
                data: body[2..].to_vec(),
            })
        },
        MSG_KEEPALIVE => {
            if !body.is_empty() {
                return Err(BgpCodecError::InvalidLength(length));
            }
            Ok(BgpMessage::Keepalive)
        },
        MSG_ROUTE_REFRESH => {
            if body.len() != 4 {
                return Err(BgpCodecError::InvalidLength(length));
            }
            Ok(BgpMessage::RouteRefresh {
                afi: u16::from_be_bytes([body[0], body[1]]),
                safi: body[3],
            })
        },
        other => Ok(BgpMessage::Unknown {
            msg_type: other,
            body,
        }),
    }
}

pub fn decode_open(body: &[u8]) -> Result<BgpOpen, BgpCodecError> {
    if body.len() < 10 {
        return Err(BgpCodecError::Malformed("OPEN shorter than 10 bytes".into()));
    }
    let version = body[0];
    if version != 4 {
        return Err(BgpCodecError::UnsupportedVersion(version));
    }
    let asn16 = u16::from_be_bytes([body[1], body[2]]);
    let hold_time = u16::from_be_bytes([body[3], body[4]]);
    let router_id = Ipv4Addr::new(body[5], body[6], body[7], body[8]);
    let opt_len_field = body[9];

    let (extended_params, mut idx, end) = if opt_len_field == 255 && body.len() >= 13 && body[10] == 255 {
        // RFC 9072 Extended Optional Parameters Length
        let ext_len = usize::from(u16::from_be_bytes([body[11], body[12]]));
        if body.len() < 13 + ext_len {
            return Err(BgpCodecError::Malformed("OPEN extended opt_param_len overflow".into()));
        }
        (true, 13usize, 13 + ext_len)
    } else {
        let opt_len = usize::from(opt_len_field);
        if body.len() < 10 + opt_len {
            return Err(BgpCodecError::Malformed("OPEN opt_param_len overflow".into()));
        }
        (false, 10usize, 10 + opt_len)
    };

    let mut asn = u32::from(asn16);
    let mut has_mp_cap = false;
    let mut supports_ipv4 = false;
    let mut supports_ipv6 = false;
    let mut supports_four_byte_asn = false;
    let mut supports_route_refresh = false;

    while idx < end {
        let (param_type, param_len) = if extended_params {
            if idx + 3 > end {
                return Err(BgpCodecError::Malformed("OPEN extended parameter header overflow".into()));
            }
            let pt = body[idx];
            let pl = usize::from(u16::from_be_bytes([body[idx + 1], body[idx + 2]]));
            idx += 3;
            (pt, pl)
        } else {
            if idx + 2 > end {
                return Err(BgpCodecError::Malformed("OPEN parameter header overflow".into()));
            }
            let pt = body[idx];
            let pl = usize::from(body[idx + 1]);
            idx += 2;
            (pt, pl)
        };
        if idx + param_len > end {
            return Err(BgpCodecError::Malformed("OPEN optional parameter overflow".into()));
        }
        if param_type == 2 {
            let mut cidx = idx;
            let cend = idx + param_len;
            while cidx < cend {
                if cidx + 2 > cend {
                    return Err(BgpCodecError::Malformed("OPEN capability header overflow".into()));
                }
                let cap_code = body[cidx];
                let cap_len = usize::from(body[cidx + 1]);
                cidx += 2;
                if cidx + cap_len > cend {
                    return Err(BgpCodecError::Malformed("OPEN capability overflow".into()));
                }
                let cap = &body[cidx..cidx + cap_len];
                match cap_code {
                    CAP_MP_BGP if cap_len == 4 => {
                        has_mp_cap = true;
                        let afi = u16::from_be_bytes([cap[0], cap[1]]);
                        let safi = cap[3];
                        if afi == AFI_IPV4 && safi == SAFI_UNICAST {
                            supports_ipv4 = true;
                        } else if afi == AFI_IPV6 && safi == SAFI_UNICAST {
                            supports_ipv6 = true;
                        }
                    },
                    CAP_FOUR_OCTET_ASN if cap_len == 4 => {
                        supports_four_byte_asn = true;
                        asn = u32::from_be_bytes([cap[0], cap[1], cap[2], cap[3]]);
                    },
                    CAP_ROUTE_REFRESH => {
                        supports_route_refresh = true;
                    },
                    _ => {},
                }
                cidx += cap_len;
            }
        }
        idx += param_len;
    }

    if !has_mp_cap {
        supports_ipv4 = true;
    }

    Ok(BgpOpen {
        version,
        asn,
        hold_time,
        router_id,
        supports_ipv4,
        supports_ipv6,
        supports_four_byte_asn,
        supports_route_refresh,
    })
}

pub fn encode_open(
    local_asn: u32,
    hold_time: u16,
    router_id: Ipv4Addr,
    enable_ipv4: bool,
    enable_ipv6: bool,
) -> Vec<u8> {
    let mut caps = Vec::new();
    if enable_ipv4 {
        caps.extend_from_slice(&[CAP_MP_BGP, 4, 0, AFI_IPV4 as u8, 0, SAFI_UNICAST]);
    }
    if enable_ipv6 {
        caps.extend_from_slice(&[CAP_MP_BGP, 4, 0, AFI_IPV6 as u8, 0, SAFI_UNICAST]);
    }
    caps.extend_from_slice(&[CAP_ROUTE_REFRESH, 0]);
    caps.push(CAP_FOUR_OCTET_ASN);
    caps.push(4);
    caps.extend_from_slice(&local_asn.to_be_bytes());

    let mut opt_params = Vec::with_capacity(2 + caps.len());
    opt_params.push(2); // Capabilities optional parameter
    opt_params.push(caps.len() as u8);
    opt_params.extend_from_slice(&caps);

    let asn16 = u16::try_from(local_asn).unwrap_or(AS_TRANS);
    let mut body = Vec::with_capacity(10 + opt_params.len());
    body.push(4);
    body.extend_from_slice(&asn16.to_be_bytes());
    body.extend_from_slice(&hold_time.to_be_bytes());
    body.extend_from_slice(&router_id.octets());
    body.push(opt_params.len() as u8);
    body.extend_from_slice(&opt_params);

    frame_message(MSG_OPEN, &body)
}

pub fn encode_keepalive() -> Vec<u8> {
    frame_message(MSG_KEEPALIVE, &[])
}

pub fn encode_notification(code: u8, subcode: u8) -> Vec<u8> {
    frame_message(MSG_NOTIFICATION, &[code, subcode])
}

pub fn encode_ipv4_announce_updates(
    prefixes: &[Ipv4Net],
    local_asn: u32,
    next_hop: Ipv4Addr,
    four_byte_asn: bool,
) -> Vec<Vec<u8>> {
    if prefixes.is_empty() {
        return Vec::new();
    }
    let attrs = encode_ipv4_path_attrs(local_asn, next_hop, four_byte_asn);
    let max_nlri = BGP_MAX_MSG_LEN - BGP_HEADER_LEN - 4 - attrs.len();

    let mut messages = Vec::new();
    let mut nlri = Vec::with_capacity(max_nlri);
    for &net in prefixes {
        let encoded = encode_v4_prefix(net);
        if nlri.len() + encoded.len() > max_nlri {
            messages.push(build_update(&[], &attrs, &nlri));
            nlri.clear();
        }
        nlri.extend_from_slice(&encoded);
    }
    if !nlri.is_empty() {
        messages.push(build_update(&[], &attrs, &nlri));
    }
    messages
}

pub fn encode_ipv4_withdraw_updates(prefixes: &[Ipv4Net]) -> Vec<Vec<u8>> {
    if prefixes.is_empty() {
        return Vec::new();
    }
    let max_wd = BGP_MAX_MSG_LEN - BGP_HEADER_LEN - 4;
    let mut messages = Vec::new();
    let mut wd = Vec::with_capacity(max_wd);
    for &net in prefixes {
        let encoded = encode_v4_prefix(net);
        if wd.len() + encoded.len() > max_wd {
            messages.push(build_update(&wd, &[], &[]));
            wd.clear();
        }
        wd.extend_from_slice(&encoded);
    }
    if !wd.is_empty() {
        messages.push(build_update(&wd, &[], &[]));
    }
    messages
}

pub fn encode_ipv6_announce_updates(
    prefixes: &[Ipv6Net],
    local_asn: u32,
    next_hop: Ipv6Addr,
    four_byte_asn: bool,
) -> Vec<Vec<u8>> {
    if prefixes.is_empty() {
        return Vec::new();
    }
    let base_attrs = encode_origin_and_as_path(local_asn, four_byte_asn);
    let overhead = BGP_HEADER_LEN + 4 + base_attrs.len() + 4 + 21;
    let max_nlri = BGP_MAX_MSG_LEN - overhead;

    let mut messages = Vec::new();
    let mut nlri = Vec::with_capacity(max_nlri);
    for &net in prefixes {
        let encoded = encode_v6_prefix(net);
        if nlri.len() + encoded.len() > max_nlri {
            messages.push(build_ipv6_reach_update(&base_attrs, next_hop, &nlri));
            nlri.clear();
        }
        nlri.extend_from_slice(&encoded);
    }
    if !nlri.is_empty() {
        messages.push(build_ipv6_reach_update(&base_attrs, next_hop, &nlri));
    }
    messages
}

pub fn encode_ipv6_withdraw_updates(prefixes: &[Ipv6Net]) -> Vec<Vec<u8>> {
    if prefixes.is_empty() {
        return Vec::new();
    }
    let max_wd = BGP_MAX_MSG_LEN - BGP_HEADER_LEN - 4 - 4 - 3;
    let mut messages = Vec::new();
    let mut wd = Vec::with_capacity(max_wd);
    for &net in prefixes {
        let encoded = encode_v6_prefix(net);
        if wd.len() + encoded.len() > max_wd {
            messages.push(build_ipv6_unreach_update(&wd));
            wd.clear();
        }
        wd.extend_from_slice(&encoded);
    }
    if !wd.is_empty() {
        messages.push(build_ipv6_unreach_update(&wd));
    }
    messages
}

pub fn encode_end_of_rib_v4() -> Vec<u8> {
    build_update(&[], &[], &[])
}

pub fn encode_end_of_rib_v6() -> Vec<u8> {
    build_ipv6_unreach_update(&[])
}

fn encode_origin_and_as_path(local_asn: u32, four_byte_asn: bool) -> Vec<u8> {
    let mut attrs = Vec::with_capacity(24);
    // ORIGIN = IGP (0)
    attrs.extend_from_slice(&[0x40, ATTR_ORIGIN, 1, 0]);
    // AS_PATH = AS_SEQUENCE(1, local_asn)
    if four_byte_asn {
        attrs.extend_from_slice(&[0x40, ATTR_AS_PATH, 6, 2, 1]);
        attrs.extend_from_slice(&local_asn.to_be_bytes());
    } else if let Ok(asn16) = u16::try_from(local_asn) {
        attrs.extend_from_slice(&[0x40, ATTR_AS_PATH, 4, 2, 1]);
        attrs.extend_from_slice(&asn16.to_be_bytes());
    } else {
        // RFC 6793 §4.2.2: encode AS_TRANS in AS_PATH and preserve 4-byte ASN in AS4_PATH.
        attrs.extend_from_slice(&[0x40, ATTR_AS_PATH, 4, 2, 1]);
        attrs.extend_from_slice(&AS_TRANS.to_be_bytes());
        attrs.extend_from_slice(&[0xC0, ATTR_AS4_PATH, 6, 2, 1]);
        attrs.extend_from_slice(&local_asn.to_be_bytes());
    }
    attrs
}

fn encode_ipv4_path_attrs(local_asn: u32, next_hop: Ipv4Addr, four_byte_asn: bool) -> Vec<u8> {
    let mut attrs = encode_origin_and_as_path(local_asn, four_byte_asn);
    attrs.extend_from_slice(&[0x40, ATTR_NEXT_HOP, 4]);
    attrs.extend_from_slice(&next_hop.octets());
    attrs
}

fn build_ipv6_reach_update(base_attrs: &[u8], next_hop: Ipv6Addr, nlri: &[u8]) -> Vec<u8> {
    let mp_len = 21 + nlri.len();
    let mut attrs = Vec::with_capacity(base_attrs.len() + 4 + mp_len);
    attrs.extend_from_slice(base_attrs);
    // Optional (0x80) | Extended Length (0x10) = 0x90
    attrs.push(0x90);
    attrs.push(ATTR_MP_REACH_NLRI);
    attrs.extend_from_slice(&(mp_len as u16).to_be_bytes());
    attrs.extend_from_slice(&AFI_IPV6.to_be_bytes());
    attrs.push(SAFI_UNICAST);
    attrs.push(16);
    attrs.extend_from_slice(&next_hop.octets());
    attrs.push(0); // reserved
    attrs.extend_from_slice(nlri);
    build_update(&[], &attrs, &[])
}

fn build_ipv6_unreach_update(withdrawn: &[u8]) -> Vec<u8> {
    let mp_len = 3 + withdrawn.len();
    let mut attrs = Vec::with_capacity(4 + mp_len);
    attrs.push(0x90);
    attrs.push(ATTR_MP_UNREACH_NLRI);
    attrs.extend_from_slice(&(mp_len as u16).to_be_bytes());
    attrs.extend_from_slice(&AFI_IPV6.to_be_bytes());
    attrs.push(SAFI_UNICAST);
    attrs.extend_from_slice(withdrawn);
    build_update(&[], &attrs, &[])
}

fn build_update(withdrawn: &[u8], attrs: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + withdrawn.len() + attrs.len() + nlri.len());
    body.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
    body.extend_from_slice(withdrawn);
    body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    body.extend_from_slice(attrs);
    body.extend_from_slice(nlri);
    frame_message(MSG_UPDATE, &body)
}

fn encode_v4_prefix(net: Ipv4Net) -> Vec<u8> {
    let len = net.prefix_len();
    let bytes = usize::from(len.div_ceil(8));
    let mut out = Vec::with_capacity(1 + bytes);
    out.push(len);
    out.extend_from_slice(&net.network().octets()[..bytes]);
    out
}

fn encode_v6_prefix(net: Ipv6Net) -> Vec<u8> {
    let len = net.prefix_len();
    let bytes = usize::from(len.div_ceil(8));
    let mut out = Vec::with_capacity(1 + bytes);
    out.push(len);
    out.extend_from_slice(&net.network().octets()[..bytes]);
    out
}

fn frame_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let total = BGP_HEADER_LEN + body.len();
    debug_assert!(total <= BGP_MAX_MSG_LEN);
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&[0xFFu8; 16]);
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.push(msg_type);
    out.extend_from_slice(body);
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DecodedUpdate {
    pub announced_v4: Vec<Ipv4Net>,
    pub withdrawn_v4: Vec<Ipv4Net>,
    pub announced_v6: Vec<Ipv6Net>,
    pub withdrawn_v6: Vec<Ipv6Net>,
    pub as4_path: Vec<u32>,
    pub is_end_of_rib_v4: bool,
    pub is_end_of_rib_v6: bool,
}

pub fn decode_update(body: &[u8]) -> Result<DecodedUpdate, BgpCodecError> {
    if body.len() < 4 {
        return Err(BgpCodecError::Malformed("UPDATE shorter than 4 bytes".into()));
    }
    let wd_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if body.len() < 4 + wd_len {
        return Err(BgpCodecError::Malformed("UPDATE withdrawn length overflow".into()));
    }
    let withdrawn_v4 = decode_v4_prefixes(&body[2..2 + wd_len])?;
    let attr_len_pos = 2 + wd_len;
    let attr_len = usize::from(u16::from_be_bytes([body[attr_len_pos], body[attr_len_pos + 1]]));
    let attr_start = attr_len_pos + 2;
    let attr_end = attr_start + attr_len;
    if body.len() < attr_end {
        return Err(BgpCodecError::Malformed("UPDATE path attr overflow".into()));
    }
    let announced_v4 = decode_v4_prefixes(&body[attr_end..])?;

    let mut out = DecodedUpdate {
        announced_v4,
        withdrawn_v4,
        announced_v6: Vec::new(),
        withdrawn_v6: Vec::new(),
        as4_path: Vec::new(),
        is_end_of_rib_v4: wd_len == 0 && attr_len == 0 && attr_end == body.len(),
        is_end_of_rib_v6: false,
    };

    let mut idx = attr_start;
    while idx + 2 <= attr_end {
        let flags = body[idx];
        let code = body[idx + 1];
        idx += 2;
        let len = if (flags & 0x10) != 0 {
            if idx + 2 > attr_end {
                return Err(BgpCodecError::Malformed("extended attr len overflow".into()));
            }
            let l = usize::from(u16::from_be_bytes([body[idx], body[idx + 1]]));
            idx += 2;
            l
        } else {
            if idx + 1 > attr_end {
                return Err(BgpCodecError::Malformed("attr len overflow".into()));
            }
            let l = usize::from(body[idx]);
            idx += 1;
            l
        };
        if idx + len > attr_end {
            return Err(BgpCodecError::Malformed("attr payload overflow".into()));
        }
        let val = &body[idx..idx + len];
        if code == ATTR_AS4_PATH && val.len() >= 2 {
            let count = usize::from(val[1]);
            if val.len() >= 2 + count * 4 {
                for i in 0..count {
                    let off = 2 + i * 4;
                    out.as4_path.push(u32::from_be_bytes([
                        val[off],
                        val[off + 1],
                        val[off + 2],
                        val[off + 3],
                    ]));
                }
            }
        } else if code == ATTR_MP_REACH_NLRI && val.len() >= 5 {
            let afi = u16::from_be_bytes([val[0], val[1]]);
            let safi = val[2];
            let nh_len = usize::from(val[3]);
            let nlri_start = 4 + nh_len + 1;
            if afi == AFI_IPV6 && safi == SAFI_UNICAST && nlri_start <= val.len() {
                out.announced_v6.extend(decode_v6_prefixes(&val[nlri_start..])?);
            }
        } else if code == ATTR_MP_UNREACH_NLRI && val.len() >= 3 {
            let afi = u16::from_be_bytes([val[0], val[1]]);
            let safi = val[2];
            if afi == AFI_IPV6 && safi == SAFI_UNICAST {
                if val.len() == 3 {
                    out.is_end_of_rib_v6 = true;
                } else {
                    out.withdrawn_v6.extend(decode_v6_prefixes(&val[3..])?);
                }
            }
        }
        idx += len;
    }

    Ok(out)
}

fn decode_v4_prefixes(mut data: &[u8]) -> Result<Vec<Ipv4Net>, BgpCodecError> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let len = data[0];
        if len > 32 {
            return Err(BgpCodecError::Malformed(format!("invalid IPv4 prefix len {len}")));
        }
        let bytes = usize::from(len.div_ceil(8));
        if data.len() < 1 + bytes {
            return Err(BgpCodecError::Malformed("truncated IPv4 prefix".into()));
        }
        let mut octets = [0u8; 4];
        octets[..bytes].copy_from_slice(&data[1..1 + bytes]);
        let net =
            Ipv4Net::new(Ipv4Addr::from(octets), len).map_err(|e| BgpCodecError::Malformed(e.to_string()))?;
        out.push(net);
        data = &data[1 + bytes..];
    }
    Ok(out)
}

fn decode_v6_prefixes(mut data: &[u8]) -> Result<Vec<Ipv6Net>, BgpCodecError> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let len = data[0];
        if len > 128 {
            return Err(BgpCodecError::Malformed(format!("invalid IPv6 prefix len {len}")));
        }
        let bytes = usize::from(len.div_ceil(8));
        if data.len() < 1 + bytes {
            return Err(BgpCodecError::Malformed("truncated IPv6 prefix".into()));
        }
        let mut octets = [0u8; 16];
        octets[..bytes].copy_from_slice(&data[1..1 + bytes]);
        let net =
            Ipv6Net::new(Ipv6Addr::from(octets), len).map_err(|e| BgpCodecError::Malformed(e.to_string()))?;
        out.push(net);
        data = &data[1 + bytes..];
    }
    Ok(out)
}
