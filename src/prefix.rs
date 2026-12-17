use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

/// Exact sorted, merged set of inclusive ASN intervals `(start, end)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AsnSet {
    ranges: Vec<(u32, u32)>,
}

impl AsnSet {
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn insert(&mut self, asn: u32) {
        self.insert_range(asn, asn);
    }

    pub fn insert_range(&mut self, start: u32, end: u32) {
        if start > end {
            return;
        }
        self.ranges.push((start, end));
        self.normalize();
    }

    pub fn extend_set(&mut self, other: &Self) {
        if other.ranges.is_empty() {
            return;
        }
        self.ranges.extend_from_slice(&other.ranges);
        self.normalize();
    }

    pub fn contains(&self, asn: u32) -> bool {
        let idx = self.ranges.partition_point(|&(s, _)| s <= asn);
        if idx == 0 {
            return false;
        }
        asn <= self.ranges[idx - 1].1
    }

    pub fn len(&self) -> usize {
        self.ranges
            .iter()
            .map(|&(s, e)| usize::try_from(u64::from(e) - u64::from(s) + 1).unwrap_or(usize::MAX))
            .fold(0usize, usize::saturating_add)
    }

    fn normalize(&mut self) {
        if self.ranges.len() <= 1 {
            return;
        }
        self.ranges.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(self.ranges.len());
        for (s, e) in self.ranges.drain(..) {
            if let Some((_, last_e)) = merged.last_mut()
                && s <= last_e.saturating_add(1)
            {
                if e > *last_e {
                    *last_e = e;
                }
                continue;
            }
            merged.push((s, e));
        }
        self.ranges = merged;
    }
}

impl FromIterator<u32> for AsnSet {
    fn from_iter<T: IntoIterator<Item = u32>>(iter: T) -> Self {
        let mut out = Self {
            ranges: iter.into_iter().map(|a| (a, a)).collect(),
        };
        out.normalize();
        out
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixSet {
    pub v4: Vec<Ipv4Net>,
    pub v6: Vec<Ipv6Net>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrefixDiff {
    pub added_v4: Vec<Ipv4Net>,
    pub removed_v4: Vec<Ipv4Net>,
    pub added_v6: Vec<Ipv6Net>,
    pub removed_v6: Vec<Ipv6Net>,
}

impl PrefixDiff {
    pub fn is_empty(&self) -> bool {
        self.added_v4.is_empty()
            && self.removed_v4.is_empty()
            && self.added_v6.is_empty()
            && self.removed_v6.is_empty()
    }
}

impl FromIterator<IpNet> for PrefixSet {
    fn from_iter<T: IntoIterator<Item = IpNet>>(nets: T) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for net in nets {
            match net {
                IpNet::V4(n) => v4.push(n.trunc()),
                IpNet::V6(n) => v6.push(n.trunc()),
            }
        }
        Self {
            v4: collapse_v4(&v4),
            v6: collapse_v6(&v6),
        }
    }
}

impl PrefixSet {
    pub fn from_parts(v4: Vec<Ipv4Net>, v6: Vec<Ipv6Net>) -> Self {
        Self {
            v4: collapse_v4(&v4),
            v6: collapse_v6(&v6),
        }
    }

    pub fn union(&self, other: &Self) -> Self {
        let mut v4 = Vec::with_capacity(self.v4.len() + other.v4.len());
        v4.extend_from_slice(&self.v4);
        v4.extend_from_slice(&other.v4);

        let mut v6 = Vec::with_capacity(self.v6.len() + other.v6.len());
        v6.extend_from_slice(&self.v6);
        v6.extend_from_slice(&other.v6);

        Self {
            v4: collapse_v4(&v4),
            v6: collapse_v6(&v6),
        }
    }

    pub fn subtract(&self, excluded: &Self) -> Self {
        Self {
            v4: subtract_v4(&self.v4, &excluded.v4),
            v6: subtract_v6(&self.v6, &excluded.v6),
        }
    }

    pub fn filter_prefix_len(&self, min_v4: u8, max_v4: u8, min_v6: u8, max_v6: u8) -> Self {
        let v4: Vec<Ipv4Net> = self
            .v4
            .iter()
            .copied()
            .filter(|n| n.prefix_len() >= min_v4 && n.prefix_len() <= max_v4)
            .collect();
        let v6: Vec<Ipv6Net> = self
            .v6
            .iter()
            .copied()
            .filter(|n| n.prefix_len() >= min_v6 && n.prefix_len() <= max_v6)
            .collect();
        Self {
            v4: collapse_v4(&v4),
            v6: collapse_v6(&v6),
        }
    }

    pub fn diff(old: &Self, new: &Self) -> PrefixDiff {
        let old_v4: BTreeSet<Ipv4Net> = old.v4.iter().copied().collect();
        let new_v4: BTreeSet<Ipv4Net> = new.v4.iter().copied().collect();
        let old_v6: BTreeSet<Ipv6Net> = old.v6.iter().copied().collect();
        let new_v6: BTreeSet<Ipv6Net> = new.v6.iter().copied().collect();

        PrefixDiff {
            added_v4: new_v4.difference(&old_v4).copied().collect(),
            removed_v4: old_v4.difference(&new_v4).copied().collect(),
            added_v6: new_v6.difference(&old_v6).copied().collect(),
            removed_v6: old_v6.difference(&new_v6).copied().collect(),
        }
    }

    pub fn contains_fully(&self, net: IpNet) -> bool {
        match net {
            IpNet::V4(n) => {
                let (s, e) = v4_to_interval(n);
                self.v4.iter().any(|&b| {
                    let (bs, be) = v4_to_interval(b);
                    bs <= s && e <= be
                })
            },
            IpNet::V6(n) => {
                let (s, e) = v6_to_interval(n);
                self.v6.iter().any(|&b| {
                    let (bs, be) = v6_to_interval(b);
                    bs <= s && e <= be
                })
            },
        }
    }
}

pub fn bogon_prefixes() -> PrefixSet {
    let v4 = [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    ]
    .into_iter()
    .map(|s| s.parse::<Ipv4Net>().expect("valid v4 bogon CIDR"))
    .collect();

    let v6 = [
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "100::/64",
        "2001:db8::/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ]
    .into_iter()
    .map(|s| s.parse::<Ipv6Net>().expect("valid v6 bogon CIDR"))
    .collect();

    PrefixSet::from_parts(v4, v6)
}

fn v4_to_interval(net: Ipv4Net) -> (u32, u32) {
    let t = net.trunc();
    (u32::from(t.network()), u32::from(t.broadcast()))
}

fn v6_to_interval(net: Ipv6Net) -> (u128, u128) {
    let t = net.trunc();
    (u128::from(t.network()), u128::from(t.broadcast()))
}

fn merge_intervals_u32(mut intervals: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if intervals.is_empty() {
        return intervals;
    }
    intervals.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());
    for (s, e) in intervals {
        if let Some((_, last_e)) = merged.last_mut()
            && s <= last_e.saturating_add(1)
        {
            if e > *last_e {
                *last_e = e;
            }
            continue;
        }
        merged.push((s, e));
    }
    merged
}

fn merge_intervals_u128(mut intervals: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if intervals.is_empty() {
        return intervals;
    }
    intervals.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(intervals.len());
    for (s, e) in intervals {
        if let Some((_, last_e)) = merged.last_mut()
            && s <= last_e.saturating_add(1)
        {
            if e > *last_e {
                *last_e = e;
            }
            continue;
        }
        merged.push((s, e));
    }
    merged
}

fn subtract_intervals_u32(base: &[(u32, u32)], cut: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut out = Vec::with_capacity(base.len());
    let mut j = 0usize;
    for &(mut s, e) in base {
        while j < cut.len() && cut[j].1 < s {
            j += 1;
        }
        let mut k = j;
        let mut exhausted = false;
        while k < cut.len() && cut[k].0 <= e {
            let (cs, ce) = cut[k];
            if cs > s {
                out.push((s, cs - 1));
            }
            if ce >= e {
                exhausted = true;
                break;
            }
            s = ce + 1;
            k += 1;
        }
        if !exhausted && s <= e {
            out.push((s, e));
        }
    }
    out
}

fn subtract_intervals_u128(base: &[(u128, u128)], cut: &[(u128, u128)]) -> Vec<(u128, u128)> {
    let mut out = Vec::with_capacity(base.len());
    let mut j = 0usize;
    for &(mut s, e) in base {
        while j < cut.len() && cut[j].1 < s {
            j += 1;
        }
        let mut k = j;
        let mut exhausted = false;
        while k < cut.len() && cut[k].0 <= e {
            let (cs, ce) = cut[k];
            if cs > s {
                out.push((s, cs - 1));
            }
            if ce >= e {
                exhausted = true;
                break;
            }
            s = ce + 1;
            k += 1;
        }
        if !exhausted && s <= e {
            out.push((s, e));
        }
    }
    out
}

fn interval_to_v4_cidrs(mut start: u32, end: u32, out: &mut Vec<Ipv4Net>) {
    loop {
        let mut max_bits = if start == 0 { 32 } else { start.trailing_zeros() };
        let remaining = u64::from(end) - u64::from(start) + 1;
        while max_bits > 0 && (1u64 << max_bits) > remaining {
            max_bits -= 1;
        }
        let prefix_len = (32 - max_bits) as u8;
        out.push(Ipv4Net::new(Ipv4Addr::from(start), prefix_len).expect("valid v4 CIDR"));
        let block = 1u64 << max_bits;
        let next = u64::from(start) + block;
        if next > u64::from(end) {
            break;
        }
        start = next as u32;
    }
}

fn interval_to_v6_cidrs(mut start: u128, end: u128, out: &mut Vec<Ipv6Net>) {
    loop {
        let mut max_bits = if start == 0 { 128 } else { start.trailing_zeros() };
        if start == 0 && end == u128::MAX {
            out.push(Ipv6Net::new(Ipv6Addr::from(0u128), 0).expect("valid ::/0"));
            break;
        }
        let remaining_minus_one = end - start;
        while max_bits > 0 {
            let block_minus_one = if max_bits == 128 {
                u128::MAX
            } else {
                (1u128 << max_bits) - 1
            };
            if block_minus_one <= remaining_minus_one {
                break;
            }
            max_bits -= 1;
        }
        let prefix_len = (128 - max_bits) as u8;
        out.push(Ipv6Net::new(Ipv6Addr::from(start), prefix_len).expect("valid v6 CIDR"));
        let block_minus_one = (1u128 << max_bits) - 1;
        let block_end = start + block_minus_one;
        if block_end >= end {
            break;
        }
        start = block_end + 1;
    }
}

pub fn collapse_v4(nets: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let intervals = merge_intervals_u32(nets.iter().copied().map(v4_to_interval).collect());
    let mut out = Vec::with_capacity(intervals.len());
    for (s, e) in intervals {
        interval_to_v4_cidrs(s, e, &mut out);
    }
    out
}

pub fn collapse_v6(nets: &[Ipv6Net]) -> Vec<Ipv6Net> {
    let intervals = merge_intervals_u128(nets.iter().copied().map(v6_to_interval).collect());
    let mut out = Vec::with_capacity(intervals.len());
    for (s, e) in intervals {
        interval_to_v6_cidrs(s, e, &mut out);
    }
    out
}

fn subtract_v4(base: &[Ipv4Net], excluded: &[Ipv4Net]) -> Vec<Ipv4Net> {
    if base.is_empty() {
        return Vec::new();
    }
    let b = merge_intervals_u32(base.iter().copied().map(v4_to_interval).collect());
    if excluded.is_empty() {
        let mut out = Vec::with_capacity(b.len());
        for (s, e) in b {
            interval_to_v4_cidrs(s, e, &mut out);
        }
        return out;
    }
    let c = merge_intervals_u32(excluded.iter().copied().map(v4_to_interval).collect());
    let diff = subtract_intervals_u32(&b, &c);
    let mut out = Vec::with_capacity(diff.len());
    for (s, e) in diff {
        interval_to_v4_cidrs(s, e, &mut out);
    }
    out
}

fn subtract_v6(base: &[Ipv6Net], excluded: &[Ipv6Net]) -> Vec<Ipv6Net> {
    if base.is_empty() {
        return Vec::new();
    }
    let b = merge_intervals_u128(base.iter().copied().map(v6_to_interval).collect());
    if excluded.is_empty() {
        let mut out = Vec::with_capacity(b.len());
        for (s, e) in b {
            interval_to_v6_cidrs(s, e, &mut out);
        }
        return out;
    }
    let c = merge_intervals_u128(excluded.iter().copied().map(v6_to_interval).collect());
    let diff = subtract_intervals_u128(&b, &c);
    let mut out = Vec::with_capacity(diff.len());
    for (s, e) in diff {
        interval_to_v6_cidrs(s, e, &mut out);
    }
    out
}
