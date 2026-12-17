use ipnet::{Ipv4Net, Ipv6Net};
use thiserror::Error;

use crate::config::{RuleAction, SafetyConfig};
use crate::prefix::{PrefixSet, bogon_prefixes};

#[derive(Debug, Error)]
pub enum RuleError {
    #[error("IPv4 prefix count {actual} is below safety minimum {min}")]
    Ipv4BelowMinimum { actual: usize, min: usize },
    #[error("IPv6 prefix count {actual} is below safety minimum {min}")]
    Ipv6BelowMinimum { actual: usize, min: usize },
}

pub struct RuleLayer<'a> {
    pub action: RuleAction,
    pub prefixes: &'a PrefixSet,
    pub has_default_v4: bool,
    pub has_default_v6: bool,
}

impl<'a> RuleLayer<'a> {
    pub fn from_prefix_set(action: RuleAction, prefixes: &'a PrefixSet) -> Self {
        Self {
            action,
            prefixes,
            has_default_v4: false,
            has_default_v6: false,
        }
    }
}

pub fn evaluate_rules(
    layers: &[RuleLayer<'_>],
    live_overlay: &PrefixSet,
    safety: &SafetyConfig,
) -> Result<PrefixSet, RuleError> {
    let min_v4 = if safety.reject_default { 1 } else { 0 };
    let min_v6 = if safety.reject_default { 1 } else { 0 };
    let default_v4: Ipv4Net = "0.0.0.0/0".parse().expect("valid 0.0.0.0/0");
    let default_v6: Ipv6Net = "::/0".parse().expect("valid ::/0");

    // 1. Evaluate static layers strictly in configured order.
    let mut acc = PrefixSet::default();
    for layer in layers {
        match layer.action {
            RuleAction::Include => {
                let sanitized = layer.prefixes.filter_prefix_len(min_v4, 32, min_v6, 128);
                acc = acc.union(&sanitized);
                if !safety.reject_default {
                    if layer.has_default_v4 {
                        acc = acc.union(&PrefixSet::from_parts(vec![default_v4], Vec::new()));
                    }
                    if layer.has_default_v6 {
                        acc = acc.union(&PrefixSet::from_parts(Vec::new(), vec![default_v6]));
                    }
                }
            },
            RuleAction::Exclude => {
                acc = acc.subtract(layer.prefixes);
                if layer.has_default_v4 {
                    acc.v4.clear();
                }
                if layer.has_default_v6 {
                    acc.v6.clear();
                }
            },
        }
    }

    // 2. Apply explicit exclude layers ONLY to the live overlay so dynamic announcements
    // never re-introduce excluded ranges without breaking static layer ordering.
    if !live_overlay.v4.is_empty() || !live_overlay.v6.is_empty() {
        let mut filtered_overlay = live_overlay.filter_prefix_len(min_v4, 32, min_v6, 128);
        for layer in layers {
            if layer.action == RuleAction::Exclude {
                filtered_overlay = filtered_overlay.subtract(layer.prefixes);
                if layer.has_default_v4 {
                    filtered_overlay.v4.clear();
                }
                if layer.has_default_v6 {
                    filtered_overlay.v6.clear();
                }
            }
        }
        acc = acc.union(&filtered_overlay);
    }

    apply_safety(acc, safety)
}

pub fn apply_safety(mut acc: PrefixSet, safety: &SafetyConfig) -> Result<PrefixSet, RuleError> {
    let min_v4 = if safety.reject_default { 1 } else { 0 };
    let min_v6 = if safety.reject_default { 1 } else { 0 };

    if safety.reject_bogon {
        acc = acc.subtract(&bogon_prefixes());
    }

    if !safety.exclude_cidrs.is_empty() {
        let excluded = PrefixSet::from_iter(safety.exclude_cidrs.iter().copied());
        acc = acc.subtract(&excluded);
    }

    acc = acc.filter_prefix_len(min_v4, safety.max_ipv4_prefix_len, min_v6, safety.max_ipv6_prefix_len);

    if acc.v4.len() < safety.min_ipv4_prefixes {
        return Err(RuleError::Ipv4BelowMinimum {
            actual: acc.v4.len(),
            min: safety.min_ipv4_prefixes,
        });
    }
    if acc.v6.len() < safety.min_ipv6_prefixes {
        return Err(RuleError::Ipv6BelowMinimum {
            actual: acc.v6.len(),
            min: safety.min_ipv6_prefixes,
        });
    }

    Ok(acc)
}
