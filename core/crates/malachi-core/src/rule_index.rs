//! A provider has one policy. Its predicates form a union, so exact names,
//! label suffixes and CIDRs can be indexed without reordering top-level rules.
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use crate::addr::Host;
use crate::geoip::{GeoIpCn, IpRanges};
use crate::rules::{MatchResult, Meta, Rule, RuleKind};

pub type RuleSets = HashMap<String, Arc<RuleIndex>>;

#[derive(Debug, Default)]
pub struct RuleIndex {
    exact: HashSet<String>,
    suffix: HashSet<String>,
    addresses: IpRanges,
    needs_dns: bool,
    other: Vec<Rule>,
    count: usize,
}

impl RuleIndex {
    pub fn build(rules: Vec<Rule>) -> Self {
        let mut index = Self {
            count: rules.len(),
            ..Self::default()
        };
        let mut nets = Vec::new();
        for rule in rules {
            match rule.kind {
                RuleKind::Domain(key) => {
                    index.exact.insert(key);
                }
                RuleKind::DomainSuffix(key) => {
                    index.suffix.insert(key);
                }
                RuleKind::IpCidr { net, no_resolve } => {
                    nets.push(net);
                    index.needs_dns |= !no_resolve;
                }
                _ => index.other.push(rule),
            }
        }
        index.addresses = IpRanges::from_cidrs(nets);
        index
    }

    pub fn len(&self) -> usize {
        self.count
    }
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub(crate) fn needs_geo(&self) -> bool {
        self.other
            .iter()
            .any(|rule| matches!(rule.kind, RuleKind::GeoIp { .. }))
    }

    fn domain_matches(&self, host: &str) -> bool {
        if self.exact.contains(host) {
            return true;
        }
        if self.suffix.is_empty() {
            return false;
        }
        let mut name = host;
        loop {
            if self.suffix.contains(name) {
                return true;
            }
            let Some((_, tail)) = name.split_once('.') else {
                return false;
            };
            name = tail;
        }
    }

    pub fn decide(
        &self,
        meta: &Meta,
        host: &str,
        resolved: &[IpAddr],
        geo: &GeoIpCn,
    ) -> MatchResult {
        if self.domain_matches(host) {
            return MatchResult::Hit;
        }
        let mut need = false;
        if !self.addresses.is_empty() {
            match &meta.target.host {
                Host::Ip(ip) if self.addresses.contains(*ip) => return MatchResult::Hit,
                Host::Domain(_) if resolved.is_empty() => need = self.needs_dns,
                Host::Domain(_) if resolved.iter().any(|ip| self.addresses.contains(*ip)) => {
                    return MatchResult::Hit;
                }
                _ => {}
            }
        }
        for rule in &self.other {
            match rule.decide_single(meta, host, resolved, geo) {
                MatchResult::Hit => return MatchResult::Hit,
                MatchResult::NeedResolve => need = true,
                MatchResult::Miss => {}
            }
        }
        if need {
            MatchResult::NeedResolve
        } else {
            MatchResult::Miss
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::{Network, Target};
    use std::hint::black_box;

    fn request(host: &str) -> Meta {
        Meta {
            network: Network::Tcp,
            source_ip: "127.0.0.1".parse().unwrap(),
            source_port: 2000,
            inbound_port: 7890,
            target: Target::new(Host::parse(host), 443),
            user_agent: "Demo/1".into(),
        }
    }
    fn linear(
        rules: &[Rule],
        meta: &Meta,
        host: &str,
        resolved: &[IpAddr],
        geo: &GeoIpCn,
    ) -> MatchResult {
        let mut result = MatchResult::Miss;
        for rule in rules {
            match rule.decide_single(meta, host, resolved, geo) {
                MatchResult::Hit => return MatchResult::Hit,
                MatchResult::NeedResolve => result = MatchResult::NeedResolve,
                MatchResult::Miss => {}
            }
        }
        result
    }

    #[test]
    fn index_and_scan_agree_on_mixed_sets() {
        let geo = GeoIpCn::parse_text("203.0.113.0/24");
        let fixtures = [
            "DOMAIN,exact.test",
            "DOMAIN-SUFFIX,sub.test",
            "DOMAIN-WILDCARD,*.app.test",
            r"DOMAIN-REGEX,^v\d+\.test$",
            "DOMAIN-KEYWORD,docs",
            "USER-AGENT,Demo*",
            "IP-CIDR,10.0.0.0/8",
            "IP-CIDR,10.0.1.0/24",
            "IP-CIDR6,2001:db8::/32",
            "IP-CIDR,192.0.2.0/24,no-resolve",
            "GEOIP,CN,no-resolve",
            "DST-PORT,8443",
        ];
        let rules: Vec<_> = fixtures
            .iter()
            .map(|s| {
                Rule::parse(
                    &(s.replace(",no-resolve", ",A,no-resolve")
                        + if s.ends_with("no-resolve") { "" } else { ",A" }),
                )
                .unwrap()
            })
            .collect();
        for from in 0..rules.len() {
            for to in from + 1..=rules.len() {
                let raw = &rules[from..to];
                let index = RuleIndex::build(raw.to_vec());
                for host in [
                    "sub.test",
                    "a.b.sub.test",
                    "xsub.test",
                    "exact.test",
                    "z.exact.test",
                    "docs.foo",
                    "v2.test",
                    "a.app.test",
                    "other.test",
                    "10.5.0.1",
                    "2001:db8::7",
                    "203.0.113.1",
                    "192.0.2.3",
                ] {
                    let meta = request(host);
                    for ips in [
                        vec![],
                        vec!["10.5.0.1".parse().unwrap()],
                        vec!["192.0.2.7".parse().unwrap(), "203.0.113.1".parse().unwrap()],
                    ] {
                        assert_eq!(
                            index.decide(&meta, host, &ips, &geo),
                            linear(raw, &meta, host, &ips, &geo),
                            "{from}..{to} {host}"
                        );
                    }
                }
            }
        }
    }

    /// Same ordered providers and inputs, compare outcomes before timing.
    #[test]
    #[ignore = "release microbenchmark, run via scripts/bench-rules.sh"]
    fn benchmark_rule_index() {
        let geo = GeoIpCn::default();
        let lists: Vec<Vec<Rule>> = (0..33)
            .map(|group| {
                (0..2000)
                    .map(|i| {
                        let kind = if i % 2 == 0 {
                            "DOMAIN"
                        } else {
                            "DOMAIN-SUFFIX"
                        };
                        Rule::parse(&format!("{kind},n{i}.g{group}.example,P")).unwrap()
                    })
                    .collect()
            })
            .collect();
        let indexes: Vec<_> = lists.iter().cloned().map(RuleIndex::build).collect();
        for (label, host) in [
            ("first", "n0.g0.example"),
            ("middle", "n1000.g16.example"),
            ("last", "a.n1999.g32.example"),
            ("miss", "missing.example"),
        ] {
            let meta = request(host);
            let scan = || {
                lists
                    .iter()
                    .position(|r| linear(r, &meta, black_box(host), &[], &geo) == MatchResult::Hit)
            };
            let lookup = || {
                indexes
                    .iter()
                    .position(|r| r.decide(&meta, black_box(host), &[], &geo) == MatchResult::Hit)
            };
            assert_eq!(scan(), lookup());
            fn measure(f: impl Fn() -> Option<usize>) -> f64 {
                let mut times = Vec::new();
                for _ in 0..5 {
                    let start = std::time::Instant::now();
                    let mut n = 0;
                    while start.elapsed() < std::time::Duration::from_millis(60) {
                        for _ in 0..16 {
                            black_box(f());
                        }
                        n += 16;
                    }
                    times.push(start.elapsed().as_nanos() as f64 / f64::from(n));
                }
                times.sort_by(f64::total_cmp);
                times[2]
            }
            let before = measure(scan);
            let after = measure(lookup);
            println!(
                "{label} scan_ns={before:.1} index_ns={after:.1} speedup={:.2}",
                before / after
            );
        }
    }
}
