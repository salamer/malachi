use std::net::IpAddr;

use ipnet::IpNet;

#[derive(Clone, Debug, Default)]
pub struct IpRanges {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

pub type GeoIpCn = IpRanges;

impl IpRanges {
    pub fn from_cidrs(cidrs: impl IntoIterator<Item = IpNet>) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for net in cidrs {
            match net {
                IpNet::V4(net) => {
                    let start = u32::from(net.network());
                    let end = u32::from(net.broadcast());
                    v4.push((start, end));
                }
                IpNet::V6(net) => {
                    let start = u128::from(net.network());
                    let end = u128::from(net.broadcast());
                    v6.push((start, end));
                }
            }
        }
        merge_ranges(&mut v4);
        merge_ranges(&mut v6);
        Self { v4, v6 }
    }

    pub fn parse_text(text: &str) -> Self {
        let cidrs = text.lines().filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            line.parse::<IpNet>().ok()
        });
        Self::from_cidrs(cidrs)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => contains_range(&self.v4, u32::from(ip)),
            IpAddr::V6(ip) => contains_range(&self.v6, u128::from(ip)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

fn contains_range<T: Copy + Ord>(ranges: &[(T, T)], value: T) -> bool {
    let index = ranges.partition_point(|(start, _)| *start <= value);
    index > 0 && ranges[index - 1].1 >= value
}

// A binary search by start alone is only correct for disjoint intervals.
// In particular, an inner /24 must never hide the remainder of its outer /8.
fn merge_ranges<T: Copy + Ord>(ranges: &mut Vec<(T, T)>) {
    ranges.sort_unstable();
    let mut n = 0;
    for i in 0..ranges.len() {
        let (start, end) = ranges[i];
        if n > 0 && start <= ranges[n - 1].1 {
            ranges[n - 1].1 = ranges[n - 1].1.max(end);
        } else {
            ranges[n] = (start, end);
            n += 1;
        }
    }
    ranges.truncate(n);
}

#[test]
fn nested_ranges_do_not_hide_outer_prefix() {
    let ranges = IpRanges::parse_text("10.0.0.0/8\n10.3.0.0/24\n2001:db8::/32\n2001:db8:12::/48");
    for ip in ["10.3.0.0", "10.255.255.255", "2001:db8:ffff::1"] {
        assert!(ranges.contains(ip.parse().unwrap()));
    }
    assert!(!ranges.contains("11.0.0.0".parse().unwrap()));
}
