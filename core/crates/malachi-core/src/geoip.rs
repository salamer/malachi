use std::net::IpAddr;

use ipnet::IpNet;

#[derive(Clone, Debug, Default)]
pub struct GeoIpCn {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl GeoIpCn {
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
        v4.sort_unstable();
        v6.sort_unstable();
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
