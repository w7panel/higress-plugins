use std::net::IpAddr;

// ip2region xdb v3 stores the vector index at byte 256 and IPv4 bounds in reverse byte order.
#[cfg(test)]
pub fn lookup(value: &str) -> Option<&'static str> { lookup_ip(value.parse().ok()?) }

pub fn lookup_ip(ip: IpAddr) -> Option<&'static str> {
    let mut octets = [0; 16];
    let (db, width): (&[u8], usize) = match ip {
        IpAddr::V4(ip) => { octets[..4].copy_from_slice(&ip.octets()); (include_bytes!("../assets/ip2region_v4.xdb"), 4) },
        IpAddr::V6(ip) => { octets.copy_from_slice(&ip.octets()); (include_bytes!("../assets/ip2region_v6.xdb"), 16) },
    };
    let bytes = &octets[..width];
    let vector = 256 + (usize::from(bytes[0]) * 256 + usize::from(bytes[1])) * 8;
    let start = u32::from_le_bytes(db.get(vector..vector + 4)?.try_into().ok()?) as usize;
    let end = u32::from_le_bytes(db.get(vector + 4..vector + 8)?.try_into().ok()?) as usize;
    if start == 0 || end < start { return None; }
    let size = width * 2 + 6;
    let mut left = 0;
    let mut right = (end - start) / size;
    while left <= right {
        let mid = (left + right) / 2;
        let record = db.get(start + mid * size..start + (mid + 1) * size)?;
        let bound = |start: usize| {
            let mut output = [0; 16];
            if width == 4 { for index in 0..4 { output[index] = record[start + 3 - index]; } }
            else { output.copy_from_slice(&record[start..start + width]); }
            output
        };
        if bytes < &bound(0)[..width] {
            if mid == 0 { break; }
            right = mid - 1;
        } else if bytes > &bound(width)[..width] {
            left = mid + 1;
        } else {
            let length = u16::from_le_bytes(record[width * 2..width * 2 + 2].try_into().ok()?) as usize;
            let offset = u32::from_le_bytes(record[width * 2 + 2..width * 2 + 6].try_into().ok()?) as usize;
            return std::str::from_utf8(db.get(offset..offset + length)?).ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn searches_both_ip_families() {
        assert_eq!(lookup("1.2.3.4"), Some("Australia|Queensland|Brisbane|0|AU"));
        assert_eq!(lookup("2001:268:9a02:8888::"), Some("Japan|Aichi|Nagoya|KDDI CORPORATION|JP"));
        assert_eq!(lookup("not-an-ip"), None);
    }

    #[test]
    #[ignore]
    fn lookup_pressure() {
        let ips: Vec<String> = (0..4096).map(|index| {
            if index % 2 == 0 { std::net::Ipv4Addr::from((index as u32).wrapping_mul(1_000_003)).to_string() }
            else { std::net::Ipv6Addr::from((index as u128).wrapping_mul(0x20010db800000001)).to_string() }
        }).collect();
        let start = std::time::Instant::now();
        for index in 0..200_000 {
            std::hint::black_box(lookup(std::hint::black_box(&ips[index % ips.len()])));
        }
        eprintln!("200000 ip2region lookups in {:?}", start.elapsed());
    }
}
