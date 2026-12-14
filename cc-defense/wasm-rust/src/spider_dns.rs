use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => format!("{}.{}.{}.{}.in-addr.arpa", ip.octets()[3], ip.octets()[2], ip.octets()[1], ip.octets()[0]),
        IpAddr::V6(ip) => {
            let hex = hex::encode(ip.octets());
            format!("{}.ip6.arpa", hex.chars().rev().map(|digit| digit.to_string()).collect::<Vec<_>>().join("."))
        },
    }
}

pub fn ptr_hosts(reply: &Value, suffixes: &[String]) -> Vec<String> {
    if reply.get("Status").and_then(Value::as_u64) != Some(0) { return Vec::new(); }
    let Some(answers) = reply.get("Answer").and_then(Value::as_array) else { return Vec::new() };
    answers.iter().filter(|record| record.get("type").and_then(Value::as_u64) == Some(12))
        .filter_map(|record| record.get("data")?.as_str())
        .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
        .filter(|host| suffixes.iter().any(|suffix| host.ends_with(&suffix.to_ascii_lowercase())))
        .take(16).collect()
}

pub fn forward_matches(reply: &Value, ip: IpAddr) -> bool {
    if reply.get("Status").and_then(Value::as_u64) != Some(0) { return false; }
    let record_type = if ip.is_ipv4() { 1 } else { 28 };
    reply.get("Answer").and_then(Value::as_array).is_some_and(|answers| answers.iter().any(|record| {
        record.get("type").and_then(Value::as_u64) == Some(record_type)
            && record.get("data").and_then(Value::as_str).and_then(|value| value.parse::<IpAddr>().ok()) == Some(ip)
    }))
}

pub fn wire_path(name: &str, record_type: u16) -> Option<String> {
    let name = name.trim_end_matches('.');
    if name.len() > 253 { return None; }
    // DoH requests can reuse a zero DNS ID since each HTTP response has its own call ID.
    let mut packet = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        if !valid_label(label.as_bytes()) { return None; }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&record_type.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    Some(format!("/dns-query?dns={}", URL_SAFE_NO_PAD.encode(packet)))
}

fn valid_label(label: &[u8]) -> bool {
    (1..=63).contains(&label.len())
        && label.iter().all(|&byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn word(packet: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(packet.get(offset..offset + 2)?.try_into().ok()?))
}

fn wire_name(packet: &[u8], offset: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut next = None;
    let mut cursor = offset;
    // Bound pointer chains as well as the expanded name length.
    for _ in 0..128 {
        match *packet.get(cursor)? {
            0 => return Some((name, next.unwrap_or(cursor + 1))),
            length @ 1..=63 => {
                let end = cursor + 1 + usize::from(length);
                let label = packet.get(cursor + 1..end)?;
                if !valid_label(label) { return None; }
                if !name.is_empty() { name.push('.'); }
                name.push_str(std::str::from_utf8(label).ok()?);
                if name.len() > 253 { return None; }
                cursor = end;
            }
            marker @ 192..=255 => {
                let target = (usize::from(marker & 63) << 8) | usize::from(*packet.get(cursor + 1)?);
                if target < 12 || target >= cursor { return None; }
                next.get_or_insert(cursor + 2);
                cursor = target;
            }
            _ => return None,
        }
    }
    None
}

pub fn wire_reply(packet: &[u8], question: &str, record_type: u16) -> Option<Value> {
    let flags = word(packet, 2)?;
    if word(packet, 0)? != 0 || flags & 0xfa0f != 0x8000 || word(packet, 4)? != 1 {
        return None;
    }
    let (name, end) = wire_name(packet, 12)?;
    if !name.eq_ignore_ascii_case(question.trim_end_matches('.')) ||
        word(packet, end)? != record_type || word(packet, end + 2)? != 1 {
        return None;
    }
    let mut cursor = end + 4;
    let mut records = Vec::new();
    for _ in 0..word(packet, 6)? {
        let (owner, start) = wire_name(packet, cursor)?;
        let kind = word(packet, start)?;
        let class = word(packet, start + 2)?;
        let data_start = start + 10;
        cursor = data_start + usize::from(word(packet, start + 8)?);
        let data = packet.get(data_start..cursor)?;
        if class != 1 || (kind != record_type && kind != 5) { continue; }
        let data = match kind {
            1 => Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?).to_string(),
            28 => Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).to_string(),
            5 | 12 => {
                let (host, end) = wire_name(packet, data_start)?;
                if end != cursor || host.is_empty() { return None; }
                host
            }
            _ => continue,
        };
        records.push((owner.to_ascii_lowercase(), kind, data));
    }

    let mut owner = name.to_ascii_lowercase();
    for _ in 0..16 {
        if let Some((_, _, alias)) = records.iter().find(|(name, kind, _)| *name == owner && *kind == 5) {
            owner = alias.to_ascii_lowercase();
        } else {
            let answers: Vec<_> = records.into_iter()
                .filter(|(name, kind, _)| *name == owner && *kind == record_type)
                .map(|(_, kind, data)| json!({"type": kind, "data": data}))
                .collect();
            return Some(json!({"Status": 0, "Answer": answers}));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn verifies_wire_dns_question_answers_and_compression() {
        fn reply(name: &str, kind: u16, data: &[u8]) -> Vec<u8> {
            let path = wire_path(name, kind).unwrap();
            let mut packet = URL_SAFE_NO_PAD.decode(path.split_once('=').unwrap().1).unwrap();
            packet[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
            packet[6..8].copy_from_slice(&1u16.to_be_bytes());
            packet.extend_from_slice(&[0xc0, 12]);
            packet.extend_from_slice(&kind.to_be_bytes());
            packet.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
            packet.extend_from_slice(data);
            packet
        }

        let packet = reply("googlebot.com", 12, b"\x05crawl\xc0\x0c");
        let parsed = wire_reply(&packet, "GOOGLEBOT.COM", 12).unwrap();
        assert_eq!(ptr_hosts(&parsed, &[".googlebot.com".into()]), ["crawl.googlebot.com"]);
        assert!(wire_reply(&packet, "unrelated.com", 12).is_none());
        assert!(wire_reply(&packet, "googlebot.com", 1).is_none());
        assert!(wire_reply(&packet[..packet.len() - 1], "googlebot.com", 12).is_none());
        let mut truncated = packet.clone();
        truncated[2] |= 2;
        assert!(wire_reply(&truncated, "googlebot.com", 12).is_none());
        let loop_offset = packet.len() - 2;
        let mut cyclic = packet;
        cyclic[loop_offset + 1] = loop_offset as u8;
        assert!(wire_reply(&cyclic, "googlebot.com", 12).is_none());

        for (ip, kind) in [("116.179.37.169", 1), ("2001:db8::a", 28)] {
            let ip = ip.parse::<IpAddr>().unwrap();
            let data: Vec<_> = match ip {
                IpAddr::V4(address) => address.octets().into(),
                IpAddr::V6(address) => address.octets().into(),
            };
            let parsed = wire_reply(&reply("crawl.baidu.com", kind, &data), "crawl.baidu.com", kind).unwrap();
            assert!(forward_matches(&parsed, ip));
        }
    }

    #[test]
    fn verifies_dns_answers_and_suffix_boundary() {
        assert_eq!(reverse_name("66.249.66.1".parse().unwrap()), "1.66.249.66.in-addr.arpa");
        assert_eq!(reverse_name("::1".parse().unwrap()), format!("1.{}ip6.arpa", "0.".repeat(31)));
        let suffixes = vec![".googlebot.com".into()];
        assert_eq!(ptr_hosts(&json!({"Status":0,"Answer":[{"type":12,"data":"crawl.googlebot.com."}]}), &suffixes), vec!["crawl.googlebot.com"]);
        assert!(ptr_hosts(&json!({"Status":0,"Answer":[{"type":12,"data":"fakegooglebot.com."}]}), &suffixes).is_empty());
        assert_eq!(ptr_hosts(&json!({"Status":0,"Answer":[{"type":12,"data":"one.googlebot.com."},{"type":12,"data":"two.googlebot.com."}]}), &suffixes).len(), 2);
        assert!(forward_matches(&json!({"Status":0,"Answer":[{"type":1,"data":"66.249.66.1"}]}), "66.249.66.1".parse().unwrap()));
        assert!(!forward_matches(&json!({"Status":0,"Answer":[{"type":1,"data":"66.249.66.2"}]}), "66.249.66.1".parse().unwrap()));
    }
}
