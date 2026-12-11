use serde_json::Value;
use std::net::IpAddr;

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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
