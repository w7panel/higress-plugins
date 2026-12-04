use regex::Regex;
use serde::Deserialize;
use std::{cell::OnceCell, collections::HashMap, net::IpAddr};

#[derive(Clone, Debug, Deserialize)]
pub struct Config {
    pub rule_name: String,
    pub redis: Redis,
    #[serde(default)] pub global_rule: GlobalRule,
    #[serde(default)] pub rule_items: Vec<Rule>,
    #[serde(default)] pub list_items: Vec<ListRule>,
    #[serde(default)] pub show_limit_quota_header: bool,
    #[serde(default)] pub failure_mode: FailureMode,
    #[serde(default)] pub challenge: Challenge,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Redis {
    pub service_name: String,
    #[serde(default = "default_port")] pub service_port: u16,
    #[serde(default)] pub username: String,
    #[serde(default)] pub password: String,
    #[serde(default = "default_timeout")] pub timeout: u32,
    #[serde(default)] pub database: u32,
}
fn default_port() -> u16 { 6379 }
fn default_timeout() -> u32 { 1000 }

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum FailureMode { #[default] FailOpen, FailClosed }

#[derive(Clone, Debug, Deserialize)]
pub struct Threshold {
    #[serde(default)] pub query_per_second: Option<u64>,
    #[serde(default)] pub query_per_minute: Option<u64>,
    #[serde(default)] pub query_per_hour: Option<u64>,
    #[serde(default)] pub query_per_day: Option<u64>,
    #[serde(default)] pub penalty_seconds: Option<u64>,
    #[serde(default)] pub action: Action,
}
impl Threshold {
    pub fn quota(&self) -> Option<(u64, u64)> {
        [(self.query_per_second, 1), (self.query_per_minute, 60),
            (self.query_per_hour, 3600), (self.query_per_day, 86400)]
            .into_iter().find_map(|(value, seconds)| value.map(|count| (count, seconds)))
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Action { #[default] Block, Challenge }

#[derive(Clone, Debug, Default, Deserialize)]
pub struct GlobalRule {
    #[serde(default)] pub ip_header: String,
    #[serde(default)] pub rule_items: Vec<GlobalItem>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlobalKind { Access, Intercept, Status }

#[derive(Clone, Debug, Deserialize)]
pub struct GlobalItem {
    #[serde(default = "default_enabled")] pub enabled: bool,
    pub kind: GlobalKind,
    #[serde(default)] pub status_code: Option<u32>,
    #[serde(flatten)] pub threshold: Threshold,
}

fn default_enabled() -> bool { true }

#[derive(Clone, Debug, Deserialize)]
pub struct Rule {
    #[serde(default = "default_enabled")] pub enabled: bool,
    #[serde(default)] pub limit_by_header: Option<String>,
    #[serde(default)] pub limit_by_param: Option<String>,
    #[serde(default)] pub limit_by_cookie: Option<String>,
    #[serde(default)] pub limit_by_consumer: Option<serde_json::Value>,
    #[serde(default)] pub limit_by_per_header: Option<String>,
    #[serde(default)] pub limit_by_per_param: Option<String>,
    #[serde(default)] pub limit_by_per_cookie: Option<String>,
    #[serde(default)] pub limit_by_per_consumer: Option<serde_json::Value>,
    #[serde(default)] pub limit_by_per_ip: Option<String>,
    pub limit_keys: Vec<LimitKey>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct LimitKey {
    pub key: String,
    #[serde(flatten)] pub threshold: Threshold,
    #[serde(skip)] regex: OnceCell<Regex>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ListRule {
    #[serde(flatten)] pub rule: Rule,
    pub action: ListAction,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ListAction { Allow, Block, Challenge }

#[derive(Clone, Debug, Deserialize)]
pub struct Challenge {
    #[serde(default)] pub level: ChallengeLevel,
    #[serde(default = "default_challenge_ttl")] pub ttl_seconds: u64,
    #[serde(default)] pub secret: String,
}

fn default_challenge_ttl() -> u64 { 1800 }

impl Default for Challenge {
    fn default() -> Self { Self { level: ChallengeLevel::default(), ttl_seconds: default_challenge_ttl(), secret: String::new() } }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeLevel { Basic, Click, #[default] Slider }

pub fn parse(bytes: &[u8]) -> Result<Config, String> {
    let value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    parse_value(value)
}

pub struct Policies {
    pub default: Option<Config>,
    pub routes: HashMap<String, Config>,
}

pub fn parse_policies(bytes: &[u8]) -> Result<Policies, String> {
    let mut value: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let object = value.as_object_mut().ok_or("configuration must be an object")?;
    reject_old_fields(object)?;
    let has_default_rules = object.get("global_rule").and_then(|v| v.get("rule_items"))
        .and_then(|v| v.as_array()).is_some_and(|v| !v.is_empty())
        || ["rule_items", "list_items"].into_iter().any(|key| object.get(key)
            .is_some_and(|value| !value.as_array().is_some_and(|items| items.is_empty())));
    let Some(rules) = object.remove("_rules_") else {
        return Ok(Policies { default: if has_default_rules { Some(parse_value(value)?) } else { None }, routes: HashMap::new() });
    };
    if object.get("redis").is_none() { return Err("global redis is required for route rules".into()); }
    let shared: Vec<_> = ["redis", "challenge", "failure_mode"]
        .into_iter().filter_map(|key| object.get(key).cloned().map(|value| (key, value))).collect();
    let default = if has_default_rules { Some(parse_value(value)?) } else { None };
    let mut routes = HashMap::new();
    for mut rule in rules.as_array().ok_or("_rules_ must be an array")?.iter().cloned() {
        let item = rule.as_object_mut().ok_or("route configuration must be an object")?;
        reject_old_fields(item)?;
        let names = item.remove("_match_route_").ok_or("_match_route_ must be an array")?;
        for (key, value) in &shared { item.insert((*key).to_owned(), value.clone()); }
        let config = parse_value(rule)?;
        for name in names.as_array().ok_or("_match_route_ must be an array")? {
            let name = name.as_str().ok_or("route name must be a string")?;
            if name.is_empty() || routes.insert(name.to_owned(), config.clone()).is_some() {
                return Err(format!("invalid or duplicate route {name}"));
            }
        }
    }
    Ok(Policies { default, routes })
}

fn parse_value(value: serde_json::Value) -> Result<Config, String> {
    reject_old_fields(value.as_object().ok_or("configuration must be an object")?)?;
    let cfg: Config = serde_json::from_value(value).map_err(|e| e.to_string())?;
    if cfg.rule_name.trim().is_empty() || cfg.redis.service_name.trim().is_empty() {
        return Err("rule_name and redis.service_name are required".into());
    }
    if cfg.global_rule.rule_items.is_empty() && cfg.rule_items.is_empty() && cfg.list_items.is_empty() {
        return Err("at least one protection rule is required".into());
    }
    if cfg.redis.service_port == 0 || cfg.redis.timeout == 0 {
        return Err("invalid Redis settings".into());
    }
    if !(1..=2_592_000).contains(&cfg.challenge.ttl_seconds) {
        return Err("challenge.ttl_seconds must be between 1 and 2592000".into());
    }
    if !cfg.global_rule.ip_header.is_empty() && !valid_header(&cfg.global_rule.ip_header) {
        return Err("invalid global IP header".into());
    }
    for item in &cfg.global_rule.rule_items {
        validate_threshold(&item.threshold)?;
        if matches!(item.kind, GlobalKind::Status) != item.status_code.is_some() {
            return Err("status rule needs exactly one status_code".into());
        }
        if item.status_code.is_some_and(|v| !(100..=599).contains(&v)) {
            return Err("invalid status_code".into());
        }
    }
    for rule in &cfg.rule_items {
        validate_rule(rule)?;
        for item in &rule.limit_keys { validate_threshold(&item.threshold)?; }
    }
    for item in &cfg.list_items {
        validate_rule(&item.rule)?;
    }
    let challenge_enabled = cfg.global_rule.rule_items.iter().any(|i| i.enabled && i.threshold.action == Action::Challenge)
        || cfg.rule_items.iter().filter(|r| r.enabled).flat_map(|r| &r.limit_keys).any(|k| k.threshold.action == Action::Challenge)
        || cfg.list_items.iter().any(|i| i.rule.enabled && i.action == ListAction::Challenge);
    if challenge_enabled && cfg.challenge.secret.len() < 32 {
        return Err("challenge.secret must have at least 32 bytes".into());
    }
    Ok(cfg)
}

fn reject_old_fields(object: &serde_json::Map<String, serde_json::Value>) -> Result<(), String> {
    for key in ["global_threshold", "block_items", "rejected_code", "rejected_msg"] {
        if object.contains_key(key) { return Err(format!("unsupported old configuration field: {key}")); }
    }
    Ok(())
}

fn validate_threshold(t: &Threshold) -> Result<(), String> {
    let periods = [t.query_per_second, t.query_per_minute, t.query_per_hour, t.query_per_day];
    if periods.iter().filter(|v| v.is_some()).count() != 1 || periods.into_iter().flatten().any(|v| v == 0) {
        return Err("each threshold needs one positive period".into());
    }
    Ok(())
}

fn validate_rule(rule: &Rule) -> Result<(), String> {
    let selectors = [rule.limit_by_header.is_some(), rule.limit_by_param.is_some(), rule.limit_by_cookie.is_some(),
        rule.limit_by_consumer.is_some(), rule.limit_by_per_header.is_some(), rule.limit_by_per_param.is_some(),
        rule.limit_by_per_cookie.is_some(), rule.limit_by_per_consumer.is_some(), rule.limit_by_per_ip.is_some()];
    if selectors.into_iter().filter(|v| *v).count() != 1 || rule.limit_keys.is_empty() || rule.limit_keys.len() > 100 {
        return Err("rule needs one selector and 1–100 values".into());
    }
    if rule.limit_by_per_ip.as_deref().is_some_and(|v| v != "from-remote-addr" && !v.starts_with("from-header-")) {
        return Err("invalid IP source".into());
    }
    if rule.limit_by_per_ip.as_deref().and_then(|v| v.strip_prefix("from-header-")).is_some_and(|v| !valid_header(v)) {
        return Err("invalid IP header".into());
    }
    for item in &rule.limit_keys {
        if item.key.is_empty() { return Err("rule value is empty".into()); }
        if rule.limit_by_per_ip.is_some() && !ip_valid(&item.key) { return Err("invalid CIDR value".into()); }
        if item.key.starts_with("regexp:") {
            Regex::new(&item.key[7..]).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn valid_header(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl Rule {
    pub fn selector(&self) -> Option<(&'static str, &str)> {
        if let Some(v) = &self.limit_by_header { return Some(("header", v)); }
        if let Some(v) = &self.limit_by_param { return Some(("param", v)); }
        if let Some(v) = &self.limit_by_cookie { return Some(("cookie", v)); }
        if self.limit_by_consumer.is_some() { return Some(("consumer", "x-mse-consumer")); }
        if let Some(v) = &self.limit_by_per_header { return Some(("per_header", v)); }
        if let Some(v) = &self.limit_by_per_param { return Some(("per_param", v)); }
        if let Some(v) = &self.limit_by_per_cookie { return Some(("per_cookie", v)); }
        if self.limit_by_per_consumer.is_some() { return Some(("per_consumer", "x-mse-consumer")); }
        self.limit_by_per_ip.as_deref().map(|v| ("per_ip", v))
    }

    pub fn match_value<'a>(&'a self, value: &str) -> Option<&'a LimitKey> {
        let (kind, _) = self.selector()?;
        self.limit_keys.iter().find(|item| match kind {
            "per_ip" => ip_matches(&item.key, value),
            "per_header" | "per_param" | "per_cookie" | "per_consumer" =>
                item.key == "*" || item.key.strip_prefix("regexp:")
                    .is_some_and(|pattern| item.regex.get_or_init(|| Regex::new(pattern).expect("validated regex")).is_match(value)),
            _ => item.key == value,
        })
    }
}

fn ip_matches(cidr: &str, value: &str) -> bool {
    let Ok(ip) = value.parse::<IpAddr>() else { return false };
    let (network, prefix) = cidr.split_once('/').unwrap_or((cidr, ""));
    let Ok(net) = network.parse::<IpAddr>() else { return false };
    if prefix.is_empty() { return net == ip; }
    let Ok(bits) = prefix.parse::<u32>() else { return false };
    match (net, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if bits <= 32 => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if bits <= 128 => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

fn ip_valid(value: &str) -> bool {
    let (network, prefix) = value.split_once('/').unwrap_or((value, ""));
    let Ok(ip) = network.parse::<IpAddr>() else { return false };
    if prefix.is_empty() { return true; }
    let Ok(bits) = prefix.parse::<u32>() else { return false };
    bits <= if ip.is_ipv4() { 32 } else { 128 }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_global_and_dynamic_together() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis.default.svc"},"global_rule":{"rule_items":[{"kind":"access","query_per_second":2,"penalty_seconds":60}]},"rule_items":[{"limit_by_per_ip":"from-remote-addr","limit_keys":[{"key":"192.0.2.0/24","query_per_minute":4}]}]}"#;
        let cfg = parse(raw).unwrap();
        assert_eq!(cfg.global_rule.rule_items[0].threshold.quota(), Some((2,1)));
        assert!(cfg.rule_items[0].match_value("192.0.2.1").is_some());
        assert!(cfg.rule_items[0].match_value("198.51.100.1").is_none());
    }
    #[test]
    fn zero_penalty_disables_punishment() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"global_rule":{"rule_items":[{"kind":"access","query_per_second":2,"penalty_seconds":0}]},"rule_items":[{"limit_by_param":"cc_probe","limit_keys":[{"key":"test","query_per_second":1,"penalty_seconds":0}]}]}"#;
        let cfg = parse(raw).unwrap();
        assert_eq!(cfg.global_rule.rule_items[0].threshold.penalty_seconds, Some(0));
        assert_eq!(cfg.rule_items[0].limit_keys[0].threshold.penalty_seconds, Some(0));
    }
    #[test]
    fn list_needs_no_rate_threshold_and_consumer_matches_upstream() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"list_items":[{"limit_by_consumer":"","limit_keys":[{"key":"customer-a"}],"action":"allow"}]}"#;
        let cfg = parse(raw).unwrap();
        assert!(cfg.list_items[0].rule.match_value("customer-a").is_some());
        assert!(cfg.list_items[0].rule.match_value("customer-b").is_none());
    }
    #[test]
    fn dynamic_regex_is_compiled_once_and_matches_literal_prefix() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_items":[{"limit_by_per_param":"q","limit_keys":[{"key":"regexp:^a\\.b.*","query_per_second":1}]}]}"#;
        let cfg = parse(raw).unwrap();
        let rule = &cfg.rule_items[0];
        assert!(rule.match_value("a.bc").is_some());
        let first = rule.limit_keys[0].regex.get().unwrap() as *const Regex;
        assert!(rule.match_value("aXbc").is_none());
        assert_eq!(first, rule.limit_keys[0].regex.get().unwrap() as *const Regex);
    }
    #[test]
    fn challenge_requires_shared_secret() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"global_rule":{"rule_items":[{"kind":"access","query_per_second":1,"action":"challenge"}]}}"#;
        assert!(parse(raw).unwrap_err().contains("challenge.secret"));
    }
    #[test]
    fn list_challenge_requires_shared_secret() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"list_items":[{"limit_by_header":"x-user","limit_keys":[{"key":"alice"}],"action":"challenge"}]}"#;
        assert!(parse(raw).unwrap_err().contains("challenge.secret"));
    }
    #[test]
    fn challenge_ttl_defaults_and_rejects_invalid_values() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"global_rule":{"rule_items":[{"kind":"access","query_per_second":1}]}}"#;
        assert_eq!(parse(raw).unwrap().challenge.ttl_seconds, 1800);
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"global_rule":{"rule_items":[{"kind":"access","query_per_second":1}]},"challenge":{"ttl_seconds":0}}"#;
        assert!(parse(raw).unwrap_err().contains("challenge.ttl_seconds"));
    }
    #[test]
    fn route_uses_global_shared_settings() {
        let raw = br#"{"redis":{"service_name":"global-redis"},"challenge":{"level":"click","secret":"abcdefghijklmnopqrstuvwxyz012345"},"failure_mode":"fail_closed","_rules_":[{"_match_route_":["default/cc-test"],"rule_name":"route","challenge":{"level":"basic","secret":"old-secret"},"failure_mode":"fail_open","global_rule":{"rule_items":[{"kind":"access","query_per_second":1,"action":"challenge"}]}}]}"#;
        let policies = parse_policies(raw).unwrap();
        let route = &policies.routes["default/cc-test"];
        assert!(policies.default.is_none());
        assert_eq!(route.redis.service_name, "global-redis");
        assert_eq!(route.challenge.secret, "abcdefghijklmnopqrstuvwxyz012345");
        assert!(matches!(route.failure_mode, FailureMode::FailClosed));
    }
    #[test]
    fn parses_higress_route_wrapper_without_global_policy() {
        let raw = br#"{"redis":{"service_name":"redis"},"_rules_":[{"_match_route_":["default/cc-test"],"rule_name":"cc","global_rule":{"rule_items":[{"kind":"access","query_per_second":2}]}}]}"#;
        let policies = parse_policies(raw).unwrap();
        assert!(policies.default.is_none());
        assert_eq!(policies.routes["default/cc-test"].rule_name, "cc");
        assert!(parse_policies(br#"{"_rules_":[{"rule_name":"cc"}]}"#).is_err());
    }
    #[test]
    fn validates_new_global_rules_and_rejects_old_yaml() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"global_rule":{"ip_header":"x-forwarded-for","rule_items":[{"kind":"status","status_code":403,"enabled":false,"query_per_minute":5},{"kind":"intercept","query_per_second":2}]}}"#;
        let cfg = parse(raw).unwrap();
        assert!(!cfg.global_rule.rule_items[0].enabled);
        assert_eq!(cfg.global_rule.rule_items[1].threshold.quota(), Some((2, 1)));
        assert!(parse(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"global_rule":{"rule_items":[{"kind":"status","query_per_second":1}]}}"#).unwrap_err().contains("status_code"));
        assert!(parse_policies(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"global_threshold":{"query_per_second":1}}"#).err().unwrap().contains("global_threshold"));
        assert!(parse_policies(br#"{"redis":{"service_name":"redis"}}"#).unwrap().default.is_none());
    }
}
