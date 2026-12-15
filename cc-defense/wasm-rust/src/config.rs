use regex::Regex;
use serde::Deserialize;
use std::{cell::OnceCell, collections::HashMap, net::IpAddr, sync::LazyLock};

#[derive(Clone, Debug, Deserialize)]
pub struct Config {
    pub rule_name: String,
    pub redis: Redis,
    #[serde(default)] pub rule_by_ip_items: Vec<IpRule>,
    #[serde(default)] pub rule_by_service_items: Vec<Rule>,
    #[serde(default, alias = "list_items")] pub rule_by_blacklist_items: Vec<ListRule>,
    #[serde(default)] pub rule_by_obfuscator_items: Vec<ObfuscatorRule>,
    #[serde(default)] pub rule_by_spider_items: Vec<SpiderRule>,
    #[serde(default)] pub ip_groups: Vec<IpGroup>,
    #[serde(default)] pub protection_mode: ProtectionMode,
    #[serde(default)] pub local_disabled: bool,
    #[serde(default = "default_error_status_codes")] pub error_status_codes: Vec<u32>,
    #[serde(default = "default_ip_source")] pub ip_source: String,
    #[serde(default)] pub failure_mode: FailureMode,
    #[serde(default)] pub challenge: Challenge,
    #[serde(default)] pub doh_cluster: String,
    #[serde(default)] pub doh_authority: String,
    #[serde(default)] pub ssukka: SsukkaSettings,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct SsukkaSettings {
    pub structural: bool,
    pub remove_comments: bool,
    pub collapse_whitespace: bool,
    pub encode_text_entities: bool,
    pub encode_attr_entities: bool,
    pub shuffle_attributes: bool,
    pub randomize_tag_case: bool,
    pub rename_classes: bool,
    pub rename_ids: bool,
    pub minify_css: bool,
    pub unicode_escape_selectors: bool,
    pub minify_js: bool,
    pub encode_js_strings: bool,
    pub js_ast: bool,
    pub js_string_encoding: Option<JsStringEncoding>,
    pub reserved_strings: Vec<String>,
    pub string_array_threshold: f32,
    pub mangle_identifiers: bool,
    pub poison_names: bool,
    pub property_keys: bool,
    pub control_flow_flattening: bool,
    pub virtualize: bool,
    pub dead_code_injection: bool,
    pub dead_code_threshold: f32,
    pub mba: bool,
    pub opaque_predicates: bool,
    pub self_defending: bool,
    pub domain_lock: Vec<String>,
    pub lock_expiry_secs: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JsStringEncoding {
    None,
    Escapes,
    Array,
}

impl Default for SsukkaSettings {
    fn default() -> Self {
        Self {
            structural: false,
            remove_comments: true,
            collapse_whitespace: true,
            encode_text_entities: true,
            encode_attr_entities: true,
            shuffle_attributes: true,
            randomize_tag_case: true,
            rename_classes: false,
            rename_ids: false,
            minify_css: true,
            unicode_escape_selectors: true,
            minify_js: true,
            encode_js_strings: true,
            js_ast: true,
            js_string_encoding: None,
            reserved_strings: Vec::new(),
            string_array_threshold: 1.0,
            mangle_identifiers: false,
            poison_names: false,
            property_keys: false,
            control_flow_flattening: false,
            virtualize: false,
            dead_code_injection: false,
            dead_code_threshold: 0.4,
            mba: false,
            opaque_predicates: false,
            self_defending: false,
            domain_lock: Vec::new(),
            lock_expiry_secs: None,
        }
    }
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
    #[serde(default)] pub intercept_per_second: Option<u64>,
    #[serde(default)] pub intercept_per_minute: Option<u64>,
    #[serde(default)] pub intercept_per_hour: Option<u64>,
    #[serde(default)] pub intercept_per_day: Option<u64>,
    #[serde(default)] pub error_per_second: Option<u64>,
    #[serde(default)] pub error_per_minute: Option<u64>,
    #[serde(default)] pub error_per_hour: Option<u64>,
    #[serde(default)] pub error_per_day: Option<u64>,
    #[serde(default)] pub penalty_seconds: Option<u64>,
    #[serde(default)] pub action: Action,
}
impl Threshold {
    pub fn quota(&self) -> Option<(u64, u64)> {
        [(self.query_per_second, 1), (self.query_per_minute, 60),
            (self.query_per_hour, 3600), (self.query_per_day, 86400),
            (self.intercept_per_second, 1), (self.intercept_per_minute, 60),
            (self.intercept_per_hour, 3600), (self.intercept_per_day, 86400),
            (self.error_per_second, 1), (self.error_per_minute, 60),
            (self.error_per_hour, 3600), (self.error_per_day, 86400)]
            .into_iter().find_map(|(value, seconds)| value.map(|count| (count, seconds)))
    }
    pub fn counter_kind(&self) -> CounterKind {
        if [self.intercept_per_second, self.intercept_per_minute, self.intercept_per_hour, self.intercept_per_day].iter().any(Option::is_some) {
            CounterKind::Intercept
        } else if [self.error_per_second, self.error_per_minute, self.error_per_hour, self.error_per_day].iter().any(Option::is_some) {
            CounterKind::Error
        } else { CounterKind::Query }
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Action { #[default] Block, Challenge, Allow }

#[derive(Clone, Debug, Deserialize)]
pub struct IpRule {
    pub id: String,
    #[serde(default = "default_enabled")] pub enabled: bool,
    #[serde(flatten)] pub threshold: Threshold,
}

#[derive(Clone, Debug, Deserialize)]
pub struct IpGroup {
    pub id: String,
    pub name: String,
    #[serde(default)] pub cidrs: Vec<String>,
    #[serde(skip)] parsed_cidrs: OnceCell<Vec<Option<ParsedCidr>>>,
    #[serde(default)] pub regions: Vec<RegionRule>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RegionRule {
    pub field: String,
    pub value: String,
    #[serde(default)] pub province: Option<String>,
    #[serde(default)] pub isp_type: Option<String>,
    #[serde(default)] pub exclude: bool,
}

static ISP_GROUPS: LazyLock<HashMap<String, HashMap<String, Vec<String>>>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../ui/src/utils/isp-groups.json")).expect("valid ISP groups")
});

fn isp_aliases(isp_type: &str, name: &str) -> Option<&'static Vec<String>> {
    ISP_GROUPS.get(isp_type)?.get(name)
}

impl IpGroup {
    #[cfg(test)]
    fn matches(&self, ip: &str) -> bool { ip.parse().is_ok_and(|ip| self.matches_ip(ip)) }

    fn matches_ip(&self, ip: IpAddr) -> bool {
        if self.parsed_cidrs.get_or_init(|| self.cidrs.iter().map(|cidr| ParsedCidr::parse(cidr)).collect())
            .iter().any(|cidr| cidr.as_ref().is_some_and(|cidr| cidr.matches(ip))) { return true; }
        if self.regions.is_empty() { return false; }
        let Some(region) = crate::ip_region::lookup_ip(ip) else { return false; };
        let parts: Vec<_> = region.split('|').collect();
        self.regions.iter().any(|rule| {
            let index = match rule.field.as_str() { "country" => 0, "province" => 1, "city" => 2, "isp" => 3, _ => return false };
            let value = parts.get(index).copied().unwrap_or_default();
            let matches = if let Some(isp_type) = rule.isp_type.as_deref() {
                isp_aliases(isp_type, &rule.value).is_some_and(|aliases| aliases.iter().any(|alias| alias == value))
            } else {
                value == rule.value || (rule.field == "country" && parts.get(4).copied() == Some(rule.value.as_str()))
            };
            let province_matches = rule.field != "city" || rule.province.as_deref().is_none_or(|name| parts.get(1).copied() == Some(name));
            !value.is_empty() && (matches && province_matches) != rule.exclude
        })
    }
}

fn default_enabled() -> bool { true }
fn default_ip_source() -> String { "from-header-x-forwarded-for".into() }
fn default_error_status_codes() -> Vec<u32> { vec![403, 404] }

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionMode { #[default] Block, Observe }

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CounterKind { Query, Intercept, Error }

#[derive(Clone, Debug, Deserialize)]
pub struct Rule {
    #[serde(default)] pub id: String,
    #[serde(default = "default_enabled")] pub enabled: bool,
    #[serde(default)] pub penalty_seconds: u64,
    #[serde(default)] pub action: Action,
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
    #[serde(skip)] parsed_cidr: OnceCell<Option<ParsedCidr>>,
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
pub struct ObfuscatorRule {
    #[serde(flatten)] pub rule: Rule,
    #[serde(default)] pub encrypt_html: Option<bool>,
    #[serde(default = "default_enabled")] pub encrypt_css: bool,
    #[serde(default = "default_enabled")] pub encrypt_js: bool,
}

impl ObfuscatorRule {
    pub fn settings(&self, defaults: &SsukkaSettings) -> SsukkaSettings {
        let Some(html) = self.encrypt_html else { return defaults.clone(); };
        SsukkaSettings {
            structural: html,
            remove_comments: false,
            collapse_whitespace: html,
            encode_text_entities: html,
            encode_attr_entities: html,
            shuffle_attributes: html,
            randomize_tag_case: html,
            rename_classes: false,
            rename_ids: false,
            minify_css: true,
            unicode_escape_selectors: true,
            minify_js: true,
            encode_js_strings: true,
            js_ast: true,
            control_flow_flattening: true,
            virtualize: true,
            js_string_encoding: Some(JsStringEncoding::Array),
            ..Default::default()
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct SpiderRule {
    #[serde(flatten)] pub rule: Rule,
    #[serde(default)] pub limit_by_ipgroup: Option<SpiderIpGroup>,
    #[serde(default)] pub ip_collection: Option<SpiderCollection>,
    #[serde(default)] pub ip_group_enabled: bool,
    #[serde(default)] pub ip_group_id: String,
    #[serde(default)] pub trusted_ip_collection: bool,
    #[serde(default)] pub verification: Verification,
    #[serde(default)] pub domain_suffixes: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct SpiderIpGroup {
    #[serde(default)] pub enabled: bool,
    #[serde(default)] pub id: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct SpiderCollection {
    #[serde(default)] pub enabled: bool,
    #[serde(default)] pub verification: Verification,
    #[serde(default)] pub domain_suffixes: Vec<String>,
    #[serde(default)] pub ip_group: String,
}

impl SpiderRule {
    pub fn match_group_enabled(&self) -> bool { self.limit_by_ipgroup.as_ref().map_or(self.ip_group_enabled, |group| group.enabled) }
    pub fn match_group_id(&self) -> &str { self.limit_by_ipgroup.as_ref().map_or(&self.ip_group_id, |group| &group.id) }
    pub fn collection_enabled(&self) -> bool { self.ip_collection.as_ref().map_or(self.trusted_ip_collection, |collection| collection.enabled) }
    pub fn collection_group_id(&self) -> &str { self.ip_collection.as_ref().map_or(&self.ip_group_id, |collection| &collection.ip_group) }
    pub fn collection_verification(&self) -> &Verification { self.ip_collection.as_ref().map_or(&self.verification, |collection| &collection.verification) }
    pub fn collection_suffixes(&self) -> &[String] { self.ip_collection.as_ref().map_or(&self.domain_suffixes, |collection| &collection.domain_suffixes) }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Verification { Ptr, #[default] Fcrdns }

#[derive(Clone, Debug, Deserialize)]
pub struct Challenge {
    #[serde(default)] pub level: ChallengeLevel,
    #[serde(default)] pub protocol: String,
    #[serde(default = "default_challenge_ttl")] pub ttl_seconds: u64,
    #[serde(default)] pub secret: String,
}

fn default_challenge_ttl() -> u64 { 1800 }

impl Default for Challenge {
    fn default() -> Self { Self { level: ChallengeLevel::default(), protocol: String::new(), ttl_seconds: default_challenge_ttl(), secret: String::new() } }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeLevel { Basic, Click, #[default] #[serde(other)] Legacy }

impl Challenge {
    pub fn ready(&self) -> bool {
        self.protocol == "cap" && self.secret.len() >= 32 && !matches!(self.level, ChallengeLevel::Legacy)
    }
}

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
    let has_default_rules = ["rule_by_ip_items", "rule_by_service_items", "rule_by_blacklist_items", "rule_by_obfuscator_items", "rule_by_spider_items", "list_items"].into_iter().any(|key| object.get(key)
            .is_some_and(|value| !value.as_array().is_some_and(|items| items.is_empty())));
    let Some(rules) = object.remove("_rules_") else {
        return Ok(Policies { default: if has_default_rules || (value.get("redis").is_some() && value.get("rule_name").is_some()) { Some(parse_value(value)?) } else { None }, routes: HashMap::new() });
    };
    if object.get("redis").is_none() { return Err("global redis is required for route rules".into()); }
    let shared: Vec<_> = ["redis", "challenge", "failure_mode", "error_status_codes", "ip_source", "doh_cluster", "doh_authority", "ssukka"]
        .into_iter().filter_map(|key| object.get(key).cloned().map(|value| (key, value))).collect();
    let global_groups = object.get("ip_groups").and_then(serde_json::Value::as_array).cloned().unwrap_or_default();
    let default = if has_default_rules || (value.get("redis").is_some() && value.get("rule_name").is_some()) { Some(parse_value(value)?) } else { None };
    let mut routes = HashMap::new();
    for mut rule in rules.as_array().ok_or("_rules_ must be an array")?.iter().cloned() {
        let item = rule.as_object_mut().ok_or("route configuration must be an object")?;
        reject_old_fields(item)?;
        let names = item.remove("_match_route_").ok_or("_match_route_ must be an array")?;
        item.remove("ip_source");
        item.remove("error_status_codes");
        item.remove("ssukka");
        for (key, value) in &shared { item.insert((*key).to_owned(), value.clone()); }
        let mut groups = global_groups.clone();
        groups.extend(item.remove("ip_groups").and_then(|value| value.as_array().cloned()).unwrap_or_default());
        item.insert("ip_groups".to_owned(), serde_json::Value::Array(groups));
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
    let mut cfg: Config = serde_json::from_value(value).map_err(|e| e.to_string())?;
    if cfg.rule_name.trim().is_empty() || cfg.redis.service_name.trim().is_empty() {
        return Err("rule_name and redis.service_name are required".into());
    }
    if cfg.redis.service_port == 0 || cfg.redis.timeout == 0 {
        return Err("invalid Redis settings".into());
    }
    if !(1..=2_592_000).contains(&cfg.challenge.ttl_seconds) {
        return Err("challenge.ttl_seconds must be between 1 and 2592000".into());
    }
    if cfg.error_status_codes.is_empty() || cfg.error_status_codes.iter().any(|v| !(100..=599).contains(v)) {
        return Err("error_status_codes must contain HTTP status codes".into());
    }
    if cfg.ip_source != "from-remote-addr" && cfg.ip_source != "from-header-x-forwarded-for" {
        return Err("invalid IP source".into());
    }
    if (!cfg.doh_cluster.is_empty() && (cfg.doh_cluster.len() > 256 || !cfg.doh_cluster.bytes().all(|byte| byte.is_ascii_graphic()))) ||
        (!cfg.doh_authority.is_empty() && !valid_dns_hostname(&cfg.doh_authority)) {
        return Err("invalid DoH upstream".into());
    }
    for (key, threshold) in [
        ("string_array_threshold", cfg.ssukka.string_array_threshold),
        ("dead_code_threshold", cfg.ssukka.dead_code_threshold),
    ] {
        if !(0.0..=1.0).contains(&threshold) {
            return Err(format!("ssukka.{key} must be between 0 and 1"));
        }
    }
    for host in &mut cfg.ssukka.domain_lock {
        if !valid_dns_hostname(host) {
            return Err("ssukka.domain_lock must contain valid hostnames".into());
        }
        host.make_ascii_lowercase();
    }
    // ssukka converts Unix seconds to milliseconds for JavaScript's Date.now().
    if cfg.ssukka.lock_expiry_secs.is_some_and(|seconds| seconds > 9_007_199_254_740) {
        return Err("ssukka.lock_expiry_secs exceeds JavaScript's safe integer range".into());
    }
    let mut group_ids = std::collections::HashSet::new();
    for group in &cfg.ip_groups {
        if group.id.trim().is_empty() || group.name.trim().is_empty() || !group_ids.insert(group.id.as_str()) ||
            (group.cidrs.is_empty() && group.regions.is_empty()) || group.cidrs.iter().any(|cidr| !cidr.contains('/') || !ip_valid(cidr)) ||
            group.regions.iter().any(|rule| !["country", "province", "city", "isp"].contains(&rule.field.as_str()) || rule.value.trim().is_empty() || rule.province.as_ref().is_some_and(|name| rule.field != "city" || name.trim().is_empty()) || rule.isp_type.as_ref().is_some_and(|kind| rule.field != "isp" || isp_aliases(kind, &rule.value).is_none())) {
            return Err("invalid IP group".into());
        }
        group.parsed_cidrs.get_or_init(|| group.cidrs.iter().map(|cidr| ParsedCidr::parse(cidr)).collect());
    }
    let mut ids = std::collections::HashSet::new();
    for item in &cfg.rule_by_ip_items {
        validate_threshold(&item.threshold)?;
        if item.threshold.action == Action::Allow { return Err("allow action is only supported by spider rules".into()); }
        if item.id.trim().is_empty() || !ids.insert(&item.id) { return Err("duplicate or empty rule ID".into()); }
    }
    if cfg.rule_by_service_items.len() > 10 { return Err("at most 10 service rules".into()); }
    for rule in &cfg.rule_by_service_items {
        if rule.id.trim().is_empty() || !ids.insert(&rule.id) { return Err("duplicate or empty rule ID".into()); }
        validate_rule(rule)?;
        if rule.action == Action::Allow { return Err("allow action is only supported by spider rules".into()); }
        for item in &rule.limit_keys {
            validate_threshold(&item.threshold)?;
            if item.threshold.counter_kind() != CounterKind::Query {
                return Err("service rules support query thresholds only".into());
            }
        }
    }
    for item in &cfg.rule_by_blacklist_items {
        if item.rule.id.trim().is_empty() || !ids.insert(&item.rule.id) { return Err("duplicate or empty rule ID".into()); }
        validate_rule(&item.rule)?;
    }
    for item in &cfg.rule_by_obfuscator_items {
        if item.rule.id.trim().is_empty() || !ids.insert(&item.rule.id) { return Err("duplicate or empty rule ID".into()); }
        validate_rule(&item.rule)?;
    }
    for item in &cfg.rule_by_spider_items {
        if item.rule.id.trim().is_empty() || !ids.insert(&item.rule.id) { return Err("duplicate or empty rule ID".into()); }
        validate_rule(&item.rule)?;
        if item.rule.selector().is_none_or(|(kind, name)| !["header", "per_header"].contains(&kind) || !name.eq_ignore_ascii_case("user-agent")) || item.rule.limit_keys.len() != 1 {
            return Err("spider rule needs one user-agent value".into());
        }
        if item.match_group_enabled() && !cfg.ip_groups.iter().any(|group| group.id == item.match_group_id()) {
            return Err("spider rule needs an existing nonempty IP group".into());
        }
        if item.collection_enabled() && !cfg.ip_groups.iter().any(|group| group.id == item.collection_group_id()) {
            return Err("spider rule needs an existing nonempty IP group".into());
        }
        if item.collection_enabled() && (cfg.doh_cluster.is_empty() || cfg.doh_authority.is_empty() || item.collection_suffixes().is_empty() || item.collection_suffixes().iter().any(|suffix| !valid_dns_suffix(suffix))) {
            return Err("trusted IP collection needs a DoH upstream and domain suffixes".into());
        }
    }
    let challenge_enabled = cfg.protection_mode != ProtectionMode::Observe && (cfg.rule_by_ip_items.iter().any(|i| i.enabled && i.threshold.action == Action::Challenge)
        || cfg.rule_by_service_items.iter().any(|r| r.enabled && r.action == Action::Challenge)
        || cfg.rule_by_blacklist_items.iter().any(|i| i.rule.enabled && i.action == ListAction::Challenge)
        || cfg.rule_by_spider_items.iter().any(|i| i.rule.enabled && i.rule.action == Action::Challenge));
    if challenge_enabled && cfg.challenge.secret.len() < 32 {
        return Err("challenge.secret must have at least 32 bytes".into());
    }
    Ok(cfg)
}

fn reject_old_fields(object: &serde_json::Map<String, serde_json::Value>) -> Result<(), String> {
    for key in ["global_threshold", "block_items", "rejected_code", "rejected_msg", "global_rule", "rule_items", "show_limit_quota_header"] {
        if object.contains_key(key) { return Err(format!("unsupported old configuration field: {key}")); }
    }
    Ok(())
}

fn valid_dns_suffix(value: &str) -> bool {
    value.strip_prefix('.').is_some_and(valid_dns_hostname)
}

fn valid_dns_hostname(value: &str) -> bool {
    value.len() <= 253 && value.split('.').all(|label| !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-') && label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
}

impl Config {
    pub fn ip_group_matches(&self, id: &str, ip: IpAddr) -> bool {
        self.ip_groups.iter().find(|group| group.id == id).is_some_and(|group| group.matches_ip(ip))
    }
}

fn validate_threshold(t: &Threshold) -> Result<(), String> {
    let periods = [t.query_per_second, t.query_per_minute, t.query_per_hour, t.query_per_day,
        t.intercept_per_second, t.intercept_per_minute, t.intercept_per_hour, t.intercept_per_day,
        t.error_per_second, t.error_per_minute, t.error_per_hour, t.error_per_day];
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
    for item in &rule.limit_keys {
        if item.key.is_empty() { return Err("rule value is empty".into()); }
        if rule.limit_by_per_ip.is_some() && !item.key.strip_prefix("group:").map_or_else(|| ip_valid(&item.key), |id| !id.trim().is_empty()) { return Err("invalid CIDR or IP group".into()); }
        if rule.limit_by_per_ip.is_some() && !item.key.starts_with("group:") {
            item.parsed_cidr.get_or_init(|| ParsedCidr::parse(&item.key));
        }
        if item.key.starts_with("regexp:") {
            Regex::new(&item.key[7..]).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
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

    pub fn match_value<'a>(&'a self, value: &str, groups: &[IpGroup]) -> Option<&'a LimitKey> {
        let (kind, _) = self.selector()?;
        let ip = if kind == "per_ip" { value.parse::<IpAddr>().ok() } else { None };
        self.limit_keys.iter().find(|item| match kind {
            "per_ip" => ip.is_some_and(|ip| item.key.strip_prefix("group:").map_or_else(
                || item.parsed_cidr.get_or_init(|| ParsedCidr::parse(&item.key)).as_ref().is_some_and(|cidr| cidr.matches(ip)),
                |id| groups.iter().find(|group| group.id == id).is_some_and(|group| group.matches_ip(ip)))),
            "per_header" | "per_param" | "per_cookie" | "per_consumer" =>
                item.key == "*" || item.key.strip_prefix("regexp:")
                    .is_some_and(|pattern| item.regex.get_or_init(|| Regex::new(pattern).expect("validated regex")).is_match(value)),
            _ => item.key == value,
        })
    }
}

#[derive(Clone, Debug)]
enum ParsedCidr { V4(u32, u32), V6(u128, u128) }

impl ParsedCidr {
    fn parse(value: &str) -> Option<Self> {
        let (network, prefix) = value.split_once('/').unwrap_or((value, ""));
        let ip = network.parse::<IpAddr>().ok()?;
        let bits = if prefix.is_empty() && !value.contains('/') {
            if ip.is_ipv4() { 32 } else { 128 }
        } else { prefix.parse::<u32>().ok()? };
        match ip {
            IpAddr::V4(ip) if bits <= 32 => {
                let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                Some(Self::V4(u32::from(ip) & mask, mask))
            }
            IpAddr::V6(ip) if bits <= 128 => {
                let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
                Some(Self::V6(u128::from(ip) & mask, mask))
            }
            _ => None,
        }
    }

    fn matches(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(network, mask), IpAddr::V4(ip)) => u32::from(ip) & *mask == *network,
            (Self::V6(network, mask), IpAddr::V6(ip)) => u128::from(ip) & *mask == *network,
            _ => false,
        }
    }
}

fn ip_valid(value: &str) -> bool { ParsedCidr::parse(value).is_some() }

#[cfg(test)]
mod tests {
    use super::*;
    const RESERVED_CIDRS: [&str; 14] = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32"];
    const BENCH_IPS: [&str; 16] = ["0.1.2.3", "10.1.2.3", "100.64.1.2", "127.0.0.1", "169.254.1.2", "172.16.1.2", "192.0.0.1", "192.0.2.1", "192.168.1.2", "198.18.1.2", "198.51.100.1", "203.0.113.1", "240.1.2.3", "255.255.255.255", "1.2.3.4", "8.8.8.8"];

    #[test]
    #[ignore]
    fn reserved_search_benchmark() {
        let mode = std::env::var("CC_BENCH_MODE").expect("set CC_BENCH_MODE=cidr or xdb");
        assert!(mode == "cidr" || mode == "xdb");
        let group = IpGroup {
            id: "reserved".into(), name: "Reserved".into(),
            cidrs: if mode == "cidr" { RESERVED_CIDRS.iter().map(|v| (*v).into()).collect() } else { vec![] },
            parsed_cidrs: OnceCell::new(),
            regions: if mode == "xdb" { vec![RegionRule { field: "country".into(), value: "Reserved".into(), province: None, isp_type: None, exclude: false }] } else { vec![] },
        };
        for (index, ip) in BENCH_IPS.iter().enumerate() {
            let matched = group.matches(ip);
            assert_eq!(matched, index < RESERVED_CIDRS.len(), "{mode} {ip}");
            println!("{mode} {ip}: {matched}");
        }
        let count = 1_000_000;
        let start = std::time::Instant::now();
        let mut hits = 0;
        for index in 0..count {
            hits += usize::from(std::hint::black_box(group.matches(std::hint::black_box(BENCH_IPS[index % BENCH_IPS.len()]))));
        }
        println!("RESULT mode={mode} count={count} hits={hits} elapsed_ns={}", start.elapsed().as_nanos());
    }
    #[test]
    fn cidrs_are_preparsed_per_config_and_match_each_request_ip() {
        let raw = r#"{"rule_name":"cc","redis":{"service_name":"redis"},"ip_groups":[{"id":"g","name":"v6","cidrs":["2001:db8::/32"]}],"rule_by_blacklist_items":[{"id":"1","limit_by_per_ip":"","limit_keys":[{"key":"192.0.2.0/24"},{"key":"group:g"},{"key":"198.51.100.7"}],"action":"block"}]}"#;
        let cfg = parse(raw.as_bytes()).unwrap();
        let rule = &cfg.rule_by_blacklist_items[0].rule;
        assert!(cfg.ip_groups[0].parsed_cidrs.get().is_some());
        assert!(rule.limit_keys[0].parsed_cidr.get().is_some());
        assert!(rule.limit_keys[2].parsed_cidr.get().is_some());
        for (ip, expected) in [("192.0.2.1", true), ("192.0.3.1", false), ("2001:db8::1", true),
            ("2001:db9::1", false), ("198.51.100.7", true), ("198.51.100.8", false), ("invalid", false)] {
            assert_eq!(rule.match_value(ip, &cfg.ip_groups).is_some(), expected, "{ip}");
        }
        let updated = parse(raw.replace("192.0.2.0/24", "203.0.113.0/24").as_bytes()).unwrap();
        let updated_rule = &updated.rule_by_blacklist_items[0].rule;
        assert!(updated_rule.match_value("192.0.2.1", &updated.ip_groups).is_none());
        assert!(updated_rule.match_value("203.0.113.1", &updated.ip_groups).is_some());
        assert!(ParsedCidr::parse("::/0").unwrap().matches("2001:db8::1".parse().unwrap()));
        assert!(!ParsedCidr::parse("::/0").unwrap().matches("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn redis_failure_policy_exists_without_rate_rules() {
        let policies = parse_policies(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"failure_mode":"fail_closed"}"#).unwrap();
        let config = policies.default.expect("global policy");
        assert!(matches!(config.failure_mode, FailureMode::FailClosed));
        assert!(config.rule_by_ip_items.is_empty());
    }

    #[test]
    fn parses_global_and_dynamic_together() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis.default.svc"},"ip_source":"from-remote-addr","rule_by_ip_items":[{"id":"10001","query_per_second":2,"penalty_seconds":60}],"rule_by_service_items":[{"id":"10002","limit_by_per_ip":"","limit_keys":[{"key":"192.0.2.0/24","query_per_minute":4}]}]}"#;
        let cfg = parse(raw).unwrap();
        assert_eq!(cfg.ip_source, "from-remote-addr");
        assert_eq!(cfg.rule_by_service_items[0].selector(), Some(("per_ip", "")));
        assert_eq!(cfg.rule_by_ip_items[0].threshold.quota(), Some((2,1)));
        assert!(cfg.rule_by_service_items[0].match_value("192.0.2.1", &cfg.ip_groups).is_some());
        assert!(cfg.rule_by_service_items[0].match_value("198.51.100.1", &cfg.ip_groups).is_none());
    }
    #[test]
    fn groups_match_cidr_then_region_and_inversion() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"ip_source":"from-remote-addr","ip_groups":[{"id":"g1","name":"Australia","cidrs":["192.0.2.0/24"],"regions":[{"field":"country","value":"Australia"}]},{"id":"g2","name":"Outside Australia","regions":[{"field":"country","value":"Australia","exclude":true}]}],"rule_by_blacklist_items":[{"id":"10001","limit_by_per_ip":"","limit_keys":[{"key":"group:g1"}],"action":"block"},{"id":"10002","limit_by_per_ip":"","limit_keys":[{"key":"group:g2"}],"action":"allow"}]}"#;
        let cfg = parse(raw).unwrap();
        assert_eq!(cfg.ip_source, "from-remote-addr");
        assert!(cfg.rule_by_blacklist_items[0].rule.match_value("192.0.2.1", &cfg.ip_groups).is_some());
        assert!(cfg.rule_by_blacklist_items[0].rule.match_value("1.2.3.4", &cfg.ip_groups).is_some());
        assert!(cfg.rule_by_blacklist_items[0].rule.match_value("2.2.21.1", &cfg.ip_groups).is_none());
        assert!(cfg.rule_by_blacklist_items[1].rule.match_value("2.2.21.1", &cfg.ip_groups).is_some());
        assert!(cfg.rule_by_blacklist_items[1].rule.match_value("1.2.3.4", &cfg.ip_groups).is_none());
    }
    #[test]
    fn groups_match_country_code_and_city_with_province() {
        let raw = r#"{"rule_name":"cc","redis":{"service_name":"redis"},"ip_groups":[{"id":"country","name":"China","regions":[{"field":"country","value":"CN"}]},{"id":"legacy","name":"China old","regions":[{"field":"country","value":"中国"}]},{"id":"city","name":"Shenzhen","regions":[{"field":"city","value":"深圳市","province":"广东省"}]},{"id":"other","name":"Other province","regions":[{"field":"city","value":"深圳市","province":"江苏省"}]}]}"#.as_bytes();
        let cfg: Config = serde_json::from_slice(raw).unwrap();
        assert_eq!(crate::ip_region::lookup("1.184.192.0"), Some("中国|广东省|深圳市|中国教育网|CN"));
        assert!(cfg.ip_groups[0].matches("1.184.192.0"));
        assert!(cfg.ip_groups[1].matches("1.184.192.0"));
        assert!(cfg.ip_groups[2].matches("1.184.192.0"));
        assert!(!cfg.ip_groups[3].matches("1.184.192.0"));
        assert!(!cfg.ip_groups[0].matches("1.2.3.4"));
    }
    #[test]
    fn isp_group_matches_all_mapped_names_and_rejects_unknown_choices() {
        assert_eq!(isp_aliases("基础运营商", "中国电信").unwrap(), &["中国电信", "电信"]);
        let raw = r#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_ip_items":[{"id":"10001","query_per_second":1}],"ip_groups":[{"id":"education","name":"Education","regions":[{"field":"isp","isp_type":"其他运营商","value":"教育网"}]}]}"#;
        let cfg = parse(raw.as_bytes()).unwrap();
        assert!(cfg.ip_groups[0].matches("1.184.192.0"));
        assert!(parse(raw.replace("其他运营商", "不存在的类型").as_bytes()).is_err());
    }
    #[test]
    fn route_inherits_global_groups() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"ip_source":"from-remote-addr","ip_groups":[{"id":"g1","name":"example","cidrs":["192.0.2.0/24"]}],"_rules_":[{"rule_name":"domain","_match_route_":["route-1"],"ip_groups":[{"id":"g2","name":"local","cidrs":["198.51.100.0/24"]}],"rule_by_blacklist_items":[{"id":"10001","limit_by_per_ip":"","limit_keys":[{"key":"group:g1"}],"action":"block"},{"id":"10002","limit_by_per_ip":"","limit_keys":[{"key":"group:g2"}],"action":"block"}]}]}"#;
        let policies = parse_policies(raw).unwrap();
        assert!(policies.default.as_ref().is_some_and(|config| config.rule_by_ip_items.is_empty()));
        let route = &policies.routes["route-1"];
        assert_eq!(route.ip_source, "from-remote-addr");
        assert!(route.rule_by_blacklist_items[0].rule.match_value("192.0.2.1", &route.ip_groups).is_some());
        assert!(route.rule_by_blacklist_items[1].rule.match_value("198.51.100.1", &route.ip_groups).is_some());
    }
    #[test]
    fn obfuscator_rule_requires_valid_match() {
        let valid = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_obfuscator_items":[{"id":"obfuscator-1","limit_by_header":"x-protect","limit_keys":[{"key":"yes"}]}]}"#;
        let cfg = parse(valid).unwrap();
        assert!(cfg.rule_by_obfuscator_items[0].encrypt_css);
        assert!(cfg.rule_by_obfuscator_items[0].encrypt_js);
        assert!(!cfg.ssukka.structural);
        assert!(cfg.ssukka.minify_js);
        let invalid = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_obfuscator_items":[{"id":"obfuscator-1","limit_by_header":"x-protect","limit_keys":[{"key":""}]}]}"#;
        assert!(parse(invalid).is_err());
    }
    #[test]
    fn routes_use_system_ssukka_settings() {
        let policies = parse_policies(br#"{
            "rule_name": "cc",
            "redis": {"service_name":"redis"},
            "ssukka": {
                "structural":true,"encode_text_entities":false,
                "js_string_encoding":"array","domain_lock":["Example.COM"],"lock_expiry_secs":1800000000
            },
            "_rules_": [{
                "_match_route_":["default/app"],
                "rule_name":"app",
                "ssukka":{"structural":false,"encode_text_entities":true}
            }]
        }"#).unwrap();
        let global = policies.default.unwrap();
        let route = &policies.routes["default/app"];
        for settings in [&global.ssukka, &route.ssukka] {
            assert!(settings.structural);
            assert!(!settings.encode_text_entities);
            assert!(settings.minify_js);
            assert_eq!(settings.js_string_encoding, Some(JsStringEncoding::Array));
            assert_eq!(settings.domain_lock, ["example.com"]);
            assert_eq!(settings.lock_expiry_secs, Some(1_800_000_000));
        }
    }
    #[test]
    fn validates_system_ssukka_ast_options() {
        let base = serde_json::json!({"rule_name":"cc","redis":{"service_name":"redis"}});
        let mut invalid_encoding = base.clone();
        invalid_encoding["ssukka"]["js_string_encoding"] = serde_json::json!("invalid");
        assert!(parse_value(invalid_encoding).is_err());
        for (key, value) in [
            ("string_array_threshold", serde_json::json!(1.1)),
            ("dead_code_threshold", serde_json::json!(-0.1)),
            ("domain_lock", serde_json::json!(["https://example.com"])),
            ("lock_expiry_secs", serde_json::json!(9_007_199_254_741u64)),
        ] {
            let mut config = base.clone();
            config["ssukka"][key] = value;
            assert!(parse_value(config).unwrap_err().contains(key), "{key}");
        }
    }
    #[test]
    fn enabled_route_can_have_zero_rules() {
        let raw = br#"{"redis":{"service_name":"redis"},"_rules_":[{"_match_route_":["default/empty"],"rule_name":"empty","protection_mode":"block","rule_by_ip_items":[],"rule_by_service_items":[],"rule_by_blacklist_items":[]}]}"#;
        let policies = parse_policies(raw).unwrap();
        assert!(policies.default.is_none());
        let route = &policies.routes["default/empty"];
        assert!(route.rule_by_ip_items.is_empty());
        assert!(route.rule_by_service_items.is_empty());
        assert!(route.rule_by_blacklist_items.is_empty());
    }
    #[test]
    fn zero_penalty_disables_punishment() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_ip_items":[{"id":"10001","query_per_second":2,"penalty_seconds":0}],"rule_by_service_items":[{"id":"10002","limit_by_param":"cc_probe","penalty_seconds":0,"limit_keys":[{"key":"test","query_per_second":1}]}]}"#;
        let cfg = parse(raw).unwrap();
        assert_eq!(cfg.rule_by_ip_items[0].threshold.penalty_seconds, Some(0));
        assert_eq!(cfg.rule_by_service_items[0].penalty_seconds, 0);
    }
    #[test]
    fn list_needs_no_rate_threshold_and_consumer_matches_upstream() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_blacklist_items":[{"id":"10001","limit_by_consumer":"","limit_keys":[{"key":"customer-a"}],"action":"allow"}]}"#;
        let cfg = parse(raw).unwrap();
        assert!(cfg.rule_by_blacklist_items[0].rule.match_value("customer-a", &cfg.ip_groups).is_some());
        assert!(cfg.rule_by_blacklist_items[0].rule.match_value("customer-b", &cfg.ip_groups).is_none());
    }
    #[test]
    fn list_uses_service_match_modes() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_blacklist_items":[{"id":"10001","limit_by_per_header":"x-user","limit_keys":[{"key":"regexp:^team-"}],"action":"block"},{"id":"10002","limit_by_per_cookie":"session","limit_keys":[{"key":"*"}],"action":"allow"}]}"#;
        let cfg = parse(raw).unwrap();
        assert!(cfg.rule_by_blacklist_items[0].rule.match_value("team-a", &cfg.ip_groups).is_some());
        assert!(cfg.rule_by_blacklist_items[0].rule.match_value("other", &cfg.ip_groups).is_none());
        assert!(cfg.rule_by_blacklist_items[1].rule.match_value("anything", &cfg.ip_groups).is_some());
    }
    #[test]
    fn dynamic_regex_is_compiled_once_and_matches_literal_prefix() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_service_items":[{"id":"10001","limit_by_per_param":"q","limit_keys":[{"key":"regexp:^a\\.b.*","query_per_second":1}]}]}"#;
        let cfg = parse(raw).unwrap();
        let rule = &cfg.rule_by_service_items[0];
        assert!(rule.match_value("a.bc", &cfg.ip_groups).is_some());
        let first = rule.limit_keys[0].regex.get().unwrap() as *const Regex;
        assert!(rule.match_value("aXbc", &cfg.ip_groups).is_none());
        assert_eq!(first, rule.limit_keys[0].regex.get().unwrap() as *const Regex);
    }
    #[test]
    fn challenge_requires_shared_secret() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_ip_items":[{"id":"10001","query_per_second":1,"action":"challenge"}]}"#;
        assert!(parse(raw).unwrap_err().contains("challenge.secret"));
    }
    #[test]
    fn list_challenge_requires_shared_secret() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_blacklist_items":[{"id":"10001","limit_by_header":"x-user","limit_keys":[{"key":"alice"}],"action":"challenge"}]}"#;
        assert!(parse(raw).unwrap_err().contains("challenge.secret"));
    }
    #[test]
    fn challenge_ttl_defaults_and_rejects_invalid_values() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_ip_items":[{"id":"10001","query_per_second":1}]}"#;
        assert_eq!(parse(raw).unwrap().challenge.ttl_seconds, 1800);
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_ip_items":[{"id":"10001","query_per_second":1}],"challenge":{"ttl_seconds":0}}"#;
        assert!(parse(raw).unwrap_err().contains("challenge.ttl_seconds"));
    }
    #[test]
    fn route_uses_global_shared_settings() {
        let raw = br#"{"redis":{"service_name":"global-redis"},"challenge":{"level":"click","secret":"abcdefghijklmnopqrstuvwxyz012345"},"failure_mode":"fail_closed","ip_source":"from-remote-addr","_rules_":[{"_match_route_":["default/cc-test"],"rule_name":"route","ip_source":"from-header-x-forwarded-for","challenge":{"level":"basic","secret":"old-secret"},"failure_mode":"fail_open","rule_by_ip_items":[{"id":"10001","ip_source":"from-header-x-forwarded-for","query_per_second":1,"action":"challenge"}]}]}"#;
        let policies = parse_policies(raw).unwrap();
        let route = &policies.routes["default/cc-test"];
        assert!(policies.default.is_none());
        assert_eq!(route.redis.service_name, "global-redis");
        assert_eq!(route.challenge.secret, "abcdefghijklmnopqrstuvwxyz012345");
        assert!(matches!(route.failure_mode, FailureMode::FailClosed));
        assert_eq!(route.ip_source, "from-remote-addr");
    }
    #[test]
    fn parses_higress_route_wrapper_without_global_policy() {
        let raw = br#"{"redis":{"service_name":"redis"},"_rules_":[{"_match_route_":["default/cc-test"],"rule_name":"cc","ip_source":"from-remote-addr","error_status_codes":[500],"rule_by_ip_items":[{"id":"10001","query_per_second":2}]}]}"#;
        let policies = parse_policies(raw).unwrap();
        assert!(policies.default.is_none());
        assert_eq!(policies.routes["default/cc-test"].rule_name, "cc");
        assert_eq!(policies.routes["default/cc-test"].ip_source, "from-header-x-forwarded-for");
        assert_eq!(policies.routes["default/cc-test"].error_status_codes, vec![403, 404]);
        assert!(parse_policies(br#"{"_rules_":[{"rule_name":"cc"}]}"#).is_err());
    }
    #[test]
    fn validates_new_global_rules_and_rejects_old_yaml() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_ip_items":[{"id":"10001","error_per_minute":5,"enabled":false},{"id":"10002","intercept_per_second":2}]}"#;
        let cfg = parse(raw).unwrap();
        assert!(!cfg.rule_by_ip_items[0].enabled);
        assert_eq!(cfg.rule_by_ip_items[1].threshold.quota(), Some((2, 1)));
        assert_eq!(cfg.rule_by_ip_items[0].threshold.counter_kind(), CounterKind::Error);
        assert!(parse(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_ip_items":[{"id":"10001","query_per_second":1,"error_per_minute":2}]}"#).is_err());
        assert!(parse_policies(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"global_threshold":{"query_per_second":1}}"#).err().unwrap().contains("global_threshold"));
        assert!(parse_policies(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"global_rule":{"rule_items":[]}}"#).err().unwrap().contains("global_rule"));
        assert_eq!(cfg.error_status_codes, vec![403, 404]);
        assert_eq!(cfg.ip_source, "from-header-x-forwarded-for");
        assert!(parse(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"ip_source":"invalid","rule_by_ip_items":[{"id":"10001","query_per_second":1}]}"#).is_err());
        assert!(parse_policies(br#"{"redis":{"service_name":"redis"}}"#).unwrap().default.is_none());
    }
    #[test]
    fn accepts_ui_rule_shape_and_rejects_duplicate_ids() {
        let raw = br#"{"rule_name":"cc","redis":{"service_name":"redis"},"protection_mode":"observe","rule_by_ip_items":[{"id":"10001","enabled":false,"ip_source":"from-header-x-forwarded-for","query_per_second":10,"penalty_seconds":600}],"rule_by_service_items":[{"id":"10002","enabled":true,"limit_by_header":"x-user","action":"block","penalty_seconds":0,"limit_keys":[{"key":"alice","query_per_second":1}]}],"rule_by_blacklist_items":[{"id":"10003","limit_by_header":"x-user","limit_keys":[{"key":"bob"}],"action":"allow"}]}"#;
        let cfg = parse(raw).unwrap();
        assert_eq!(cfg.protection_mode, ProtectionMode::Observe);
        assert_eq!(cfg.rule_by_service_items[0].id, "10002");
        let duplicate = String::from_utf8(raw.to_vec()).unwrap().replace(r#""id":"10003""#, r#""id":"10002""#);
        assert!(parse(duplicate.as_bytes()).unwrap_err().contains("rule ID"));
    }
    #[test]
    fn legacy_list_field_remains_active_until_saved_in_new_shape() {
        let policies = parse_policies(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"list_items":[{"id":"10001","limit_by_header":"x-user","limit_keys":[{"key":"alice"}],"action":"allow"}]}"#).unwrap();
        assert_eq!(policies.default.unwrap().rule_by_blacklist_items.len(), 1);
    }
    #[test]
    fn spider_rules_require_ua_and_existing_group_for_collection() {
        let mut value = serde_json::json!({
            "rule_name":"cc", "redis":{"service_name":"redis"},
            "doh_cluster":"outbound|443||dns.google", "doh_authority":"dns.google",
            "ip_groups":[{"id":"g1","name":"trusted","cidrs":["192.0.2.0/24"]}],
            "rule_by_spider_items":[{"id":"spider-googlebot","limit_by_per_header":"user-agent","limit_keys":[{"key":"regexp:Googlebot","query_per_minute":10}],"action":"block","ip_group_enabled":true,"ip_group_id":"g1","trusted_ip_collection":true,"verification":"fcrdns","domain_suffixes":[".googlebot.com"]}]
        });
        assert!(parse_value(value.clone()).is_ok());
        value["rule_by_spider_items"][0]["limit_keys"][0].as_object_mut().unwrap().remove("query_per_minute");
        assert!(parse_value(value.clone()).is_ok());
        value["rule_by_spider_items"][0]["ip_group_id"] = "missing".into();
        assert!(parse_value(value.clone()).unwrap_err().contains("IP group"));
        value["rule_by_spider_items"][0]["ip_group_id"] = "g1".into();
        value["rule_by_spider_items"][0]["domain_suffixes"] = serde_json::json!([".googlebot.com.evil"]);
        assert!(parse_value(value.clone()).is_ok());
        value["rule_by_spider_items"][0]["domain_suffixes"] = serde_json::json!(["googlebot.com"]);
        assert!(parse_value(value).unwrap_err().contains("domain suffixes"));
        let invalid = serde_json::json!({"rule_name":"cc","redis":{"service_name":"redis"},"doh_cluster":"bad\ncluster"});
        assert!(parse_value(invalid).unwrap_err().contains("DoH upstream"));
    }
    #[test]
    fn spider_nested_groups_are_independent_and_override_legacy_fields() {
        let mut value = serde_json::json!({
            "rule_name":"cc", "redis":{"service_name":"redis"},
            "doh_cluster":"doh", "doh_authority":"dns.example",
            "ip_groups":[{"id":"match","name":"match","cidrs":["192.0.2.0/24"]},{"id":"collect","name":"collect","cidrs":["198.51.100.0/24"]}],
            "rule_by_spider_items":[{"id":"spider-1","limit_by_header":"user-agent","limit_keys":[{"key":"Bot"}],"action":"block",
                "ip_group_enabled":true,"ip_group_id":"missing","trusted_ip_collection":true,
                "limit_by_ipgroup":{"enabled":true,"id":"match"},
                "ip_collection":{"enabled":true,"verification":"ptr","domain_suffixes":[".example.com"],"ip_group":"collect"}}]
        });
        let cfg = parse_value(value.clone()).unwrap();
        let spider = &cfg.rule_by_spider_items[0];
        assert_eq!(spider.match_group_id(), "match");
        assert_eq!(spider.collection_group_id(), "collect");
        assert_eq!(spider.collection_verification(), &Verification::Ptr);
        value["rule_by_spider_items"][0]["ip_collection"]["ip_group"] = "missing".into();
        assert!(parse_value(value.clone()).unwrap_err().contains("IP group"));
        value["rule_by_spider_items"][0]["ip_collection"]["enabled"] = false.into();
        assert!(parse_value(value).is_ok());
    }
    #[test]
    fn spider_and_obfuscator_rules_coexist_with_unique_ids() {
        let mut value = serde_json::json!({
            "rule_name":"cc", "redis":{"service_name":"redis"},
            "rule_by_obfuscator_items":[{"id":"obfuscator-1","limit_by_header":"x-protect","limit_keys":[{"key":"yes"}]}],
            "rule_by_spider_items":[{"id":"spider-1","limit_by_header":"user-agent","limit_keys":[{"key":"Bot","query_per_minute":2}],"action":"block"}]
        });
        let cfg = parse_value(value.clone()).unwrap();
        assert_eq!(cfg.rule_by_obfuscator_items.len(), 1);
        assert_eq!(cfg.rule_by_spider_items.len(), 1);
        value["rule_by_spider_items"][0]["id"] = "obfuscator-1".into();
        assert!(parse_value(value).unwrap_err().contains("duplicate"));
    }
}
