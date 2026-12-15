mod config;
mod ip_region;
mod challenge;
mod cap_hashwx;
mod cap_instrumentation;
mod cap_protocol;
mod spider_dns;

use config::{Action as RuleAction, Config, CounterKind, FailureMode, ListAction, ObfuscatorRule, ProtectionMode};
use proxy_wasm::{hostcalls, traits::{Context, HttpContext, RootContext}, types::{Action, BufferType, ContextType, LogLevel}};
use sha2::{Digest, Sha256};
use serde_json::json;
use std::{cell::RefCell, collections::{HashMap, HashSet}, net::IpAddr, rc::Rc, time::{Duration, UNIX_EPOCH}};

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> { Box::new(Root { policies: None, redis_cluster: None, redis_timeout: 1000, dns_calls: HashMap::new() }) });
}}

struct Policies { default: Option<Rc<Config>>, routes: HashMap<String, Rc<Config>> }
fn select_config(policies: &Policies, route: Option<&str>) -> Option<Rc<Config>> {
    route.and_then(|name| policies.routes.get(name)).or(policies.default.as_ref())
        .filter(|cfg| !cfg.local_disabled).cloned()
}
struct Root { policies: Option<Rc<Policies>>, redis_cluster: Option<String>, redis_timeout: u32, dns_calls: HashMap<u32, DnsPending> }
impl Context for Root {
    fn on_http_call_response(&mut self, token_id: u32, _: usize, size: usize, _: usize) {
        let Some(mut pending) = self.dns_calls.remove(&token_id) else { return };
        if size > 65_536 || self.get_http_call_response_header(":status").ok().flatten().as_deref() != Some("200") { retry_forward(pending); return; }
        let reply = self.get_http_call_response_body(0, size).ok().flatten()
            .and_then(|body| spider_dns::wire_reply(&body, &pending.name, pending.record_type()));
        let Some(reply) = reply else { retry_forward(pending); return };
        match pending.stage {
            DnsStage::Ptr => {
                let mut hosts = spider_dns::ptr_hosts(&reply, &pending.suffixes);
                let Some(host) = hosts.pop() else { return };
                if pending.verification == config::Verification::Fcrdns {
                    pending.name = host;
                    pending.remaining_hosts = hosts;
                    pending.stage = DnsStage::Forward;
                    queue_dns(pending);
                    return;
                }
            },
            DnsStage::Forward => if !spider_dns::forward_matches(&reply, pending.ip) { retry_forward(pending); return },
        }
        if let Err(code) = redis_call(&cluster_name(&pending.config), &resp_command(&["SADD".into(), spider_group_key(&pending.group_id), pending.ip.to_string()])) {
            hostcalls::log(LogLevel::Warn, &format!("cc spider trusted IP store failed: {code}")).ok();
        }
    }
}
impl RootContext for Root {
    fn get_type(&self) -> Option<ContextType> { Some(ContextType::HttpContext) }
    fn on_configure(&mut self, size: usize) -> bool {
        let Some(bytes) = hostcalls::get_buffer(BufferType::PluginConfiguration, 0, size).ok().flatten() else { return false };
        match config::parse_policies(&bytes) {
            Ok(parsed) => {
                self.dns_calls.clear();
                DNS_QUEUE.with(|queue| queue.borrow_mut().clear());
                let policies = Policies {
                    default: parsed.default.map(Rc::new),
                    routes: parsed.routes.into_iter().map(|(name, cfg)| (name, Rc::new(cfg))).collect(),
                };
                for cfg in policies.default.iter().chain(policies.routes.values()) {
                    if let Err(code) = redis_init(cfg) {
                        hostcalls::log(LogLevel::Warn, &format!("cc Redis init failed: {code}")).ok();
                    }
                }
                let redis = policies.default.as_ref().or_else(|| policies.routes.values().next());
                self.redis_cluster = redis.map(|cfg| cluster_name(cfg));
                self.redis_timeout = redis.map(|cfg| cfg.redis.timeout).unwrap_or(1000);
                REDIS_HEALTH.with(|health| *health.borrow_mut() = redis.map(|_| RedisHealth { online: false, pending: None }));
                if redis.is_some() {
                    if let Err(code) = self.set_tick_period(Duration::from_secs(1)) {
                        hostcalls::log(LogLevel::Error, &format!("cc Redis health timer failed: {code:?}")).ok();
                    }
                }
                self.policies = Some(Rc::new(policies));
                true
            },
            Err(error) => {
                hostcalls::log(LogLevel::Error, &format!("cc config: {error}")).ok();
                false
            }
        }
    }
    fn on_tick(&mut self) {
        self.dispatch_dns_queue();
        let Some(cluster) = self.redis_cluster.as_ref() else { return };
        let now = hostcalls::get_current_time().ok().and_then(|time| time.duration_since(UNIX_EPOCH).ok()).map(|time| time.as_millis() as u64);
        let should_probe = REDIS_HEALTH.with(|health| {
            let mut health = health.borrow_mut();
            let Some(health) = health.as_mut() else { return false };
            if let Some((_, sent)) = health.pending {
                if now.is_some_and(|now| now.saturating_sub(sent) <= u64::from(self.redis_timeout) + 1000) { return false; }
                health.online = false;
                health.pending = None;
            }
            true
        });
        if !should_probe { return; }
        match redis_call(cluster, &resp_command(&["EVAL".into(), "return 1".into(), "1".into(), "cc:{health}".into()])) {
            Ok(callout) => REDIS_HEALTH.with(|health| {
                if let Some(health) = health.borrow_mut().as_mut() { health.pending = Some((callout, now.unwrap_or(0))); }
            }),
            Err(_) => REDIS_HEALTH.with(|health| {
                if let Some(health) = health.borrow_mut().as_mut() { health.online = false; }
            }),
        }
    }
    fn create_http_context(&self, context_id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(Stream { context_id, policies: self.policies.clone(), config: None, client_ip: String::new(), whitelisted: false, cap_redeem: false, cap_body: Vec::new(), cap_last_chunk: Vec::new(), obfuscator: None }))
    }
}

struct Stream { context_id: u32, policies: Option<Rc<Policies>>, config: Option<Rc<Config>>, client_ip: String, whitelisted: bool, cap_redeem: bool, cap_body: Vec<u8>, cap_last_chunk: Vec<u8>, obfuscator: Option<(bool, bool, config::SsukkaSettings)> }
struct DnsPending { config: Rc<Config>, ip: std::net::IpAddr, name: String, group_id: String, suffixes: Vec<String>, remaining_hosts: Vec<String>, verification: config::Verification, stage: DnsStage }
enum DnsStage { Ptr, Forward }

impl DnsPending {
    fn record_type(&self) -> u16 {
        match self.stage {
            DnsStage::Ptr => 12,
            DnsStage::Forward if self.ip.is_ipv4() => 1,
            DnsStage::Forward => 28,
        }
    }
}
impl Context for Stream {}

const MAX_DNS_TASKS: usize = 4096;
fn queue_dns(pending: DnsPending) {
    DNS_QUEUE.with(|queue| {
        let mut queue = queue.borrow_mut();
        // shortcut: cap pending DNS work to protect Wasm memory; add an external worker for sustained higher traffic.
        if queue.len() < MAX_DNS_TASKS { queue.push(pending); }
        else { hostcalls::log(LogLevel::Warn, "cc spider DNS queue full").ok(); }
    });
}

impl Root {
    fn dispatch_dns_queue(&mut self) {
        let available = MAX_DNS_TASKS.saturating_sub(self.dns_calls.len());
        let tasks = DNS_QUEUE.with(|queue| {
            let mut queue = queue.borrow_mut();
            let count = available.min(queue.len());
            queue.drain(..count).collect::<Vec<_>>()
        });
        for pending in tasks {
            let Some(path) = spider_dns::wire_path(&pending.name, pending.record_type()) else {
                retry_forward(pending);
                continue;
            };
            match self.dispatch_http_call(&pending.config.doh_cluster, vec![(":method", "GET"), (":path", &path), (":authority", &pending.config.doh_authority), ("accept", "application/dns-message")], None, vec![], Duration::from_millis(1500)) {
                Ok(call) => { self.dns_calls.insert(call, pending); },
                Err(code) => { hostcalls::log(LogLevel::Warn, &format!("cc spider DNS dispatch failed: {code:?}")).ok(); },
            }
        }
    }
}

fn retry_forward(mut pending: DnsPending) {
    if !matches!(pending.stage, DnsStage::Forward) { return; }
    if let Some(host) = pending.remaining_hosts.pop() {
        pending.name = host;
        queue_dns(pending);
    }
}

fn client_ip(source: &str, remote: &str, xff: Option<&str>) -> String {
    if source == "from-header-x-forwarded-for" {
        if let Some(ip) = xff.and_then(|value| value.split(',').next())
            .and_then(|value| value.trim().parse::<IpAddr>().ok()) {
            return ip.to_string();
        }
    }
    remote.to_owned()
}

#[derive(Clone)]
struct Match { key: String, rule_id: String, detail: String, count: u64, window: u64, penalty: u64, action: RuleAction, probe: bool, stop: bool }

impl Stream {
    fn collect_spider_ips(&mut self, cfg: &Rc<Config>) {
        let Some(ip) = self.client_ip.parse::<std::net::IpAddr>().ok() else { return };
        let agent = self.user_agent();
        for item in &cfg.rule_by_spider_items {
            if !item.rule.enabled || !item.collection_enabled() || item.rule.match_value(&agent, &cfg.ip_groups).is_none() { continue; }
            queue_dns(DnsPending { config: Rc::clone(cfg), ip, name: spider_dns::reverse_name(ip), group_id: item.collection_group_id().to_owned(), suffixes: item.collection_suffixes().to_vec(), remaining_hosts: Vec::new(), verification: item.collection_verification().clone(), stage: DnsStage::Ptr });
        }
    }
    fn cap_challenge(&self, cfg: &Rc<Config>) -> Action {
        let ip = self.client_ip.clone(); let agent = self.user_agent();
        let now_ms = self.now().unwrap_or(0).saturating_mul(1000);
        let (id, response, state) = match cap_protocol::mint(&cfg.challenge.secret, &ip, &agent, now_ms) {
            Ok(value) => value,
            Err(error) => {
                hostcalls::log(LogLevel::Error, &format!("Cap challenge mint failed: {error}")).ok();
                send_json(503, &json!({"error":"challenge_unavailable"})); return Action::Pause;
            }
        };
        let key = cap_key(cfg, &id);
        let query = resp_command(&["SET".into(), key, state.to_string(), "NX".into(), "EX".into(), cap_protocol::CHALLENGE_TTL.to_string()]);
        match redis_call(&cluster_name(cfg), &query) {
            Ok(callout) => { CAP_PENDING.with(|calls| { calls.borrow_mut().insert(callout, CapPending::Issue { context_id: self.context_id, response }); }); },
            Err(error) => {
                hostcalls::log(LogLevel::Error, &format!("Cap challenge Redis failed: {error}")).ok();
                send_json(503, &json!({"error":"challenge_unavailable"}));
            }
        }
        Action::Pause
    }
    fn cap_redeem_request(&self, cfg: &Rc<Config>, bytes: &[u8]) -> Action {
        let body: serde_json::Value = match serde_json::from_slice(bytes) {
            Ok(value) => value,
            Err(error) => {
                hostcalls::log(LogLevel::Warn, &format!("Cap redeem invalid JSON: {error}")).ok();
                LOCAL_RESPONSE.with(|responses| { responses.borrow_mut().insert(self.context_id); });
                send_json(400, &json!({"success":false,"error":"invalid_request"})); return Action::Pause;
            }
        };
        let ip = self.client_ip.clone(); let agent = self.user_agent();
        let now_ms = self.now().unwrap_or(0).saturating_mul(1000);
        let token = body["token"].as_str().unwrap_or_default();
        let Some(id) = cap_protocol::challenge_id(&cfg.challenge.secret, token, &ip, &agent, now_ms) else {
            LOCAL_RESPONSE.with(|responses| { responses.borrow_mut().insert(self.context_id); });
            send_json(403, &json!({"success":false,"error":"invalid_token"})); return Action::Pause;
        };
        let key = cap_key(cfg, &id);
        let query = resp_command(&["EVAL".into(), "local v=redis.call('GET',KEYS[1]); if v then redis.call('DEL',KEYS[1]) end; return v".into(), "1".into(), key]);
        match redis_call(&cluster_name(cfg), &query) {
            Ok(callout) => { CAP_PENDING.with(|calls| { calls.borrow_mut().insert(callout, CapPending::Redeem {
                context_id: self.context_id, config: Rc::clone(cfg), body, ip, agent, now_ms,
            }); }); },
            Err(error) => {
                hostcalls::log(LogLevel::Error, &format!("Cap redeem Redis failed: {error}")).ok();
                LOCAL_RESPONSE.with(|responses| { responses.borrow_mut().insert(self.context_id); });
                send_json(503, &json!({"success":false,"error":"verification_unavailable"}));
            }
        }
        Action::Pause
    }
    fn verify_request(&self, cfg: &Rc<Config>) -> Action {
        let token = self.get_http_request_header("x-w7-cc-token").ok().flatten().unwrap_or_default();
        let path = self.get_http_request_header("x-w7-cc-path").ok().flatten().unwrap_or_default();
        let ip = self.client_ip.clone(); let agent = self.user_agent(); let now = self.now().unwrap_or(0);
        let scheme = self.get_http_request_header("x-forwarded-proto").ok().flatten()
            .or_else(|| self.get_http_request_header(":scheme").ok().flatten());
        let secure = scheme.as_deref() == Some("https");
        let Some(id) = cfg.challenge.ready().then(|| cap_protocol::grant_id(&cfg.challenge.secret, &token, &ip, &agent, now * 1000)).flatten() else {
            hostcalls::send_http_response(403, vec![], Some(b"Invalid challenge")).ok(); return Action::Pause;
        };
        if !challenge::safe_path(&path) {
            hostcalls::send_http_response(403, vec![], Some(b"Invalid challenge")).ok(); return Action::Pause;
        }
        let key = format!("higress-cluster-key-rate-limit:{{{}}}:nonce:{}",
            hex::encode(Sha256::digest(cfg.rule_name.as_bytes())), id);
        let query = resp_command(&["EVAL".into(), NONCE_SCRIPT.into(), "1".into(), key]);
        match redis_call(&cluster_name(cfg), &query) {
            Ok(callout) => {
                VERIFY_PENDING.with(|pending| { pending.borrow_mut().insert(callout, VerifyPending {
                    context_id: self.context_id, config: Rc::clone(cfg), ip, agent, path, secure,
                }); });
            },
            Err(_) => { hostcalls::send_http_response(503, vec![], Some(b"Service Unavailable")).ok(); }
        }
        Action::Pause
    }
    fn now(&self) -> Option<u64> { self.get_current_time().ok()?.duration_since(UNIX_EPOCH).ok().map(|v| v.as_secs()) }
    fn user_agent(&self) -> String { self.get_http_request_header("user-agent").ok().flatten().unwrap_or_default() }
    fn source_ip(&self) -> String {
        let address = self.get_property(vec!["source", "address"]).ok().flatten()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .unwrap_or_default();
        if let Some(rest) = address.strip_prefix('[') { return rest.split(']').next().unwrap_or_default().to_owned(); }
        if address.contains('.') { address.split(':').next().unwrap_or_default().to_owned() } else { address }
    }
    fn selected_ip(&self, source: &str) -> String {
        client_ip(source, &self.source_ip(), self.get_http_request_header("x-forwarded-for").ok().flatten().as_deref())
    }
    fn value_for(&self, kind: &str, name: &str) -> Option<String> {
        match kind {
            "header" | "per_header" | "consumer" | "per_consumer" => self.get_http_request_header(name).ok().flatten(),
            "param" | "per_param" => {
                let path = self.get_http_request_header(":path").ok().flatten()?;
                let query = path.split_once('?')?.1;
                url::form_urlencoded::parse(query.as_bytes()).find(|(key, _)| key == name).map(|(_, value)| value.into_owned())
            },
            "cookie" | "per_cookie" => self.get_http_request_header("cookie").ok().flatten()?.split(';')
                .filter_map(|item| item.trim().split_once('='))
                .find(|(key, _)| *key == name).map(|(_, value)| value.to_owned()),
            "per_ip" => Some(self.client_ip.clone()),
            _ => None,
        }
    }
    fn matched(&self, cfg: &Config) -> Vec<Match> {
        let mut found = Vec::new();
        for rule in &cfg.rule_by_service_items {
            if !rule.enabled { continue; }
            let Some((kind, name)) = rule.selector() else { continue };
            let name = if kind == "per_ip" { "REMOTE_ADDR" } else { name };
            let Some(value) = self.value_for(kind, name) else { continue };
            let Some(item) = rule.match_value(&value, &cfg.ip_groups) else { continue };
            let Some((count, window)) = item.threshold.quota() else { continue };
            found.push(Match { key: format!("service:{}:{kind}:{name}:{window}:{}", rule.id, hex::encode(Sha256::digest(value.as_bytes()))),
                rule_id: rule.id.clone(), detail: format!("{kind}[{name}] = {}", item.key), count, window,
                penalty: rule.penalty_seconds, action: rule.action.clone(),
                probe: item.threshold.counter_kind() != CounterKind::Query, stop: false });
        }
        if !found.is_empty() { return found; }
        cfg.rule_by_ip_items.iter().filter_map(|item| {
            if !item.enabled { return None; }
            let (count, window) = item.threshold.quota()?;
            let ip = &self.client_ip;
            Some(Match { key: ip_rule_key(item, &ip), rule_id: item.id.clone(),
                detail: format!("IP REMOTE_ADDR · {:?}", item.threshold.counter_kind()), count, window,
                penalty: item.threshold.penalty_seconds.unwrap_or(0), action: item.threshold.action.clone(),
                probe: item.threshold.counter_kind() != CounterKind::Query, stop: true })
        }).collect()
    }
}

fn list_action(cfg: &Config, value_for: impl Fn(&str, &str) -> Option<String>) -> Option<(ListAction, String)> {
    let mut blocked = None;
    let mut challenged = None;
    for item in &cfg.rule_by_blacklist_items {
        if !item.rule.enabled { continue; }
        let Some((kind, name)) = item.rule.selector() else { continue };
        let Some(value) = value_for(kind, name) else { continue };
        if item.rule.match_value(&value, &cfg.ip_groups).is_none() { continue; }
        if item.action == ListAction::Allow { return Some((ListAction::Allow, item.rule.id.clone())); }
        match item.action {
            ListAction::Block => blocked = Some(item.rule.id.clone()),
            ListAction::Challenge => challenged = Some(item.rule.id.clone()),
            ListAction::Allow => unreachable!(),
        }
    }
    blocked.map(|id| (ListAction::Block, id)).or_else(|| challenged.map(|id| (ListAction::Challenge, id)))
}

fn obfuscator_rule(cfg: &Config, value_for: impl Fn(&str, &str) -> Option<String>) -> Option<&ObfuscatorRule> {
    cfg.rule_by_obfuscator_items.iter().find(|item| {
        if !item.rule.enabled { return false; }
        let Some((kind, name)) = item.rule.selector() else { return false };
        value_for(kind, name).is_some_and(|value| item.rule.match_value(&value, &cfg.ip_groups).is_some())
    }).filter(|rule| rule.encrypt_html != Some(false) || rule.encrypt_css || rule.encrypt_js)
}

fn obfuscate_html(html: &str, css: bool, js: bool, options: &config::SsukkaSettings) -> Result<String, String> {
    use ssukka_core::{ObfuscationConfig, analysis, config::JsStringEncoding, transform};

    let string_encoding = match (js, options.js_string_encoding) {
        (false, _) | (_, Some(config::JsStringEncoding::None)) => JsStringEncoding::None,
        (true, Some(config::JsStringEncoding::Escapes)) => JsStringEncoding::Escapes,
        (true, Some(config::JsStringEncoding::Array)) => JsStringEncoding::Array,
        (true, None) if options.encode_js_strings => JsStringEncoding::Escapes,
        (true, None) => JsStringEncoding::None,
    };
    let engine = ObfuscationConfig {
        structural_obfuscation: options.structural,
        remove_comments: options.remove_comments,
        collapse_whitespace: options.collapse_whitespace,
        encode_text_entities: options.encode_text_entities,
        encode_attr_entities: options.encode_attr_entities,
        shuffle_attributes: options.shuffle_attributes,
        randomize_tag_case: options.randomize_tag_case,
        rename_classes: css && js && options.rename_classes,
        rename_ids: css && js && options.rename_ids,
        minify_css: css && options.minify_css,
        unicode_escape_selectors: css && options.unicode_escape_selectors,
        minify_js: false,
        js_string_encoding: string_encoding,
        js_ast: js && options.js_ast,
        reserved_strings: options.reserved_strings.clone(),
        string_array_threshold: options.string_array_threshold,
        mangle_identifiers: options.mangle_identifiers,
        poison_names: options.poison_names,
        property_keys: options.property_keys,
        control_flow_flattening: options.control_flow_flattening,
        virtualize: options.virtualize,
        dead_code_injection: options.dead_code_injection,
        dead_code_threshold: options.dead_code_threshold,
        mba: options.mba,
        opaque_predicates: options.opaque_predicates,
        self_defending: options.self_defending,
        domain_lock: options.domain_lock.clone(),
        lock_expiry_secs: options.lock_expiry_secs,
        ..Default::default()
    };
    let obfuscate = |input: &str| {
        let symbols = analysis::analyze(input, &engine);
        transform::transform(input, &symbols, &engine).map_err(|error| error.to_string())
    };
    let minify = js && options.minify_js;
    let ast = engine.wants_ast();
    // Minify before token escaping or after AST transforms that need string literals.
    if minify && !ast {
        let html = minify_inline_js(html)?;
        return obfuscate(&html);
    }
    let output = obfuscate(html)?;
    if minify && ast && !engine.self_defending {
        return minify_inline_js(&output);
    }
    Ok(output)
}

fn minify_inline_js(html: &str) -> Result<String, String> {
    use lol_html::{RewriteStrSettings, html_content::ContentType, rewrite_str, text};
    use oxc::{allocator::Allocator, codegen::{Codegen, CodegenOptions}, parser::Parser, span::SourceType};

    let mut script = String::new();
    let settings = RewriteStrSettings::new().append_element_content_handler(text!(
        "script:not([src]):not([type]), script:not([src])[type=''], script:not([src])[type='module' i], script:not([src])[type*='javascript' i], script:not([src])[type*='ecmascript' i]",
        |chunk| {
            script.push_str(chunk.as_str());
            if chunk.last_in_text_node() {
                let allocator = Allocator::default();
                let minified = [SourceType::cjs(), SourceType::mjs()].into_iter().find_map(|source_type| {
                    let parsed = Parser::new(&allocator, &script, source_type).parse();
                    if parsed.panicked || !parsed.diagnostics.is_empty() {
                        return None;
                    }
                    let code = Codegen::new().with_options(CodegenOptions {
                        minify: true, ..CodegenOptions::default()
                    }).build(&parsed.program).code;
                    (!code.to_ascii_lowercase().contains("</script")).then_some(code)
                });
                chunk.replace(minified.as_deref().unwrap_or(&script), ContentType::Html);
                script.clear();
            } else {
                chunk.remove();
            }
            Ok(())
        }
    ));
    rewrite_str(html, settings).map_err(|error| error.to_string())
}

fn ip_rule_key(item: &config::IpRule, ip: &str) -> String {
    let (count, window) = item.threshold.quota().expect("validated threshold");
    format!("ip:{}:{:?}:{count}:{window}:{}", item.id, item.threshold.counter_kind(), hex::encode(Sha256::digest(ip.as_bytes())))
}

fn spider_matches(cfg: &Config, agent: &str, ip: &str) -> (Vec<Match>, Vec<(String, Match)>) {
    let mut matched = Vec::new();
    let mut dynamic = Vec::new();
    let parsed_ip = ip.parse::<IpAddr>().ok();
    for item in &cfg.rule_by_spider_items {
        if !item.rule.enabled { continue; }
        let Some(key) = item.rule.match_value(agent, &cfg.ip_groups) else { continue };
        let entry = Match { key: format!("spider:{}", item.rule.id), rule_id: item.rule.id.clone(),
            detail: format!("User-Agent = {}", key.key), count: 1, window: 1, penalty: 0,
            action: item.rule.action.clone(), probe: false, stop: true };
        if !item.match_group_enabled() || parsed_ip.is_some_and(|ip| cfg.ip_group_matches(item.match_group_id(), ip)) { matched.push(entry); }
        else { dynamic.push((item.match_group_id().to_owned(), entry)); }
    }
    (matched, dynamic)
}

fn spider_group_key(group_id: &str) -> String {
    format!("cc:spider-group:{{{}}}", hex::encode(Sha256::digest(group_id.as_bytes())))
}

impl HttpContext for Stream {
    fn on_http_request_headers(&mut self, _: usize, end_of_stream: bool) -> Action {
        let route = self.get_property(vec!["route_name"]).ok().flatten()
            .and_then(|bytes| String::from_utf8(bytes).ok());
        self.config = self.policies.as_ref().and_then(|policies| select_config(policies, route.as_deref()));
        let Some(cfg) = self.config.as_ref() else { return Action::Continue };
        self.client_ip = self.selected_ip(&cfg.ip_source);
        if cfg.failure_mode == FailureMode::FailClosed && !redis_healthy() {
            hostcalls::send_http_response(503, vec![], Some(b"Service Unavailable")).ok();
            return Action::Pause;
        }
        let path = self.get_http_request_header(":path").ok().flatten().unwrap_or_default();
        let pathname = path.split('?').next().unwrap_or_default();
        let method = self.get_http_request_header(":method").ok().flatten().unwrap_or_default();
        if pathname.starts_with(cap_protocol::PREFIX) {
            if !cfg.challenge.ready() {
                send_json(503, &json!({"error":"challenge_not_configured"})); return Action::Pause;
            }
            match (method.as_str(), pathname) {
                ("GET", cap_protocol::WIDGET_PATH) => {
                    hostcalls::send_http_response(200, vec![("content-type", "text/javascript; charset=utf-8"), ("cache-control", "public, max-age=3600")], Some(include_bytes!("../assets/cap.min.js"))).ok();
                },
                ("GET", cap_protocol::HASHWX_PATH) => {
                    hostcalls::send_http_response(200, vec![("content-type", "application/wasm"), ("cache-control", "public, max-age=3600")], Some(include_bytes!("../assets/hashwx.wasm"))).ok();
                },
                ("GET", cap_protocol::WASM_PATH) => {
                    hostcalls::send_http_response(200, vec![("content-type", "application/wasm"), ("cache-control", "public, max-age=3600")], Some(include_bytes!("../assets/cap_wasm_bg.wasm"))).ok();
                },
                ("POST", cap_protocol::CHALLENGE_PATH) if !path.contains("wasm=0") => return self.cap_challenge(cfg),
                ("POST", cap_protocol::REDEEM_PATH) => {
                    if end_of_stream { send_json(400, &json!({"success":false,"error":"invalid_request"})); }
                    else { self.cap_redeem = true; }
                    return if end_of_stream { Action::Pause } else { Action::Continue };
                },
                _ => send_json(405, &json!({"error":"unsupported_endpoint"})),
            }
            return Action::Pause;
        }
        if path.split('?').next() == Some(challenge::VERIFY_PATH) {
            if self.get_http_request_header(":method").ok().flatten().as_deref() != Some("POST") {
                hostcalls::send_http_response(405, vec![], Some(b"Method Not Allowed")).ok();
                return Action::Pause;
            }
            return self.verify_request(cfg);
        }
        self.obfuscator = obfuscator_rule(cfg, |kind, name| self.value_for(kind, name))
            .map(|rule| (rule.encrypt_css, rule.encrypt_js, rule.settings(&cfg.ssukka)));
        if self.obfuscator.is_some() {
            self.set_http_request_header("accept-encoding", Some("identity")).ok();
        }
        match list_action(cfg, |kind, name| self.value_for(kind, name)) {
            Some((ListAction::Allow, _)) => { self.whitelisted = true; return Action::Continue; },
            Some((action @ (ListAction::Block | ListAction::Challenge), rule_id)) => {
                let challenged = action == ListAction::Challenge;
                if cfg.protection_mode == ProtectionMode::Observe {
                    hostcalls::log(LogLevel::Warn, &format!("CC_EVENT_JSON:{}", json!({
                        "log_type":"cc_event","route_namespace":self.get_property(vec!["route_name"]).ok().flatten().and_then(|v| String::from_utf8(v).ok()).unwrap_or_default().split('/').next().unwrap_or_default(),
                        "authority":self.get_http_request_header(":authority").ok().flatten().unwrap_or_default(),
                        "path":path.split('?').next().unwrap_or_default(),"method":self.get_http_request_header(":method").ok().flatten().unwrap_or_default(),
                        "source_ip":self.client_ip,"rule_id":rule_id,"rule_detail":"黑白名单","status_code":0,
                        "action":"observe","trigger_count":1,"pass_count":0
                    }))).ok();
                } else {
                let ip = self.client_ip.clone(); let agent = self.user_agent(); let now = self.now().unwrap_or(0);
                if challenged && challenge::cookie_valid(&self.get_http_request_header("cookie").ok().flatten().unwrap_or_default(),
                    &cfg.challenge.secret, &ip, &agent, now, cfg.challenge.ttl_seconds) {
                    self.whitelisted = true;
                    return Action::Continue;
                }
                let body = if challenged {
                    if !cfg.challenge.ready() {
                        hostcalls::send_http_response(503, vec![], Some(b"Challenge configuration required")).ok(); return Action::Pause;
                    }
                    challenge::page(&cfg.challenge.level, &path)
                } else { blocked_page(&self.client_ip, hostcalls::get_current_time().unwrap_or_else(|_| std::time::SystemTime::now())) };
                count_ip_event(cfg, &self.client_ip, Some(403), true);
                LOCAL_RESPONSE.with(|responses| { responses.borrow_mut().insert(self.context_id); });
                let event = json!({
                    "log_type": "cc_event",
                    "route_namespace": self.get_property(vec!["route_name"]).ok().flatten().and_then(|v| String::from_utf8(v).ok()).unwrap_or_default().split('/').next().unwrap_or_default(),
                    "authority": self.get_http_request_header(":authority").ok().flatten().unwrap_or_default(),
                    "path": path.split('?').next().unwrap_or_default().chars().take(1024).collect::<String>(),
                    "method": self.get_http_request_header(":method").ok().flatten().unwrap_or_default(),
                    "source_ip": self.client_ip,
                    "rule_id": rule_id,
                    "rule_detail": "黑白名单",
                    "status_code": 403,
                    "action": if challenged { "challenge" } else { "block" },
                    "trigger_count": 1,
                    "pass_count": 0,
                    "request_raw": format!("{} {}", self.get_http_request_header(":method").ok().flatten().unwrap_or_default(), path.split('?').next().unwrap_or_default()).chars().take(1024).collect::<String>(),
                });
                hostcalls::log(LogLevel::Warn, &format!("CC_EVENT_JSON:{event}")).ok();
                hostcalls::send_http_response(403, vec![("content-type", "text/html; charset=utf-8"), ("cache-control", "no-store")], Some(body.as_bytes())).ok();
                return Action::Pause;
                }
            },
            None => {},
        }
        let cfg = Rc::clone(cfg);
        self.collect_spider_ips(&cfg);
        let (mut matches, dynamic) = spider_matches(&cfg, &self.user_agent(), &self.client_ip);
        matches.extend(self.matched(&cfg));
        if matches.is_empty() && dynamic.is_empty() { return Action::Continue; }
        let ip = self.client_ip.clone(); let log_ip = ip.clone(); let counter_ip = ip.clone(); let agent = self.user_agent();
        let authority = self.get_http_request_header(":authority").ok().flatten().unwrap_or_default();
        let method = self.get_http_request_header(":method").ok().flatten().unwrap_or_default();
        let route_namespace = self.get_property(vec!["route_name"]).ok().flatten()
            .and_then(|v| String::from_utf8(v).ok()).unwrap_or_default().split('/').next().unwrap_or_default().to_owned();
        let now = self.now().unwrap_or(0);
        let cookie_valid = challenge::cookie_valid(&self.get_http_request_header("cookie").ok().flatten().unwrap_or_default(),
            &cfg.challenge.secret, &ip, &agent, now, cfg.challenge.ttl_seconds);
        let pending = Pending { context_id: self.context_id, config: cfg, matches, cookie_valid, log_ip, counter_ip, path, authority, method, route_namespace };
        if spider_match_index(&pending.matches).is_some() { return dispatch_rate(pending); }
        if dynamic.is_empty() { dispatch_rate(pending) }
        else { dispatch_group_check(GroupPending { ip: pending.counter_ip.clone(), pending, remaining: dynamic }) }
    }
    fn on_http_request_body(&mut self, size: usize, end_of_stream: bool) -> Action {
        if !self.cap_redeem { return Action::Continue; }
        let Some(chunk) = self.get_http_request_body(0, size).ok().flatten() else {
            hostcalls::log(LogLevel::Warn, &format!("Cap redeem body unavailable: size={size}")).ok();
            LOCAL_RESPONSE.with(|responses| { responses.borrow_mut().insert(self.context_id); });
            send_json(400, &json!({"success":false,"error":"invalid_request"})); return Action::Pause;
        };
        if chunk != self.cap_last_chunk {
            if chunk.starts_with(&self.cap_body) {
                self.cap_body = chunk.clone();
            } else {
                self.cap_body.extend_from_slice(&chunk);
            }
            self.cap_last_chunk = chunk;
        }
        if self.cap_body.len() > 131_072 {
            LOCAL_RESPONSE.with(|responses| { responses.borrow_mut().insert(self.context_id); });
            send_json(413, &json!({"success":false,"error":"request_too_large"})); return Action::Pause;
        }
        if !end_of_stream { return Action::Pause; }
        let Some(cfg) = self.config.as_ref() else { return Action::Continue };
        let body = std::mem::take(&mut self.cap_body);
        self.cap_redeem_request(cfg, &body)
    }
    fn on_http_response_headers(&mut self, _: usize, _: bool) -> Action {
        // The upstream may answer before Redis; hold its response until redeem sends the local reply.
        let local_response = LOCAL_RESPONSE.with(|responses| responses.borrow_mut().remove(&self.context_id));
        if self.cap_redeem && !local_response { return Action::Pause; }
        if !self.whitelisted && !local_response {
            if let Some(cfg) = &self.config {
                let status = self.get_http_response_header(":status").ok().flatten().and_then(|v| v.parse::<u32>().ok());
                if let Some(status) = status {
                    count_ip_event(cfg, &self.client_ip, Some(status), false);
                }
            }
        }
        if local_response { self.obfuscator = None; }
        if self.obfuscator.is_some() {
            let status = self.get_http_response_header(":status").ok().flatten();
            let content_type = self.get_http_response_header("content-type").ok().flatten().unwrap_or_default().to_ascii_lowercase();
            let mut content_parts = content_type.split(';').map(str::trim);
            let html = content_parts.next() == Some("text/html");
            let charset_ok = content_parts.all(|part| part.split_once('=').is_none_or(|(key, value)|
                key.trim() != "charset" || value.trim().trim_matches('"') == "utf-8"));
            let cache_control = self.get_http_response_header("cache-control").ok().flatten().unwrap_or_default().to_ascii_lowercase();
            let has_content_length = self.get_http_response_header("content-length").ok().flatten()
                .is_some_and(|length| length.parse::<u64>().is_ok());
            if status.as_deref() != Some("200") || !html || !charset_ok || !has_content_length ||
                self.get_http_response_header("content-encoding").ok().flatten().is_some_and(|value| !value.eq_ignore_ascii_case("identity")) ||
                cache_control.contains("no-transform") {
                self.obfuscator = None;
            } else {
                for header in ["content-length", "etag", "content-md5", "digest"] { self.remove_http_response_header(header).ok(); }
                self.set_http_response_header("cache-control", Some("no-store")).ok();
            }
        }
        QUOTA.with(|quota| {
            if let Some((limit, remaining)) = quota.borrow_mut().remove(&self.context_id) {
                if self.config.as_ref().is_some_and(|c| c.protection_mode == ProtectionMode::Observe) {
                    self.set_http_response_header("X-RateLimit-Limit", Some(&limit.to_string())).ok();
                    self.set_http_response_header("X-RateLimit-Remaining", Some(&remaining.to_string())).ok();
                }
            }
        });
        Action::Continue
    }
    fn on_http_response_body(&mut self, size: usize, end_of_stream: bool) -> Action {
        if self.obfuscator.is_none() { return Action::Continue; }
        if !end_of_stream { return Action::Pause; }
        let Some((css, js, options)) = self.obfuscator.take() else { return Action::Continue };
        let Some(body) = self.get_http_response_body(0, size).ok().flatten() else { return Action::Continue };
        let Ok(html) = std::str::from_utf8(&body) else { return Action::Continue };
        match obfuscate_html(html, css, js, &options) {
            Ok(output) => {
                if let Err(error) = self.set_http_response_body(0, size, output.as_bytes()) {
                    hostcalls::log(LogLevel::Error, &format!("cc obfuscator replace failed: {error:?}")).ok();
                }
            },
            Err(error) => { hostcalls::log(LogLevel::Error, &format!("cc obfuscator failed: {error}")).ok(); },
        }
        Action::Continue
    }
    fn on_log(&mut self) {
        QUOTA.with(|quota| { quota.borrow_mut().remove(&self.context_id); });
        LOCAL_RESPONSE.with(|responses| { responses.borrow_mut().remove(&self.context_id); });
    }
}

struct Pending { context_id: u32, config: Rc<Config>, matches: Vec<Match>, cookie_valid: bool,
    log_ip: String, counter_ip: String, path: String, authority: String, method: String, route_namespace: String }
struct GroupPending { pending: Pending, remaining: Vec<(String, Match)>, ip: String }
struct VerifyPending { context_id: u32, config: Rc<Config>, ip: String, agent: String, path: String, secure: bool }
enum CapPending {
    Issue { context_id: u32, response: serde_json::Value },
    Redeem { context_id: u32, config: Rc<Config>, body: serde_json::Value, ip: String, agent: String, now_ms: u64 },
}

fn cap_key(cfg: &Config, id: &str) -> String {
    format!("higress-cluster-key-rate-limit:{{{}}}:cap:{id}", hex::encode(Sha256::digest(cfg.rule_name.as_bytes())))
}

fn send_json(status: u32, value: &serde_json::Value) {
    let body = value.to_string();
    hostcalls::send_http_response(status, vec![("content-type", "application/json; charset=utf-8"), ("cache-control", "no-store")], Some(body.as_bytes())).ok();
}

fn verification_cookie(token: &str, secure: bool, ttl: u64) -> String {
    format!("{}={token}; Path=/; Max-Age={ttl}; HttpOnly; SameSite=Lax{}",
        challenge::COOKIE_NAME, if secure { "; Secure" } else { "" })
}
struct RedisHealth { online: bool, pending: Option<(u32, u64)> }
fn redis_healthy() -> bool {
    REDIS_HEALTH.with(|health| health.borrow().as_ref().is_some_and(|health| health.online))
}
thread_local! {
    static REDIS_HEALTH: RefCell<Option<RedisHealth>> = RefCell::new(None);
    static PENDING: RefCell<HashMap<u32, Pending>> = RefCell::new(HashMap::new());
    static GROUP_PENDING: RefCell<HashMap<u32, (GroupPending, Match)>> = RefCell::new(HashMap::new());
    static VERIFY_PENDING: RefCell<HashMap<u32, VerifyPending>> = RefCell::new(HashMap::new());
    static CAP_PENDING: RefCell<HashMap<u32, CapPending>> = RefCell::new(HashMap::new());
    static QUOTA: RefCell<HashMap<u32, (i64, i64)>> = RefCell::new(HashMap::new());
    static LOCAL_RESPONSE: RefCell<HashSet<u32>> = RefCell::new(HashSet::new());
    static DNS_QUEUE: RefCell<Vec<DnsPending>> = RefCell::new(Vec::new());
}

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
extern "C" {
    fn proxy_redis_init(cluster: *const u8, cluster_len: i32, user: *const u8, user_len: i32,
        password: *const u8, password_len: i32, timeout: u32) -> u32;
    fn proxy_redis_call(cluster: *const u8, cluster_len: i32, query: *const u8, query_len: i32,
        callout: *mut u32) -> u32;
    fn proxy_get_buffer_bytes(kind: u32, start: usize, size: usize, data: *mut *mut u8, len: *mut usize) -> u32;
}

fn cluster_name(cfg: &Config) -> String {
    format!("outbound|{}||{}", cfg.redis.service_port, cfg.redis.service_name)
}
fn redis_init(cfg: &Config) -> Result<(), u32> {
    #[cfg(target_arch = "wasm32")]
    {
        let cluster = format!("{}?db={}&buffer_flush_timeout=0&max_buffer_size_before_flush=0",
            cluster_name(cfg), cfg.redis.database);
        let status = unsafe { proxy_redis_init(cluster.as_ptr(), cluster.len() as i32,
            cfg.redis.username.as_ptr(), cfg.redis.username.len() as i32,
            cfg.redis.password.as_ptr(), cfg.redis.password.len() as i32, cfg.redis.timeout) };
        if status == 0 { Ok(()) } else { Err(status) }
    }
    #[cfg(not(target_arch = "wasm32"))] { let _ = cfg; Ok(()) }
}
fn redis_call(cluster: &str, query: &[u8]) -> Result<u32, u32> {
    #[cfg(target_arch = "wasm32")]
    {
        let mut callout = 0;
        let status = unsafe { proxy_redis_call(cluster.as_ptr(), cluster.len() as i32,
            query.as_ptr(), query.len() as i32, &mut callout) };
        if status == 0 { Ok(callout) } else { Err(status) }
    }
    #[cfg(not(target_arch = "wasm32"))] { let _ = (cluster, query); Err(1) }
}

fn resp_command(args: &[String]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args { out.extend_from_slice(format!("${}\r\n{}\r\n", arg.len(), arg).as_bytes()); }
    out
}

const RATE_SCRIPT: &str = r#"
local out = {}
local stopped = false
for i=1,#KEYS/2 do
  local key, ban = KEYS[2*i-1], KEYS[2*i]
  local limit, window, penalty, probe, stop = tonumber(ARGV[5*i-4]), tonumber(ARGV[5*i-3]), tonumber(ARGV[5*i-2]), tonumber(ARGV[5*i-1]), tonumber(ARGV[5*i])
  local ban_ttl = stopped and 0 or redis.call('TTL', ban)
  if stopped then
    table.insert(out, {0, 0, limit, 0})
  elseif ban_ttl > 0 then
    table.insert(out, {1, ban_ttl, limit, 0})
    if stop == 1 then stopped = true end
  else
    local count = tonumber(redis.call('GET', key) or '0')
    if probe == 0 and count <= limit then
      count = redis.call('INCR', key)
      if count == 1 then redis.call('EXPIRE', key, window) end
    end
    local ttl = redis.call('TTL', key)
    local exceeded = (probe == 1 and count >= limit) or (probe == 0 and count > limit)
    if exceeded and penalty > 0 then
      redis.call('SET', ban, '1', 'EX', penalty)
      redis.call('DEL', key)
      ttl = penalty
    end
    table.insert(out, {exceeded and 1 or 0, ttl, limit, count})
    if exceeded and stop == 1 then stopped = true end
  end
end
return out
"#;
const EVENT_SCRIPT: &str = "for i=1,#KEYS do local n=redis.call('INCR',KEYS[i]); if n==1 then redis.call('EXPIRE',KEYS[i],tonumber(ARGV[i])) end end return 1";
const NONCE_SCRIPT: &str = "if redis.call('SET',KEYS[1],'1','NX','EX',120) then return 1 else return 0 end";

fn emit_event(pending: &Pending, index: usize, action: &str, status: u32) {
    let event = json!({
        "log_type": "cc_event",
        "route_namespace": pending.route_namespace,
        "authority": pending.authority,
        "path": pending.path.split('?').next().unwrap_or_default().chars().take(1024).collect::<String>(),
        "method": pending.method,
        "source_ip": pending.log_ip,
        "rule_id": pending.matches[index].rule_id,
        "rule_detail": pending.matches[index].detail,
        "status_code": status,
        "action": action,
        "trigger_count": 1,
        "pass_count": 0,
        "request_raw": format!("{} {}", pending.method, pending.path.split('?').next().unwrap_or_default()).chars().take(1024).collect::<String>(),
    });
    hostcalls::log(LogLevel::Warn, &format!("CC_EVENT_JSON:{event}")).ok();
}

fn rate_query(cfg: &Config, matches: &[Match]) -> Vec<u8> {
    let tag = hex::encode(Sha256::digest(cfg.rule_name.as_bytes()));
    let mut args = vec!["EVAL".to_owned(), RATE_SCRIPT.to_owned(), (matches.len()*2).to_string()];
    for item in matches {
        let id = hex::encode(Sha256::digest(item.key.as_bytes()));
        args.push(format!("higress-cluster-key-rate-limit:{{{tag}}}:{id}:count"));
        args.push(format!("higress-cluster-key-rate-limit:{{{tag}}}:{id}:ban"));
    }
    for item in matches {
        let penalty = if cfg.protection_mode == ProtectionMode::Observe { 0 } else { item.penalty };
        args.extend([item.count.to_string(), item.window.to_string(), penalty.to_string(), (item.probe as u8).to_string(), (item.stop as u8).to_string()]);
    }
    resp_command(&args)
}

fn dispatch_rate(pending: Pending) -> Action {
    if pending.matches.is_empty() { return Action::Continue; }
    if let Some(index) = spider_match_index(&pending.matches) { return respond_spider(pending, index); }
    let query = rate_query(&pending.config, &pending.matches);
    match redis_call(&cluster_name(&pending.config), &query) {
        Ok(callout) => { PENDING.with(|calls| { calls.borrow_mut().insert(callout, pending); }); Action::Pause },
        Err(error) => {
            hostcalls::log(LogLevel::Error, &format!("cc Redis dispatch failed: {error}")).ok();
            if pending.config.failure_mode == FailureMode::FailClosed {
                hostcalls::send_http_response(503, vec![], Some(b"Service Unavailable")).ok();
                Action::Pause
            } else { Action::Continue }
        },
    }
}

fn spider_match_index(matches: &[Match]) -> Option<usize> {
    matches.iter().position(|item| item.key.starts_with("spider:"))
}

fn respond_spider(mut pending: Pending, index: usize) -> Action {
    let cfg = &pending.config;
    if pending.matches[index].action == RuleAction::Allow { return Action::Continue; }
    if cfg.protection_mode == ProtectionMode::Observe {
        emit_event(&pending, index, "observe", 0);
        pending.matches.remove(index);
        return dispatch_rate(pending);
    }
    let matched = &pending.matches[index];
    if matched.action == RuleAction::Challenge && pending.cookie_valid {
        pending.matches.remove(index);
        return dispatch_rate(pending);
    }
    if matched.action == RuleAction::Challenge && !cfg.challenge.ready() {
        hostcalls::send_http_response(503, vec![], Some(b"Challenge configuration required")).ok();
        return Action::Pause;
    }
    let body = if matched.action == RuleAction::Challenge {
        challenge::page(&cfg.challenge.level, &pending.path)
    } else {
        blocked_page(&pending.log_ip, hostcalls::get_current_time().unwrap_or_else(|_| std::time::SystemTime::now()))
    };
    count_ip_event(cfg, &pending.counter_ip, Some(403), true);
    LOCAL_RESPONSE.with(|responses| { responses.borrow_mut().insert(pending.context_id); });
    emit_event(&pending, index, if matched.action == RuleAction::Challenge { "challenge" } else { "block" }, 403);
    hostcalls::send_http_response(403, vec![("content-type", "text/html; charset=utf-8"), ("cache-control", "no-store")], Some(body.as_bytes())).ok();
    Action::Pause
}

fn dispatch_group_check(mut state: GroupPending) -> Action {
    let Some((group_id, matched)) = state.remaining.pop() else { return dispatch_rate(state.pending) };
    let query = resp_command(&["SISMEMBER".into(), spider_group_key(&group_id), state.ip.clone()]);
    match redis_call(&cluster_name(&state.pending.config), &query) {
        Ok(callout) => { GROUP_PENDING.with(|calls| { calls.borrow_mut().insert(callout, (state, matched)); }); Action::Pause },
        Err(error) => {
            hostcalls::log(LogLevel::Error, &format!("cc spider group lookup failed: {error}")).ok();
            if state.pending.config.failure_mode == FailureMode::FailClosed {
                hostcalls::send_http_response(503, vec![], Some(b"Service Unavailable")).ok();
                Action::Pause
            } else { dispatch_group_check(state) }
        },
    }
}

fn count_ip_event(cfg: &Config, ip: &str, status: Option<u32>, intercepted: bool) {
    let tag = hex::encode(Sha256::digest(cfg.rule_name.as_bytes()));
    let events: Vec<_> = cfg.rule_by_ip_items.iter().filter_map(|item| {
        if !item.enabled { return None; }
        let matches = match item.threshold.counter_kind() {
            CounterKind::Query => false,
            CounterKind::Intercept => intercepted,
            CounterKind::Error => status.is_some_and(|code| cfg.error_status_codes.contains(&code)),
        };
        matches.then(|| (ip_rule_key(item, ip), item.threshold.quota().unwrap().1))
    }).collect();
    if events.is_empty() { return; }
    let mut args = vec!["EVAL".into(), EVENT_SCRIPT.into(), events.len().to_string()];
    for (key, _) in &events {
        let id = hex::encode(Sha256::digest(key.as_bytes()));
        args.push(format!("higress-cluster-key-rate-limit:{{{tag}}}:{id}:count"));
    }
    for (_, window) in &events { args.push(window.to_string()); }
    if let Err(code) = redis_call(&cluster_name(cfg), &resp_command(&args)) {
        hostcalls::log(LogLevel::Warn, &format!("cc event count failed: {code}")).ok();
    }
}

#[derive(Debug, PartialEq)]
enum Resp { Array(Vec<Resp>), Int(i64), Text(String), Null, Error(String) }
fn parse_resp(input: &[u8]) -> Result<(Resp, usize), String> {
    let Some(end) = input.windows(2).position(|w| w == b"\r\n") else { return Err("short RESP line".into()) };
    if input.is_empty() { return Err("empty RESP".into()); }
    let line = std::str::from_utf8(&input[1..end]).map_err(|e| e.to_string())?;
    let pos = end+2;
    match input[0] {
        b':' => Ok((Resp::Int(line.parse().map_err(|_| "bad RESP integer")?), pos)),
        b'+' => Ok((Resp::Text(line.into()), pos)),
        b'-' => Ok((Resp::Error(line.into()), pos)),
        b'$' => {
            let length: i64 = line.parse().map_err(|_| "bad RESP bulk length")?;
            if length == -1 { return Ok((Resp::Null, pos)); }
            if !(0..=131_072).contains(&length) { return Err("RESP bulk too large".into()); }
            let end = pos + length as usize;
            if input.get(end..end+2) != Some(&b"\r\n"[..]) { return Err("short RESP bulk".into()); }
            let value = std::str::from_utf8(&input[pos..end]).map_err(|error| error.to_string())?;
            Ok((Resp::Text(value.to_owned()), end+2))
        },
        b'*' => {
            let count: usize = line.parse().map_err(|_| "bad RESP array count")?;
            if count > 1000 { return Err("RESP array too large".into()); }
            let mut values = Vec::with_capacity(count); let mut used = pos;
            for _ in 0..count { let (value, len) = parse_resp(input.get(used..).ok_or("short RESP array")?)?; used += len; values.push(value); }
            Ok((Resp::Array(values), used))
        },
        _ => Err("unsupported RESP type".into()),
    }
}

#[cfg(target_arch = "wasm32")]
fn redis_response(size: usize) -> Result<Vec<u8>, u32> {
    let mut data = std::ptr::null_mut(); let mut len = 0;
    let status = unsafe { proxy_get_buffer_bytes(9, 0, size, &mut data, &mut len) };
    if status != 0 { return Err(status); }
    if data.is_null() { return Err(1); }
    Ok(unsafe { Vec::from_raw_parts(data, len, len) })
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn proxy_on_redis_call_response(_plugin_context_id: u32, callout_id: u32, status: i32, size: usize) {
    let probe = REDIS_HEALTH.with(|health| {
        let mut health = health.borrow_mut();
        let Some(health) = health.as_mut() else { return false };
        if !health.pending.is_some_and(|(id, _)| id == callout_id) { return false; }
        health.pending = None;
        health.online = status == 0 && redis_response(size).ok().and_then(|bytes| parse_resp(&bytes).ok())
            .is_some_and(|(reply, _)| reply == Resp::Int(1));
        true
    });
    if probe { return; }
    if let Some((mut state, matched)) = GROUP_PENDING.with(|calls| calls.borrow_mut().remove(&callout_id)) {
        if hostcalls::set_effective_context(state.pending.context_id).is_err() { return; }
        let member = if status == 0 { redis_response(size).ok().and_then(|bytes| parse_resp(&bytes).ok()).and_then(|(reply, _)| match reply { Resp::Int(1) => Some(true), Resp::Int(0) => Some(false), _ => None }) } else { None };
        if member.is_none() && state.pending.config.failure_mode == FailureMode::FailClosed {
            hostcalls::send_http_response(503, vec![], Some(b"Service Unavailable")).ok();
            return;
        }
        if member == Some(true) { state.pending.matches.push(matched); }
        if dispatch_group_check(state) == Action::Continue { hostcalls::resume_http_request().ok(); }
        return;
    }
    if let Some(pending) = CAP_PENDING.with(|calls| calls.borrow_mut().remove(&callout_id)) {
        let context_id = match &pending { CapPending::Issue { context_id, .. } | CapPending::Redeem { context_id, .. } => *context_id };
        if hostcalls::set_effective_context(context_id).is_err() { return; }
        let reply = if status == 0 { redis_response(size).ok().and_then(|bytes| parse_resp(&bytes).ok()).map(|(reply, _)| reply) } else { None };
        match pending {
            CapPending::Issue { response, .. } => {
                if reply == Some(Resp::Text("OK".into())) { send_json(200, &response); }
                else { send_json(503, &json!({"error":"challenge_unavailable"})); }
            },
            CapPending::Redeem { config, body, ip, agent, now_ms, .. } => {
                LOCAL_RESPONSE.with(|responses| { responses.borrow_mut().insert(context_id); });
                match reply {
                    Some(Resp::Text(state)) => {
                        let result = serde_json::from_str::<serde_json::Value>(&state)
                            .map_err(|error| error.to_string())
                            .and_then(|state| cap_protocol::redeem(&config.challenge.secret, body["token"].as_str().unwrap_or_default(), &body, &state, &ip, &agent, now_ms));
                        match result {
                            Ok(Some(value)) => send_json(200, &value),
                            Ok(None) => send_json(403, &json!({"success":false,"error":"invalid_solution"})),
                            Err(error) => {
                                hostcalls::log(LogLevel::Error, &format!("Cap redeem failed: {error}")).ok();
                                send_json(503, &json!({"success":false,"error":"verification_unavailable"}));
                            },
                        }
                    },
                    Some(Resp::Null) => send_json(403, &json!({"success":false,"error":"expired_or_redeemed"})),
                    _ => send_json(503, &json!({"success":false,"error":"verification_unavailable"})),
                }
            },
        }
        return;
    }
    if let Some(pending) = VERIFY_PENDING.with(|calls| calls.borrow_mut().remove(&callout_id)) {
        if hostcalls::set_effective_context(pending.context_id).is_err() { return; }
        let accepted = status == 0 && redis_response(size).ok().and_then(|bytes| parse_resp(&bytes).ok())
            .is_some_and(|(reply, _)| reply == Resp::Int(1));
        if !accepted { hostcalls::send_http_response(403, vec![], Some(b"Invalid challenge")).ok(); return; }
        let now = hostcalls::get_current_time().ok().and_then(|v| v.duration_since(UNIX_EPOCH).ok()).map(|v| v.as_secs()).unwrap_or(0);
        let ttl = pending.config.challenge.ttl_seconds;
        let token = challenge::issue_cookie(&pending.config.challenge.secret, &pending.ip, &pending.agent, now, ttl);
        let cookie = verification_cookie(&token, pending.secure, ttl);
        hostcalls::send_http_response(303, vec![("set-cookie", &cookie), ("location", &pending.path), ("cache-control", "no-store")], None).ok();
        return;
    }
    let pending = PENDING.with(|calls| calls.borrow_mut().remove(&callout_id));
    let Some(pending) = pending else { return };
    if hostcalls::set_effective_context(pending.context_id).is_err() { return; }
    let result = if status == 0 { redis_response(size).map_err(|e| e.to_string()).and_then(|data| parse_resp(&data).map(|(v, _)| v)) }
        else { Err(format!("Redis status {status}")) };
    let tuples = match result {
        Ok(Resp::Array(values)) if values.len() == pending.matches.len() => {
            values.iter().map(|v| match v {
                Resp::Array(row) if row.len() == 4 => match &row[..] {
                    [Resp::Int(blocked), Resp::Int(ttl), Resp::Int(limit), Resp::Int(count)] => Some((*blocked,*ttl,*limit,*count)),
                    _ => None,
                }, _ => None,
            }).collect::<Option<Vec<_>>>()
        }, _ => None,
    };
    REDIS_HEALTH.with(|health| {
        if let Some(health) = health.borrow_mut().as_mut() { health.online = tuples.is_some(); }
    });
    if let Some(tuples) = tuples {
        if let Some((index, (_, ttl, _, _))) = tuples.iter().enumerate().find(|(_, row)| row.0 != 0) {
            let cfg = &pending.config;
            if cfg.protection_mode == ProtectionMode::Observe {
                emit_event(&pending, index, "observe", 0);
                if let Some((_, _, limit, count)) = tuples.iter().min_by_key(|r| r.2 - r.3) {
                    QUOTA.with(|quota| { quota.borrow_mut().insert(pending.context_id, (*limit, (*limit-*count).max(0))); });
                }
                hostcalls::resume_http_request().ok();
                return;
            }
            if pending.matches[index].action == RuleAction::Challenge {
                if pending.cookie_valid { hostcalls::resume_http_request().ok(); return; }
                if !cfg.challenge.ready() {
                    hostcalls::send_http_response(503, vec![], Some(b"Challenge configuration required")).ok(); return;
                }
                let body = challenge::page(&cfg.challenge.level, &pending.path);
                count_ip_event(cfg, &pending.counter_ip, Some(403), true);
                LOCAL_RESPONSE.with(|responses| { responses.borrow_mut().insert(pending.context_id); });
                emit_event(&pending, index, "challenge", 403);
                hostcalls::send_http_response(403, vec![("content-type", "text/html; charset=utf-8"), ("cache-control", "no-store")], Some(body.as_bytes())).ok();
                return;
            }
            count_ip_event(cfg, &pending.counter_ip, Some(403), true);
            LOCAL_RESPONSE.with(|responses| { responses.borrow_mut().insert(pending.context_id); });
            emit_event(&pending, index, "block", 403);
            let body = blocked_page(&pending.log_ip, hostcalls::get_current_time().unwrap_or_else(|_| std::time::SystemTime::now()));
            hostcalls::send_http_response(403, vec![("content-type", "text/html; charset=utf-8"), ("X-RateLimit-Reset", &ttl.to_string()), ("cache-control", "no-store")], Some(body.as_bytes())).ok();
            return;
        }
        if let Some((_, _, limit, count)) = tuples.into_iter().min_by_key(|r| r.2 - r.3) {
            QUOTA.with(|quota| { quota.borrow_mut().insert(pending.context_id, (limit, (limit-count).max(0))); });
        }
        hostcalls::resume_http_request().ok();
    } else {
        hostcalls::log(LogLevel::Error, "cc Redis response invalid").ok();
        if pending.config.failure_mode == FailureMode::FailClosed {
            hostcalls::send_http_response(503, vec![], Some(b"Service Unavailable")).ok();
        } else { hostcalls::resume_http_request().ok(); }
    }
}

fn blocked_page(ip: &str, now: std::time::SystemTime) -> String {
    let ip = ip.parse::<std::net::IpAddr>().map(|ip| ip.to_string()).unwrap_or_default();
    let time = time::OffsetDateTime::from(now)
        .to_offset(time::UtcOffset::from_hms(8, 0, 0).unwrap())
        .format(&time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second]"))
        .unwrap();
    include_str!("../assets/blocked.html")
        .replace("{{CLIENT_IP}}", &ip)
        .replace("{{REQUEST_TIME}}", &time)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_client_ip_is_shared_by_quota_and_cookie() {
        let remote = "203.0.113.9";
        let xff = Some(" 192.0.2.7, 198.51.100.8");
        let selected = client_ip("from-header-x-forwarded-for", remote, xff);
        assert_eq!(selected, "192.0.2.7");
        assert_eq!(client_ip("from-remote-addr", remote, xff), remote);
        assert_eq!(client_ip("from-header-x-forwarded-for", remote, Some("invalid, 192.0.2.7")), remote);
        assert_eq!(client_ip("from-header-x-forwarded-for", remote, Some(" 2001:db8::7, 192.0.2.7")), "2001:db8::7");
        let token = challenge::issue_cookie("secret", &selected, "agent", 100, 60);
        assert!(challenge::cookie_valid(&format!("{}={token}", challenge::COOKIE_NAME), "secret", &selected, "agent", 120, 60));
        assert!(!challenge::cookie_valid(&format!("{}={token}", challenge::COOKIE_NAME), "secret", remote, "agent", 120, 60));
    }

    #[test]
    fn blocked_page_replaces_only_client_details() {
        let page = blocked_page("192.0.2.4", std::time::UNIX_EPOCH + std::time::Duration::from_secs(1796880106));
        assert!(page.contains(">192.0.2.4</span>"));
        assert!(page.contains(">2026-12-10 13:21:46</span>"));
        assert!(page.contains("安全防护规则"));
        assert!(!page.contains("{{CLIENT_IP}}"));
        assert!(!blocked_page("<script>", std::time::UNIX_EPOCH).contains("<script>"));
    }

    #[test]
    fn obfuscator_matches_rule_and_preserves_disabled_assets() {
        let cfg = config::parse(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_obfuscator_items":[{"id":"obfuscator-1","limit_by_header":"x-protect","limit_keys":[{"key":"yes"}],"encrypt_css":false,"encrypt_js":false}]}"#).unwrap();
        let rule = obfuscator_rule(&cfg, |_, _| Some("yes".into())).unwrap();
        assert!(!rule.encrypt_css && !rule.encrypt_js);
        assert!(obfuscator_rule(&cfg, |_, _| Some("no".into())).is_none());
        let html = "<html><head><style>.demo { color: red; }</style><script>const marker = 'inline-js-marker';</script></head><body><p class=\"demo\">Hello</p></body></html>";
        let output = obfuscate_html(html, false, false, &cfg.ssukka).unwrap();
        assert!(output.contains(".demo { color: red; }"));
        assert!(output.contains("const marker = 'inline-js-marker';"));
        assert_ne!(output, html);
        let enabled = obfuscate_html(html, false, true, &cfg.ssukka).unwrap();
        assert!(enabled.contains("const marker"));
        assert!(!enabled.contains("inline-js-marker"));
    }

    #[test]
    fn obfuscator_applies_system_text_and_script_options() {
        let options = config::SsukkaSettings {
            structural: true, encode_text_entities: false, minify_js: false, ..Default::default()
        };
        let html = "<html><body><p>Visible text</p><select><option>&#20013;&#25991;</option></select><script>var flag = false\nflag = true</script></body></html>";
        let output = obfuscate_html(html, true, true, &options).unwrap();
        assert!(!output.contains("Visible text"));
        assert!(output.contains("new TextDecoder().decode(a)"));
        assert!(output.contains("&#20013;&#25991;"));
        assert!(output.contains("false\nflag = true"));
    }

    #[test]
    fn obfuscator_presets_are_independent_and_keep_legacy_defaults() {
        let cfg = config::parse(br#"{
            "rule_name":"cc","redis":{"service_name":"redis"},
            "ssukka":{"minify_js":false,"js_string_encoding":"array","string_array_threshold":0,"domain_lock":["legacy.example"]},
            "rule_by_obfuscator_items":[
                {"id":"legacy","limit_by_header":"x-protect","limit_keys":[{"key":"legacy"}]},
                {"id":"html","limit_by_header":"x-protect","limit_keys":[{"key":"html"}],"encrypt_html":true,"encrypt_css":false,"encrypt_js":false},
                {"id":"css","limit_by_header":"x-protect","limit_keys":[{"key":"css"}],"encrypt_html":false,"encrypt_css":true,"encrypt_js":false},
                {"id":"js","limit_by_header":"x-protect","limit_keys":[{"key":"js"}],"encrypt_html":false,"encrypt_css":false,"encrypt_js":true},
                {"id":"off","limit_by_header":"x-protect","limit_keys":[{"key":"off"}],"encrypt_html":false,"encrypt_css":false,"encrypt_js":false},
                {"id":"fallback","limit_by_header":"x-protect","limit_keys":[{"key":"off"}]}
            ]
        }"#).unwrap();
        let html = r#"<html><head><!--kept--><style>.demo { color: red; }</style><script>function show() { var first = 'rule-array-marker'; var second = '-verified'; globalThis.marker = first + second; } show();</script></head><body><p class="demo">Visible  text</p></body></html>"#;
        let output = |mode: &str| {
            let rule = obfuscator_rule(&cfg, |_, _| Some(mode.into())).unwrap();
            let settings = rule.settings(&cfg.ssukka);
            obfuscate_html(html, rule.encrypt_css, rule.encrypt_js, &settings).unwrap()
        };
        assert!(obfuscator_rule(&cfg, |_, _| Some("off".into())).is_none());
        let legacy = output("legacy");
        assert!(legacy.contains("rule-array-marker") && !legacy.contains("<!--kept-->"));
        assert!(legacy.contains("legacy.example"));
        let html_only = output("html");
        assert!(html_only.contains("new TextDecoder().decode(a)"));
        assert!(html_only.contains("<!--kept-->") && html_only.contains(".demo { color: red; }") && html_only.contains("rule-array-marker"));
        let css = output("css");
        assert!(css.contains(r#"<p class="demo">Visible  text</p>"#) && css.contains("rule-array-marker"));
        assert!(css.contains(r"<style>.\") && css.contains("{color:red}"), "{css}");
        let js = output("js");
        assert!(js.contains(r#"<p class="demo">Visible  text</p>"#) && js.contains(".demo { color: red; }"));
        assert!(!js.contains("legacy.example"));
        assert!(!js.contains("rule-array-marker") && !js.contains("-verified") && js.contains("=>{") && js.contains(".length;"), "{js}");
        let script = js.split_once("<script>").unwrap().1.split_once("</script>").unwrap().0;
        let mut context = boa_engine::Context::default();
        context.eval(boa_engine::Source::from_bytes(script)).unwrap();
        let result = context.eval(boa_engine::Source::from_bytes("globalThis.marker")).unwrap();
        assert_eq!(result.as_string().unwrap().to_std_string_escaped(), "rule-array-marker-verified");
    }

    #[test]
    fn obfuscator_applies_ast_string_array_and_runtime_locks() {
        let mut options = config::SsukkaSettings {
            js_string_encoding: Some(config::JsStringEncoding::Array),
            reserved_strings: vec!["KEEP_LABEL".into()],
            domain_lock: vec!["example.com".into()],
            lock_expiry_secs: Some(1_800_000_000),
            ..Default::default()
        };
        let html = r#"<html><body><script>window.labels=["KEEP_LABEL","PRIVATE_LABEL_ONE","PRIVATE_LABEL_TWO"];</script></body></html>"#;
        let output = obfuscate_html(html, true, true, &options).unwrap();
        assert!(output.contains("KEEP_LABEL"));
        assert!(!output.contains("PRIVATE_LABEL_ONE"), "{output}");
        assert!(output.contains("example.com"));
        assert!(output.contains("Date.now()"));

        let output = obfuscate_html(html, true, false, &options).unwrap();
        assert!(output.contains("PRIVATE_LABEL_ONE"));
        assert!(!output.contains("example.com"));

        options.js_ast = false;
        let output = obfuscate_html(html, true, true, &options).unwrap();
        assert!(!output.contains("example.com"));
    }

    #[test]
    fn local_disabled_route_does_not_fall_back_to_global() {
        let parsed = config::parse_policies(br#"{"rule_name":"global","redis":{"service_name":"redis"},"rule_by_ip_items":[{"id":"10001","query_per_second":1}],"_rules_":[{"_match_route_":["default/local-off"],"rule_name":"local","local_disabled":true,"rule_by_ip_items":[]}]}"#).unwrap();
        let policies = Policies { default: parsed.default.map(Rc::new), routes: parsed.routes.into_iter().map(|(name, cfg)| (name, Rc::new(cfg))).collect() };
        assert!(select_config(&policies, Some("default/local-off")).is_none());
        assert!(select_config(&policies, Some("default/other")).is_some());
    }
    #[test]
    fn verification_cookie_follows_request_scheme() {
        assert!(!verification_cookie("signed", false, 60).contains("Secure"));
        assert!(verification_cookie("signed", true, 60).contains("; Secure"));
        assert!(verification_cookie("signed", true, 60).contains("Max-Age=60"));
        assert!(verification_cookie("signed", true, 60).contains("HttpOnly"));
    }
    #[test]
    fn redis_command_uses_one_cluster_hash_slot() {
        let cfg = config::parse(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_ip_items":[{"id":"10001","query_per_second":2}]}"#).unwrap();
        let query = String::from_utf8(rate_query(&cfg, &[Match { key: "ip:1".into(), rule_id: "10001".into(), detail: String::new(), count: 2, window: 1, penalty: 10, action: RuleAction::Block, probe: false, stop: true }])).unwrap();
        assert_eq!(query.matches("{\r\n").count(), 0);
        assert!(query.contains("higress-cluster-key-rate-limit:{"));
        assert!(query.contains("$4\r\nEVAL\r\n"));
        assert_ne!(ip_rule_key(&cfg.rule_by_ip_items[0], "192.0.2.1"), ip_rule_key(&cfg.rule_by_ip_items[0], "192.0.2.2"));
    }
    #[test]
    fn spider_rule_requires_ua_and_both_ip_group_sources() {
        let cfg = config::parse(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"ip_groups":[{"id":"g1","name":"trusted","cidrs":["192.0.2.0/24"]}],"rule_by_spider_items":[{"id":"spider-googlebot","limit_by_per_header":"user-agent","limit_keys":[{"key":"regexp:Googlebot","query_per_minute":2}],"action":"challenge","enabled":false,"ip_group_enabled":true,"ip_group_id":"g1"}]}"#).unwrap();
        assert!(spider_matches(&cfg, "Googlebot", "192.0.2.1").0.is_empty());
        let mut value = serde_json::to_value(serde_json::json!({"rule_name":"cc","redis":{"service_name":"redis"},"ip_groups":[{"id":"g1","name":"trusted","cidrs":["192.0.2.0/24"]}],"challenge":{"secret":"abcdefghijklmnopqrstuvwxyz012345"},"rule_by_spider_items":[{"id":"spider-googlebot","limit_by_per_header":"user-agent","limit_keys":[{"key":"regexp:Googlebot","query_per_minute":2}],"action":"challenge","ip_group_enabled":true,"ip_group_id":"g1"}]})).unwrap();
        let cfg = config::parse(value.to_string().as_bytes()).unwrap();
        assert!(spider_matches(&cfg, "Other", "192.0.2.1").0.is_empty());
        let (static_rules, dynamic_rules) = spider_matches(&cfg, "Googlebot", "192.0.2.1");
        assert_eq!(static_rules.len(), 1);
        assert_eq!(static_rules[0].count, 1);
        assert_eq!(static_rules[0].penalty, 0);
        assert_eq!(static_rules[0].action, RuleAction::Challenge);
        assert!(dynamic_rules.is_empty());
        let (static_rules, dynamic_rules) = spider_matches(&cfg, "Googlebot", "198.51.100.1");
        assert!(static_rules.is_empty());
        assert_eq!(dynamic_rules[0].0, "g1");
        value["rule_by_spider_items"][0]["ip_group_enabled"] = false.into();
        let cfg = config::parse(value.to_string().as_bytes()).unwrap();
        assert_eq!(spider_matches(&cfg, "Googlebot", "198.51.100.1").0.len(), 1);
    }
    #[test]
    fn spider_matching_uses_only_its_own_group() {
        let cfg = config::parse(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"ip_groups":[{"id":"match","name":"match","cidrs":["192.0.2.0/24"]},{"id":"collect","name":"collect","cidrs":["198.51.100.0/24"]}],"rule_by_spider_items":[{"id":"spider-bot","limit_by_header":"user-agent","limit_keys":[{"key":"Bot"}],"action":"block","limit_by_ipgroup":{"enabled":true,"id":"match"},"ip_collection":{"enabled":false,"ip_group":"collect"}}]}"#).unwrap();
        assert_eq!(spider_matches(&cfg, "Bot", "192.0.2.1").0.len(), 1);
        let (matched, dynamic) = spider_matches(&cfg, "Bot", "198.51.100.1");
        assert!(matched.is_empty());
        assert_eq!(dynamic[0].0, "match");
    }
    #[test]
    fn named_spider_allow_rule_parses_and_matches() {
        let cfg = config::parse(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_spider_items":[{"id":"spider-bot","name":"Trusted bot","limit_by_header":"user-agent","limit_keys":[{"key":"Bot"}],"action":"allow"}]}"#).unwrap();
        assert_eq!(spider_matches(&cfg, "Bot", "192.0.2.1").0[0].action, RuleAction::Allow);
    }
    #[test]
    fn whitelist_wins_even_when_blacklist_comes_first() {
        let cfg = config::parse(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_blacklist_items":[{"id":"10001","limit_by_header":"x-user","limit_keys":[{"key":"alice"}],"action":"block"},{"id":"10002","limit_by_header":"x-user","limit_keys":[{"key":"alice"}],"action":"allow"}]}"#).unwrap();
        assert_eq!(list_action(&cfg, |_, _| Some("alice".into())).map(|v| v.0), Some(ListAction::Allow));
        assert_eq!(list_action(&cfg, |_, _| Some("bob".into())), None);
    }
    #[test]
    fn disabled_blacklist_rule_does_not_match() {
        let cfg = config::parse(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"rule_by_blacklist_items":[{"id":"blacklist-10001","enabled":false,"limit_by_header":"x-user","limit_keys":[{"key":"alice"}],"action":"allow"},{"id":"blacklist-10002","enabled":true,"limit_by_header":"x-user","limit_keys":[{"key":"alice"}],"action":"block"}]}"#).unwrap();
        assert_eq!(list_action(&cfg, |_, _| Some("alice".into())), Some((ListAction::Block, "blacklist-10002".into())));
    }
    #[test]
    fn list_challenge_matches_and_block_takes_priority() {
        let cfg = config::parse(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"challenge":{"secret":"abcdefghijklmnopqrstuvwxyz012345"},"rule_by_blacklist_items":[{"id":"10001","limit_by_header":"x-user","limit_keys":[{"key":"alice"}],"action":"challenge"}]}"#).unwrap();
        assert_eq!(list_action(&cfg, |_, _| Some("alice".into())).map(|v| v.0), Some(ListAction::Challenge));
        assert_eq!(list_action(&cfg, |_, _| Some("bob".into())), None);
        let cfg = config::parse(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"challenge":{"secret":"abcdefghijklmnopqrstuvwxyz012345"},"rule_by_blacklist_items":[{"id":"10001","limit_by_header":"x-user","limit_keys":[{"key":"alice"}],"action":"challenge"},{"id":"10002","limit_by_header":"x-user","limit_keys":[{"key":"alice"}],"action":"block"}]}"#).unwrap();
        assert_eq!(list_action(&cfg, |_, _| Some("alice".into())).map(|v| v.0), Some(ListAction::Block));
    }
    #[test]
    fn parses_nested_redis_reply() {
        assert_eq!(parse_resp(b"*1\r\n*4\r\n:1\r\n:30\r\n:2\r\n:3\r\n").unwrap().0,
            Resp::Array(vec![Resp::Array(vec![Resp::Int(1), Resp::Int(30), Resp::Int(2), Resp::Int(3)])]));
    }
}
