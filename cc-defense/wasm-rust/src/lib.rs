mod config;
mod challenge;

use config::{Action as RuleAction, Config, FailureMode};
use proxy_wasm::{hostcalls, traits::{Context, HttpContext, RootContext}, types::{Action, BufferType, ContextType, LogLevel}};
use sha2::{Digest, Sha256};
use serde_json::json;
use std::{cell::RefCell, collections::HashMap, rc::Rc, time::UNIX_EPOCH};

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> { Box::new(Root { policies: None }) });
}}

struct Policies { default: Option<Rc<Config>>, routes: HashMap<String, Rc<Config>> }
struct Root { policies: Option<Rc<Policies>> }
impl Context for Root {}
impl RootContext for Root {
    fn get_type(&self) -> Option<ContextType> { Some(ContextType::HttpContext) }
    fn on_configure(&mut self, size: usize) -> bool {
        let Some(bytes) = hostcalls::get_buffer(BufferType::PluginConfiguration, 0, size).ok().flatten() else { return false };
        match config::parse_policies(&bytes) {
            Ok(parsed) => {
                let policies = Policies {
                    default: parsed.default.map(Rc::new),
                    routes: parsed.routes.into_iter().map(|(name, cfg)| (name, Rc::new(cfg))).collect(),
                };
                for cfg in policies.default.iter().chain(policies.routes.values()) {
                    if let Err(code) = redis_init(cfg) {
                        hostcalls::log(LogLevel::Warn, &format!("cc Redis init failed: {code}")).ok();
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
    fn create_http_context(&self, context_id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(Stream { context_id, policies: self.policies.clone(), config: None }))
    }
}

struct Stream { context_id: u32, policies: Option<Rc<Policies>>, config: Option<Rc<Config>> }
impl Context for Stream {}

#[derive(Clone)]
struct Match { key: String, count: u64, window: u64, penalty: u64, action: RuleAction }

impl Stream {
    fn verify_request(&self, cfg: &Rc<Config>) -> Action {
        let token = self.get_http_request_header("x-w7-cc-token").ok().flatten().unwrap_or_default();
        let proof = self.get_http_request_header("x-w7-cc-proof").ok().flatten().unwrap_or_default();
        let path = self.get_http_request_header("x-w7-cc-path").ok().flatten().unwrap_or_default();
        let ip = self.source_ip(); let agent = self.user_agent(); let now = self.now().unwrap_or(0);
        let scheme = self.get_http_request_header("x-forwarded-proto").ok().flatten()
            .or_else(|| self.get_http_request_header(":scheme").ok().flatten());
        let secure = scheme.as_deref() == Some("https");
        let checked = challenge::check_nonce(&token, &cfg.challenge.secret, &ip, &agent, now);
        let Some((id, target)) = checked else {
            hostcalls::send_http_response(403, vec![], Some(b"Invalid challenge")).ok(); return Action::Pause;
        };
        if !challenge::safe_path(&path) {
            hostcalls::send_http_response(403, vec![], Some(b"Invalid challenge")).ok(); return Action::Pause;
        }
        let proof_valid = challenge::proof_valid(&cfg.challenge.level, &proof, target, id);
        let key = format!("higress-cluster-key-rate-limit:{{{}}}:nonce:{}",
            hex::encode(Sha256::digest(cfg.rule_name.as_bytes())), id);
        let query = resp_command(&["EVAL".into(), NONCE_SCRIPT.into(), "1".into(), key]);
        match redis_call(&cluster_name(cfg), &query) {
            Ok(callout) => {
                VERIFY_PENDING.with(|pending| { pending.borrow_mut().insert(callout, VerifyPending {
                    context_id: self.context_id, config: Rc::clone(cfg), ip, agent, path, secure, proof_valid,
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
            "per_ip" => {
                if let Some(header) = name.strip_prefix("from-header-") {
                    self.get_http_request_header(header).ok().flatten().and_then(|v| v.split(',').next().map(str::trim).map(str::to_owned))
                } else { Some(self.source_ip()) }
            },
            _ => None,
        }
    }
    fn matched(&self, cfg: &Config) -> Vec<Match> {
        let mut found = Vec::new();
        for block in &cfg.block_items {
            let Some((kind, name)) = block.rule.selector() else { continue };
            let Some(value) = self.value_for(kind, name) else { continue };
            if block.rule.match_value(&value).is_none() { continue; }
            found.push(Match { key: format!("block:{kind}:{name}:{}", hex::encode(Sha256::digest(value.as_bytes()))),
                count: 0, window: block.duration_seconds, penalty: block.duration_seconds, action: block.action.clone() });
        }
        if let Some(threshold) = &cfg.global_threshold {
            if let Some((count, window)) = threshold.quota() {
                found.push(Match { key: format!("global:{window}"), count, window,
                    penalty: threshold.penalty_seconds.unwrap_or(0), action: threshold.action.clone() });
            }
        }
        for rule in &cfg.rule_items {
            let Some((kind, name)) = rule.selector() else { continue };
            let Some(value) = self.value_for(kind, name) else { continue };
            let Some(item) = rule.match_value(&value) else { continue };
            let Some((count, window)) = item.threshold.quota() else { continue };
            found.push(Match { key: format!("{kind}:{name}:{window}:{}", hex::encode(Sha256::digest(value.as_bytes()))),
                count, window, penalty: item.threshold.penalty_seconds.unwrap_or(0), action: item.threshold.action.clone() });
        }
        found
    }
}

impl HttpContext for Stream {
    fn on_http_request_headers(&mut self, _: usize, _: bool) -> Action {
        let route = self.get_property(vec!["route_name"]).ok().flatten()
            .and_then(|bytes| String::from_utf8(bytes).ok());
        self.config = self.policies.as_ref().and_then(|policies|
            route.as_ref().and_then(|name| policies.routes.get(name)).or(policies.default.as_ref()).cloned());
        let Some(cfg) = self.config.as_ref() else { return Action::Continue };
        let path = self.get_http_request_header(":path").ok().flatten().unwrap_or_default();
        if path.split('?').next() == Some(challenge::VERIFY_PATH) {
            if self.get_http_request_header(":method").ok().flatten().as_deref() != Some("POST") {
                hostcalls::send_http_response(405, vec![], Some(b"Method Not Allowed")).ok();
                return Action::Pause;
            }
            return self.verify_request(cfg);
        }
        let matches = self.matched(cfg);
        if matches.is_empty() { return Action::Continue; }
        let ip = self.source_ip(); let agent = self.user_agent();
        let authority = self.get_http_request_header(":authority").ok().flatten().unwrap_or_default();
        let method = self.get_http_request_header(":method").ok().flatten().unwrap_or_default();
        let route_namespace = self.get_property(vec!["route_name"]).ok().flatten()
            .and_then(|v| String::from_utf8(v).ok()).unwrap_or_default().split('/').next().unwrap_or_default().to_owned();
        let now = self.now().unwrap_or(0);
        let cookie_valid = challenge::cookie_valid(&self.get_http_request_header("cookie").ok().flatten().unwrap_or_default(),
            &cfg.challenge.secret, &ip, &agent, now, cfg.challenge.ttl_seconds);
        let query = rate_query(cfg, &matches);
        let cluster = cluster_name(cfg);
        match redis_call(&cluster, &query) {
            Ok(callout) => {
                PENDING.with(|pending| { pending.borrow_mut().insert(callout, Pending {
                    context_id: self.context_id, config: Rc::clone(cfg), matches, cookie_valid, ip, agent,
                    path, authority, method, route_namespace,
                }); });
                Action::Pause
            },
            Err(error) => {
                hostcalls::log(LogLevel::Error, &format!("cc Redis dispatch failed: {error}")).ok();
                if cfg.failure_mode == FailureMode::FailClosed {
                    hostcalls::send_http_response(503, vec![], Some(b"Service Unavailable")).ok();
                    Action::Pause
                } else { Action::Continue }
            }
        }
    }
    fn on_http_response_headers(&mut self, _: usize, _: bool) -> Action {
        QUOTA.with(|quota| {
            if let Some((limit, remaining)) = quota.borrow_mut().remove(&self.context_id) {
                if self.config.as_ref().is_some_and(|c| c.show_limit_quota_header) {
                    self.set_http_response_header("X-RateLimit-Limit", Some(&limit.to_string())).ok();
                    self.set_http_response_header("X-RateLimit-Remaining", Some(&remaining.to_string())).ok();
                }
            }
        });
        Action::Continue
    }
    fn on_log(&mut self) {
        QUOTA.with(|quota| { quota.borrow_mut().remove(&self.context_id); });
    }
}

struct Pending { context_id: u32, config: Rc<Config>, matches: Vec<Match>, cookie_valid: bool,
    ip: String, agent: String, path: String, authority: String, method: String, route_namespace: String }
struct VerifyPending { context_id: u32, config: Rc<Config>, ip: String, agent: String, path: String, secure: bool, proof_valid: bool }

fn verification_cookie(token: &str, secure: bool, ttl: u64) -> String {
    format!("{}={token}; Path=/; Max-Age={ttl}; HttpOnly; SameSite=Lax{}",
        challenge::COOKIE_NAME, if secure { "; Secure" } else { "" })
}
thread_local! {
    static PENDING: RefCell<HashMap<u32, Pending>> = RefCell::new(HashMap::new());
    static VERIFY_PENDING: RefCell<HashMap<u32, VerifyPending>> = RefCell::new(HashMap::new());
    static QUOTA: RefCell<HashMap<u32, (i64, i64)>> = RefCell::new(HashMap::new());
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
for i=1,#KEYS/2 do
  local key, ban = KEYS[2*i-1], KEYS[2*i]
  local limit, window, penalty = tonumber(ARGV[3*i-2]), tonumber(ARGV[3*i-1]), tonumber(ARGV[3*i])
  local ban_ttl = redis.call('TTL', ban)
  if ban_ttl > 0 then
    table.insert(out, {1, ban_ttl, limit, 0})
  else
    local count = tonumber(redis.call('GET', key) or '0')
    if count <= limit then
      count = redis.call('INCR', key)
      if count == 1 then redis.call('EXPIRE', key, window) end
    end
    local ttl = redis.call('TTL', key)
    if count > limit and penalty > 0 then
      redis.call('SET', ban, '1', 'EX', penalty)
      redis.call('DEL', key)
      ttl = penalty
    end
    table.insert(out, {count > limit and 1 or 0, ttl, limit, count})
  end
end
return out
"#;
const NONCE_SCRIPT: &str = "if redis.call('SET',KEYS[1],'1','NX','EX',120) then return 1 else return 0 end";

#[cfg(target_arch = "wasm32")]
fn emit_event(pending: &Pending, index: usize, action: &str, status: u32) {
    let event = json!({
        "log_type": "cc_event",
        "route_namespace": pending.route_namespace,
        "authority": pending.authority,
        "path": pending.path.split('?').next().unwrap_or_default().chars().take(1024).collect::<String>(),
        "method": pending.method,
        "source_ip": pending.ip,
        "rule_id": pending.matches[index].key,
        "status_code": status,
        "action": action,
        "trigger_count": if action == "pass" { 0 } else { 1 },
        "pass_count": if action == "pass" { 1 } else { 0 },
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
        args.extend([item.count.to_string(), item.window.to_string(), item.penalty.to_string()]);
    }
    resp_command(&args)
}

#[derive(Debug, PartialEq)]
enum Resp { Array(Vec<Resp>), Int(i64), Text(String), Error(String) }
fn parse_resp(input: &[u8]) -> Result<(Resp, usize), String> {
    let Some(end) = input.windows(2).position(|w| w == b"\r\n") else { return Err("short RESP line".into()) };
    if input.is_empty() { return Err("empty RESP".into()); }
    let line = std::str::from_utf8(&input[1..end]).map_err(|e| e.to_string())?;
    let pos = end+2;
    match input[0] {
        b':' => Ok((Resp::Int(line.parse().map_err(|_| "bad RESP integer")?), pos)),
        b'+' => Ok((Resp::Text(line.into()), pos)),
        b'-' => Ok((Resp::Error(line.into()), pos)),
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
    if let Some(pending) = VERIFY_PENDING.with(|calls| calls.borrow_mut().remove(&callout_id)) {
        if hostcalls::set_effective_context(pending.context_id).is_err() { return; }
        let accepted = status == 0 && redis_response(size).ok().and_then(|bytes| parse_resp(&bytes).ok())
            .is_some_and(|(reply, _)| reply == Resp::Int(1));
        if !accepted || !pending.proof_valid { hostcalls::send_http_response(403, vec![], Some(b"Invalid challenge")).ok(); return; }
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
    if let Some(tuples) = tuples {
        if let Some((index, (_, ttl, _, _))) = tuples.iter().enumerate().find(|(_, row)| row.0 != 0) {
            let cfg = &pending.config;
            if pending.matches[index].action == RuleAction::Challenge {
                if pending.cookie_valid { emit_event(&pending, index, "pass", 200); hostcalls::resume_http_request().ok(); return; }
                emit_event(&pending, index, "challenge", 403);
                let now = hostcalls::get_current_time().ok().and_then(|v| v.duration_since(UNIX_EPOCH).ok()).map(|v| v.as_secs()).unwrap_or(0);
                let Some(nonce) = challenge::issue_nonce(&cfg.challenge.secret, &pending.ip, &pending.agent, now) else {
                    hostcalls::send_http_response(503, vec![], Some(b"Service Unavailable")).ok(); return;
                };
                let target = challenge::check_nonce(&nonce, &cfg.challenge.secret, &pending.ip, &pending.agent, now).map(|(_, target)| target).unwrap_or(0);
                let body = challenge::page(&cfg.challenge.level, &nonce, &pending.path, target);
                hostcalls::send_http_response(403, vec![("content-type", "text/html; charset=utf-8"), ("cache-control", "no-store")], Some(body.as_bytes())).ok();
                return;
            }
            emit_event(&pending, index, "block", cfg.rejected_code);
            hostcalls::send_http_response(cfg.rejected_code, vec![("content-type", "text/plain; charset=utf-8"), ("X-RateLimit-Reset", &ttl.to_string())], Some(cfg.rejected_msg.as_bytes())).ok();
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verification_cookie_follows_request_scheme() {
        assert!(!verification_cookie("signed", false, 60).contains("Secure"));
        assert!(verification_cookie("signed", true, 60).contains("; Secure"));
        assert!(verification_cookie("signed", true, 60).contains("Max-Age=60"));
        assert!(verification_cookie("signed", true, 60).contains("HttpOnly"));
    }
    #[test]
    fn redis_command_uses_one_cluster_hash_slot() {
        let cfg = config::parse(br#"{"rule_name":"cc","redis":{"service_name":"redis"},"global_threshold":{"query_per_second":2}}"#).unwrap();
        let query = String::from_utf8(rate_query(&cfg, &[Match { key: "global:1".into(), count: 2, window: 1, penalty: 10, action: RuleAction::Block }])).unwrap();
        assert_eq!(query.matches("{\r\n").count(), 0);
        assert!(query.contains("higress-cluster-key-rate-limit:{"));
        assert!(query.contains("$4\r\nEVAL\r\n"));
    }
    #[test]
    fn parses_nested_redis_reply() {
        assert_eq!(parse_resp(b"*1\r\n*4\r\n:1\r\n:30\r\n:2\r\n:3\r\n").unwrap().0,
            Resp::Array(vec![Resp::Array(vec![Resp::Int(1), Resp::Int(30), Resp::Int(2), Resp::Int(3)])]));
    }
}
