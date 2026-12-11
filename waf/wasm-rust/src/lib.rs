mod config;

use std::{net::{IpAddr, SocketAddr}, rc::Rc};

use coraza::{
    transaction::{Interruption, Transaction},
    types::RuleEngineStatus,
};
use proxy_wasm::{
    hostcalls,
    traits::{Context, HttpContext, RootContext},
    types::{Action, BufferType, ContextType, LogLevel},
};

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> {
        Box::new(Root { policies: None })
    });
}}

struct Root {
    policies: Option<Rc<config::Policies>>,
}

impl Context for Root {}

impl RootContext for Root {
    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }

    fn on_configure(&mut self, size: usize) -> bool {
        let bytes = match hostcalls::get_buffer(BufferType::PluginConfiguration, 0, size) {
            Ok(Some(bytes)) => bytes,
            _ => return false,
        };
        match config::compile_policies(&bytes) {
            Ok(policies) => {
                self.policies = Some(Rc::new(policies));
                true
            }
            Err(error) => {
                proxy_wasm::hostcalls::log(LogLevel::Error, &format!("waf-rust config: {error}"))
                    .ok();
                false
            }
        }
    }

    fn create_http_context(&self, _context_id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(Stream {
            policies: self.policies.clone(),
            tx: None,
            disabled: false,
            websocket_upgrade: false,
            request_done: false,
            response_done: false,
            observed_response_body: Vec::new(),
            request_memory_limit: 0,
            protocol: "HTTP/2.0".to_owned(),
            route_namespace: String::new(),
            authority: String::new(),
            path: String::new(),
            method: String::new(),
            source_ip: String::new(),
            request_raw: String::new(),
            response_raw: String::new(),
            status: 0,
        }))
    }
}

struct Stream {
    policies: Option<Rc<config::Policies>>,
    tx: Option<Transaction>,
    disabled: bool,
    websocket_upgrade: bool,
    request_done: bool,
    response_done: bool,
    observed_response_body: Vec<u8>,
    request_memory_limit: usize,
    protocol: String,
    route_namespace: String,
    authority: String,
    path: String,
    method: String,
    source_ip: String,
    request_raw: String,
    response_raw: String,
    status: u16,
}

fn client_ip(source: &str, remote: IpAddr, xff: Option<&str>) -> String {
    if source == "from-header-x-forwarded-for" {
        if let Some(ip) = xff.and_then(|value| value.split(',').next())
            .and_then(|value| value.trim().parse::<IpAddr>().ok()) {
            return ip.to_string();
        }
    }
    remote.to_string()
}

fn cc_verification_path(path: &str) -> bool {
    matches!(path.split('?').next(), Some(
        "/.well-known/cc-defense/verify"
        | "/.well-known/cc-defense/cap/challenge"
        | "/.well-known/cc-defense/cap/redeem"
        | "/.well-known/cc-defense/cap/cap.min.js"
        | "/.well-known/cc-defense/cap/hashwx.wasm"
        | "/.well-known/cc-defense/cap/cap_wasm_bg.wasm"
    ))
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

fn packet_summary(first: &str, headers: &[(String, String)], allowed: &[&str]) -> String {
    let mut lines = vec![first.replace(['\r', '\n'], " ")];
    for (name, value) in headers {
        if allowed
            .iter()
            .any(|allowed| name.eq_ignore_ascii_case(allowed))
        {
            lines.push(format!(
                "{}: {}",
                name.to_ascii_lowercase(),
                value
                    .replace(['\r', '\n'], " ")
                    .chars()
                    .take(256)
                    .collect::<String>()
            ));
        }
    }
    format!(
        "{}\n\n[报文体未采集]",
        lines.join("\n").chars().take(2048).collect::<String>()
    )
}

fn event_rule_id(tx: &Transaction) -> i32 {
    tx.matched_rules()
        .iter()
        .find(|matched| {
            (matched.disruptive_action != Some("pass")
                || matched.rule_id() < 1_000_000
                    && (tx.interruption().is_some() || tx.would_be_interruption().is_some()))
                && (matched.rule_id() >= 1_000_000
                    || matched.severity().is_some() && matched.rule_id() >= 900000)
                && ![949110, 959100].contains(&matched.rule_id())
        })
        .map_or_else(
            || {
                tx.interruption()
                    .or(tx.would_be_interruption())
                    .map_or(0, |item| item.rule_id)
            },
            |matched| matched.rule_id(),
        )
}

fn is_websocket_request(method: &str, headers: &[(String, String)]) -> bool {
    let has_token = |header: &str, token: &str| {
        headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case(header)
                && value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
    };
    if method.eq_ignore_ascii_case("CONNECT") {
        has_token(":protocol", "websocket")
    } else {
        method.eq_ignore_ascii_case("GET")
            && has_token("upgrade", "websocket")
            && has_token("connection", "upgrade")
    }
}

fn websocket_tunnel_established(method: &str, status: u16) -> bool {
    status == 101 || method == "CONNECT" && (200..300).contains(&status)
}

impl Stream {
    fn inspects_request_body(&self) -> bool {
        self.tx
            .as_ref()
            .is_some_and(|tx| tx.request_body_access() && tx.rule_engine() != RuleEngineStatus::Off)
    }

    fn refuse(status: u32) -> Action {
        if let Err(error) = hostcalls::send_http_response(status, vec![], None) {
            hostcalls::log(LogLevel::Error, &format!("waf-rust reply: {error:?}")).ok();
        }
        Action::Pause
    }

    fn verdict(interruption: Option<Interruption>, source_ip: &str) -> Action {
        if let Some(item) = interruption {
            if item.rule_id == 10000 {
                let body = b"<!doctype html><html lang=\"zh-CN\"><meta charset=\"utf-8\"><title>Site maintenance</title><body><h1>Site maintenance</h1><p>Please visit later.</p></body></html>";
                if let Err(error) = hostcalls::send_http_response(
                    503,
                    vec![("content-type", "text/html; charset=utf-8")],
                    Some(body),
                ) {
                    hostcalls::log(LogLevel::Error, &format!("waf-rust reply: {error:?}")).ok();
                }
                return Action::Pause;
            }
            let status = if item.status == 0 { 403 } else { u32::from(item.status) };
            if status == 403 {
                let body = blocked_page(source_ip, hostcalls::get_current_time().unwrap_or_else(|_| std::time::SystemTime::now()));
                if let Err(error) = hostcalls::send_http_response(403, vec![("content-type", "text/html; charset=utf-8"), ("cache-control", "no-store")], Some(body.as_bytes())) {
                    hostcalls::log(LogLevel::Error, &format!("waf-rust reply: {error:?}")).ok();
                }
                return Action::Pause;
            }
            return Self::refuse(status);
        }
        Action::Continue
    }

    fn request_body(&mut self, size: usize) -> Action {
        if self.request_done {
            return Action::Continue;
        }
        if size > 16 * 1024 * 1024 {
            return Self::refuse(413);
        }
        if self.inspects_request_body() && size > self.request_memory_limit {
            return Self::refuse(413);
        }
        self.request_done = true;
        let body = match hostcalls::get_buffer(BufferType::HttpRequestBody, 0, size) {
            Ok(Some(body)) => body,
            Ok(None) if size == 0 => Vec::new(),
            _ => return Self::refuse(500),
        };
        Self::verdict(
            self.tx
                .as_mut()
                .and_then(|tx| tx.process_request_body(&body)),
            &self.source_ip,
        )
    }

    fn response_body(&mut self, size: usize) -> Action {
        if self.response_done {
            return Action::Continue;
        }
        if size > 1024 * 1024 {
            return Self::refuse(502);
        }
        self.response_done = true;
        let mut body = match hostcalls::get_buffer(BufferType::HttpResponseBody, 0, size) {
            Ok(Some(body)) => body,
            Ok(None) if size == 0 => Vec::new(),
            _ => return Self::refuse(500),
        };
        if self
            .tx
            .as_mut()
            .and_then(|tx| tx.process_response_body(&body))
            .is_some()
        {
            body.fill(0);
            if let Err(error) = hostcalls::set_buffer(BufferType::HttpResponseBody, 0, size, &body)
            {
                hostcalls::log(
                    LogLevel::Error,
                    &format!("waf-rust redact response: {error:?}"),
                )
                .ok();
                return Self::refuse(502);
            }
        }
        Action::Continue
    }

    fn observe_response_body(&mut self, size: usize, end_of_stream: bool) -> Action {
        // shortcut: inspect only the first MiB while forwarding the full response in observation mode.
        let remaining = (1024usize * 1024).saturating_sub(self.observed_response_body.len());
        if remaining > 0 && size > 0 {
            match hostcalls::get_buffer(BufferType::HttpResponseBody, 0, size.min(remaining)) {
                Ok(Some(body)) => self.observed_response_body.extend_from_slice(&body),
                _ => {
                    hostcalls::log(
                        LogLevel::Error,
                        "waf-rust read observed response body failed",
                    )
                    .ok();
                }
            };
        }
        if end_of_stream {
            self.response_done = true;
            self.tx
                .as_mut()
                .and_then(|tx| tx.process_response_body(&self.observed_response_body));
        }
        Action::Continue
    }
}

impl Context for Stream {
    fn on_done(&mut self) -> bool {
        if let Some(tx) = &mut self.tx {
            if let Err(error) = tx.finish() {
                hostcalls::log(LogLevel::Error, &format!("waf-rust finish: {error}")).ok();
            }
            let interruption = tx.interruption();
            let would_be_interruption = tx.would_be_interruption();
            let rule_id = event_rule_id(tx);
            if (rule_id != 0 || interruption.is_some() || would_be_interruption.is_some())
                && !self.route_namespace.is_empty()
                && !self.authority.is_empty()
            {
                let status = interruption.map_or(i32::from(self.status), |item| {
                    if item.status == 0 {
                        403
                    } else {
                        i32::from(item.status)
                    }
                });
                let event = serde_json::json!({
                    "log_type": "waf_event", "route_namespace": self.route_namespace, "authority": self.authority,
                    "path": self.path, "method": self.method, "source_ip": self.source_ip,
                    "rule_id": rule_id, "action": if interruption.is_some() { "block" } else { "observe" },
                    "status_code": status, "request_raw": self.request_raw,
                    "response_raw": if self.response_raw.is_empty() { format!("HTTP/2.0 {status}") } else { self.response_raw.clone() },
                });
                hostcalls::log(LogLevel::Warn, &format!("WAF_EVENT_JSON:{event}")).ok();
            }
        }
        true
    }
}

impl HttpContext for Stream {
    fn on_http_request_headers(&mut self, _num_headers: usize, end_of_stream: bool) -> Action {
        let Some(policies) = &self.policies else {
            return Self::refuse(503);
        };
        let route = hostcalls::get_property(vec!["route_name"])
            .ok()
            .flatten()
            .map(|name| String::from_utf8_lossy(&name).into_owned());
        let Some(waf) = route
            .as_ref()
            .and_then(|name| policies.routes.get(name))
            .or(policies.default.as_ref())
        else {
            self.disabled = true;
            return Action::Continue;
        };
        let mut tx = waf.new_transaction();
        if let Ok(Some(address)) = hostcalls::get_property(vec!["source", "address"]) {
            if let Ok(address) = String::from_utf8(address) {
                if let Ok(socket) = address.parse::<SocketAddr>() {
                    let xff = self.get_http_request_header("x-forwarded-for").ok().flatten();
                    self.source_ip = client_ip(&policies.ip_source, socket.ip(), xff.as_deref());
                    tx.set_remote_addr(&self.source_ip);
                }
            }
        }
        let configured_memory = waf.config().request_body_in_memory_limit;
        let Ok(Some(path)) = self.get_http_request_header(":path") else {
            return Self::refuse(500);
        };
        if cc_verification_path(&path) {
            self.disabled = true;
            return Action::Continue;
        }
        let Ok(Some(method)) = self.get_http_request_header(":method") else {
            return Self::refuse(500);
        };
        if let Ok(Some(protocol)) = hostcalls::get_property(vec!["request", "protocol"]) {
            self.protocol = String::from_utf8_lossy(&protocol).into_owned();
        }
        tx.process_uri(path.as_bytes(), &method, &self.protocol);
        let Ok(headers) = self.get_http_request_headers() else {
            return Self::refuse(500);
        };
        self.websocket_upgrade = is_websocket_request(&method, &headers);
        self.route_namespace = route
            .as_deref()
            .and_then(|name| name.split_once('/'))
            .map_or("", |(namespace, _)| namespace)
            .to_owned();
        let path_without_query = path.split('?').next().unwrap_or("");
        self.path = if path_without_query.len() <= 1024 {
            path_without_query.to_owned()
        } else {
            String::new()
        };
        self.method = method.clone();
        self.authority = self
            .get_http_request_header(":authority")
            .ok()
            .flatten()
            .unwrap_or_default();
        if self.authority.len() > 256 {
            self.authority.clear();
        }
        self.request_raw = packet_summary(
            &format!("{} {} {}", method, path_without_query, self.protocol),
            &headers,
            &["host", "accept", "content-type", "content-length"],
        );
        for (name, value) in headers {
            tx.add_request_header(&name, value.as_bytes());
        }
        if let Ok(Some(authority)) = self.get_http_request_header(":authority") {
            tx.add_request_header("Host", authority.as_bytes());
            tx.set_server_name(authority.as_bytes());
        }
        let verdict = tx.process_request_headers();
        self.request_memory_limit = usize::try_from(if configured_memory == 0 {
            tx.request_body_limit()
        } else {
            configured_memory
        })
        .unwrap_or(0);
        self.tx = Some(tx);
        let action = Self::verdict(verdict, &self.source_ip);
        if action == Action::Pause {
            return action;
        }
        if end_of_stream || self.websocket_upgrade || !self.inspects_request_body() {
            self.request_body(0)
        } else {
            action
        }
    }

    fn on_http_request_body(&mut self, body_size: usize, end_of_stream: bool) -> Action {
        if self.disabled || self.request_done {
            return Action::Continue;
        }
        if body_size > 16 * 1024 * 1024 {
            return Self::refuse(413);
        }
        if self.inspects_request_body() && body_size > self.request_memory_limit {
            return Self::refuse(413);
        }
        if !end_of_stream {
            return Action::Pause;
        }
        self.request_body(body_size)
    }

    fn on_http_response_headers(&mut self, _num_headers: usize, end_of_stream: bool) -> Action {
        if self.disabled {
            return Action::Continue;
        }
        if !self.request_done {
            let action = self.request_body(0);
            if action == Action::Pause {
                return action;
            }
        }
        let Ok(headers) = self.get_http_response_headers() else {
            return Self::refuse(500);
        };
        let status = self
            .get_http_response_header(":status")
            .ok()
            .flatten()
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(200);
        self.status = status;
        self.response_raw = packet_summary(
            &format!("{} {}", self.protocol, status),
            &headers,
            &["content-type", "content-length", "cache-control"],
        );
        let Some(tx) = self.tx.as_mut() else {
            return Self::refuse(500);
        };
        for (name, value) in headers {
            tx.add_response_header(&name, value.as_bytes());
        }
        let action = Self::verdict(tx.process_response_headers(status, &self.protocol), &self.source_ip);
        if action == Action::Pause {
            return action;
        }
        if end_of_stream
            || self.websocket_upgrade && websocket_tunnel_established(&self.method, status)
            || !self.tx.as_ref().is_some_and(|tx| {
                tx.response_body_access()
                    && tx.is_response_body_processable()
                    && tx.rule_engine() != RuleEngineStatus::Off
            })
        {
            self.response_body(0)
        } else {
            action
        }
    }

    fn on_http_response_body(&mut self, body_size: usize, end_of_stream: bool) -> Action {
        if self.disabled || self.response_done {
            return Action::Continue;
        }
        if self
            .tx
            .as_ref()
            .is_some_and(|tx| tx.rule_engine() == RuleEngineStatus::DetectionOnly)
        {
            return self.observe_response_body(body_size, end_of_stream);
        }
        if body_size > 1024 * 1024 {
            return Self::refuse(502);
        }
        if !end_of_stream {
            return Action::Pause;
        }
        self.response_body(body_size)
    }
}

#[cfg(test)]
mod event_tests {
    use super::{cc_verification_path, client_ip, is_websocket_request, packet_summary, websocket_tunnel_established};

    #[test]
    fn only_cc_verification_endpoints_bypass_waf() {
        for path in ["/.well-known/cc-defense/verify", "/.well-known/cc-defense/cap/challenge",
            "/.well-known/cc-defense/cap/redeem", "/.well-known/cc-defense/cap/cap.min.js",
            "/.well-known/cc-defense/cap/hashwx.wasm", "/.well-known/cc-defense/cap/cap_wasm_bg.wasm"] {
            assert!(cc_verification_path(path));
            assert!(cc_verification_path(&format!("{path}?x=1")));
        }
        for path in ["/.well-known/cc-defense/", "/.well-known/cc-defense/other",
            "/.well-known/cc-defense/cap/challenge/", "/.well-known/cc-defenseX/cap/challenge"] {
            assert!(!cc_verification_path(path));
        }
    }

    #[test]
    fn xff_first_ip_becomes_coraza_remote_addr() {
        let remote = "203.0.113.9".parse().unwrap();
        let selected = client_ip("from-header-x-forwarded-for", remote, Some(" 192.0.2.7, 198.51.100.8"));
        assert_eq!(selected, "192.0.2.7");
        assert_eq!(client_ip("from-remote-addr", remote, Some("192.0.2.7")), "203.0.113.9");
        assert_eq!(client_ip("from-header-x-forwarded-for", remote, Some("bad, 192.0.2.7")), "203.0.113.9");
        assert_eq!(client_ip("from-header-x-forwarded-for", remote, Some("2001:db8::7, 192.0.2.7")), "2001:db8::7");
        let waf = super::config::compile_policies(br#"{"ipSource":"from-header-x-forwarded-for","customRules":[{"enabled":true,"rule":"SecRule REMOTE_ADDR \"@ipMatch 192.0.2.7\" \"id:1000000,phase:1,deny,status:403\""}]}"#).unwrap();
        let mut tx = waf.default.unwrap().new_transaction();
        tx.set_remote_addr(&selected);
        tx.process_uri(b"/", "GET", "HTTP/1.1");
        assert_eq!(tx.process_request_headers().map(|item| item.status), Some(403));
    }

    #[test]
    fn websocket_upgrade_is_detected_for_http1_and_extended_connect() {
        assert!(is_websocket_request(
            "GET",
            &[
                ("Upgrade".into(), "WebSocket".into()),
                ("Connection".into(), "keep-alive, Upgrade".into()),
            ]
        ));
        assert!(is_websocket_request(
            "CONNECT",
            &[(":protocol".into(), "websocket".into())]
        ));
        assert!(!is_websocket_request(
            "GET",
            &[("Upgrade".into(), "h2c".into())]
        ));
        assert!(!is_websocket_request(
            "POST",
            &[
                ("Upgrade".into(), "websocket".into()),
                ("Connection".into(), "upgrade".into()),
            ]
        ));
        assert!(!is_websocket_request(
            "GET",
            &[("Upgrade".into(), "websocket".into())]
        ));
        assert!(websocket_tunnel_established("GET", 101));
        assert!(websocket_tunnel_established("CONNECT", 200));
        assert!(!websocket_tunnel_established("CONNECT", 403));
    }

    #[test]
    fn blocked_page_replaces_only_client_details() {
        let page = super::blocked_page("2001:db8::1", std::time::UNIX_EPOCH + std::time::Duration::from_secs(1796880106));
        assert!(page.contains(">2001:db8::1</span>"));
        assert!(page.contains(">2026-12-10 13:21:46</span>"));
        assert!(page.contains("安全防护规则"));
        assert!(!page.contains("{{REQUEST_TIME}}"));
    }

    #[test]
    fn blocked_rule_is_reported_after_matching_exception() {
        let mut parser = coraza::seclang::Parser::new();
        parser
            .from_string("SecRuleEngine On\nSecRule REQUEST_URI \"@streq /blocked\" \"id:1000002,phase:1,pass,nolog,ctl:ruleRemoveById=1000000\"\nSecRule REQUEST_URI \"@streq /blocked\" \"id:1000001,phase:1,deny,status:403\"")
            .unwrap();
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri(b"/blocked", "GET", "HTTP/2.0");
        assert_eq!(
            tx.process_request_headers().map(|item| item.rule_id),
            Some(1000001)
        );
        assert_eq!(super::event_rule_id(&tx), 1000001);
    }

    #[test]
    fn registry_auth_attack_is_observed() {
        let policies = super::config::compile_policies(
            br#"{"useCRS":true,"engineMode":"DetectionOnly","paranoiaLevel":1}"#,
        )
        .unwrap();
        let mut tx = policies.default.unwrap().new_transaction();
        tx.process_uri(
            b"/zpk/v2/registry/auth?scope=repository%3Aapp%2Fr_tet1%3Apull&service=docker-registry",
            "GET",
            "HTTP/2.0",
        );
        tx.add_request_header("Host", b"zpk.fan.b2.sz.w7.com");
        assert!(tx.process_request_headers().is_none());
        assert!(tx.process_request_body(&[]).is_none());
        assert!(tx.interruption().is_none());
        assert_eq!(
            tx.would_be_interruption().map(|item| item.rule_id),
            Some(949110)
        );
        assert!(tx
            .matched_rules()
            .iter()
            .any(|matched| matched.rule_id() == 932260));
        assert_eq!(super::event_rule_id(&tx), 932260);
    }

    #[test]
    fn pass_only_rule_does_not_create_protection_event() {
        let mut parser = coraza::seclang::Parser::new();
        parser
            .from_string("SecRuleEngine DetectionOnly\nSecRule REQUEST_URI \"@streq /safe\" \"id:1000001,phase:1,pass,msg:'safe'\"")
            .unwrap();
        let waf = parser.into_waf().unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri(b"/safe", "GET", "HTTP/2.0");
        tx.process_request_headers();
        assert!(tx
            .matched_rules()
            .iter()
            .any(|matched| matched.rule_id() == 1000001));
        assert_eq!(super::event_rule_id(&tx), 0);
    }

    #[test]
    fn packet_summary_omits_sensitive_headers_and_body() {
        let packet = packet_summary(
            "GET /safe HTTP/2.0",
            &[
                ("Authorization".into(), "Bearer secret".into()),
                ("Content-Type".into(), "text/plain".into()),
            ],
            &["content-type"],
        );
        assert!(packet.contains("content-type: text/plain"));
        assert!(!packet.contains("Bearer"));
        assert!(packet.ends_with("[报文体未采集]"));
    }
}
