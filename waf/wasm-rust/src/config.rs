use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    sync::Arc,
};

use coraza::{rule_data::Memory, seclang::Parser, Waf};
use include_dir::{include_dir, Dir, DirEntry};
use regex::Regex;
use serde_json::Value;

static RULES: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../wasm/wasmplugin/rules");

fn files(dir: &Dir<'_>, out: &mut Vec<(String, Vec<u8>)>) {
    for entry in dir.entries() {
        match entry {
            DirEntry::Dir(child) => files(child, out),
            DirEntry::File(file) => {
                let path = file.path().to_string_lossy().replace('\\', "/");
                let name = match path.as_str() {
                    "coraza-demo.conf" => "@demo-conf".to_owned(),
                    "crs-setup.conf.example" => "@crs-setup-conf".to_owned(),
                    _ if path.starts_with("crs/") => format!("@owasp_crs/{}", &path[4..]),
                    _ => path,
                };
                out.push((name, file.contents().to_vec()));
            }
        }
    }
}

fn rule_files() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    files(&RULES, &mut out);
    out
}

fn detection(name: &str) -> bool {
    (name.starts_with("REQUEST-9") || name.starts_with("RESPONSE-9")) && !required(name)
}

fn required(name: &str) -> bool {
    [
        "REQUEST-901-",
        "REQUEST-905-",
        "REQUEST-949-",
        "REQUEST-999-",
        "RESPONSE-959-",
        "RESPONSE-980-",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
}

fn object<'a>(
    value: &'a Value,
    key: &str,
) -> Result<Option<&'a serde_json::Map<String, Value>>, String> {
    match value.get(key) {
        None => Ok(None),
        Some(Value::Object(items)) => Ok(Some(items)),
        Some(_) => Err(format!("{key} must be an object")),
    }
}

pub fn directives(config: &Value) -> Result<String, String> {
    let mode = config
        .get("engineMode")
        .and_then(Value::as_str)
        .unwrap_or("On");
    if !["On", "Off", "DetectionOnly"].contains(&mode) {
        return Err(format!("invalid engine mode {mode}"));
    }
    let level = config
        .get("paranoiaLevel")
        .and_then(Value::as_i64)
        .unwrap_or(1);
    if !(1..=4).contains(&level) {
        return Err(format!("invalid paranoia level {level}"));
    }
    let mut lines = Vec::new();
    if config
        .get("maintenanceMode")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        lines.push("SecRule REQUEST_URI \"@rx .*\" \"id:10000,phase:1,deny,status:503,msg:'站点维护关闭, 请稍后访问!'\"".to_owned());
    }
    if let Some(custom) = config.get("customRules") {
        let items = custom.as_array().ok_or("customRules must be an array")?;
        for item in items {
            let rule = item
                .get("rule")
                .and_then(Value::as_str)
                .ok_or("customRules must contain rules")?;
            if item
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                lines.push(rule.to_owned());
            }
        }
    }
    let supplemental_ids: BTreeSet<String> = config
        .get("supplementalRules")
        .and_then(Value::as_array)
        .map(|rules| {
            rules
                .iter()
                .filter_map(|rule| {
                    rule.get("id")
                        .and_then(Value::as_i64)
                        .map(|id| id.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    if config
        .get("useCRS")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let categories = object(config, "categories")?;
        let rules = rule_files();
        let available: BTreeMap<String, &[u8]> = rules
            .iter()
            .filter_map(|(path, bytes)| {
                let name = path.strip_prefix("@owasp_crs/")?;
                (name.ends_with(".conf") && (detection(name) || required(name)))
                    .then_some((name.to_owned(), bytes.as_slice()))
            })
            .collect();
        if let Some(categories) = categories {
            for (name, enabled) in categories {
                let file = format!("{name}.conf");
                if (name != "OTHER" && (!detection(&file) || !available.contains_key(&file)))
                    || !enabled.is_boolean()
                {
                    return Err(format!("invalid CRS category {name}"));
                }
            }
        }
        let active = |name: &str| {
            categories
                .and_then(|items| items.get(name.trim_end_matches(".conf")))
                .and_then(Value::as_bool)
                .unwrap_or(true)
        };
        let id_pattern = Regex::new(r"(?i)\bid\s*:\s*(\d+)").map_err(|error| error.to_string())?;
        let mut known_ids = BTreeSet::new();
        let mut active_ids = BTreeSet::new();
        for (name, bytes) in &available {
            if !detection(name) {
                continue;
            }
            for line in String::from_utf8_lossy(bytes).lines() {
                if line.trim_start().starts_with('#') {
                    continue;
                }
                if let Some(id) = id_pattern.captures(line).and_then(|match_| match_.get(1)) {
                    known_ids.insert(id.as_str().to_owned());
                    if active(name) {
                        active_ids.insert(id.as_str().to_owned());
                    }
                }
            }
        }
        lines.extend([
            "Include @demo-conf".to_owned(),
            "Include @crs-setup-conf".to_owned(),
        ]);
        lines.push(format!(
            "SecAction \"id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level={level}\""
        ));
        lines.push(format!(
            "SecAction \"id:900001,phase:1,pass,nolog,setvar:tx.detection_paranoia_level={level}\""
        ));
        for (name, bytes) in &available {
            if name.starts_with("REQUEST-999-") {
                for line in String::from_utf8_lossy(bytes).lines() {
                    let parts: Vec<_> = line.split_whitespace().collect();
                    if parts.len() >= 3
                        && parts[0] == "SecRuleUpdateTargetById"
                        && active_ids.contains(parts[1])
                    {
                        lines.push(line.to_owned());
                    }
                }
            } else if required(name) || active(name) {
                lines.push(format!("Include @owasp_crs/{name}"));
            }
        }
        if let Some(states) = object(config, "ruleStates")? {
            for (id, enabled) in states {
                if !enabled.is_boolean() {
                    return Err(format!("invalid CRS rule state {id}"));
                }
                if enabled == false {
                    if id.parse::<u32>().is_err()
                        || !known_ids.contains(id) && !supplemental_ids.contains(id)
                    {
                        return Err(format!("invalid CRS rule ID {id}"));
                    }
                    if active_ids.contains(id) {
                        lines.push(format!("SecRuleRemoveById {id}"));
                    }
                }
            }
        }
    }
    if config
        .get("requestBodyAccess")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        lines.push("SecRequestBodyAccess On".to_owned());
    }
    lines.push("SecResponseBodyAccess Off".to_owned());
    if config
        .get("responseBodyAccess")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        lines.push("SecResponseBodyAccess On".to_owned());
    }
    if let Some(custom) = config.get("supplementalRules") {
        let items = custom
            .as_array()
            .ok_or("supplementalRules must be an array")?;
        for item in items {
            let rule = item
                .get("rule")
                .and_then(Value::as_str)
                .ok_or("supplementalRules must contain rules")?;
            if item
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                lines.push(rule.to_owned());
            }
        }
    }
    lines.push(format!("SecRuleEngine {mode}"));
    Ok(lines.join("\n"))
}

fn compile_value(config: &Value) -> Result<Waf, String> {
    if !config.is_object() {
        return Err("configuration must be an object".to_owned());
    }
    let text = directives(&config)?;
    let mut parser = Parser::new().with_rule_data(Arc::new(Memory::new(rule_files())));
    parser
        .from_string(&text)
        .map_err(|error| error.to_string())?;
    if let Some(skipped) = parser.skipped().first() {
        return Err(format!("skipped rule: {skipped}"));
    }
    parser.compile().map_err(|error| error.to_string())
}

#[cfg(test)]
fn compile(bytes: &[u8]) -> Result<Waf, String> {
    let config: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    compile_value(&config)
}

pub struct Policies {
    pub default: Option<Rc<Waf>>,
    pub routes: BTreeMap<String, Rc<Waf>>,
    pub ip_source: String,
}

pub fn compile_policies(bytes: &[u8]) -> Result<Policies, String> {
    let mut config: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    let object = config
        .as_object_mut()
        .ok_or("configuration must be an object")?;
    let ip_source = match object.get("ipSource") {
        None => "from-remote-addr",
        Some(value) => value.as_str().ok_or("invalid IP source")?,
    };
    if !["from-remote-addr", "from-header-x-forwarded-for"].contains(&ip_source) {
        return Err("invalid IP source".into());
    }
    let ip_source = ip_source.to_owned();
    let Some(rules) = object.remove("_rules_") else {
        return Ok(Policies {
            default: Some(Rc::new(compile_value(&config)?)),
            routes: BTreeMap::new(),
            ip_source,
        });
    };
    let supplemental = object.get("supplementalRules").cloned();
    let default = if object.is_empty() {
        None
    } else {
        Some(Rc::new(compile_value(&config)?))
    };
    let mut routes = BTreeMap::new();
    for rule in rules.as_array().ok_or("_rules_ must be an array")? {
        let names = rule
            .get("_match_route_")
            .and_then(Value::as_array)
            .ok_or("_match_route_ must be an array")?;
        let mut config = rule.clone();
        if config.get("supplementalRules").is_none() {
            if let Some(Value::Array(mut items)) = supplemental.clone() {
                let category = config
                    .pointer("/categories/OTHER")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                for item in &mut items {
                    let enabled = item
                        .get("id")
                        .and_then(Value::as_i64)
                        .and_then(|id| config.get("ruleStates")?.get(id.to_string()))
                        .and_then(Value::as_bool)
                        != Some(false);
                    item.as_object_mut()
                        .ok_or("supplementalRules must contain rules")?
                        .insert("enabled".to_owned(), Value::Bool(category && enabled));
                }
                config["supplementalRules"] = Value::Array(items);
            }
        }
        let waf = Rc::new(compile_value(&config)?);
        for name in names {
            let name = name.as_str().ok_or("route name must be a string")?;
            if routes.insert(name.to_owned(), waf.clone()).is_some() {
                return Err(format!("duplicate route {name}"));
            }
        }
    }
    Ok(Policies { default, routes, ip_source })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_source_is_global_and_validated() {
        let policies = compile_policies(br#"{"ipSource":"from-header-x-forwarded-for","_rules_":[{"_match_route_":["site"],"customRules":[]}]}"#).unwrap();
        assert_eq!(policies.ip_source, "from-header-x-forwarded-for");
        assert!(compile_policies(br#"{"ipSource":"invalid"}"#).is_err());
    }

    #[test]
    fn policy_controls() {
        let config = serde_json::json!({"useCRS":true,"categories":{"REQUEST-941-APPLICATION-ATTACK-XSS":false},"ruleStates":{"942100":false},"customRules":[{"enabled":true,"rule":"SecRule REQUEST_URI \"@streq /probe\" \"id:1000000,phase:1,deny,status:403\""}]});
        let text = directives(&config).unwrap();
        assert!(!text.contains("Include @owasp_crs/REQUEST-941-APPLICATION-ATTACK-XSS.conf"));
        assert!(text.contains("SecRuleRemoveById 942100"));
        assert!(text.contains("id:1000000"));
        assert!(
            directives(&serde_json::json!({"useCRS":true,"ruleStates":{"999999":false}})).is_err()
        );
    }

    #[test]
    fn full_crs_compiles() {
        let full = compile(br#"{"useCRS":true,"engineMode":"On","paranoiaLevel":1}"#).unwrap();
        let reduced = compile(br#"{"useCRS":true,"categories":{"REQUEST-941-APPLICATION-ATTACK-XSS":false},"ruleStates":{"942100":false}}"#).unwrap();
        assert!(reduced.rule_count() < full.rule_count());
        assert!(!full.config().request_body_access);
    }

    #[test]
    fn body_switch_without_crs() {
        let off = compile(br#"{"requestBodyAccess":false}"#).unwrap();
        let on = compile(br#"{"requestBodyAccess":true}"#).unwrap();
        assert!(!off.config().request_body_access);
        assert!(on.config().request_body_access);
    }

    #[test]
    fn observe_response_body_records_match_without_interruption() {
        let waf = compile(br#"{"useCRS":true,"engineMode":"DetectionOnly","responseBodyAccess":true,"customRules":[{"enabled":true,"rule":"SecRule RESPONSE_BODY \"@contains probe-response\" \"id:1000001,phase:4,deny,status:403\""}]}"#).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_request_headers();
        tx.process_request_body(b"");
        tx.add_response_header("Content-Type", "text/plain");
        assert!(tx.process_response_headers(200, "HTTP/2.0").is_none());
        assert!(tx.is_response_body_processable());
        assert!(tx.process_response_body(b"probe-response").is_none());
        assert!(tx
            .matched_rules()
            .iter()
            .any(|rule| rule.rule_id() == 1000001));

        let mut js = waf.new_transaction();
        js.process_request_headers();
        js.process_request_body(b"");
        js.add_response_header("Content-Type", "application/javascript");
        js.process_response_headers(200, "HTTP/2.0");
        assert!(!js.is_response_body_processable());
    }

    #[test]
    fn maintenance_supplemental_and_exception() {
        let config = serde_json::json!({
            "useCRS": true, "maintenanceMode": true, "responseBodyAccess": false,
            "categories": {"OTHER": true}, "ruleStates": {"1000000": false},
            "supplementalRules": [{"id": 1000000, "enabled": false, "rule": "SecRule REQUEST_URI \"@streq /probe\" \"id:1000000,phase:1,deny\""}],
            "customRules": [{"enabled": true, "rule": "SecRule REQUEST_FILENAME \"@streq /safe\" \"id:1000001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100\""}]
        });
        let text = directives(&config).unwrap();
        assert!(text.contains("id:10000,phase:1,deny,status:503"));
        assert!(!text.contains("id:1000000,phase:1,deny"));
        assert!(
            text.find("ctl:ruleRemoveById=942100").unwrap()
                < text.find("Include @owasp_crs/REQUEST-942").unwrap()
        );
        let waf = compile_value(&config).unwrap();
        assert!(!waf.config().response_body_access);
        let on = compile(br#"{"responseBodyAccess":true}"#).unwrap();
        assert!(on.config().response_body_access);
    }

    #[test]
    fn maintenance_and_ip_exception_requests() {
        let maintenance = compile(br#"{"maintenanceMode":true}"#).unwrap();
        let mut tx = maintenance.new_transaction();
        tx.process_uri(b"/", "GET", "HTTP/1.1");
        tx.add_request_header("Host", b"example.com");
        assert_eq!(tx.process_request_headers().unwrap().status, 503);

        let waf = compile(br#"{"customRules":[{"enabled":true,"rule":"SecRule REMOTE_ADDR \"@ipMatch 192.0.2.1\" \"id:1000001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=1000000\""},{"enabled":true,"rule":"SecRule REQUEST_URI \"@streq /blocked\" \"id:1000000,phase:1,deny,status:403\""}]}"#).unwrap();
        for (ip, blocked) in [("192.0.2.1", false), ("192.0.2.2", true)] {
            let mut tx = waf.new_transaction();
            tx.set_remote_addr(ip);
            tx.process_uri(b"/blocked", "GET", "HTTP/1.1");
            tx.add_request_header("Host", b"example.com");
            assert_eq!(tx.process_request_headers().is_some(), blocked);
        }
    }

    #[test]
    fn higress_route_policy() {
        let policies = compile_policies(br#"{"_rules_":[{"_match_route_":["test-route"],"customRules":[{"enabled":true,"rule":"SecRule REQUEST_URI \"@streq /probe\" \"id:1000000,phase:1,deny,status:403\""}]}]}"#).unwrap();
        assert!(policies.default.is_none());
        assert!(policies.routes["test-route"].rule_count() > 0);
        assert!(compile_policies(br#"{"_rules_":[{"customRules":[]}]}"#).is_err());
    }

    #[test]
    fn route_uses_global_supplemental_rule_with_own_state() {
        let config = serde_json::json!({
            "engineMode": "Off",
            "supplementalRules": [{"id": 1000000, "enabled": true, "rule": "SecRule REQUEST_URI \"@streq /probe\" \"id:1000000,phase:1,deny,status:403\""}],
            "_rules_": [
                {"_match_route_": ["on"], "categories": {"OTHER": true}, "ruleStates": {"1000000": true}},
                {"_match_route_": ["off"], "categories": {"OTHER": true}, "ruleStates": {"1000000": false}}
            ]
        });
        let policies = compile_policies(&serde_json::to_vec(&config).unwrap()).unwrap();
        assert_eq!(policies.routes["off"].rule_count(), 0);
        let mut tx = policies.routes["on"].new_transaction();
        tx.process_uri(b"/probe", "GET", "HTTP/1.1");
        tx.add_request_header("Host", b"example.com");
        assert_eq!(tx.process_request_headers().unwrap().status, 403);
    }

    #[test]
    fn route_exceptions_skip_only_the_matched_global_supplemental_rule() {
        let config = serde_json::json!({
            "supplementalRules": [
                {"id": 1000000, "enabled": true, "rule": "SecRule REQUEST_URI \"@streq /blocked\" \"id:1000000,phase:1,deny,status:403\""},
                {"id": 1000002, "enabled": true, "rule": "SecRule REQUEST_URI \"@streq /other\" \"id:1000002,phase:1,deny,status:403\""}
            ],
            "_rules_": [
                {"_match_route_": ["ip"], "categories": {"OTHER": true}, "customRules": [{"enabled": true, "rule": "SecRule REMOTE_ADDR \"@ipMatch 192.0.2.1\" \"id:1000001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=1000000\""}]},
                {"_match_route_": ["path"], "categories": {"OTHER": true}, "customRules": [{"enabled": true, "rule": "SecRule REQUEST_FILENAME \"@streq /blocked\" \"id:1000001,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=1000000\""}]},
                {"_match_route_": ["other"], "categories": {"OTHER": true}}
            ]
        });
        let policies = compile_policies(&serde_json::to_vec(&config).unwrap()).unwrap();
        for (route, ip, path, blocked) in [
            ("ip", "192.0.2.1", "/blocked", false),
            ("ip", "192.0.2.2", "/blocked", true),
            ("ip", "192.0.2.1", "/other", true),
            ("path", "192.0.2.2", "/blocked?query=1", false),
            ("path", "192.0.2.2", "/other", true),
            ("other", "192.0.2.1", "/blocked", true),
        ] {
            let mut tx = policies.routes[route].new_transaction();
            tx.set_remote_addr(ip);
            tx.process_uri(path.as_bytes(), "GET", "HTTP/1.1");
            tx.add_request_header("Host", b"example.com");
            assert_eq!(
                tx.process_request_headers().is_some(),
                blocked,
                "{route} {ip} {path}"
            );
        }
    }
}
