use crate::{cap_hashwx, cap_instrumentation};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;
pub const PREFIX: &str = "/.well-known/cc-defense/cap/";
pub const CHALLENGE_PATH: &str = "/.well-known/cc-defense/cap/challenge";
pub const REDEEM_PATH: &str = "/.well-known/cc-defense/cap/redeem";
pub const WIDGET_PATH: &str = "/.well-known/cc-defense/cap/cap.min.js";
pub const HASHWX_PATH: &str = "/.well-known/cc-defense/cap/hashwx.wasm";
pub const WASM_PATH: &str = "/.well-known/cc-defense/cap/cap_wasm_bg.wasm";
pub const CHALLENGE_TTL: u64 = 600;
pub const GRANT_TTL: u64 = 120;

fn binding(ip: &str, agent: &str) -> String {
    hex::encode(Sha256::digest(format!("{ip}\0{agent}").as_bytes()))
}

fn sign(secret: &str, input: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(input.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

fn token(secret: &str, payload: &Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).expect("JSON payload"));
    let unsigned = format!("{header}.{body}");
    format!("{unsigned}.{}", sign(secret, &unsigned))
}

fn decode(secret: &str, supplied: &str, kind: &str, ip: &str, agent: &str, now_ms: u64) -> Option<Value> {
    let (unsigned, signature) = supplied.rsplit_once('.')?;
    let bytes = URL_SAFE_NO_PAD.decode(signature).ok()?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(unsigned.as_bytes());
    mac.verify_slice(&bytes).ok()?;
    let (header, payload) = unsigned.split_once('.')?;
    if URL_SAFE_NO_PAD.decode(header).ok()?.as_slice() != br#"{"alg":"HS256","typ":"JWT"}"# { return None; }
    let body: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    if body["kind"] != kind || body["binding"] != binding(ip, agent) { return None; }
    let expiry = body["exp"].as_u64()?;
    let issued = body["iat"].as_u64()?;
    let max_age = if kind == "challenge" { CHALLENGE_TTL } else { GRANT_TTL } * 1000;
    if expiry < now_ms || expiry > now_ms.saturating_add(max_age) || issued > now_ms.saturating_add(5_000)
        || expiry.saturating_sub(issued) > max_age { return None; }
    Some(body)
}

pub fn challenge_id(secret: &str, supplied: &str, ip: &str, agent: &str, now_ms: u64) -> Option<String> {
    let payload = decode(secret, supplied, "challenge", ip, agent, now_ms)?;
    let id = payload["n"].as_str()?;
    if id.len() != 32 || hex::decode(id).ok()?.len() != 16 { return None; }
    Some(id.to_owned())
}

pub fn mint(secret: &str, ip: &str, agent: &str, now_ms: u64) -> Result<(String, Value, Value), String> {
    let mut random = [0u8; 16];
    getrandom::getrandom(&mut random).map_err(|error| error.to_string())?;
    let id = hex::encode(random);
    let expires = now_ms.saturating_add(CHALLENGE_TTL * 1000);
    let hashwx = cap_hashwx::mint()?;
    let instrumentation = cap_instrumentation::generate(now_ms, CHALLENGE_TTL * 1000)?;
    let mut challenges = hashwx.clone();
    challenges.push(json!({"protocol":"instrumentation","payload":{"blob":instrumentation["instrumentation"]}}));
    let signed = token(secret, &json!({
        "kind":"challenge", "n":id, "iat":now_ms, "exp":expires, "binding":binding(ip, agent)
    }));
    let response = json!({"token":signed,"format":2,"challenges":challenges,"expires":expires});
    let state = json!({"hashwx":hashwx,"instrumentation":instrumentation,"exp":expires,"binding":binding(ip, agent)});
    Ok((id, response, state))
}

pub fn redeem(secret: &str, supplied: &str, body: &Value, state: &Value, ip: &str, agent: &str, now_ms: u64) -> Result<Option<Value>, String> {
    let Some(id) = challenge_id(secret, supplied, ip, agent, now_ms) else { return Ok(None) };
    if state["binding"] != binding(ip, agent) || state["exp"].as_u64().is_none_or(|exp| exp < now_ms) {
        return Ok(None);
    }
    let Some((solutions, instr)) = solution_parts(body) else { return Ok(None) };
    if !cap_hashwx::verify(state["hashwx"].as_array().ok_or("missing hashwx state")?, solutions)? {
        return Ok(None);
    }
    if !cap_instrumentation::verify(&state["instrumentation"], instr, now_ms)? {
        return Ok(None);
    }
    let expiry = now_ms.saturating_add(GRANT_TTL * 1000);
    Ok(Some(json!({"success":true,"token":token(secret, &json!({
        "kind":"grant","n":id,"iat":now_ms,"exp":expiry,"binding":binding(ip, agent)
    })),"expires":expiry})))
}

fn solution_parts(body: &Value) -> Option<(&[Value], &Value)> {
    let solutions = body["solutions"].as_array()?;
    if solutions.len() != 5 || !solutions[4]["instr"].is_object() { return None; }
    Some((&solutions[..4], &solutions[4]["instr"]))
}

pub fn grant_id(secret: &str, supplied: &str, ip: &str, agent: &str, now_ms: u64) -> Option<String> {
    let payload = decode(secret, supplied, "grant", ip, agent, now_ms)?;
    let id = payload["n"].as_str()?;
    if id.len() != 32 || hex::decode(id).ok()?.len() != 16 { return None; }
    Some(id.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn widget_redeem_payload_uses_four_nonces_and_fifth_instrumentation() {
        let widget = json!({"solutions":[{"nonce":"1"},{"nonce":"2"},{"nonce":"3"},{"nonce":"4"},{"instr":{"d":"browser-data"}}]});
        let (solutions, instr) = solution_parts(&widget).unwrap();
        assert_eq!(solutions.len(), 4);
        assert_eq!(instr["d"], "browser-data");
        assert!(solution_parts(&json!({"solutions":[{"nonce":"1"},{"nonce":"2"},{"nonce":"3"},{"nonce":"4"}],"instr":{"d":"browser-data"}})).is_none());
        assert!(solution_parts(&json!({"solutions":[{"nonce":"1"}],"instr":{}})).is_none());
    }
    #[test]
    fn token_rejects_tampering_and_wrong_client() {
        let secret = "abcdefghijklmnopqrstuvwxyz012345";
        let value = token(secret, &json!({"kind":"grant","n":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","iat":1000,"exp":121000,"binding":binding("192.0.2.1","browser")}));
        assert!(grant_id(secret, &value, "192.0.2.1", "browser", 2000).is_some());
        assert!(grant_id(secret, &value, "192.0.2.2", "browser", 2000).is_none());
        assert!(grant_id(secret, &format!("{value}x"), "192.0.2.1", "browser", 2000).is_none());
        assert!(grant_id(secret, &value, "192.0.2.1", "browser", 122000).is_none());
    }
}
