use crate::config::ChallengeLevel;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;
pub const COOKIE_NAME: &str = "w7_cc_verified";
pub const VERIFY_PATH: &str = "/.well-known/cc-defense/verify";

fn signature(secret: &str, input: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any secret length");
    mac.update(input.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn signed(secret: &str, input: &str, supplied: &str) -> bool {
    let Ok(bytes) = hex::decode(supplied) else { return false };
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any secret length");
    mac.update(input.as_bytes());
    mac.verify_slice(&bytes).is_ok()
}

pub fn issue_cookie(secret: &str, ip: &str, agent: &str, now: u64, ttl: u64) -> String {
    let expires = now.saturating_add(ttl);
    let payload = format!("{expires}|{ip}|{agent}");
    format!("{expires}.{}", signature(secret, &payload))
}

pub fn cookie_valid(cookie_header: &str, secret: &str, ip: &str, agent: &str, now: u64, ttl: u64) -> bool {
    let token = cookie_header.split(';').filter_map(|part| part.trim().split_once('='))
        .find(|(key, _)| *key == COOKIE_NAME).map(|(_, value)| value);
    let Some((expiry, mac)) = token.and_then(|t| t.split_once('.')) else { return false };
    let Ok(expires) = expiry.parse::<u64>() else { return false; };
    if expires < now || expires > now.saturating_add(ttl) { return false; }
    signed(secret, &format!("{expires}|{ip}|{agent}"), mac)
}

pub fn page(level: &ChallengeLevel, original_path: &str) -> String {
    let path = serde_json::to_string(original_path).unwrap_or_else(|_| "\"/\"".into())
        .replace('<', "\\u003c").replace('>', "\\u003e").replace('&', "\\u0026");
    let level = if matches!(level, ChallengeLevel::Click) { "click" } else { "basic" };
    include_str!("../assets/challenge.html")
        .replace("__LEVEL__", &serde_json::to_string(level).expect("level string"))
        .replace("__PATH__", &path)
}

pub fn safe_path(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("//") && !path.contains(['\r', '\n', '\\']) && path.len() <= 2048
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cookie_is_bound_to_client_and_expires() {
        let secret = "abcdefghijklmnopqrstuvwxyz012345";
        let cookie = issue_cookie(secret, "192.0.2.1", "browser", 100, 60);
        assert!(cookie_valid(&format!("{COOKIE_NAME}={cookie}"), secret, "192.0.2.1", "browser", 159, 60));
        assert!(!cookie_valid(&format!("{COOKIE_NAME}={cookie}"), secret, "192.0.2.2", "browser", 120, 60));
        assert!(!cookie_valid(&format!("{COOKIE_NAME}={cookie}"), secret, "192.0.2.1", "browser", 161, 60));
    }
    #[test]
    fn redirect_stays_on_origin() {
        assert!(safe_path("/orders?page=1"));
        assert!(!safe_path("//evil.example"));
        assert!(!safe_path("/\\evil.example"));
        assert!(!safe_path("/\r\nlocation: evil"));
    }
}
