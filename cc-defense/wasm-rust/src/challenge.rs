use crate::config::ChallengeLevel;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;
const CHALLENGE_LIFETIME: u64 = 120;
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

pub fn issue_nonce(secret: &str, ip: &str, agent: &str, now: u64) -> Option<String> {
    let mut random = [0u8; 16];
    getrandom::getrandom(&mut random).ok()?;
    let id = hex::encode(random);
    let expires = now + CHALLENGE_LIFETIME;
    let payload = format!("{id}.{expires}");
    let mac = signature(secret, &format!("{payload}|{ip}|{agent}"));
    Some(format!("{payload}.{mac}"))
}

pub fn check_nonce<'a>(token: &'a str, secret: &str, ip: &str, agent: &str, now: u64) -> Option<(&'a str, u64)> {
    let mut fields = token.split('.');
    let id = fields.next()?; let expiry = fields.next()?.parse::<u64>().ok()?;
    let mac = fields.next()?;
    if fields.next().is_some() || id.len() != 32 || expiry < now || expiry > now + CHALLENGE_LIFETIME
        || hex::decode(id).ok()?.len() != 16 { return None; }
    let payload = format!("{id}.{expiry}");
    if !signed(secret, &format!("{payload}|{ip}|{agent}"), mac) { return None; }
    let digest = signature(secret, id);
    let target = 75 + u64::from(u8::from_str_radix(&digest[..2], 16).ok()?) % 110;
    Some((id, target))
}

pub fn proof_valid(level: &ChallengeLevel, proof: &str, target: u64, id: &str) -> bool {
    match level {
        ChallengeLevel::Basic => proof.parse::<u32>().is_ok_and(|counter| {
            if counter > 1_000_000 { return false; }
            // shortcut: browser proof of work slows simple scripts but is not a trusted CAPTCHA.
            let mut hash = 2_166_136_261u32;
            for byte in format!("{id}.{counter}").bytes() {
                hash = (hash ^ u32::from(byte)).wrapping_mul(16_777_619);
            }
            hash & 0xfff == 0
        }),
        ChallengeLevel::Click | ChallengeLevel::Slider =>
            proof.parse::<u64>().is_ok_and(|position| position.abs_diff(target) <= 4),
    }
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
    let Ok(expires) = expiry.parse::<u64>() else { return false };
    if expires < now || expires > now.saturating_add(ttl) { return false; }
    signed(secret, &format!("{expires}|{ip}|{agent}"), mac)
}

fn challenge_image(target: u64) -> String {
    // shortcut: image-processing bots may solve this bitmap, use a dedicated CAPTCHA service when stronger resistance is needed.
    const WIDTH: usize = 240;
    const HEIGHT: usize = 80;
    let row = (WIDTH * 3 + 3) & !3;
    let size = 54 + row * HEIGHT;
    let mut bmp = vec![0u8; size];
    bmp[..2].copy_from_slice(b"BM");
    bmp[2..6].copy_from_slice(&(size as u32).to_le_bytes());
    bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
    bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
    bmp[18..22].copy_from_slice(&(WIDTH as u32).to_le_bytes());
    bmp[22..26].copy_from_slice(&(HEIGHT as u32).to_le_bytes());
    bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
    bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
    for y in 0..HEIGHT {
        for x in 0..WIDTH {
            let offset = 54 + (HEIGHT - 1 - y) * row + x * 3;
            let edge = x.abs_diff(target as usize) == 18 && (18..62).contains(&y)
                || x.abs_diff(target as usize) <= 18 && (y == 18 || y == 61);
            let gap = x.abs_diff(target as usize) < 18 && (19..61).contains(&y);
            let shade = ((x * 7 + y * 11) % 37) as u8;
            let color = if edge { [40, 63, 90] } else if gap { [245, 245, 245] }
                else { [160 + shade, 190 + shade, 210 + shade] };
            bmp[offset..offset + 3].copy_from_slice(&color);
        }
    }
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(size.div_ceil(3) * 4);
    for chunk in bmp.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        encoded.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        encoded.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        encoded.push(if chunk.len() > 1 { ALPHABET[((n >> 6) & 63) as usize] as char } else { '=' });
        encoded.push(if chunk.len() > 2 { ALPHABET[(n & 63) as usize] as char } else { '=' });
    }
    encoded
}

pub fn page(level: &ChallengeLevel, token: &str, original_path: &str, target: u64) -> String {
    let path = serde_json::to_string(original_path).unwrap_or_else(|_| "\"/\"".into()).replace('<', "\\u003c");
    let level = match level { ChallengeLevel::Basic => "basic", ChallengeLevel::Click => "click", ChallengeLevel::Slider => "slider" };
    let image = if level == "basic" { String::new() } else { challenge_image(target) };
    include_str!("../assets/challenge.html")
        .replace("__TOKEN__", &serde_json::to_string(token).unwrap())
        .replace("__LEVEL__", &serde_json::to_string(level).unwrap())
        .replace("__IMAGE__", &serde_json::to_string(&image).unwrap())
        .replace("__PATH__", &path)
}

pub fn safe_path(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("//") && !path.contains(['\r', '\n', '\\']) && path.len() <= 2048
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signatures_bind_source_and_expire() {
        let secret = "abcdefghijklmnopqrstuvwxyz012345";
        let token = issue_nonce(secret, "192.0.2.1", "browser", 100).unwrap();
        assert!(check_nonce(&token, secret, "192.0.2.1", "browser", 110).is_some());
        assert!(check_nonce(&token, secret, "192.0.2.2", "browser", 110).is_none());
        assert!(check_nonce(&token, secret, "192.0.2.1", "browser", 221).is_none());
        let cookie = issue_cookie(secret, "192.0.2.1", "browser", 100, 60);
        assert!(cookie_valid(&format!("{COOKIE_NAME}={cookie}"), secret, "192.0.2.1", "browser", 159, 60));
        assert!(!cookie_valid(&format!("{COOKIE_NAME}={cookie}"), secret, "192.0.2.1", "browser", 161, 60));
        assert!(!cookie_valid(&format!("{COOKIE_NAME}={cookie}"), secret, "192.0.2.1", "browser", 120, 30));
    }
    #[test]
    fn redirects_stay_on_origin() {
        assert!(safe_path("/orders?page=1"));
        assert!(!safe_path("//evil.example"));
        assert!(!safe_path("/\\evil.example"));
        assert!(!safe_path("/\r\nlocation: evil"));
    }
    #[test]
    fn challenge_does_not_publish_the_answer() {
        let secret = "abcdefghijklmnopqrstuvwxyz012345";
        let token = issue_nonce(secret, "192.0.2.1", "browser", 100).unwrap();
        let (_, target) = check_nonce(&token, secret, "192.0.2.1", "browser", 100).unwrap();
        let (id, _) = token.split_once('.').unwrap();
        let html = page(&ChallengeLevel::Slider, &token, "/orders", target);
        assert_eq!(token.split('.').count(), 3);
        assert!(html.contains("const token="));
        assert!(!html.contains(&format!("target={target}")));
        assert!(!proof_valid(&ChallengeLevel::Slider, "browser", target, id));
        assert!(!proof_valid(&ChallengeLevel::Click, "clicked", target, id));
        assert!(proof_valid(&ChallengeLevel::Slider, &target.to_string(), target, id));
        assert!(page(&ChallengeLevel::Click, &token, "/orders", target).contains("addEventListener('click'"));
        let basic = page(&ChallengeLevel::Basic, &token, "/orders", target);
        assert!(basic.contains("正在检查浏览器环境"));
        assert!((0..=1_000_000).any(|value| proof_valid(&ChallengeLevel::Basic, &value.to_string(), target, id)));
        assert!(!proof_valid(&ChallengeLevel::Basic, "browser", target, id));
    }
}
