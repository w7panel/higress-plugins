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
    let target = 75 + u64::from(random[0]) % 110;
    let payload = format!("{id}.{expires}.{target}");
    let mac = signature(secret, &format!("{payload}|{ip}|{agent}"));
    Some(format!("{payload}.{mac}"))
}

pub fn check_nonce<'a>(token: &'a str, secret: &str, ip: &str, agent: &str, now: u64) -> Option<(&'a str, u64)> {
    let mut fields = token.split('.');
    let id = fields.next()?; let expiry = fields.next()?.parse::<u64>().ok()?;
    let target = fields.next()?.parse::<u64>().ok()?;
    let mac = fields.next()?;
    if fields.next().is_some() || id.len() != 32 || expiry < now || expiry > now + CHALLENGE_LIFETIME
        || !(75..185).contains(&target) { return None; }
    let payload = format!("{id}.{expiry}.{target}");
    signed(secret, &format!("{payload}|{ip}|{agent}"), mac).then_some((id, target))
}

pub fn proof_valid(level: &ChallengeLevel, proof: &str, target: u64) -> bool {
    match level {
        ChallengeLevel::Basic => proof == "browser",
        ChallengeLevel::Click => proof == "clicked",
        ChallengeLevel::Slider => proof.parse::<u64>().is_ok_and(|position| position.abs_diff(target) <= 4),
    }
}

pub fn issue_cookie(secret: &str, ip: &str, agent: &str, now: u64) -> String {
    let expires = now + 1800;
    let payload = format!("{expires}|{ip}|{agent}");
    format!("{expires}.{}", signature(secret, &payload))
}

pub fn cookie_valid(cookie_header: &str, secret: &str, ip: &str, agent: &str, now: u64) -> bool {
    let token = cookie_header.split(';').filter_map(|part| part.trim().split_once('='))
        .find(|(key, _)| *key == COOKIE_NAME).map(|(_, value)| value);
    let Some((expiry, mac)) = token.and_then(|t| t.split_once('.')) else { return false };
    let Ok(expires) = expiry.parse::<u64>() else { return false };
    if expires < now || expires > now + 1800 { return false; }
    signed(secret, &format!("{expires}|{ip}|{agent}"), mac)
}

pub fn page(level: &ChallengeLevel, token: &str, original_path: &str) -> String {
    let path = serde_json::to_string(original_path).unwrap_or_else(|_| "\"/\"".into()).replace('<', "\\u003c");
    let widget = match level {
        ChallengeLevel::Basic => "<p id=\"status\">请移动鼠标或按下键盘，正在检查浏览器环境…</p>",
        ChallengeLevel::Click => "<button id=\"button\" type=\"button\">点击完成验证</button>",
        ChallengeLevel::Slider => "<p>将滑块拖到拼图缺口处</p><div id=\"captcha\"></div>",
    };
    let script = match level {
        ChallengeLevel::Basic => "let moved=false; addEventListener('mousemove',()=>moved=true,{once:true}); addEventListener('keydown',()=>moved=true,{once:true}); setInterval(()=>{if(moved && navigator.userAgent && innerWidth>100 && innerHeight>100 && outerWidth-innerWidth<250) submit('browser')},500);",
        ChallengeLevel::Click => "document.getElementById('button').addEventListener('click',()=>submit('clicked'));",
        ChallengeLevel::Slider => "const target=Number(token.split('.')[2]);sliderCaptcha({id:'captcha',width:280,height:155,targetX:target,setSrc:()=> 'data:image/svg+xml,'+encodeURIComponent('<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"280\" height=\"155\"><rect width=\"280\" height=\"155\" fill=\"#dbe8f5\"/><path d=\"M0 130L70 50L140 130L215 38L280 120\" fill=\"none\" stroke=\"#4a82b0\" stroke-width=\"18\"/></svg>'),onSuccess:()=>submit(String(target))});",
    };
    let vendor_css = if matches!(level, ChallengeLevel::Slider) { include_str!("../assets/slidercaptcha.css") } else { "" };
    let vendor_js = if matches!(level, ChallengeLevel::Slider) { include_str!("../assets/longbow.slidercaptcha.js") } else { "" };
    format!(r#"<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>人机验证</title><style>body{{font:16px system-ui,sans-serif;max-width:440px;margin:12vh auto;padding:24px;color:#17212f}}main{{padding:28px;border:1px solid #d8e0e9;border-radius:12px}}button{{padding:12px 24px;cursor:pointer}}{vendor_css}</style><main><h1>人机验证</h1>{widget}<p id="error" role="alert"></p></main><script>{vendor_js}</script><script>const token='{token}';const path={path};let busy=false;async function submit(proof){{if(busy)return;busy=true;try{{const response=await fetch('{VERIFY_PATH}',{{method:'POST',headers:{{'x-w7-cc-token':token,'x-w7-cc-proof':proof,'x-w7-cc-path':path}},credentials:'same-origin'}});if(response.ok)location.replace(path);else throw Error('验证未通过')}}catch(error){{document.getElementById('error').textContent=error.message;busy=false}}}}{script}</script></html>"#)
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
        let cookie = issue_cookie(secret, "192.0.2.1", "browser", 100);
        assert!(cookie_valid(&format!("{COOKIE_NAME}={cookie}"), secret, "192.0.2.1", "browser", 1899));
        assert!(!cookie_valid(&format!("{COOKIE_NAME}={cookie}"), secret, "192.0.2.1", "browser", 1901));
    }
    #[test]
    fn redirects_stay_on_origin() {
        assert!(safe_path("/orders?page=1"));
        assert!(!safe_path("//evil.example"));
        assert!(!safe_path("/\\evil.example"));
        assert!(!safe_path("/\r\nlocation: evil"));
    }
    #[test]
    fn embedded_slider_uses_local_assets() {
        let html = page(&ChallengeLevel::Slider, "0123456789abcdef0123456789abcdef.120.100.abcdef", "/orders");
        assert!(html.contains("sliderCaptcha({"));
        assert!(html.contains("data:image/svg+xml"));
        assert!(!html.contains("picsum.photos"));
    }
}
