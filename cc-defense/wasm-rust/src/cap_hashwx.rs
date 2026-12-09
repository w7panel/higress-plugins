use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wasmi::{Engine, Linker, Module, Store};

const COUNT: usize = 4;
const DIFFICULTY: u64 = 250_000;
const NONCES_PER_HASH: u64 = 65_536;

pub fn mint() -> Result<Vec<Value>, String> {
    (0..COUNT).map(|_| {
        let mut challenge = [0u8; 32];
        getrandom::getrandom(&mut challenge).map_err(|error| error.to_string())?;
        Ok(json!({ "protocol": "hashwx", "payload": {
            "c": hex::encode(challenge), "d": DIFFICULTY, "n": NONCES_PER_HASH
        } }))
    }).collect()
}

pub fn verify(challenges: &[Value], solutions: &[Value]) -> Result<bool, String> {
    if challenges.len() != COUNT || solutions.len() != COUNT { return Ok(false); }
    let engine = Engine::default();
    let module = Module::new(&engine, &include_bytes!("../assets/hashwx.wasm")[..])
        .map_err(|error| error.to_string())?;
    let mut store = Store::new(&engine, ());
    let instance = Linker::<()>::new(&engine).instantiate_and_start(&mut store, &module)
        .map_err(|error| error.to_string())?;
    instance.get_typed_func::<(), ()>(&store, "_initialize").map_err(|error| error.to_string())?
        .call(&mut store, ()).map_err(|error| error.to_string())?;
    let alloc = instance.get_typed_func::<i32, i32>(&store, "hashwx_alloc").map_err(|error| error.to_string())?;
    let seed_ptr = instance.get_typed_func::<i32, i32>(&store, "hashwx_seed").map_err(|error| error.to_string())?;
    let make = instance.get_typed_func::<(i32, i32), ()>(&store, "hashwx_make").map_err(|error| error.to_string())?;
    let exec = instance.get_typed_func::<(i32, i64), i64>(&store, "hashwx_exec").map_err(|error| error.to_string())?;
    let memory = instance.get_memory(&store, "memory").ok_or("HashWX memory unavailable")?;
    let ctx = alloc.call(&mut store, 0).map_err(|error| error.to_string())?;
    if ctx <= 0 { return Err("HashWX allocation failed".into()); }
    let ptr = seed_ptr.call(&mut store, ctx).map_err(|error| error.to_string())?;
    if ptr <= 0 { return Err("HashWX seed unavailable".into()); }
    for (challenge, solution) in challenges.iter().zip(solutions) {
        if challenge["protocol"] != "hashwx" { return Ok(false); }
        let payload = &challenge["payload"];
        if payload["d"].as_u64() != Some(DIFFICULTY) || payload["n"].as_u64() != Some(NONCES_PER_HASH) {
            return Ok(false);
        }
        let Some(bytes) = payload["c"].as_str().and_then(|value| hex::decode(value).ok()) else { return Ok(false) };
        if bytes.len() != 32 { return Ok(false); }
        let nonce = solution["nonce"].as_str().and_then(|value| {
            if value.len() > 20 || value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) { return None; }
            value.parse::<u64>().ok()
        }).or_else(|| solution["nonce"].as_u64().filter(|value| *value <= 9_007_199_254_740_991));
        let Some(nonce) = nonce else { return Ok(false) };
        let mut seed_input = [0u8; 40];
        seed_input[..32].copy_from_slice(&bytes);
        seed_input[32..].copy_from_slice(&(nonce / NONCES_PER_HASH).to_le_bytes());
        let seed = Sha256::digest(seed_input);
        memory.write(&mut store, ptr as usize, &seed).map_err(|error| error.to_string())?;
        make.call(&mut store, (ctx, ptr)).map_err(|error| error.to_string())?;
        let hash = exec.call(&mut store, (ctx, nonce as i64)).map_err(|error| error.to_string())? as u64;
        if hash > u64::MAX / DIFFICULTY { return Ok(false); }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_solutions_fail() {
        let challenges = mint().unwrap();
        assert!(!verify(&challenges, &vec![json!({"nonce":"0"}); COUNT]).unwrap());
        assert!(!verify(&challenges, &vec![json!({"nonce":"-1"}); COUNT]).unwrap());
    }
}
