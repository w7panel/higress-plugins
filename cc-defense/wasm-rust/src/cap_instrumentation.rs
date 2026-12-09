use base64::{engine::general_purpose::STANDARD, Engine as _};
use boa_engine::{js_string, Context, JsNativeError, JsResult, JsValue, NativeFunction, Source};
use flate2::{write::DeflateEncoder, Compression};
use serde_json::{json, Value};
use std::io::Write;

fn random_hex(_: &JsValue, args: &[JsValue], _: &mut Context) -> JsResult<JsValue> {
    let length = args.first().and_then(JsValue::as_number).unwrap_or(0.0);
    if length.fract() != 0.0 || !(1.0..=64.0).contains(&length) {
        return Err(JsNativeError::range().with_message("invalid random length").into());
    }
    let mut bytes = vec![0; length as usize];
    getrandom::getrandom(&mut bytes)
        .map_err(|_| JsNativeError::error().with_message("random source unavailable"))?;
    Ok(js_string!(hex::encode(bytes)).into())
}

fn random_int(_: &JsValue, args: &[JsValue], _: &mut Context) -> JsResult<JsValue> {
    let low = args.first().and_then(JsValue::as_number).unwrap_or(f64::NAN);
    let high = args.get(1).and_then(JsValue::as_number).unwrap_or(f64::NAN);
    if !low.is_finite() || !high.is_finite() || low.fract() != 0.0 || high.fract() != 0.0
        || low < 0.0 || high > u32::MAX as f64 || low >= high {
        return Err(JsNativeError::range().with_message("invalid random range").into());
    }
    let span = (high - low) as u64;
    let ceiling = (1u64 << 32) / span * span;
    loop {
        let mut bytes = [0; 4];
        getrandom::getrandom(&mut bytes)
            .map_err(|_| JsNativeError::error().with_message("random source unavailable"))?;
        let value = u32::from_le_bytes(bytes) as u64;
        if value < ceiling { return Ok(JsValue::new(low + (value % span) as f64)); }
    }
}

fn random_float(_: &JsValue, _: &[JsValue], _: &mut Context) -> JsResult<JsValue> {
    let mut bytes = [0; 8];
    getrandom::getrandom(&mut bytes)
        .map_err(|_| JsNativeError::error().with_message("random source unavailable"))?;
    Ok(JsValue::new((u64::from_le_bytes(bytes) >> 11) as f64 / (1u64 << 53) as f64))
}

fn deflate_b64(_: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let script = args.first().ok_or_else(|| JsNativeError::typ().with_message("missing script"))?
        .to_string(context)?.to_std_string_escaped();
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(script.as_bytes())
        .map_err(|_| JsNativeError::error().with_message("compression failed"))?;
    let compressed = encoder.finish()
        .map_err(|_| JsNativeError::error().with_message("compression failed"))?;
    Ok(js_string!(STANDARD.encode(compressed)).into())
}

fn context() -> Result<Context, String> {
    let mut context = Context::default();
    for (name, arity, function) in [
        ("_hostRandomHex", 1, random_hex as fn(&JsValue, &[JsValue], &mut Context) -> JsResult<JsValue>),
        ("_hostRandomInt", 2, random_int),
        ("_hostDeflateB64", 1, deflate_b64),
    ] {
        context.register_global_builtin_callable(js_string!(name), arity, NativeFunction::from_fn_ptr(function))
            .map_err(|error| error.to_string())?;
    }
    context.eval(Source::from_bytes(include_str!("../assets/cap-instrumentation.js")))
        .map_err(|error| error.to_string())?;
    context.register_global_builtin_callable(js_string!("__capRandomFloat"), 0, NativeFunction::from_fn_ptr(random_float))
        .map_err(|error| error.to_string())?;
    context.eval(Source::from_bytes("Math.random = __capRandomFloat"))
        .map_err(|error| error.to_string())?;
    Ok(context)
}

fn invoke(input: &Value, expression: &str, asynchronous: bool) -> Result<Value, String> {
    let mut context = context()?;
    let argument = JsValue::from_json(input, &mut context).map_err(|error| error.to_string())?;
    context.global_object().set(js_string!("__capInput"), argument, true, &mut context)
        .map_err(|error| error.to_string())?;
    let expression = if asynchronous {
        format!("{expression}.then(value => globalThis.__capOutput = value)")
    } else { format!("globalThis.__capOutput = {expression}") };
    context.eval(Source::from_bytes(&expression)).map_err(|error| error.to_string())?;
    if asynchronous { context.run_jobs().map_err(|error| error.to_string())?; }
    let result = context.global_object().get(js_string!("__capOutput"), &mut context)
        .map_err(|error| error.to_string())?;
    result.to_json(&mut context).map_err(|error| error.to_string())?
        .ok_or_else(|| "Cap instrumentation returned no result".into())
}

pub fn generate(now_ms: u64, ttl_ms: u64) -> Result<Value, String> {
    invoke(&json!({ "ttlMs": ttl_ms, "obfuscationLevel": 5, "blockAutomatedBrowsers": true }),
        "generateInstrumentation(__capInput)", true).map(|mut result| {
            // Cap's clock is supplied by the host; the JS engine has no wall clock in Proxy-Wasm.
            result["iat"] = json!(now_ms);
            result["expires"] = json!(now_ms.saturating_add(ttl_ms));
            result
        })
}

pub fn verify(meta: &Value, payload: &Value, now_ms: u64) -> Result<bool, String> {
    let result = invoke(&json!({ "meta": meta, "payload": payload, "now": now_ms }),
        "verifyInstrumentationResult(__capInput.meta, __capInput.payload, __capInput.now)", false)?;
    Ok(result["valid"] == true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generated_browser_check_rejects_empty_result() {
        let meta = generate(1_000_000, 600_000).unwrap();
        assert!(meta["instrumentation"].as_str().is_some_and(|blob| blob.len() > 1_000));
        assert!(!verify(&meta, &json!({}), 1_000_001).unwrap());
    }
}
