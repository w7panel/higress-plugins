Cap Widget, browser Wasm and instrumentation are from
https://github.com/tiagozip/cap/tree/002d34d823fc2b621da2610baa8112348078d195
under Apache-2.0; see CAP-LICENSE.txt.

`cap-instrumentation.js` combines Cap's `core/src/detect.js` and
`core/src/instrumentation.js`. Its Node crypto and zlib calls are replaced by
cryptographically secure Rust host calls, and optional Node build tools are
disabled, using Cap's own obfuscation fallback. The browser checks and
verification logic are retained. The Proxy-Wasm integration code is in
`../src/cap_instrumentation.rs`.

`hashwx.wasm` is the unmodified prebuilt HashWX binary from Cap. HashWX source
is available at https://github.com/tevador/hashwx/tree/74b567a31276a4c5d7cb232a5b7639467f49f961
under LGPL-3.0 and bundled as `hashwx-source.tar.gz`; see HASHWX-LICENSE.txt.
It is a separate Wasm asset invoked
by `../src/cap_hashwx.rs` through wasmi. The browser receives the same asset
at `/.well-known/cc-defense/cap/hashwx.wasm`.
