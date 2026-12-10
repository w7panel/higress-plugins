# Reserved IPv4 search benchmark (2026-12-10)

TAPD 1162789787001016433. Source commit `0d25f5eff197117725f078a860d3888c1479977a`. Linux x86_64, Intel Core i9-14900K, 8 vCPU, 9.7 GiB RAM; Rust 1.99.1. IPv4 xdb SHA-256: `a29fb3e8b204dfdf45b9bc082e12845b5eaac18cd467849d2888baa9fde383c8`.

The ignored test in `src/config.rs` calls the production `IpGroup::matches` path. CIDR mode uses the 14 networks in the story. XDB mode uses `country=Reserved`. Each mode checks one address from each network and two public misses, then loops over those 16 addresses for 1,000,000 lookups. Expected hits: 875,000. Modes run in separate processes, alternating order for five rounds. `std::hint::black_box` keeps the match work in the optimized binary. The Python runner uses `wait4` for per-process CPU time and peak resident memory. Compilation is excluded from measurements.

Reproduce from this directory (set `RUSTC` and cargo path to an installed Rust 1.99.1 toolchain):

```sh
RUSTC=/home/afan/.rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu/bin/rustc CARGO_TARGET_DIR=/tmp/cc-ip-bench-target /home/afan/.rustup/toolchains/1.99.1-x86_64-unknown-linux-gnu/bin/cargo test --release --offline --lib reserved_search_benchmark --no-run
/usr/bin/python3 bench_reserved.py /tmp/cc-ip-bench-target/release/deps/cc_defense-6a4710e550059d5c
```

If Cargo generates another test binary suffix, use the executable path printed by `--no-run`.

| Round | CIDR ns/lookup | XDB ns/lookup | CIDR CPU ms | XDB CPU ms | CIDR peak RSS KiB | XDB peak RSS KiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 161.04 | 101.48 | 162.44 | 103.01 | 8476 | 8612 |
| 2 | 160.82 | 102.28 | 162.28 | 103.75 | 8616 | 8612 |
| 3 | 166.87 | 102.43 | 168.21 | 103.97 | 8616 | 8616 |
| 4 | 160.95 | 102.28 | 163.26 | 103.79 | 8616 | 8616 |
| 5 | 160.84 | 101.39 | 162.50 | 102.96 | 8616 | 8616 |
| Median | **160.95** | **102.28** | **162.50** | **103.75** | **8616** | **8616** |

Both modes matched all 14 reserved examples and rejected the two public examples. On this workload, XDB was 1.57 times faster than sequential CIDR matching and used about 36% less CPU time. Peak RSS was indistinguishable (both 8616 KiB median); minor page faults were 468–472 for CIDR and 486–490 for XDB, with zero major faults. This measures in-process native matching only, not gateway HTTP latency, Wasm fuel, concurrency, or the full range of every CIDR. No production configuration was changed.

## Isolated gateway HTTP benchmark

The shared 218 CC WasmPlugin has no 14-CIDR or `country=Reserved` rule, so no shared gateway configuration was changed. `bench_reserved_http.py` reuses `waf/skills/waf-envoy-test/assets/envoy.yaml` and starts **two isolated local Higress Envoy 2.2.3 containers** with the same deployed CC Wasm image (`cc-defense-0.1.3-cap-6432-20261209a`; extracted Wasm SHA-256 `1fc618c2d111281b3d3b08780af365483465af6d20812e3e969b80d4fc1a35d3`). Gateway image digest: `sha256:cf1fa0e100e79890b1de15c74f41a21fabba8f854b9d004d8f5b8ccb48a95c5d`. Each Envoy has 2 workers, a 2 CPU / 2 GiB Docker limit, an HTTP listener bound to a random `127.0.0.1` port, and one configuration: either the story's 14 CIDRs or `country=Reserved`. A temporary local HTTP backend on the Docker bridge returns `backend-ok`; the client verifies its body for every 200. The CC plugin itself returns 403 for reserved IPs. Startup logs reported Redis initialization failure because this isolated configuration has no Redis service; list blocking and public pass-through did not call Redis, and all request status assertions passed.

Run from `cc-defense/wasm-rust` with Docker and the two image tags available:

```sh
/usr/bin/python3 bench_reserved_http.py
```

The script extracts `/plugin.wasm`, generates both Envoy configs, checks `/ready`, and sends `GET /` with `X-Forwarded-For` set to each of the same 16 IPs. It uses 8 persistent HTTP connections, warms each mode with 128 requests, then runs five alternating rounds of **12,800 requests per mode per round** (100 cycles × 16 IPs × 8 connections; 128,000 measured requests total). Each round expects exactly 11,200 HTTP 403 and 1,600 HTTP 200, with zero other statuses or transport errors. Timings use the client monotonic clock around request and full response body. CPU is the Docker container cgroup `cpu.stat usage_usec` delta; memory is cgroup `memory.current` after a round and `memory.peak` since startup. The script stops only its own containers.

| Round | CIDR p50 ms | XDB p50 ms | CIDR p95 ms | XDB p95 ms | CIDR CPU ms | XDB CPU ms | CIDR peak MiB | XDB peak MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0.115 | 0.115 | 0.329 | 0.335 | 903.23 | 930.37 | 650.75 | 647.93 |
| 2 | 0.117 | 0.105 | 0.341 | 0.329 | 896.87 | 870.89 | 650.75 | 648.20 |
| 3 | 0.126 | 0.118 | 0.329 | 0.320 | 947.37 | 917.80 | 651.07 | 648.27 |
| 4 | 0.122 | 0.103 | 0.341 | 0.335 | 935.96 | 888.05 | 651.07 | 648.27 |
| 5 | 0.098 | 0.118 | 0.328 | 0.343 | 819.89 | 929.61 | 651.07 | 648.38 |
| Median | **0.117** | **0.115** | **0.329** | **0.335** | **903.23** | **917.80** | **651.07** | **648.27** |

Median p99 was 0.389 ms for CIDR and 0.388 ms for XDB; median throughput was 6,981.9 versus 7,082.1 requests/s. Median post-round container memory was 646.94 versus 644.54 MiB. The p50/p95 and CPU differences are small relative to between-round variation; this HTTP workload shows **no clear end-to-end advantage** for either method. Container memory includes Envoy and Wasm startup allocations, so the observed 2–3 MiB difference cannot be attributed to the search algorithm alone. These are isolated localhost gateway and temporary backend results, not 218 network latency or production capacity. No shared gateway rule or production deployment was changed.
