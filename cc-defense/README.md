# CC 防护插件

基于 Higress `cluster-key-rate-limit` 的 Rust Wasm 重做。目录参考本仓库 `waf/`：`wasm-rust/` 为网关插件，`ui/` 为 W7Panel MicroApp，`chart/` 为默认停用的 WasmPlugin Chart。

## 配置

兼容上游的 `rule_name`、`redis`、`global_threshold`、`rule_items`、`rejected_code`、`rejected_msg`、`failure_mode` 和 `show_limit_quota_header`。全局阈值和动态规则可同时配置。阈值对象新增 `penalty_seconds` 和 `action`（`block`/`challenge`）。`block_items` 使用限流规则相同的匹配字段及 `limit_keys: [{"key":"..."}]`，另含 `duration_seconds` 和 `action`，无需阈值。

人机验证配置为 `challenge: {"level":"basic|click|slider","ttl_seconds":1800,"secret":"至少 32 字节的共享密钥"}`；MicroApp 首次保存时产生随机密钥。一般防护在浏览器中自动完成计算，点击与滑动验证使用缺口图片。网关通过一次性挑战值和签名 Cookie 放行，`ttl_seconds` 可设为 1 至 2592000 秒，默认 1800 秒。Redis 故障时按 `failure_mode` 处理；验证提交失败时不签发 Cookie。

## 构建

```sh
cd cc-defense
make test
make build-ui
VERSION=0.1.2 make build-image build-helm
```

UI 通过 `window.$wujie.props` 读取 `pluginConfig`、`globalPluginConfig`、`configScope`、`savePluginConfig`，与现有限流 MicroApp 相同。发布时先升级日志查询服务和面板入口，再发布前端与 Wasm；只在专用测试 Ingress 启用新插件。旧 `ratelimit` 保持原状。
