# CC 防护插件

基于 Higress `cluster-key-rate-limit` 的 Rust Wasm 重做。目录参考本仓库 `waf/`：`wasm-rust/` 为网关插件，`ui/` 为 W7Panel MicroApp，`chart/` 为默认停用的 WasmPlugin Chart。

## 配置

系统配置在插件全局配置中维护 `redis`、`challenge` 和 `failure_mode`；域名规则只保存 `rule_name`、`global_rule`、`rule_items`、`list_items` 和 `show_limit_quota_header`。网关运行时从全局配置读取系统字段，域名 YAML 不包含这些字段。旧版 `global_threshold`、`block_items`、`rejected_code`、`rejected_msg` 不再支持，加载时会报错。

`global_rule` 包含可选 `ip_header` 和多条 `rule_items`。每条设置 `enabled`、`kind`（`access` / `intercept` / `status`）、一个正数周期阈值（如 `query_per_second`）、`penalty_seconds`、`action`（`block` / `challenge`）；`status` 还需设置 `status_code`。计数按 IP 隔离，指定头部无有效 IP 时使用连接来源 IP。多条全局规则为 OR 关系，命中拦截后停止。动态 `rule_items` 保持原有匹配和计数方式，新增 `enabled` 开关，命中后优先于全局兜底。`list_items` 复用动态规则的匹配字段和 `limit_keys`，`action` 为 `allow`、`block` 或 `challenge`，永久生效；放行优先于禁止访问，禁止访问优先于人机验证，命中后不执行限流。禁止访问和人机验证的响应状态码固定为 403，页面从 `wasm-rust/assets/` 内置 HTML 加载。

人机验证配置为 `challenge: {"level":"basic|click|slider","ttl_seconds":1800,"secret":"至少 32 字节的共享密钥"}`；MicroApp 首次保存时产生随机密钥。无交互验证在浏览器中自动完成计算，点击与滑动验证使用缺口图片。网关通过一次性挑战值和签名 Cookie 放行，`ttl_seconds` 可设为 1 至 2592000 秒，默认 1800 秒。Redis 故障时按 `failure_mode` 处理；验证提交失败时不签发 Cookie。

## 构建

```sh
cd cc-defense
make test
make build-ui
VERSION=0.1.2 make build-image build-helm
```

UI 通过 `window.$wujie.props` 读取 `pluginConfig`、`globalPluginConfig`、`configScope`、`savePluginConfig`，与现有限流 MicroApp 相同。发布时先升级日志查询服务和面板入口，再发布前端与 Wasm；只在专用测试 Ingress 启用新插件。旧 `ratelimit` 保持原状。
