# CC 防护插件

基于 Higress `cluster-key-rate-limit` 的 Rust Wasm 插件。`wasm-rust/` 为网关插件，`ui/` 为 W7Panel MicroApp，`chart/` 为默认停用的 WasmPlugin Chart。

## 配置

系统配置维护 Redis、人机验证、故障模式、`error_status_codes`（默认 `[403,404]`）和 `ip_source`（默认 `from-header-x-forwarded-for`）。域名配置维护 `rule_name`、`protection_mode`、`rule_by_ip_items`、`rule_by_service_items`、`rule_by_blacklist_items` 与 `rule_by_obfuscator_items`，并继承系统配置的客户端 IP 来源和错误页状态码。旧字段 `global_rule`、`rule_items`、`show_limit_quota_header` 已废弃，网关会拒绝旧配置。

`rule_by_ip_items` 是按 IP 的基础防护规则。每条包含稳定 `id`、`enabled`、一个阈值、`penalty_seconds` 和 `action`。阈值前缀 `query_`、`intercept_`、`error_` 分别统计访问、拦截和错误页次数。客户端 IP 来源（`from-header-x-forwarded-for` 或 `from-remote-addr`）和错误页状态码由系统配置统一设置。XFF 模式取第一项有效 IP；缺失或无效时回退到连接地址。限流、日志和验证 Cookie 使用同一个有效 IP。入口未清洗 XFF 时，客户端可伪造第一项。

`rule_by_service_items` 最多 10 条主规则。每条包含稳定 `id`、匹配类型及名称、`enabled`、`action`、`penalty_seconds`，以及 1–100 条 `limit_keys` 子规则。相同类型和名称的新增规则在界面中合并为子规则。服务规则的子阈值使用 `query_` 系列。`rule_by_blacklist_items` 保存黑白名单，新规则 ID 使用 `blacklist-` 前缀，可另存显示名称 `name`，每条可单独设置 `enabled`。白名单优先于禁止访问，禁止访问优先于人机验证。旧 `list_items` 配置仍可读取，界面保存时改写为新字段。源 IP 规则以 `limit_by_per_ip: ""` 表示匹配类型，IP 来源统一取系统配置的 `ip_source`，列表和弹窗显示同一来源值。

全局配置的 `ip_groups` 保存全局 IP 组，域名规则可另存本域名的 `ip_groups`，运行时合并使用。每组包含稳定 `id`、`name`、`cidrs`（每项必须为 CIDR）和 `regions`。附加地址格式为 `{ "field": "country|province|city|isp", "value": "CN", "exclude": false }`；国家使用 ip2region 的国家代码（旧名称仍兼容），城市可附带 `province` 限定省份，省市和未分组 ISP 按 ip2region 的名称匹配；分组 ISP 可附带 `isp_type`，按 `ui/src/utils/isp-groups.json` 中列出的全部原始名称匹配。运营商选择器提供基础运营商、云厂商/IDC、港澳台运营商、其他运营商，以及“其他”中的全部原始名称。多个 CIDR 和附加地址是或关系，先匹配 CIDR。前端选择项由 `ui/scripts/generate-region-options.py` 从内置 IPv4/IPv6 xdb 生成，更新数据库后需重新运行该脚本。源 IP 规则使用 `limit_keys[].key: "group:<组 ID>"` 引用。删除组后，引用它的规则不会匹配，需同步修改规则。ip2region IPv4/IPv6 xdb 数据来自 [ip2region](https://github.com/lionsoul2014/ip2region) 的 `babade7432a50f33f683d30ff9f2872ce9d4ca67` 提交，许可证见 `wasm-rust/assets/IP2REGION-LICENSE.md`。

`rule_by_obfuscator_items` 使用与黑白名单相同的匹配类型和 `limit_keys`，首条启用且匹配的规则生效。`encrypt_css` 和 `encrypt_js` 默认开启，可分别关闭内嵌 CSS/JS 处理。规则命中后，网关向上游发送 `Accept-Encoding: identity`，以便处理浏览器通常请求压缩的页面。网关仅改写状态 200、未压缩、UTF-8 且有有效 `Content-Length` 的 `text/html` 响应。缺少有效长度的分块或流式响应直接透传正文；独立 CSS/JS 和带 `no-transform` 的响应也保持原样。Wasm 等待完整正文后再处理，Envoy 的 HTTP/2 单流缓冲必须能容纳匹配规则的页面，否则可能返回空正文。改写响应移除长度与内容校验头，并设置 `Cache-Control: no-store`。源码使用固定版本的 ssukka_core，许可证为 MIT。

新增或在弹窗中确认编辑的规则保存 `encrypt_html`、`encrypt_css` 和 `encrypt_js` 三个独立开关。HTML 预设开启结构混淆、空白合并、文本及属性实体编码、属性乱序和随机标签大小写；结构混淆依赖浏览器执行恢复脚本。内嵌 CSS 预设开启压缩和选择器 Unicode 转义；内嵌 JS 预设开启 Oxc 压缩、ssukka AST、控制流平坦化、虚拟化和字符串数组。三个开关都关闭时不改写响应。


不含 `encrypt_html` 的历史规则继续继承「系统配置 · 页面混淆」的全局 `ssukka` 参数。仅切换规则状态或增删其他规则不会迁移历史配置。`structural`、`rename_classes`、`rename_ids` 和高级 JS 变换默认关闭。结构混淆依赖浏览器执行恢复脚本。内嵌 CSS 和 JS 的选项仍由各域名规则的 `encrypt_css` 和 `encrypt_js` 控制，同时开启这两个开关时才能重命名 class、ID。`minify_js` 使用 Oxc 压缩。普通字符串转义在压缩后执行，AST 变换在压缩前执行。开启 `self_defending` 时跳过 Oxc 压缩，以保留自检校验。

系统配置可分别开启变量重命名、对象属性改写、控制流平坦化和虚拟化、死代码注入、整数改写、恒真分支及自检。高级变换、`domain_lock` 和 `lock_expiry_secs` 在 `js_ast` 与域名内嵌 JS 同时开启时生效。字符串编码 `js_string_encoding` 支持 `none`、`escapes` 和 `array`，缺省时兼容旧的 `encode_js_strings`（默认转义）。字符串数组可用 `reserved_strings` 排除特定值、用 `string_array_threshold` 控制覆盖比例。两个比例字段取值为 0 至 1，字符串数组和死代码的默认比例分别为 1 和 0.4。域名限制允许指定域名及其子域名，到期时间使用 Unix 秒数。

Redis 故障模式作用于所有请求：`fail_closed` 在 Redis 不可用时返回 503，`fail_open` 放行。网关每秒探测一次 Redis，正常请求不会为故障检测额外发起 Redis 调用；`fail_closed` 在首次探测成功前也返回 503。

`protection_mode: observe` 只记录触发日志、输出 `X-RateLimit-Limit` 和 `X-RateLimit-Remaining` 响应头，放行请求；`block` 执行规则动作。日志中的 `rule_id` 与规则配置 ID 一致，`rule_detail` 提供触发详情。

人机验证配置为 `challenge: {"protocol":"cap","level":"basic|click","ttl_seconds":1800,"secret":"至少 32 字节的共享密钥"}`。旧验证配置已废弃，必须在 MicroApp 的“人机验证”页面重新保存。无交互模式自动求解，点击模式由访客按按钮后求解。网关内置官方 Cap Widget 的 `challenge/redeem` 协议、HashWX 和浏览器环境检查；挑战与兑换状态由 Redis 保证一次性，兑换成功后由现有 `verify` 路径设置 `w7_cc_verified` Cookie 并跳回原路径。验证失败和 Redis 故障均不发放 Cookie。Cap 与 HashWX 的来源、许可证和源码位置见 `wasm-rust/assets/CAP-PROTOCOL-SOURCE.md`。

## 构建

```sh
cd cc-defense
make test
make build-ui
VERSION=0.1.2 make build-image build-helm
```

UI 通过 `window.$wujie.props` 读取 `pluginConfig`、`globalPluginConfig`、`configScope`、`savePluginConfig`。发布时先升级日志查询服务和面板入口，再发布前端与 Wasm；只在专用测试 Ingress 启用新插件。
