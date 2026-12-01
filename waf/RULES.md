# WAF 系统规则

自维护 Wasm 固定内置 OWASP CRS v4.30.0（上游提交 `e03a4f6dabc7a30ebd8c52c97d28a154f590a48f`）。`ui/system-rules.json` 从内嵌的 conf 生成，包含 627 个规则 ID 和 21 个可选择的检测文件；`ui/rule-names.zh.json` 为对应的中文名称映射。运行 `python3 ui/scripts/generate_catalog.py --check` 验证文件、规则 ID 和名称一致。

逐条中文防护名称、PL、过滤类型及规则性质见 [CRS 规则目录](CRS-RULE-CATALOG.md)。

系统规则界面按通用规则、业务规则、补充规则分段，再按 conf 类别折叠显示检测规则。通用规则默认开启，业务规则和补充规则默认关闭；旧版类别开关不沿用，新版保存的显式开关优先。域名可逐条覆盖开关。关闭单条规则时，服务端生成 `SecRuleRemoveById <ID>`；仅允许清单中的检测规则 ID。关闭某一类别时，服务端不编译其中的检测规则。CRS 初始化、异常评分和阻断评估文件始终加载。全局与域名都可设置 PL1–PL4、防护模式和请求体、响应体开关；关闭域名防护写入 `configDisable: true`，该域名不走全局；勾选“跟随全局”并保存才清理独立配置。

补充规则仅在全局创建，ID 从 1000000 起；域名通过类别和规则 ID 开关控制。防护日志中的来源 IP、路径例外仅对当前域名跳过命中的规则 ID，保存在 `customRules`；“禁用规则”写入当前域名的 `ruleStates`，不修改全局规则。误报处理页可重新启用域名配置中显式关闭的规则。域名也可覆盖 conf 类别与请求体检查开关。前端检查规则 ID 与格式，完整语法由网关加载时检验。旧版策略不迁移。

CRS 来源：[OWASP Core Rule Set v4.30.0](https://github.com/coreruleset/coreruleset/tree/v4.30.0)。
