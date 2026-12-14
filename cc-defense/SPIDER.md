# 爬虫治理

`rule_by_spider_items` 使用固定的 `User-Agent` 请求头。每条规则可保存显示名称 `name`、精准/前缀/正则匹配值和动作。界面仅提供 `allow`（放行）与 `block`（禁止访问）；已有 `challenge` 配置仍可读取和保存。匹配后立即执行动作，不计数限流。旧规则中的阈值字段仍可读取，但不再影响爬虫规则。预置常见爬虫和 AI Bot 规则默认关闭；启用时才保存，不可删除预置行。

`limit_by_ipgroup: {enabled, id}` 控制匹配 IP 组：开启后，User-Agent 和指定的已有非空 IP 组都匹配才执行动作。`ip_collection: {enabled, verification, domain_suffixes, ip_group}` 独立控制采集及其目标 IP 组；它在 UA 命中的请求上异步查询 PTR，按配置的完整域名后缀匹配。`verification: fcrdns` 还会查询对应 A/AAAA 记录并确认包含原 IP。验证成功后写入采集目标组的 Redis 集合，IP 组增强验证会同时检查自己所选组的静态条目和 Redis 集合。旧的 `ip_group_enabled`、`ip_group_id`、`trusted_ip_collection`、`verification`、`domain_suffixes` 仍可读取；新对象存在时以新对象为准，界面保存时写入新格式。DNS 失败或验证不通过时不采集；DNS 查询不暂停原请求。

采集默认关闭。使用前在 **系统配置 → 公共 DNS 服务** 选择或填写 Host 并保存。CC 通过 `outbound|443||doh.dns` Cluster 发送 RFC 8484 二进制请求。启用采集的规则必须指定已存在的非空 IP 组和至少一个点号开头的域名后缀。可信 IP 按组 ID 存储在 Redis 集合中，不会改写静态配置。见 [DoH 上游配置](DOH.md)。
