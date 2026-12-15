---
name: cc-doh-proxy
description: 为 Higress CC 防护的可信 IP 采集安装或复用 doh-proxy，配置「公共 DNS 服务」，验证 PTR、FCrDNS 和 Redis 采集结果，并定位 DoH、TLS 或规则配置故障。
---

# CC 防护的 DoH 代理

## 安装或复用代理

已有可用的 doh-proxy 时，核对 Service 名称、命名空间、集群 DNS 后缀和 HTTPS 端口，确认 Higress 网关能访问该 Service 的 `443` 端口。使用公开 DoH 服务时，也可直接选择一个从网关可达且支持 RFC 8484 的 Host。

新装前确认目标 kube-context 和命名空间。以下命令从仓库根目录将 release `doh-proxy` 安装到 `default` 命名空间。

```sh
helm lint cc-defense/doh-proxy/chart
helm upgrade --install doh-proxy cc-defense/doh-proxy/chart --namespace default --wait
kubectl -n default get deployment/doh-proxy service/doh-proxy
```

Chart 使用 `adguard/dnsproxy:v0.78.1`，提供集群内 HTTPS ClusterIP Service，端口 `443` 转到容器的 `8443`。Service Host 格式为 `<release>.<namespace>.svc.<clusterDomain>`，本例为 `doh-proxy.default.svc.cluster.local`。

通过 Helm 的 `-f` 传入需要覆盖的 values。`upstream` 默认是 `https://dns.alidns.com/dns-query`，接受一个上游地址。`clusterDomain` 默认是 `cluster.local`，填写集群的实际 DNS 后缀以生成匹配的证书域名。`tls.existingSecret` 默认是空字符串，Chart 首次安装为 Service 生成自签名 TLS 证书，升级时复用同名 Secret。网关启用上游证书校验时，可通过 `tls.existingSecret` 引用同命名空间中包含 `tls.crt` 和 `tls.key` 的 TLS Secret，确保证书匹配 Service Host 且信任链受网关信任。切换集群 DNS 后缀时也检查现有证书的 SAN。 [Chart values](../../doh-proxy/chart/values.yaml) · [TLS 模板](../../doh-proxy/chart/templates/tls-secret.yaml)

## 配置公共 DNS 服务

在 **CC 防护 → 全局配置 → 系统配置 → 公共 DNS 服务** 的 **DoH 服务** 中填写 `doh-proxy.default.svc.cluster.local`，或选择 `doh.pub`、`dns.alidns.com`、`dns.google`，再点 **保存配置**。字段默认留空，输入框已显示 `https://` 前缀。字段只接受 Host，省略协议、端口、尾点、路径和查询参数，例如 `https://doh-proxy.default.svc.cluster.local:443/dns-query` 应填为 `doh-proxy.default.svc.cluster.local`。同一页面保存时也会校验 Redis 服务地址。

保存会先在 `default` 命名空间创建或更新 `doh` McpBridge 中的同名 DNS registry，写入该 Host 作为 `domain` 和 `sni`，协议为 `HTTPS`，端口为 `443`。随后将全局 `doh_authority` 设为该 Host，`doh_cluster` 设为 `outbound|443||doh.dns`。域名规则继承这两个字段。Wasm 使用配置的 Host 作为 HTTP `:authority`，向该 Cluster 发出 RFC 8484 GET `/dns-query?dns=…`，参数为无填充的 Base64URL 二进制 DNS 请求，`Accept` 为 `application/dns-message`。 [系统配置](../../ui/src/views/ResponseRedisView.vue) · [McpBridge 保存逻辑](../../ui/src/utils/doh.mjs) · [Wasm 查询](../../wasm-rust/src/lib.rs)

## 验证 PTR 和 FCrDNS

使用支持 `+https-get` 的 `dig` 做公开 DNS 对照查询。先查 PTR，再对返回的可信 Host 查询同 IP 版本的记录。本例 PTR 对应 `baiduspider-116-179-37-169.crawl.baidu.com.`，A 记录应包含 `116.179.37.169`。DNS 记录可变化，以实际应答为准。

```sh
dig -r @dns.alidns.com +https-get=/dns-query +tls-ca -x 116.179.37.169
dig -r @dns.alidns.com +https-get=/dns-query +tls-ca baiduspider-116-179-37-169.crawl.baidu.com. A
```

验证集群里的代理时，保持端口转发运行，另开终端执行两次查询。这里用回环地址探测代理应答，未启用证书校验。该探针不经过 Higress 的 Cluster 和 TLS 信任配置。

```sh
kubectl -n default port-forward service/doh-proxy 8443:443
```

```sh
dig -r @127.0.0.1 -p 8443 +https-get=/dns-query -x 116.179.37.169
dig -r @127.0.0.1 -p 8443 +https-get=/dns-query baiduspider-116-179-37-169.crawl.baidu.com. A
```

在测试域名的 **爬虫治理** 中启用匹配测试请求 `User-Agent` 的规则并打开 **可信 IP 采集**。采集默认关闭，开启后须选已有的非空采集 IP 组，并填写至少一个以点开头的可信域名后缀，例如 `.crawl.baidu.com`。新建规则的验证方式默认是 FCrDNS。

- **PTR 单向验证**要求反查应答有匹配后缀的 PTR。CC 忽略大小写和 PTR 目标末尾的点，例如 `baiduspider-116-179-37-169.crawl.baidu.com.` 匹配 `.crawl.baidu.com`。
- **FCrDNS 双向验证**在 PTR 校验后继续查对应 Host，IPv4 查 A，IPv6 查 AAAA，至少一个结果须等于原始客户端 IP。验证时使用该次 PTR 返回且通过后缀检查的目标。

验证采集写入时，用 CC 实际识别为待验证 IP 且命中规则的测试流量触发采集。用 `printf '%s' "$group_id" | sha256sum` 计算组 ID 的 SHA-256 十六进制摘要。在 CC 配置的 Redis 实例和数据库中执行 `SISMEMBER 'cc:spider-group:{<摘要>}' '<客户端 IP>'`，替换占位值并保留花括号。记录触发前后的结果，从 `0` 变为 `1` 才能确认本次写入。采集异步执行，FCrDNS 会继续发出正向查询，触发后隔几秒再查。 [爬虫治理配置](../../SPIDER.md) · [DNS 应答校验](../../wasm-rust/src/spider_dns.rs)

## 排查常见问题

- **页面报 Host 无效或保存失败**。检查是否只填 Host，以及 Redis 服务地址是否已填。McpBridge 读取或保存返回 `403` 时检查面板的 Kubernetes 代理、YAML 接口及 `default` 命名空间的资源权限。若提示「DoH 上游已同步，插件配置保存失败」，重试保存并核对插件的两个全局字段。
- **代理不可用或返回错误**。检查 Deployment、Service 端点和代理日志。TLS 握手失败时检查 SNI、证书 SAN、有效期和信任链。HTTP 非 `200` 时核对 `/dns-query` 和 RFC 8484 二进制 GET 支持。HTTP `200` 还需检查 DNS 状态和应答，`SERVFAIL` 时检查代理到 `upstream` 的连通性。
- **端口转发正常但 CC 采集失败**。从网关检查是否存在 `outbound|443||doh.dns`，并核对网关到 Service 的 DNS 解析、443 连通性和 TLS。下面的命令沿用仓库的网关示例，按实际网关命名空间和 Deployment 调整，要求网关容器有 `curl`、本地有 `jq`。 [网关 Cluster 检查](../../DOH.md)

  ```sh
  kubectl -n higress-system exec deploy/higress-gateway -- \
    curl -fsS 'http://127.0.0.1:15000/clusters?format=json' \
    | jq -r '.cluster_statuses[].name | select(. == "outbound|443||doh.dns")'
  ```

- **查询成功但 Redis 无成员**。确认测试请求命中启用的爬虫规则、未被前置黑白名单提前处理，CC 识别的客户端 IP 与查询一致，PTR 匹配可信后缀，FCrDNS 查询的同地址族记录包含原 IP。检查网关日志中的 `cc spider DNS dispatch failed`、`cc spider DNS queue full` 或 `cc spider trusted IP store failed`，并核对采集组 ID 和 Redis 连接配置。
