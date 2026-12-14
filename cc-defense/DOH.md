# 可信 IP 采集的 DoH 配置

CC 爬虫治理用 DoH 做 PTR 反查。启用 FCrDNS 时，还会正向查询 A 或 AAAA，确认结果包含原始 IP。所有 Host 均使用 RFC 8484 的 `/dns-query?dns=…`，以 Base64URL 编码二进制 DNS 报文。

在 **CC 防护 → 系统配置 → 公共 DNS 服务** 可选择 `doh.pub`、`dns.alidns.com`、`dns.google`，也可输入支持 RFC 8484 的 Host。保存时面板会更新 `default/doh` McpBridge 中的 DoH 条目，资源缺失时会补建。域名规则继承全局配置的 Host 和固定 Cluster `outbound|443||doh.dns`。

启用采集还需在爬虫规则里选择采集 IP 组和可信域名后缀。只匹配 User-Agent 或已有 IP 组时，无需配置 DoH。

## 旧配置迁移

系统仍读取已有的 `doh_cluster` 和 `doh_authority`，首次在新版页面保存时沿用现有 Host，并切换到上面的固定 Cluster。现有 Cluster 在迁移前需能访问 Host 的 RFC 8484 接口。旧版 Chart 通过 `doh.enabled=true` 创建的 ServiceEntry 和 DestinationRule 仍可保留供迁移前的配置使用。以下是旧版手动配置的 McpBridge 示例。

```yaml
apiVersion: networking.higress.io/v1
kind: McpBridge
metadata:
  name: cc-doh-alidns
  namespace: default
spec:
  registries:
  - name: cc-doh-alidns
    type: dns
    domain: dns.alidns.com
    port: 443
    protocol: HTTPS
    sni: dns.alidns.com
---
apiVersion: networking.higress.io/v1
kind: McpBridge
metadata:
  name: cc-doh-tencent
  namespace: default
spec:
  registries:
  - name: cc-doh-tencent
    type: dns
    domain: doh.pub
    port: 443
    protocol: HTTPS
    sni: doh.pub
```

```sh
kubectl apply -f cc-doh-upstreams.yaml
```

| 服务商 | DoH 上游 Cluster | DoH Host |
| --- | --- | --- |
| 阿里云 DNS | `outbound\|443\|\|cc-doh-alidns.dns` | `dns.alidns.com` |
| 腾讯 DNSPod | `outbound\|443\|\|cc-doh-tencent.dns` | `doh.pub` |

如果复用 218 已有的阿里云上游，其 Cluster 名称是 `outbound|443||cc-trusted-ip-doh.dns`。

## 旧版手动配置 EnvoyFilter

也可以用 `EnvoyFilter` 添加 Cluster。下面以腾讯为例，将 YAML 保存为 `cc-doh-envoyfilter.yaml`。它只匹配 `higress-system` 中带 `app=higress-gateway` 标签的网关。配置由 YAML 指定，`LOGICAL_DNS` 仍会通过 DNS 解析 `doh.pub` 的地址。CA 文件路径需在网关镜像内可读。

```yaml
apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata:
  name: cc-tencent-doh
  namespace: higress-system
spec:
  workloadSelector:
    labels:
      app: higress-gateway
  configPatches:
  - applyTo: CLUSTER
    match:
      context: GATEWAY
    patch:
      operation: ADD
      value:
        name: cc-tencent-doh
        type: LOGICAL_DNS
        connect_timeout: 2s
        load_assignment:
          cluster_name: cc-tencent-doh
          endpoints:
          - lb_endpoints:
            - endpoint:
                address:
                  socket_address:
                    address: doh.pub
                    port_value: 443
        transport_socket:
          name: envoy.transport_sockets.tls
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
            sni: doh.pub
            common_tls_context:
              validation_context:
                trusted_ca:
                  filename: /etc/ssl/certs/ca-certificates.crt
                match_typed_subject_alt_names:
                - san_type: DNS
                  matcher:
                    exact: doh.pub
```

```sh
kubectl apply --dry-run=server -f cc-doh-envoyfilter.yaml
kubectl apply -f cc-doh-envoyfilter.yaml
```

手动维护旧版 WasmPlugin YAML 时，`doh_cluster` 对应 `cc-tencent-doh`，`doh_authority` 对应 `doh.pub`。用这份清单配置阿里云时，把资源名、Cluster 名和 `load_assignment.cluster_name` 换成 `cc-alidns-doh`，并将地址、TLS SNI、证书匹配值和 CC 的 Host 都换成 `dns.alidns.com`。

## 验证

保存 CC 设置前，从 Higress 网关核对实际 Cluster 名称和端口。下面命令只输出名称中包含 `doh` 的 Cluster：

```sh
kubectl -n higress-system exec deploy/higress-gateway -- \
  curl -fsS 'http://127.0.0.1:15000/clusters?format=json' \
  | jq -r '.cluster_statuses[].name | select(contains("doh"))'
```

使用测试规则验证可信采集。示例 IP `116.179.37.169` 的 PTR 是 `baiduspider-116-179-37-169.crawl.baidu.com.`，正向查询应包含原 IP。只有请求先匹配爬虫规则，域名通过可信后缀校验，且启用的验证方式通过，CC 才会把 IP 写入指定的 Redis 集合。直接访问 DoH 接口只能验证连通性，不能验证采集写入。
