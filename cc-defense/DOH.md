# 可信 IP 采集的 DoH 配置

CC 爬虫治理用 DoH 做 PTR 反查。启用 FCrDNS 时，还会正向查询 A 或 AAAA，确认结果包含原始 IP。先准备一个 Higress Envoy 可用的 HTTPS Cluster，再到 **CC 防护 → 系统配置 → 可信 IP 采集** 填 Cluster 和 Host。域名规则使用系统配置中的这两个值。

| 服务商 | DoH Host | CC 查询方式 |
| --- | --- | --- |
| 阿里云 DNS | `dns.alidns.com` | `/resolve?name=…&type=PTR` 等 JSON 查询 |
| 腾讯 DNSPod | `doh.pub` | `/dns-query?dns=…`，DNS 报文使用 Base64URL 编码 |

启用采集还需在爬虫规则里选择采集 IP 组和可信域名后缀。只匹配 User-Agent 或已有 IP 组时，无需配置 DoH。

## 方式一：用 Higress McpBridge 建立上游

将下面 YAML 保存为 `cc-doh-upstreams.yaml`。如果只使用一个服务商，只保留对应的资源即可。资源命名空间应由当前 Higress 的控制器监听，下面示例适用于 218 的 `default` 命名空间。若已有同服务商的 HTTPS 上游，可以直接复用其实际 Cluster 名称。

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

## 方式二：不用 McpBridge

已经有目标服务商的 HTTPS Cluster 时，在 CC 填其实际名称和对应 Host，即可复用。只填写 Host 不会自动创建 Cluster。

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

CC 配置填写 Cluster `cc-tencent-doh` 和 Host `doh.pub`。用这份清单配置阿里云时，把资源名、Cluster 名和 `load_assignment.cluster_name` 换成 `cc-alidns-doh`，并将地址、TLS SNI、证书匹配值和 CC 的 Host 都换成 `dns.alidns.com`。

## 验证

保存 CC 设置前，从 Higress 网关核对实际 Cluster 名称和端口。下面命令只输出名称中包含 `doh` 的 Cluster：

```sh
kubectl -n higress-system exec deploy/higress-gateway -- \
  curl -fsS 'http://127.0.0.1:15000/clusters?format=json' \
  | jq -r '.cluster_statuses[].name | select(contains("doh"))'
```

使用测试规则验证可信采集。示例 IP `116.179.37.169` 的 PTR 是 `baiduspider-116-179-37-169.crawl.baidu.com.`，正向查询应包含原 IP。只有请求先匹配爬虫规则，域名通过可信后缀校验，且启用的验证方式通过，CC 才会把 IP 写入指定的 Redis 集合。直接访问 DoH 接口只能验证连通性，不能验证采集写入。
