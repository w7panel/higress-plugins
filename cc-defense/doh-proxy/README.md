# DoH Proxy

为 CC 防护提供集群内的 RFC 8484 DNS-over-HTTPS 上游。它使用 AdGuard DNSProxy，默认把 DNS 查询转发到阿里云 DNS 的 `https://dns.alidns.com/dns-query`。安装只创建 HTTPS ClusterIP Service，供同集群使用。

```sh
helm upgrade --install doh-proxy ./chart --namespace default --wait
```

在 **CC 防护 → 系统配置 → 公共 DNS 服务** 填入 `doh-proxy.default.svc.cluster.local` 并保存。Host 由 Helm release 名称、安装命名空间和集群 DNS 后缀组成。保存后，CC 通过此服务查询 PTR，并在启用 FCrDNS 时继续查询 A 或 AAAA。

使用 `upstream` 指定其他上游地址，使用 `clusterDomain` 指定非默认的集群 DNS 后缀。Chart 首次安装会为 Service 生成自签名 TLS 证书。如果网关要求校验上游证书，请通过 `tls.existingSecret` 引用信任链受网关信任、域名匹配 Service Host 的 Kubernetes TLS Secret。

打包应用市场的 Helm 制品。

```sh
helm lint ./chart
helm package ./chart
```
