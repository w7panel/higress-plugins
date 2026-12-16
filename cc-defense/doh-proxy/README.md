# DoH Proxy

为 CC 防护提供集群内的 RFC 8484 DNS-over-HTTPS 服务。应用在 `/dns-query` 接收 GET 的无填充 Base64URL 参数，以及 POST 的二进制 DNS 报文，以 `application/dns-message` 返回应答。应用通过 TCP 向普通 DNS 服务器查询。默认上游为阿里云公共 DNS `223.5.5.5:53`。

## 安装与接入

从仓库根目录执行以下命令，将应用安装到已选定的 Kubernetes 集群。

```sh
helm upgrade --install doh-proxy cc-defense/doh-proxy/chart --namespace default --wait
```

在 **CC 防护 → 全局配置 → 系统配置 → 公共 DNS 服务** 填入 `doh-proxy.default.svc.cluster.local` 并保存。CC 通过 HTTPS 查询 PTR，开启 FCrDNS 时继续查询 A 或 AAAA。Service 为 ClusterIP，端口为 443。安装和 Redis 验收步骤见 [CC DoH 使用指南](../skills/cc-doh-proxy/SKILL.md)。

`dnsUpstream` 接受支持 TCP DNS 的 `host:port`，例如 `223.5.5.5:53`。旧版自定义了 `upstream` 时，升级时请改用 `dnsUpstream` 并填写 DNS 服务地址。`clusterDomain` 用于指定集群 DNS 后缀。Chart 首次安装会为 Service 生成自签名证书。启用网关上游证书校验时，用 `tls.existingSecret` 指定包含网关信任且域名匹配 Service Host 的 TLS Secret。

## 本地验收

从仓库根目录执行。集成测试使用本地 Higress Envoy、Redis 和 TCP DNS 测试服务，检查启用 TLS 校验时的 PTR 及 IPv4、IPv6 FCrDNS 采集。`SPIDER_WASM` 指向为当前 CC 构建的 Wasm。

```sh
go -C cc-defense/doh-proxy test ./...
go -C cc-defense/doh-proxy build -o /tmp/cc-doh-proxy .
cd cc-defense/wasm-rust
mise exec rust@1.99.1 -- cargo build --locked --target wasm32-wasip1
SPIDER_DOH_PROXY=/tmp/cc-doh-proxy SPIDER_WASM="$PWD/target/wasm32-wasip1/debug/cc_defense.wasm" python3 test_spider_http.py
```

## 发布免费应用

在仓库根目录构建容器并检查 Chart。镜像标签与 `chart/values.yaml` 一致。

```sh
docker build -t ccr.ccs.tencentyun.com/afan-public/w7panel-pluginccdefense:doh-proxy-1.0.0 cc-defense/doh-proxy
helm lint cc-defense/doh-proxy/chart
```

发布时先将上述镜像推送到镜像仓库。然后设置 `ZPK_IDC_PASSWORD`，使用支持带标签 OCI 引用和 `use --name` 的 zpk（已验证 1.0.10），将 Helm 附件发布到现有免费应用 `doh-proxy`。

```sh
docker push ccr.ccs.tencentyun.com/afan-public/w7panel-pluginccdefense:doh-proxy-1.0.0
make -C cc-defense doh-proxy
```

在 `cc-defense` 目录内执行 `make doh-proxy`。`VERSION` 覆盖 Chart 版本和 zpk 标签，镜像版本由 Chart 指定。发布后在应用市场核对安装服务费为 0、版本无定价项，再安装该版本并按 CC DoH 使用指南验证 Redis 采集结果。
