# 218 CC 页面保护独立探针（任务 39）

测试日期：2026-12-11。集群：`kubectl` 默认 context，API `218.23.2.48:6443`。域名：`http://ccpageprobe.fan.b2.sz.w7.com`。测试资源按用户最新要求保留。

## 资源和当前配置

可复现清单：[cc-pageprobe-39.yaml](cc-pageprobe-39.yaml)。它创建以下资源，不修改共享 CC/WAF：

| Namespace | Kind | Name |
| --- | --- | --- |
| default | ConfigMap | cc-pageprobe-39 |
| default | Deployment | cc-pageprobe-39 |
| default | Service | cc-pageprobe-39 |
| default | Ingress | cc-pageprobe-39 |
| higress-system | WasmPlugin | cc-pageprobe-39 |

Deployment 运行 `nginx:1.27-alpine`，1/1 Ready；ConfigMap 提供 HTML、外链 CSS/JS 和 Nginx 配置。专用 WasmPlugin 使用与 218 共享 CC 插件相同的镜像标签 `cc-defense-task34-ac11d22-20261211`，`AUTHZ` 阶段、优先级 342、`FAIL_OPEN`。默认配置 `local_disabled: true`，仅有 `default/cc-pageprobe-39` 这一条 Ingress 匹配。`x-page-probe` 取值 `all`、`css-off`、`js-off`、`both-off` 对应四种内嵌资源开关；无该请求头时不命中页面保护规则。

## CLI 实测

访问示例：

```sh
curl -i http://ccpageprobe.fan.b2.sz.w7.com/page
curl -i -H 'x-page-probe: all' http://ccpageprobe.fan.b2.sz.w7.com/page
curl -i -H 'x-page-probe: css-off' http://ccpageprobe.fan.b2.sz.w7.com/page
curl -i -H 'x-page-probe: js-off' http://ccpageprobe.fan.b2.sz.w7.com/page
curl -i -H 'x-page-probe: both-off' http://ccpageprobe.fan.b2.sz.w7.com/page
curl -H 'x-page-probe: all' -H 'Accept-Encoding: gzip' -D - -o /tmp/page.gz http://ccpageprobe.fan.b2.sz.w7.com/page
curl -i -H 'x-page-probe: all' http://ccpageprobe.fan.b2.sz.w7.com/no-transform
curl -i -H 'x-page-probe: all' http://ccpageprobe.fan.b2.sz.w7.com/external.css
curl -i -H 'x-page-probe: all' http://ccpageprobe.fan.b2.sz.w7.com/external.js
curl -i -H 'x-page-probe: all' http://ccpageprobe.fan.b2.sz.w7.com/plain
curl -i -H 'x-page-probe: all' http://ccpageprobe.fan.b2.sz.w7.com/error
```

测试时用 `curl --resolve ccpageprobe.fan.b2.sz.w7.com:80:218.23.2.48 --noproxy '*'` 固定入口。下表 body 字节是解压后的大小；加密输出含随机化，长度可能逐次变化。

| 条件 | 状态 / Content-Type | 关键响应头 | body 对照 |
| --- | --- | --- | --- |
| 未命中 `/page` | 200 `text/html` | `Content-Length: 437`、`ETag`，无 `Cache-Control` | 原始 437 B；内嵌 CSS/JS 与 `BODY_MARKER_39` 均为明文 |
| `all` `/page` | 200 `text/html` | `Cache-Control: no-store`，无 `Content-Length`/`ETag` | 采样 644 B；HTML 文本转义，内嵌 CSS 压缩/选择器改名，JS 字符串编码 |
| `css-off` `/page` | 200 `text/html` | 同上 | 采样 658 B；原始内嵌 CSS 保留，内嵌 JS 改写 |
| `js-off` `/page` | 200 `text/html` | 同上 | 采样 609 B；内嵌 CSS 改写，原始内嵌 JS 保留 |
| `both-off` `/page` | 200 `text/html` | 同上 | 采样 555 B；HTML 仍改写，内嵌 CSS/JS 原文保留 |
| 外链 `/external.css`、`/external.js` | 200 `text/css`、`application/javascript` | `Content-Length: 41`/`52`、`ETag` 保留 | 命中与未命中 SHA-256 相同；外链文件不改写 |
| `Accept-Encoding: gzip` `/page` | 200 `text/html` | `Content-Encoding: gzip`、弱 `ETag`，无 `no-store` | 命中与未命中均为 296 B 压缩、437 B 解压；内容相同 |
| `/no-transform` | 200 `text/html` | `Cache-Control: no-transform`、`Content-Length: 437`、`ETag` 保留 | 命中与未命中完全相同 |
| `/plain` | 200 `text/plain` | `Content-Length: 15` | 命中与未命中完全相同 |
| `/error` | 404 `text/html` | `Content-Length: 45` | 命中与未命中完全相同 |

## 不生效原因与限制

第一次部署专用插件时，默认配置缺少全局 Redis 字段。网关日志报 `cc config: global redis is required for route rules` 和 `Plugin higress-system.cc-pageprobe-39 failed to load`；此时即使命中请求头，HTML 完全不变。给**专用**插件的默认配置补齐 Redis 并设置 `local_disabled: true` 后，页面改写生效。

有效插件也只在规则匹配且响应为 200、未压缩、UTF-8 `text/html`、没有 `Cache-Control: no-transform` 时改写。外链 CSS/JS 不在处理范围。测试可明确这些跳过条件；没有用户原站的 URL/响应，不能判定原站具体命中了哪一个条件。浏览器渲染未测，CLI 已验证响应头和响应体。

## 后续清理（本次不执行）

```sh
kubectl delete -f cc-defense/wasm-rust/benchmarks/cc-pageprobe-39.yaml
kubectl -n default get configmap,deploy,service,ingress cc-pageprobe-39 --ignore-not-found
kubectl -n higress-system get wasmplugin cc-pageprobe-39 --ignore-not-found
```
