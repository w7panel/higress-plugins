# Herdr #49 · phpMyAdmin 分块 HTML 混淆

## 改动与验证

两份 worktree 的基线均为 `89da359`。README、Wasm 和 HTTP 回归脚本逐字节复制自 `task-cc-obfuscate-chunked-html-e4955321`。去掉必须有有效 Content-Length 及输入、输出 60 KiB 的限制后，符合条件的分块 HTML 和大 HTML 都进入混淆。目前的实现等到正文结束才改写。低流窗口下，Envoy 可能在 Wasm 处理完整正文前截断响应，客户端看到 HTTP 200 和空正文。

用 Rust 1.99.1 重建的候选 Wasm 与源任务产物逐字节相同，SHA-256 为 `c98b3efba844f663ad7b2c2480ab5e382a37b56513923378ee418beeacb92406`。Rust 单测 45 通过、2 个基准类测试忽略。隔离 Envoy 使用与 218 网关相同的 Higress 2.2.3 镜像，摘要为 `sha256:cf1fa0e100e79890b1de15c74f41a21fabba8f854b9d004d8f5b8ccb48a95c5d`。下表使用 HTTP/2，下游窗口以字节计。上游小页为 167 字节，大页为 235,694 字节。四个响应均为 HTTP 200，混淆长度为本次采样值。

| Wasm／HTTP/2 单流窗口 | 小页固定长度 | 小页分块 | 大页固定长度 | 大页分块 |
|---|---|---|---|---|
| 原透传版／65,535 | 混淆 253 B | 原文 167 B | 原文 235,694 B | 原文 235,694 B |
| 候选版／65,535 | 混淆 277 B | 混淆 267 B | **0 B** | **0 B** |
| 候选版／1,048,576 | 混淆 296 B | 混淆 273 B | 混淆 1,020,870 B | 混淆 1,019,892 B |

固定长度小页的 HTTP/1.1 测试同时验证了未命中的客户端继续收到 gzip，命中后收到混淆正文和 `Cache-Control: no-store`，登录页样例的 ID、类名及 JS 语句边界保持可用。大页的混淆输出接近 1 MiB，且长度会波动。发布前应测实际最大页面的原文和改写后大小，并测并发混淆时的网关内存、CPU、响应延迟和流重置。1 MiB 只覆盖已验证样本。

### 本地回归

在仓库根目录运行，使用支持 HTTP/2 的 curl、本地 Docker 及装有 `wasm32-wasip1` 目标的 Rust 工具链。回归脚本会起一个临时上游和一个仅映射到本机的 Envoy。逐个运行用例，避免在共享 Docker 环境中因进程号相同而重用容器名。

```sh
cargo test --locked --lib --manifest-path cc-defense/wasm-rust/Cargo.toml
cargo build --locked --release --target wasm32-wasip1 \
  --manifest-path cc-defense/wasm-rust/Cargo.toml
python3 cc-defense/wasm-rust/test_obfuscator_gzip_http.py
```

指定独立构建目录时，用 `OBFUSCATOR_WASM` 传入产物的绝对路径。复核低窗口行为时，在临时测试副本中将 `initial_stream_window_size` 改为 `65535`，保留原测试路由和夹具。分别记录四条请求的 `%{http_code} %{http_version} %{size_download}`。候选版两个大页预期为 `200 2 0`，因此原正向断言应失败。再用原透传镜像的 `/plugin.wasm` 跑同组请求，断言小固定页仍混淆，其余正文与原文逐字节一致。

## 218 只读基线

2026-12-14 检查 `higress-system`。ConfigMap `higress-config` 的 `data.higress` 中，`downstream.http2.initialStreamWindowSize` 为 65535，`initialConnectionWindowSize` 为 1048576，`maxConcurrentStreams` 为 100。通过临时本机端口转发读取 Envoy `/config_dump`，确认运行中 80 和 443 监听器的流窗口和连接窗口均与配置相符。共享 WasmPlugin `w7panel-pluginccdefense` 的镜像仍是 `oci://ccr.ccs.tencentyun.com/afan-public/w7panel-pluginccdefense:cc-defense-large-html-passthrough-20261214a`，有 8 条匹配规则。

## 获批后的发布顺序

1. 确认目标 phpMyAdmin 路由及对应混淆规则、获批的镜像仓库和共享网关变更范围。重新读取网关配置来源、目标监听器、WasmPlugin 和规则，保存当前有效的窗口值和镜像引用，记录旧镜像 digest。若基线有漂移，以现场值重做验证和回退准备。共享配置当前由 Helm 管理，窗口更新写入实际管理的配置来源。
2. 用已验证的 release Wasm 构建镜像。按 `cc-defense/wasm-rust/Dockerfile` 将 `plugin.wasm` 和同目录 `assets` 下的 `CAP-LICENSE.txt`、`HASHWX-LICENSE.txt`、`CAP-PROTOCOL-SOURCE.md`、`hashwx-source.tar.gz`、`SSUKKA-LICENSE.txt` 放入临时构建上下文。核对 Wasm SHA-256，用新标签发布，记录 OCI digest 并验证从仓库取回的 Wasm 与本地一致。
3. 先将承载目标流量的 `downstream.http2.initialStreamWindowSize` 调到 1048576。复核共享入口受影响范围以及资源余量。读取所有承载目标流量的网关实例的 `/config_dump`，确认对应监听器已经实际生效，网关就绪且旧插件下对照请求仍可用。任何实例仍为 65535 时，停止切换 Wasm。
4. 先在获批的测试入口或单一路由启用候选 Wasm，确保同一请求只由一份 CC 插件处理。检查小、大、固定长度、分块、命中和未命中，以及 gzip、HTTP/1.1 和 HTTP/2。CLI 记录协议、状态、下载字节数和混淆特征。浏览器检查真实 phpMyAdmin 登录表单、CSS/JS、控制台错误和测试账号提交后的跳转。确认入口无新增空正文、截断、流重置和混淆错误，并比对网关资源及延迟，再扩大范围。更新共享 WasmPlugin 时保留原匹配规则和其他插件配置。

## 回退顺序

1. 出现 200 空正文、截断、页面渲染或登录失败，或网关资源超出变更窗口约定时，先将候选 Wasm 恢复到发布前的镜像引用。试点若用了独立插件，撤销试点并恢复旧插件接管对应路由。保留窗口，直到每个承载流量的实例都确认已切回旧 Wasm，并验证大页与分块页正文完整。
2. 如同时撤销窗口变更，从当前配置来源仅恢复此次修改的单流窗口字段（本次基线为 65535）。逐实例读取运行配置确认生效，再用 HTTP/1.1、HTTP/2 和浏览器复核对照流量及 phpMyAdmin 登录。旧版对大页和缺少长度的响应会透传，回退验收以正文完整、页面可用为准。

## 218 空正文复现

按最新要求在 65,535 字节窗口下复现。候选镜像 `cc-defense-chunked-html-20261214a` 已发布，测试插件 `higress-system/cc-pageprobe-49` 固定使用 OCI digest `sha256:b5d3fdb2e2375841b40c161c43bdc388f0bf2291271dfe8459822c422514bea0`，匹配范围只有 `default/cc-pageprobe-49`。共享插件配置与操作前一致，真实 phpMyAdmin 首页对照请求为 HTTP/2 200、20,822 B。

| 218 HTTP/2 测试页 | 不带测试头 | 命中混淆 |
|---|---:|---:|
| 小页固定长度 | 88 B | 140 B |
| 小页分块 | 88 B | 155 B |
| 大页固定长度 | 235,608 B | **0 B** |
| 大页分块 | 235,608 B | **0 B** |

表中请求均为 HTTP 200。Envoy 为两个命中的大页记录 `response_payload_too_large` 和 `bytes_sent=0`，请求 ID 分别为 `8676a0c9-fd11-420b-929b-3b79ef48211d`、`338bb16d-c362-4f1a-96e5-afd45d5c3ee4`。保留探针供复测。去掉测试头可取回原始完整正文。

```sh
curl --noproxy '*' --http2-prior-knowledge \
  --resolve ccpageprobe49.fan.b2.sz.w7.com:80:218.23.2.48 \
  -H 'x-page-probe: all' -sS -o /dev/null \
  -w '%{http_version} %{http_code} %{size_download}\n' \
  http://ccpageprobe49.fan.b2.sz.w7.com/large-chunked.html
```

收到保持窗口的指令前，已提交 Helm 窗口变更并触发网关滚动。随后撤销 HelmChart 字段，并恢复 Helm 重渲染时变化的 `mesh.rootNamespace`。复核 HelmChart spec、ConfigMap data 和共享 WasmPlugin spec 均与原快照一致，运行中 80、443 监听器的单流窗口均为 65535。真实 phpMyAdmin 登录提交及共享网关容量未测。
