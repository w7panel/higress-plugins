WAF 文档见 [README.md](README.md)。

WAF 后端默认使用 Rust：默认构建、推送和 Helm Chart 均指向 Rust Wasm，镜像使用网关可拉取的 `ccr.ccs.tencentyun.com/afan-public/w7panel-waf` 仓库。Go 后端仅通过显式的 `build-go-image`、`push-go-image` 目标使用；不要把默认入口改回 Go。
