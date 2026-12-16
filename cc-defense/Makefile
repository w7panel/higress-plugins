NPM ?= npm
VERSION ?=
IMAGE ?= ccr.ccs.tencentyun.com/afan-public/w7panel-pluginccdefense
UI_DIST = ui/dist

.PHONY: test build-ui build-image build-helm doh-proxy clean

test:
	cd wasm-rust && mise exec rust@1.99.1 -- cargo test --locked
	cd ui && $(NPM) run build

build-ui:
	cd ui && $(NPM) install && $(NPM) run build
	cd $(UI_DIST) && zip -qr frontend.zip . -x frontend.zip

build-image:
	@test -n "$(VERSION)" || { echo 'Set VERSION=x.y.z' >&2; exit 2; }
	cd wasm-rust && mise exec rust@1.99.1 -- cargo build --locked --release --target wasm32-wasip1
	cp wasm-rust/assets/CAP-LICENSE.txt wasm-rust/assets/HASHWX-LICENSE.txt wasm-rust/assets/SSUKKA-LICENSE.txt wasm-rust/assets/CAP-PROTOCOL-SOURCE.md wasm-rust/assets/hashwx-source.tar.gz wasm-rust/target/wasm32-wasip1/release/
	cp wasm-rust/target/wasm32-wasip1/release/cc_defense.wasm wasm-rust/target/wasm32-wasip1/release/plugin.wasm
	docker build -f wasm-rust/Dockerfile -t $(IMAGE):cc-defense-$(VERSION) wasm-rust/target/wasm32-wasip1/release
	docker push $(IMAGE):cc-defense-$(VERSION)

build-helm:
	@test -n "$(VERSION)" || { echo 'Set VERSION=x.y.z' >&2; exit 2; }
	helm package chart --version $(VERSION) --destination $(UI_DIST)

doh-proxy: private export DOH_PROXY_VERSION = $(VERSION)
doh-proxy:
	@test -n "$${ZPK_IDC_PASSWORD:-}" || { echo 'Set ZPK_IDC_PASSWORD' >&2; exit 2; }
	@set -eu; \
		release_dir=$$(mktemp -d); \
		trap 'rm -rf "$$release_dir"' EXIT; \
		export XDG_CONFIG_HOME="$$release_dir"; \
		helm package doh-proxy/chart --destination "$$release_dir" $${DOH_PROXY_VERSION:+--version "$$DOH_PROXY_VERSION"}; \
		set -- "$$release_dir"/doh-proxy-*.tgz; \
		test "$$#" -eq 1 && test -f "$$1" || { echo 'Expected one doh-proxy chart package' >&2; exit 1; }; \
		version=$${1##*/doh-proxy-}; \
		version=$${version%.tgz}; \
		registry=zpk.idc.w7.com; \
		zpk login --username=w7admin --password="$${ZPK_IDC_PASSWORD}" --host="$$registry"; \
		zpk use --name="$$registry/zpk_oci/doh_proxy:$$version"; \
		zpk attach add --path="$$1" --type=helm; \
		zpk push

clean:
	rm -rf $(UI_DIST) wasm-rust/target
