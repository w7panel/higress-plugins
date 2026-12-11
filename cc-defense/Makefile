NPM ?= npm
VERSION ?=
IMAGE ?= ccr.ccs.tencentyun.com/afan-public/w7panel-pluginccdefense
UI_DIST = ui/dist

.PHONY: test build-ui build-image build-helm clean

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

clean:
	rm -rf $(UI_DIST) wasm-rust/target
