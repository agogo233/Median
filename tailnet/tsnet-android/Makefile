# tsnet-android 构建脚本
#
# 本机（无 Android SDK）可用目标：
#   make test            — Go 单测
#   make test-race       — Go 单测（race detector）
#   make verify-android  — Android arm64 交叉编译 smoke（不产出 AAR）
#   make loopback        — 环回 full 矩阵（需先启动 headscale，见 tests/loopback/README）
#
# 需 Android SDK/NDK 的目标（你的环境或 CI 手动 job 执行）：
#   make gomobile-install — 安装固定版本的 gomobile/gobind（生成 Java 绑定需要）
#   make aar-release      — 生成 out/tsnetbridge-release.aar（arm64）
#   make aar-debug        — 生成 out/tsnetbridge-debug.aar（arm64 + amd64）
#   make aar              — aar-release（兼容旧入口）
#   make aar-slim         — 同 aar-release，叠加 ts_omit_* 裁剪 tag

GO      ?= go
GOMOBILE ?= gomobile
LDFLAGS  ?= -s -w
AAR_DIR ?= out
# Pinned gomobile/gobind (golang.org/x/mobile) — keep in sync with the CI
# `aar` job so local and cloud builds are reproducible.
GOMOBILE_VERSION ?= v0.0.0-20261117202452-47699113848a

.PHONY: test test-race verify-android loopback gomobile-install aar aar-debug aar-release aar-slim clean

test:
	cd go && $(GO) test ./...

test-race:
	cd go && $(GO) test -race -count=1 ./...

verify-android:
	cd go && GOOS=android GOARCH=arm64 CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" ./tsnetbridge/
	@echo "OK: android/arm64 cross-compile"

loopback:
	cd tests/loopback && $(GO) build -o loopback . && cd peer && $(GO) build -o ../peer/peer . && cd .. && ./loopback smoke

gomobile-install:
	cd go && $(GO) install golang.org/x/mobile/cmd/gomobile@$(GOMOBILE_VERSION)
	cd go && $(GO) install golang.org/x/mobile/cmd/gobind@$(GOMOBILE_VERSION)

aar: aar-release

aar-release: gomobile-install
	mkdir -p $(AAR_DIR)
	cd go && $(GOMOBILE) bind -target=android/arm64 -androidapi 26 \
 	  -ldflags "$(LDFLAGS)" -o ../$(AAR_DIR)/tsnetbridge-release.aar ./tsnetbridge
	@ls -la $(AAR_DIR)/tsnetbridge-release.aar

aar-debug: gomobile-install
	mkdir -p $(AAR_DIR)
	cd go && $(GOMOBILE) bind -target=android/arm64,android/amd64 -androidapi 26 \
 	  -ldflags "$(LDFLAGS)" -o ../$(AAR_DIR)/tsnetbridge-debug.aar ./tsnetbridge
	@ls -la $(AAR_DIR)/tsnetbridge-debug.aar

aar-slim: gomobile-install
	mkdir -p $(AAR_DIR)
	cd go && $(GOMOBILE) bind -target=android/arm64 -androidapi 26 \
 	  -tags "ts_omit_captiveportals,ts_omit_do,ts_omit_oauthkey,ts_omit_taildrop,ts_omit_webclient" \
 	  -ldflags "$(LDFLAGS)" -o ../$(AAR_DIR)/tsnetbridge-release.aar ./tsnetbridge
	@ls -la $(AAR_DIR)/tsnetbridge-release.aar

clean:
	rm -rf $(AAR_DIR)
	find . -name "*.test" -delete
