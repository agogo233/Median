# Tailnet 源码来源

本目录中的 `tsnet-android/` 是本地 `tsnet-android` 工作树的无历史源码副本，用于让 Median 的 Tailnet 变体在 Median 自己的 CI 中完成测试和构建。

## 来源

- 原始工作树：`/home/git/working/MyWorking/tsnet-android`
- 来源提交：`e3b5ea2f52b0`
- 提交时间：2026-11-26T08:45:35Z
- 迁移日期：2026-11-27

## 未复制内容

- `.git/`
- `.github/`
- `*.aar`
- `*.so`
- 测试日志、测试数据和构建产物

## 许可证

- Median Browser 本体及 `tsnet-android` 桥接包装源码：GPL-3.0-only，见根目录 `LICENSE`。
- Tailscale/tsnet 代码：BSD 3-Clause，见 `tsnet-android/LICENSE.tailscale`。
- wireguard-go：MIT；gVisor：Apache-2.0；golang.org/x/mobile：BSD 3-Clause。
- 其余依赖按其原始许可证分发；构建时应随最终产物核对第三方声明。
- Tailnet APK 的 assets 内放置了 `tailnet/THIRD_PARTY_NOTICES.md` 与 Tailscale 许可证文本。

## 构建输出

`tsnet-android/Makefile` 将安装库写入 `tsnet-android/out/`，该目录被根 `.gitignore` 忽略，不应提交。

## 维护约定

迁移后，Median 功能分支中的这份源码是 Tailnet 集成的开发和 CI 入口。原 `tsnet-android` 工作树保留为备份，不再作为日常修改入口。
