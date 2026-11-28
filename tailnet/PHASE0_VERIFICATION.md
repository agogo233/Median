# Tailnet 阶段 0 验证清单

本文件定义进入产品代码前的硬门禁。任一项失败时，先修方案，不继续堆功能。

## 1. 前置条件

- Headscale 已启用 MagicDNS。
- Headscale 已配置 split DNS：内部后缀指向可通过共享子网访问的 DNS 服务器。
- 已有一个 advertise routes 的共享子网节点，且路由在 Headscale 中已批准。
- 至少一个 exit node 已获 Headscale 批准。
- 测试设备 WebView 支持 `ProxyController`；反向绕行和 CIDR 能力需实测。

## 2. 共享子网与 RouteAll

1. 启动 tsnet，不设置 `RouteAll`：共享 CIDR 不可访问。
2. 设置 `RouteAll=true`：状态中出现已批准共享路由。
3. 访问共享 CIDR 内 IP 的网页：请求进入 tsnet。
4. 关闭 `RouteAll`：共享 CIDR 立即不可访问，Tailnet 自身地址不受影响。
5. 共享网段与本机 LAN 重叠时：开启前有明确冲突提示。

## 3. WebView 反向绕行 + CIDR

1. 设置反向绕行，白名单加入 `192.168.50.0/24` 与 `100.64.0.0/10`。
2. 访问 `http://192.168.50.10/`：进入本地代理。
3. 访问公网地址：不进入本地代理。
4. 访问 MagicDNS 名称：进入本地代理。
5. 如果 WebView 不支持 CIDR：记录版本和失败特征，启用全量代理回退。
6. 路由批准/撤销后，白名单同步更新。

## 4. split DNS 与自定义名称

1. 读取 `LocalClient.DNSConfig()`：能拿到 `Routes`、`Domains`、`Resolvers`、`ExtraRecords`。
2. 自定义后缀自动加入白名单，无需用户逐项确认。
3. `nas.lan` 通过内部 DNS 解析并连接。
4. DNS 查询走 tsnet；抓包/日志确认没有系统 DNS 查询。
5. DNS 失败、NXDOMAIN、超时：fail-closed，不回退系统 DNS。
6. 解析结果为公网 IP 或共享 CIDR 外地址：拒绝。
7. `.local`：
   - split DNS 中存在且可解析：可用。
   - 仅 mDNS：明确提示不支持，不静默直连。
8. Headscale 未下发 DNS 时：
   - 手动 DNS / 静态 hosts 可用。
   - 仍然 fail-closed，不回退系统 DNS。

## 5. Exit node

1. 选择已批准 exit node：公网请求进入 tsnet。
2. 公网 DNS 走 exit DoH，不泄漏到系统 DNS。
3. 共享 CIDR 仍走内部路由，不经过 exit node。
4. 停止本地代理 / 断开节点：公网失败，不回退直连。
5. 关闭 exit node：恢复公网直连或共享子网反向绕行。
6. WebRTC 页面：明确不支持；exit 模式下不能承诺不泄漏。

## 6. HTTP 代理

1. `CONNECT` 请求可用。
2. 普通 HTTP 绝对地址请求可用，不再返回 405。
3. HLS/DASH/大文件流可流式转发，支持 Range。
4. WebSocket：内部页面允许；公网到内部 WebSocket 拒绝。
5. 重定向后重新校验目标和页面策略。

## 7. 页面隔离

1. 公网页面访问共享 CIDR：拦截。
2. 公网页面访问自定义 DNS 名称：拦截。
3. 公网页面访问 RFC1918 / localhost：拦截。
4. 内部页面访问共享 CIDR / 自定义名称：允许。
5. 内部页面访问公网：允许。
6. 公网页面触发内部下载/图标：拦截。

## 8. 本地代理暴露面

1. 启动 Tailnet 后记录实际监听地址与端口（应为随机 `127/8` 地址 + 随机端口，且不是 `127.0.0.1`）。
2. 用另一 UID 的测试 APK/工具尝试连接该地址端口，确认是否可建立连接。
3. 记录：可连接时，未认证的 `CONNECT` 是否能访问 Tailnet 节点；是否能访问公网（无 exit node 时应失败）。
4. 若可连接，按“同机应用可复用代理”记录风险；不得在文档中声称回环按 UID 隔离。
5. 并发连接数达到上限时，新连接应被拒绝，既有 WebView 请求不应崩溃。

## 9. 记录

验证完成后记录：

- WebView 版本与设备型号
- 是否支持反向绕行
- 是否支持 CIDR 绕行
- Headscale 版本与 DNS 配置
- 共享路由与 exit node 状态
- 失败项与回退选择
