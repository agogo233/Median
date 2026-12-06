# tsnet-android

在 Android 应用进程内嵌入 [tailscale/tsnet](https://pkg.go.dev/github.com/tailscale/tailscale/tsnet) 用户态节点：
提供 **tailnet TCP 直连 / SOCKS5 / 端口转发 / UDP / MagicDNS** 能力，**不使用 VpnService、不建 TUN、不影响设备其他流量**。

- Go 桥接：`go/tsnetbridge`（gomobile bind 友好 API，tailscale v1.104.7）
- Kotlin 库：`android/library`（仅参考；Median 使用 Java 包装，不接入该 Kotlin 库）
- Demo：`android/demo`（双路径验证台 + 自愈转圈 UI + keyless 批准链接）
- 环回验证：`tests/loopback`（Headscale + 双 tsnet 节点；含数据面自愈回归）

## 验证状态（本机环回 Headscale）

| 项 | 结果 |
|---|---|
| 节点上线（AuthKey 注册、状态持久化） | ✅ |
| MagicDNS 解析（短名/FQDN、在线节点优先） | ✅ |
| 直连 TCP 往返 | ✅ |
| SOCKS5 经 tailnet 往返 | ✅ |
| UDP 往返（需 TCP 预热 disco 路径） | ✅ |
| 端口转发 plumbing | ✅ |
| SOCKS5 token 门禁（错误 token/无认证被拒） | ✅ |
| HTTP 代理（CONNECT + absolute-form 普通 HTTP，WebView 路径） | ✅（Go 单测 + push 门禁的 Headscale 环回复现） |
| 共享路由 RouteAll（默认开启）/ split DNS 读取 / exit node 选择 / CIDR 列表 | 代码已接入，待 Headscale 环回验证 |
| 并发代理客户端（SOCKS5/HTTP 各 4 路） | ✅ |
| 重启回归（Stop→Start 复用身份 + 数据路径） | ✅ |
| 数据面自愈（watcher 式重启后 SOCKS/转发/UDP 句柄同端口/同 id 自动恢复） | ✅（loopback） |
| 网络快照注入（JSON 接口快照 + 默认路由更新，解析单测） | ✅（单测） |
| keyless 登录 URL 捕获 / 注册标记 / 15min 窗口 | ✅（单测；真机批准流程待验证） |
| Go 单测 | ✅（46 组，含代理写/空闲截止、代理目标过滤（HTTP/SOCKS5/UDP）、SOCKS5 门禁与连接上限/隧道关闭、1xx 跳过、半关闭收敛、watcher 生命周期与 SetWatcherInterval、WebSocket 升级转发组） |
| Android arm64 交叉编译 | ✅（`GOOS=android GOARCH=arm64`，~18MB 未裁剪） |

## 新增桥接 API（Median 控制器使用）

```text
SetAcceptRoutes(bool)       // 共享子网路由，默认 true；运行中即时生效，否则下次 Start
AcceptRoutes()              // 读取期望值
SetExitNode(stableID)       // 空字符串清除；运行中即时生效
GetDNSConfig()              // JSON: magicDnsSuffix/searchDomains/routes/resolvers/proxied/certDomains
QueryDNS(name, type)        // JSON: base64 DNS 响应 + 实际使用的 resolver
ListExitNodes()             // JSON: 可选 exit node 列表（selected/online 优先）
ListRoutes()                // JSON: primary 共享子网 CIDR 字符串数组
```

普通 HTTP 转发会强制上游 `Connection: close`，避免 WebView 的 one-shot 代理连接在响应体读完后被 keep-alive 卡住；WebSocket Upgrade 保留双向管道；上游的 1xx 中间响应（如 `100 Continue`）由代理消费，不会作为最终响应回传。普通 HTTP 转发另做来源校验：只有页面来源属于 Tailnet 内网、浏览器地址栏导航，或携带本会话一次性内部标记的应用请求才放行，公网页面借道访问内网目标会被拒绝；"非内网来源"结论带 30 秒负缓存（上限 512 条），同一页面重复子资源不再逐个重跑节点 DNS，内网结论与回环测试路径不进缓存。未选 exit node（`SetExitNode("")` 或默认）时三条数据面（HTTP 代理、SOCKS5、UDP `SendTo`）统一做目标门禁：CGNAT `100.64.0.0/10` 与 ULA `fd7a:115c:a1e0::/48` 无条件放行，其余目标（RFC1918、私有 ULA `fc00::/7`、链路本地等）仅当命中缓存的共享子网路由才放行（共享子网 CIDR 任意，公共或私有），不属于共享子网的公共目标按规则拒绝（链路本地不再无条件放行，避免云元数据地址借道）；选择 exit node 后全量放行，清除 exit node 立即恢复门禁（`SetExitNode` 先提交路由偏好再翻转门禁标志，失败时两者保持一致；测试模式 `dialOverride` 豁免）。

SOCKS5/HTTP 转发连接统一包一层 `deadlineConn`（`go/tsnetbridge/deadline.go`）：每次读设空闲截止、每次写设写截止，常量 `proxyWriteTimeout=60s`、`proxyIdleTimeout=120s`；协议握手（HTTP 响应头、SOCKS 握手）阶段收紧为 30s，进入转发后放宽到 120s。写截止防止对端停止读取时无限钉住转发协程，空闲截止自动关闭停滞隧道。暴露给上层的 `Conn` 句柄读写锁分离（一个方向的阻塞读不再卡死写/关闭/设截止），未显式设读截止的读带 5 分钟滚动空闲窗口（`SetReadDeadline` 显式截止优先，清零恢复滚动窗口）。隧道单向结束后向对端传播半关闭（`CloseWrite`，不支持半关闭的连接回退为整条关闭），双向都结束后统一释放；SOCKS5 停止时关闭全部已建隧道，连接数上限 256（与 HTTP 代理一致）。

## 自愈与韧性设计

- **秒级网络切换**：生产 Median 由 Java 桥 `TailnetNetworkBridge`（`app/src/tailnet`）注册系统网络回调（Wi-Fi↔蜂窝/链路变化）把接口快照（JSON）喂给 Go；Kotlin 参考实现 `TsnetNetworkMonitor` 仅 demo 使用，不进 APK。有效快照替换启动期的静态接口枚举，并告知 tsnet 当前默认路由接口，magicsock 重新绑定新出口，**无需重启节点**。
- **兜底 watcher**：5s 轮询 + 20s 离线阈值，节点持续离线才整体重启（复用 dataDir 持久身份，不消耗新 AuthKey）；连续重启失败时指数退避（10s 起、10min 封顶，成功复位），控制面不可达不会形成重启风暴；应用可经 `SetWatcherInterval(ms)`（下限 500ms）降频轮询，Median 后台降至 60s、回前台恢复 5s。回调序列 `running → recovering → starting → running`，上层可用 `recovering` 驱动"后台自愈中"的转圈 UI。
- **数据面自动恢复**：重启前记住期望的代理/转发/UDP 配置，Start 成功后原样重建（SOCKS/HTTP/转发同端口、UDP 句柄保持原 id，上层句柄继续有效）。重建失败按 watcher tick 重试，**连续 3 轮失败即停止并置“数据面不完整”**（`dataPlaneLastError()` 可查），转手动恢复。
- **瞬时故障不杀服务**：SOCKS/HTTP/转发的 accept 循环对瞬时错误 100ms→1s 指数退避；握手阶段 30s 截止（防卡死客户端钉住协程）。
- **panic 兜底**：所有 JNI 可达入口与 accept/处理协程均 recover，把崩溃降级为日志+错误，避免进程级崩溃。
- **keyless 网页批准**：AuthKey 留空时从节点日志中钓出批准 URL（`loginUrl()`），首次注册给 15 分钟等待窗口；成功后写持久标记，后续启动回到 60s 短窗口。临时节点（`setEphemeral`）离线即注销，勿与 keyless 组合。
- **明文控制面门**：Median 生产由 Java 层 `TailnetSettings.isInsecureControlUrl`（与 Kotlin 参考实现 `TsnetSecurity.isInsecureControlUrl()` 同语义，Kotlin 版未打包）承担，保存控制面前弹确认；http:// 公网控制面返回 true，回环/内网/tailnet CGNAT 豁免。
- **fail-closed 代理选择**（Kotlin 参考实现，Median 生产由 Java 层 `shouldProxyHost`/`failProxy` 承担）：`TsnetFailClosedProxySelector` 在代理端口未就绪时把流量送进必死端口（127.0.0.1:1），而不是让客户端回退明文直连。

## 体积与性能基线（本机实测）

| 项 | 数值 |
|---|---|
| Android arm64 未裁剪编译产物（含 `-s -w`） | ~18.1 MB |
| 可用 `ts_omit_*` 裁剪后 | ~18.1 MB（收益 <0.1%） |
| 不可裁剪的 tag | `ts_omit_acme`、`ts_omit_funnel` 会破坏 tsnet 编译（#21719 相关路径） |
| Start → Online（本机 Headscale 环回） | 首次注册 ~10–15s；复用持久化身份 ~6–8s |
| AAR 体积 | 单 ABI arm64-v8a，待环境实测（`make aar`；需 NDK + 安装 gomobile，见 Makefile `gomobile-install`） |

体积构成：AAR 大头是 `libgojni.so`（Go 运行时 + tailscale 全量），`ts_omit_*` 收益 <0.1%、不可进一步裁剪；debug AAR 含 arm64-v8a + x86_64 双 ABI，体积约为 release（仅 arm64-v8a）的两倍。

## 已知限制与坑（已内置规避）

1. **Android netlink 崩溃（tailscale#17311）**：tsnet 启动时 `net.Interfaces()` 走 netlink，被 Android SELinux 禁止。
   规避：`//go:build android` 下用 cgo `getifaddrs` + `netmon.RegisterInterfaceGetter` 注入（`android_iface.go`/`iface_cgo.go`）；有效快照到达后自动升级为动态快照 getter（`android_network.go`）。
2. **MagicDNS 短名解析**：tsnet 的 netstack dial 对短名可能解析失败/超时。
   规避：桥接层 Resolve 走 LocalClient 的 peers 表（在线节点优先），SOCKS5/端口转发先 Resolve 再 Dial。
3. **UDP 首包不通**：两节点需先建立 disco/DERP 路径。
   规避：`OpenUDP` 内部先做一次 TCP warmup dial（`node.warmupDial`）。
4. **Funnel 不可用**（tailscale#21719）：本库不使用 Funnel。
5. **gomobile 类型限制**：不导出 `net.Conn` 本体，用句柄（`Conn`/`UDPSocket`）。
6. **包体积**：tsnet 全量较重，建议 gomobile AAR 阶段再叠加 `ts_omit_*` 裁剪与 `-ldflags "-s -w"`。
7. **代理门禁**：生产 SOCKS5 用 `TsnetProxy.startTokened()`（随机 token，仅本进程持有）；WebView 走 `startForWebView()`（HTTP 代理：https 用 CONNECT，http 用 absolute-form 普通请求；因为 androidx.webkit ProxyConfig 不支持 SOCKS）。HTTP 代理应绑定随机 127/8 地址 + 随机端口以降低扫描面；Android 普通应用共享 loopback，随机地址不是认证边界。未选 exit node 时三条数据面（HTTP/SOCKS5/UDP）共用目标门禁（`checkProxyTarget`）：仅放行 Tailnet 内网目标与已通告共享子网的目标，其余公共目标被拒；SOCKS5 无认证模式请仅在可信环境使用（无认证但同样受目标门禁约束）。http:// 普通请求另有来源校验（内部页面来源 / 地址栏导航 / 应用一次性标记）；来源判定依据浏览器控制的页面上下文证据（`Origin`/`Referer`/`Sec-Fetch-*` 等禁止请求头，页面 JS 无法伪造），本地应用仍可经裸 TCP 伪造——loopback 始终是既有结论中的非认证边界。CONNECT 隧道不含页面来源信息，只能依赖目标门禁，公网页面借道 https 内网服务是已知边界。
8. **日志脱敏**：桥接层 `redact()` 统一遮蔽 auth key / URL 凭据 / 长 hex 密钥后再回调 `OnLog`；SOCKS 认证失败日志不回显用户名。
9. **keyless + 临时节点**：临时节点离线即注销，keyless 首次注册后身份即失效、下次还要重新批准——不要同时开（demo 默认关）。

## 构建与集成（在你的 Android 环境）

```bash
# 0) 安装固定版本的 gomobile/gobind（首次；Makefile 的 aar 目标会自动执行）
make gomobile-install   # 需要 go 1.27+

# 1) 生成 gomobile AAR（需安装 NDK）
make aar-release        # 产出 out/tsnetbridge-release.aar（单 ABI arm64-v8a）
make aar-debug          # 产出 out/tsnetbridge-debug.aar（arm64-v8a + x86_64）

# 2) Android 工程引用
#    Median 通过 -PmedianTailnetAar 注入 out/tsnetbridge-*.aar；android/library 仅作参考

# 3) 代码接入
val node = TsnetNode.get()
node.configure(context, hostname, authKey, headscaleUrl) // authKey 可留空 = keyless 网页批准
node.start()                       // 后台线程调用；running 状态幂等
TsnetNetworkMonitor.INSTANCE.start(context)   // Wi-Fi↔蜂窝秒级自愈（可选）
val factory = TsnetSocketFactory.INSTANCE   // OkHttp socketFactory
val dns = TsnetDns.INSTANCE                 // OkHttp dns（MagicDNS）
val conn = node.dial(host, port, 15000)     // 句柄式直连
val udp  = node.openUdp()                    // UDP（内部已 TCP 预热）
val socksPort = node.startSocks5(0, null, null) // 本地 SOCKS5（无认证，绑 127.0.0.1）
node.loginUrl()                        // keyless 批准链接（非空时展示给用户）
node.dataPlaneLastError()              // 数据面重建失败详情（"" = 完整）
```

状态回调：`idle → starting → running`；后台自愈期间为 `running → recovering → starting → running`，转圈 UI 挂 `starting/recovering` 两态。

## CI

- push：静态检查 + Go 单测/race/vet + arm64 交叉编译 smoke + debug AAR/APK 构建与可安装校验（签名、包名、arm64 + x86_64）+ Headscale 环回复现 + 模拟器策略测试
- `workflow_dispatch` 手动重跑（push 时上述两项始终运行）：
  - `loopback_e2e=true`：重跑 Headscale + 双 tsnet 节点完整矩阵（含数据面自愈），并上传日志；版本由 `headscale_version` 指定，默认 v0.26.1
  - `build_debug`：构建 arm64 + amd64 debug 候选（默认开启，唯一可安装产物）
  - `run_instrumentation=true`：重跑模拟器策略测试，需同时 `build_debug=true`

## 环回复现（本机即可，无需真机）

```bash
cd tests/loopback
headscale serve -c headscale.yaml &           # 控制面（hs-data/ 相对路径自动创建）
headscale users create -c headscale.yaml tester
headscale preauthkeys create -c headscale.yaml --user 1 --reusable --expiration 24h
./peer/peer <key2> http://127.0.0.1:8080 &    # 对端：TCP+UDP echo（tsnet Listen）
TS_TARGET_HOST=peer-echo TS_TARGET_PORT=8443 \
  ./loopback full <key1> http://127.0.0.1:8080 node-a
# 期望 RESULT: 全 PASS（含 data-plane self-heal 组）
```

## 生产检查单

- [ ] AuthKey 由服务端下发，不硬编码；节点打 tag，ACL 最小化
- [ ] 真机验证：VPN 图标不出现、`INTERNET`/`ACCESS_NETWORK_STATE` 之外未申请网络权限
- [x] 网络切换自愈（秒级快照注入 + 20s watcher 兜底 + 数据面自动恢复）
- [ ] 真机网络切换（Wi-Fi↔蜂窝）恢复测试（含转圈 UI 出现/消失）
- [ ] keyless 批准流程真机走一遍（浏览器打开链接 → 节点上线）
- [ ] 6 小时连续运行与内存观察
- [ ] AAR 体积（单 ABI arm64-v8a + ts_omit_*）实测记录（`make aar` / `make aar-slim`）
- [ ] 真机 WebView 代理按钮：经 HTTP CONNECT 隧道访问 tailnet 内网 URL
