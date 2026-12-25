# Median Tailnet 集成

本目录只服务于可选 Tailnet 变体，默认精简版不会读取这里的源码或安装库。

## 构建安装库

```bash
make -C tailnet/tsnet-android test
make -C tailnet/tsnet-android aar-release
make -C tailnet/tsnet-android aar-debug
```

本地输出：

- `tailnet/tsnet-android/out/tsnetbridge-release.aar`：release，arm64
- `tailnet/tsnet-android/out/tsnetbridge-debug.aar`：debug，arm64 + amd64

安装库不入库；CI 当前只构建并上传 debug AAR，release 候选暂不产出。

## 构建 Tailnet 版 APK

```bash
./gradlew :app:assembleDebug \
  -PmedianTailnet=true \
  -PmedianTailnetAar=tailnet/tsnet-android/out/tsnetbridge-debug.aar
```

默认构建不传这两个参数。

## 安装 CI 候选

CI 产物 `median-tailnet-candidate` 中的 `median-tailnet-debug.apk` 可直接侧载：

```bash
adb install -r median-tailnet-debug.apk
```

包名为 `com.xinyv.median.compat.debug`，可覆盖同包名的旧候选；release 候选暂不提供。

## 当前桥接能力

- 共享子网：`SetAcceptRoutes(true)` 映射到 `ipn.Prefs.RouteAll`，默认开启；运行中可即时切换。
- split DNS：`GetDNSConfig()` 返回稳定 JSON（后缀、搜索域、resolver），`QueryDNS()` 返回原始 DNS 响应。
- 共享子网 CIDR：`ListRoutes()` 返回 primary subnet routes，Android 控制器把它们加入 WebView 反向 bypass。
- exit node：`ListExitNodes()` 枚举可选节点，`SetExitNode(stableID)` 选择/清除。
- HTTP 代理：`CONNECT` 用于 https，absolute-form 普通 HTTP 用于 http；解析走 tsnet DNS，不调用系统 DNS。转发连接带写/空闲截止：单次写 60s、空闲 120s（隧道建立与响应头阶段收紧为 30s），防止对端停滞钉住转发协程。未选 exit node 时仅转发 Tailnet 内网目标：CGNAT/ULA 无条件放行；其余目标仅当落在已通告的共享子网内（共享子网 CIDR 任意，公共或私有）；不属于共享子网的公共地址被拒；选择 exit node 后全量放行。普通 HTTP 另做页面来源校验（内部页面来源 / 顶层导航 / 应用一次性标记），公网页面无法借道内网目标；CONNECT 不含来源信息，仅受目标门禁约束（已知边界）。
- 普通 HTTP 上游强制 `Connection: close`，避免 one-shot 代理被 keep-alive 卡住。
- 本地代理监听随机 `127/8` 地址 + 随机端口，并限制并发连接数；这是降低被同机应用发现的加固，不是认证。Android 普通应用的 loopback 默认共享，能发现该端口的应用仍可使用代理。
- Android 控制器：`TailnetController` 负责 tsnet 生命周期、配置持久化、本地 HTTP 代理，以及 `ProxyController` 反向 bypass；设置入口只在 `TAILNET_ENABLED` 构建中出现。重连 watcher 连续失败时指数退避（10s 至 10min 封顶，成功复位）；应用退后台时 watcher 降频至 60s、网络刷新降为 60s 续期（保持代理快照不过期，隐私窗口不被误关），回前台恢复 30s 节奏（`onBackground`/`onForeground` 钩子挂在 `onStop`/`onResume`）。断开进行中的重连请求会在断开完成后自动执行。
- 设备要求：系统 WebView 须支持代理覆盖（Chromium glue 广播版本化 token `PROXY_OVERRIDE:3`）；不支持时本地代理不应用且 Tailnet 不可用，关于页诊断含"代理覆盖/特性数"行与 WebView 提供程序信息。
- 应用内下载与用户脚本请求：对内部域名/CIDR/Tailnet 地址使用同一本地 HTTP 代理；代理未连接或未就绪时拒绝请求，不回退直连。
- 安全：AuthKey 经 Android Keystore 生成的密钥（别名 `median_tailnet_authkey`）以 AES-GCM 加密后存入 app-private SharedPreferences（`allowBackup=false`）；密钥不绑定用户认证；存有 AuthKey 时启动静默自动重连，keyless 配置不自动启动、需手动批准；解密失败清空已存密文并按空值 fail-closed，由设置页重新录入；历史明文值在读取时自动迁移为密文。更高要求请使用 keyless 审批并在用后清除。`:private` 隐私窗口读取主进程发布的代理快照并应用同一本地代理；快照不可用时拒绝打开，避免绕过 Tailnet。代理端口不是应用身份边界：随机 loopback 地址只提高扫描成本，不能阻止已发现端口的同机应用。

## 边界

- 默认版：不加载 Tailnet 源码、不依赖 AAR、不改变现有体积限制。
- Tailnet 版 CI 候选：debug 支持 arm64 + amd64，且已校验签名、包名与双 ABI，可安装；release 候选暂不产出。
- Tailnet 版候选随 push CI 产出，仅 debug 可安装，不进入 GitHub Release。
- 源码来源、许可证和排除项见 [`PROVENANCE.md`](PROVENANCE.md)。
- 实施前门禁见 [`PHASE0_VERIFICATION.md`](PHASE0_VERIFICATION.md)。
- 页面来源判定：MagicDNS 单标签名和已配置的 split-DNS/子网规则视为内网页面，但不含 `0.0.0.0/0`、`::/0` 默认全流量；`*.ts.net` 可能与公共 Funnel 重叠，因此不作为内网页面，用户脚本/下载不会因此获得内网访问。
- 公共页面触发的用户脚本 XHR 和普通下载，只要目标落在本地/私有地址或 Tailnet 内网规则内（含 split-DNS 公网解析到内网的情况），一律拒绝；内网页面才可访问内网目标。

## 已知延后项（审计跟踪）

仓库已禁用 GitHub Issues，延后改进以本节跟踪，已解决项移入"已解决"小节：

### 已解决

- 结构：纯函数策略与 WebView 规则构建已拆出 `TailnetProxyRules`（CIDR/默认路由判定、域名/主机归一、bypass 规则与子网路由构建，全部无状态可单测）；`TailnetController` 仅保留节点生命周期/多线程编排并委托该纯策略模块。

- 体验：连接态保存新配置（控制面/主机名/AuthKey）时自动 stop+start 重连——配置未变不触发，变更经既有 pendingStart 机制挂起重连，与并发 teardown/用户断开互不破坏。
- 失败静默：`TailnetKeyStore.saveAuthKey`/`TailnetSettings.save` 返回写入结果；`TailnetController` 三个配置 setter 持久化失败时经 `setRuntimeError` 给出失败态反馈。
- 性能：来源校验对"非内网来源"结论加 30s/512 条负缓存，公网子资源不再逐个重跑 ~10s 节点 DNS；内网结论与回环测试路径不进缓存。
- 清理：控制面 URL 无点主机名（localhost 除外）纳入明文确认；`TailnetGatewayFactory.create()` 无参版删除，调用方显式 `create(null)`；`PROXY_OVERRIDE_REVERSE_BYPASS` 接线由 static_checks 与 instrumentation 断言锁死。
- DNS 分类：来源解析/`Resolve`/`QueryDNS` 的瞬态失败（超时/IO）保留 `E_TIMEOUT`/`E_IO` 码，不再误报 `E_DNS_NO_MATCH`，30s 负缓存因而不会把 DNS 抖动记成"该名字不存在"而误 403 内部来源；只有所有探测均应答且无记录才是权威否定。
- 代理旁路：`TlsInspector` 证书探测对命中 `shouldProxyHost` 的主机改走本地 Tailnet 代理（fail-closed，未连接即拒），消除最后一条未走代理判定的 Java 直连路径。
- 前后台：`onBackground`/`onForeground` 的 watcher 降频（5s↔60s）在断连态也生效，后台断连不再遗留 5s 轮询、回前台后不再卡在 60s。
- 镜像一致：全量代理模式 WebView 的 loopback bypass 由 `127.0.0.1`/`[::1]` 扩为 `127.0.0.0/8`/`::1/128`，与 `shouldProxyHost` 的 127/8 判定对齐；默认路由（全量/拆分半区）下 `shouldProxyHost` 对任意地址族（含 IPv6 字面量）返回 true，消除仅 v4 默认路由时 Java 直连 v6 的不一致。
- 恢复期：`recovering`/`error`（已连接）分支由 `clear` 改 `publishPending`，主进程恢复循环每 tick 刷新 pending 标记；私有窗口仅在"已应用代理且标记新鲜（≤60s）"时等待重建，否则 fail-closed 关窗，健康窗口不再被 10s guard 误杀。
- 脚本网络：GM_xmlhttpRequest 的本地判定先做纯字符串的 `isTailnetTargetLocal` 短路，MagicDNS 名不再白等一次系统 NXDOMAIN 才放行。
- UDP 双栈：UDP 句柄按节点自身地址族各绑一个 socket（`udp4`/`udp6`；tsnet 的 `udp` 会按绑定地址转成单一族），`SendTo` 按解析出的目标地址族选 socket，v6-only 目标不再必然失败；数据面重建同样按族重绑。
- 代理错误可诊断：普通 HTTP 转发在上游写失败/读响应失败（含 upgrade 路径）时向客户端回写 502，不再只给裸 EOF。
- 解析延迟：`resolveForProxy` 并发查询 A/AAAA（A 优先），v6-only 名称不再串行加倍等待。
- 代理覆盖幂等：`applyProxy` 与私有进程的 `TailnetProxyState.apply` 都用配置指纹去重，DNS/路由轮询未变、10s 私有窗口守护或新建 WebView 时不再重复 `setProxyOverride`（Chromium 每次重设都会重建网络栈并打断在途请求 → 内网页面加载中被斩白屏）；90s 快照仍按周期刷新，不误伤私有窗口。
- 空路由回退：合法但为空的路由快照（`[]`）也触发全量代理回退，反向 bypass 下共享子网目标不再因空 include 集直连。
- 连接反馈：Tailnet 设置面板在连接期间按状态变化静默刷新（最多 60s），连接完成即显示"已连接 · 代理端口 N"，无需退出重进；状态未变时不重建面板、不闪烁。
- HTTP 来源门禁放宽：顶层导航只需 `Sec-Fetch-Dest: document`（部分 WebView 构建不发送 `Sec-Fetch-Mode`）；内网页面的同源子资源凭 `Sec-Fetch-Site: same-origin` 放行，覆盖 `Referrer-Policy: no-referrer` 导致 Referer 为空的情况。`same-site` 不单独信任（split-DNS 内网名可能与公网兄弟子域同站），跨站/跨源子资源仍走 Origin/Referer 判定，公网页面借道依旧 403。另放行 WebView 由 App 主动发起的顶层导航：此类请求不携带任何 `Sec-Fetch-*`，以 GET + 无 Origin/Referer + 文档 Accept（text/html）+ 浏览器 UA（Mozilla/5.0 且含 AppleWebKit）识别——反向 bypass 可用的 WebView 中渲染器发起的页面请求必带 `Sec-Fetch-Site`（页面 JS 无法伪造/移除），Java 自带网络栈 UA 为 Dalvik 不会误放。
- 拒绝可观测：来源门禁 403 时经 `logf` 记录被判拒的 fetch 元数据（dest/site/mode 及是否存在 Origin/Referer、Accept 是否为文档、UA 是否浏览器，均不记录值）；主文档 403/502 时 WebView 侧 toast 提示；Tailnet 设置面板新增"代理诊断"行（当前模式 · 反向 bypass/全量及原因 · 路由条数），点击查看"Tailnet 网络状态"（已接受子网路由 + 节点在线/中继/通告路由，`GetProxyDiagnostics` 与 `ListRoutes` 同源快照）与最近代理日志（环形缓冲 200 行，展示最近 10 行，Go 侧已脱敏）；"复制日志"把模式摘要 + 网络状态 + 全部 200 行复制到剪贴板。
- 路由补取：连接完成后若 `ListRoutes()` 仍为空，按 1/2/5/10s 补取直至非空（RouteAll 在 `waitReady` 后才应用，首取可能竞态为空），之后交回 30s 常规链路。

