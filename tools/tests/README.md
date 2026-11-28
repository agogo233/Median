# tools/tests 运行约定

`tools/static_checks.sh` 中显式调用的脚本才是默认 CI 门禁；其他脚本只在具备额外输入、冻结对照版本或需要人工判读时运行。

## 默认 CI 门禁

- 已在 `tools/static_checks.sh` 中注册的 `*_behavior_test.js`：随 Android CI、Verify candidate 与 Tailnet candidate 执行；未注册的脚本见下方“手动或基准脚本”。
- `tailnet_network_policy_behavior_test.js`：Tailnet 来源策略回归，使用 fake `TailnetGateway`，不访问真实网络。
- `HomePageConfigSelfTest`、`LogoMarkupSelfTest` 等：由 `static_checks.sh` 直接 `javac`/`java` 执行。

## 手动或基准脚本（非默认门禁）

- `connection_hints_script_behavior_test.js`：需要外部传入 Java 可执行文件与已编译类目录。
- `homepage_behavior_test.js`：需要外部生成的目标脚本，默认仅做 `node --check`。
- `userscript_behavior_test.js`：需要外部生成的 userscript payload，未纳入默认检查。
- `media_probe_performance.js`、`rule_compile_benchmark.js`：性能对照基准，需要冻结的 before 产物，结果需人工判读。
- 未直接引用的 SelfTest：`BookmarkFolderStoreSelfTest`、`ConnectionHintsStoreSelfTest`、`DeviceProfileSelfTest`、`DownloadCenterPolicySelfTest`、`DownloadControlConcurrencySelfTest`、`DownloadFileTypesSelfTest`、`HexCodecSelfTest`、`HomePageHtmlSelfTest`、`MediaGateSelfTest`、`MediaRequestGateSelfTest`、`SiteSettingsStoreSelfTest`。这些用例保留为手工回归入口，不纳入默认门禁。
