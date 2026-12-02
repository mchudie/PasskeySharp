# 0.1.0-preview.3 发布与正式源验证记录

- 日期：2026-12-02（Asia/Shanghai）。
- 实际发行源码：**428f48783a2d140edad4f37e57bc66db05a8e25b**。
- Tag：[v0.1.0-preview.3](https://github.com/mchudie/PasskeySharp/tree/v0.1.0-preview.3)，固定到上述源码。
- [GitHub 预览 Release](https://github.com/mchudie/PasskeySharp/releases/tag/v0.1.0-preview.3)：已公开，prerelease=true，未标为稳定 latest。
- NuGet：[PasskeySharp](https://www.nuget.org/packages/PasskeySharp/0.1.0-preview.3)、[PasskeySharp.Storage.Sqlite](https://www.nuget.org/packages/PasskeySharp.Storage.Sqlite/0.1.0-preview.3)。

## 审阅与候选来源

阶段 5 最终审阅及修复见[审阅记录](preview-3-review.md)。发行实现提交为 03d921e，随后两个最小修复分别为：184c43b 显式安装锁定的 Python 解释器；428f487 让集成测试轮询遵守真实 API 限流。后两者没有放宽产品授权、限流或期限，也没有增加功能。

| 运行 | 结果 |
| --- | --- |
| [#5 · 仅验证](https://github.com/mchudie/PasskeySharp/actions/runs/46857210628) | 在解释器准备阶段停止，未打包/上传；修复 CI 冷启动缺少 Python 3.14.9 |
| [#6 · 仅验证](https://github.com/mchudie/PasskeySharp/actions/runs/46859068678) | 构建通过，测试夹具过密轮询触发 429；改为 500 ms，保持产品 300/minute 限额 |
| [#7 · 候选验证](https://github.com/mchudie/PasskeySharp/actions/runs/46860944030) | 完整回归、六组实际 PackageReference 消费、包内容/符号和 OIDC 认证全部通过；不上传 NuGet |
| [#8 · 正式发布](https://github.com/mchudie/PasskeySharp/actions/runs/46862521592) | 同一源码重新构建并完成全部验证，成功上传两个包和两个符号包 |

#7 和 #8 的源码均为 428f487。两次构建的 ZIP 文件整体 hash 不同，但解压逐项比较四个包，条目集合和每个条目的内容均一致。实际发行记录仍采用 #8 的文件，而不沿用候选 hash。

两个成功运行均为构建 **0 warning / 0 error**，Core 53、Integration 190、Storage 72，各在 net10.0/net11.0 执行：**630 次通过，0 失败，0 跳过**。三类独立消费者各在两个运行时通过，共六组；主包边界包含不引入 SQLite、ASP.NET Core 或其 shared framework。

## 发布授权与实际上传

复用原 publish-nuget.yml、nuget 环境和 Trusted Publishing。两个 NuGet ID 的官方 owner 页面均核实为 mchudie；候选和正式运行均成功交换 OIDC token，无长期 API key、无新包名或扩大权限。

2026-12-02 **18:41:06–18:41:07**，NuGet 接收主包、主包符号、SQLite 包及其符号。上传成功与公开索引分开验证，没有把随后暂时的 404 当成已完成安装。GitHub artifact **15594941224**，ZIP digest `BCF72DA336F4D08A0818D8227ACA6A85388704EE1FBD616BCEC4442C9371359F`。

以下为实际上传前的文件 SHA-256，也是 GitHub Release 附件对应的 hash：

| 文件 | SHA-256 |
| --- | --- |
| PasskeySharp.0.1.0-preview.3.nupkg | DE73D5496D5E260CD129897ACF684C82A27C06B816BFD944F077342DEE08E036 |
| PasskeySharp.0.1.0-preview.3.snupkg | 0EE3AFA4FB4B1993A548D84F3B2B905D8FCA8A9643AEAFA94902044E0F17ECB2 |
| PasskeySharp.Storage.Sqlite.0.1.0-preview.3.nupkg | 4F3D26EEF350F76F872668DBDDB6EFD243DCA9DF3165F05BBFF61AB0F531A67D |
| PasskeySharp.Storage.Sqlite.0.1.0-preview.3.snupkg | 022FADF24F3BC14C37A59B0D29E30B989E48EE082C8C4614FC78F3BB4BAE07C9 |

本地正式产物位于 `artifacts/validation/0.1.0-preview.3/publish-run-8/packages/`；GitHub Release 仅附四个发行文件和 SHA256SUMS.txt，不附内部验证日志、研究资料或测试项目。

## NuGet.org 隔离安装与内容验证

消费者使用各自空的 .packages 缓存；NuGet.Config 只包含官方 `https://api.nuget.org/v3/index.json`，清除 fallback sources，未配置本地产物源。检查 .nupkg.metadata 的实际源地址。

| 场景 | .NET 10.0.15 | .NET 11.0.0 |
| --- | --- | --- |
| 仅主包安装、实例化和依赖边界 | 通过 | 通过 |
| ES256/RS256/Ed25519 注册、allow/discoverable 认证、篡改拒绝 | 通过 | 通过 |
| SQLite 保存、退出进程后恢复登录、另一个进程导入备份并登录 | 通过 | 通过 |

SQLite 实际 native 版本为 3.54.1。注册/登录/备份恢复 PID 分别为 net10.0 的 **66016/12772/56848**、net11.0 的 **18808/7032/13140**；每组均保持原 credential ID，通过独立 RP 验签。

本机 SQLite 还原曾停滞在依赖解析阶段且未产生该消费者缓存。仅停止已核实属于本任务的还原进程，以同一官方源/隔离目录禁用并行还原和构建服务器后，26 秒完成还原；未关闭漏洞查询或更改依赖，保留此前已通过的主包结果。随后两个 SQLite 消费场景、负载和签名校验全部完成。

官方下载的包包含 NuGet 新增的仓库签名，整体 hash 因此与上传前不同。除 `.signature.p7s` 外，逐项比较全部 ZIP 条目及其内容，与 #8 上传包一致；两包均通过 `dotnet nuget verify --all`，签名类型为 NuGet.org Repository。

| NuGet.org 下载包 | SHA-256 |
| --- | --- |
| PasskeySharp 0.1.0-preview.3 | BC9F44894C307DBD5F986BE730CBEA281BB4D016D0609AC04380DCF66CF6B189 |
| PasskeySharp.Storage.Sqlite 0.1.0-preview.3 | 0EB560851C680C8205ACC7E04E7ADE372EA93219DC12B523ADA45494E1A747E7 |

证据：`artifacts/validation/0.1.0-preview.3/nuget-org-66a04ecf36ea4b2e93200774f605d2f5/verification.json`、六份消费 JSON、sqlite-restore-retry.log 和 official-verification-completed.log。验证使用实际 PackageReference，不是 ProjectReference。

## SourceLink 与符号服务器

从正式包的 portable PDB 读取 SourceLink 映射并逐个在线下载：主包 **18** 个、SQLite **12** 个产品 C# 文档，合计 **30** 个，均 HTTP 200，SHA-256 与 PDB 匹配，URL 固定到发行提交 428f487。候选与实际上传包分别执行过该检查。

两个 snupkg 均有 NuGet 上传成功日志；另外从 `https://symbols.nuget.org/download/symbols` 按 DLL 内的 portable PDB GUID 和 checksum 请求实际 PDB，均 HTTP 200，逐字节等于 nupkg/snupkg 中的 PDB：

| PDB | SHA-256 |
| --- | --- |
| PasskeySharp.pdb | 396530B2E474B8DC7546FE5AF56A9E4579CDB412349575AEBB24B2073D8CE977 |
| PasskeySharp.Storage.Sqlite.pdb | 1387BDE817AE4D706E258C75999723FC0F6CE91C17A5A237605FA37F0F80C4BF |

这验证了在线源码和符号内容，不宣称另外进行过 IDE 交互调试。证据为 publish-run-8/sourcelink-online.json、symbols-online.json。

## 发行范围与已知限制

NuGet 仅两个 SDK 包。API 宿主和 Python 示例随上述 Tag 的仓库源码提供，不是另一个 NuGet 包、安装器或跨平台二进制发行；研究/测试保留在开发源码中，不进入 NuGet 负载或产品符号。主包 MIT 原创代码与 MPL-2.0 PSL 数据、第三方许可声明均已检查。

仍为早期预览，不宣称生产可用。实际验证限于 Windows x64：SDK .NET 10/11，独立 HTTPS 宿主 .NET 10 及双运行时集成管线。Linux、macOS、Docker、AOT、浏览器 provider、CTAP2、FIDO 认证、外部安全审计未由本次发布验证；未开始下一阶段。

后半程已按维护者要求改用 GitHub CLI：gh 2.106.0、mchudie 现有授权，使用 CLI 查询运行、下载产物、维护 Tag/Release。没有新增 Secret 或修改环境权限。
