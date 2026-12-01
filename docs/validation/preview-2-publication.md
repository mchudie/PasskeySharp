# 0.1.0-preview.2 发布记录

日期：2026-12-02。发布以 candidate.1 的已验收实现为基础；发现的发布阻断问题在上传前修复，并重新验证实际产物。

## 首次托管运行发现的问题

[运行 #2](https://github.com/mchudie/PasskeySharp/actions/runs/46765216272) 从 e4aa1e3 构建；它与原候选 f902063 的产品源码树相同。构建通过，但强杀进程后重开保险库的测试出现 SQLite I/O 错误，发布 job 被自动跳过，没有上传任何包。

本地重复原测试成功复现，捕获扩展码 **1546 / SQLITE_IOERR_TRUNCATE**。实际原生引擎为 SQLite 3.53.3，与上游已确认的 [Windows WAL 共享内存映射重开问题](https://sqlite.org/forum/info/ba7afbd0e81501118563617430fe06d0aca052e55ece2b0d457f8e16fcf85bba)一致：进程退出时，锁可能先于共享内存映射释放，下一连接截断 shm 失败。上游维护者给出修复 7c103a0b7d。

新增 Windows 专用回归用例，显式保留无 SQLite DMS 锁的 shm 映射后重开数据库：旧依赖稳定失败。升级为 SQLitePCLRaw.bundle_e_sqlite3 **3.0.5**，明确要求原生 `SQLite` **3.54.1**，新回归和原强杀测试均通过。采用维护者提供的原生包，未自行补丁 SQLite、未删除 WAL/shm、未吞掉 I/O 异常、未绕过测试。3.54.1 还包含 [3.54.0 后续修复](https://sqlite.org/changes.html)。SQLitePCLRaw 许可仍为 Apache-2.0，SQLite 包的 LICENSE.txt 声明 public domain。

适配器与 RP demo 更新依赖和 lockfile；主包不引入 SQLite，保险库格式、ES256 实现、授权策略和高级 API 不变。包消费测试增加实际原生版本检查。原 candidate.1 保留原始字节作为历史依据，不再作为可上传产物。

## 授权及源码可获取性

第二次发布尝试 [运行 #3](https://github.com/mchudie/PasskeySharp/actions/runs/46766841807) 已通过 SQLite 缺陷回归，但一个完整闭环用例在测试 RP 的 15 秒冷启动等待中超时，未进入 WebAuthn 验签；上传仍被阻止。为适应共享 runner，发布测试改为按 TFM 顺序执行，存储测试最多并行两个 collection；显式并发写入测试仍保留内部并行。仅测试 RP 启动等待改为 60 秒，超时输出有界诊断；产品授权、challenge 与操作超时均未修改。

f902063 与 e4aa1e3 已推送。原候选 PDB 的 24 个产品源码文件在线下载均为 HTTP 200，SHA-256 与 PDB 匹配；记录为 `artifacts/validation/0.1.0-preview.2/sourcelink-online-candidate.json`。

NuGet 的 mchudie 账户现有 Active 策略 PasskeySharp-GitHub 已限定两个精确包名并允许新包/版本，保留 repository、publish-nuget.yml 与 nuget 环境限制。运行和上传继续复用现有 OIDC 流程，无长期 API key。

## 实际上传结果

[运行 #4](https://github.com/mchudie/PasskeySharp/actions/runs/46767627787) 成功完成构建、测试、六组包消费、OIDC 认证和四个文件上传。实际发布源码提交为 **436ea8ad7c57d863d700b145394cd4183ed41cae**。候选基础 f902063 的产品 C# 源码未改变，新增的是修复后的原生依赖、回归用例和 CI 调度调整。原 candidate.1 字节保持不变，未上传。

托管构建 0 warning / 0 error；Core 40、Integration 110、Storage 43，两个 TFM 共 **386 次通过、0 失败、0 跳过**。主包独立安装没有 SQLite/BC；适配器的实际原生版本为 3.54.1，PackageReference 的新进程恢复认证通过。

2026-12-02 07:17（Asia/Shanghai），NuGet 先后确认接收两个 nupkg 和两个 snupkg。两包所有者均在 NuGet.org 页面核实为 mchudie；现有 nuget 环境和 Trusted Publishing 策略成功完成 OIDC token 交换，无长期 NuGet API key。上传成功和公开索引完成是两个状态。

以下是 **上传前** 文件的 SHA-256（NuGet 后续添加仓库签名可能改变 nupkg 整体 hash）：

| 文件 | SHA-256 |
| --- | --- |
| PasskeySharp.0.1.0-preview.2.nupkg | B5D5BF4CE2D2FCDA92FD864CEF6C1AEF8B8541C51F6AC5BA132CF7678A2CB927 |
| PasskeySharp.0.1.0-preview.2.snupkg | 26B05FA190D393DEDE49B2CCA936436E023EE051ED48EB0B30DA6E0216891DF9 |
| PasskeySharp.Storage.Sqlite.0.1.0-preview.2.nupkg | F1A1151DFFA08EF034518E1B363721CCF70F9B87F756AD3EA5D4F1809686DE07 |
| PasskeySharp.Storage.Sqlite.0.1.0-preview.2.snupkg | 825F5B8501FCB203000986D9D3A2364E465D1DEDB970396567BBF88813C6BAE7 |

已下载并核对 GitHub artifact 15549768308，ZIP SHA-256 为 `D76D7B45230E45E96556DDAAEA87FFB1A1FF1C56670717F49D2320A60D0CE000`。解包后的四个文件与工作流 verification.json 一致，来源提交也一致。实际上传包的 24 个产品源码文件在线获取均为 HTTP 200，SHA-256 与各自 PDB 匹配。

本地上传证据：`artifacts/validation/0.1.0-preview.2/published-run-4/packages/`、`ci-run-4-success.log`、`upload-success.log`、`sourcelink-online-uploaded.json`。

## NuGet.org 安装验证

2026-12-02 07:23（Asia/Shanghai）已完成正式源验收。三个新建独立项目目录分别使用空的 `.packages` 缓存；NuGet.Config 只配置 `https://api.nuget.org/v3/index.json`，清除 fallback sources，不配置本地包源。每个缓存的 `.nupkg.metadata` 也核对了实际源地址。

| 场景 | net10.0 | net11.0 |
| --- | --- | --- |
| 只引用 PasskeySharp，实例化 SDK、检查完整依赖图 | 通过，无 SQLite/BC | 通过，无 SQLite/BC |
| 主包 + 独立 Fido2 verifier 的注册、allow/discoverable 认证、拒绝及篡改检查 | 通过 | 通过 |
| 只引用 SQLite 适配器 + verifier，创建保险库、保存凭据、新进程恢复并登录 | 通过 | 通过 |

SQLite 消费程序的注册/登录 PID：net10.0 为 17884/60024；net11.0 为 51836/56832。每对进程保持原 credential ID，均实际加载 SQLite 3.54.1，没有重新注册。六组消费检查全部通过。

下载包与工作流上传包逐项比较，除 NuGet 新增 `.signature.p7s` 外，所有 ZIP 条目及内容均一致。两包均通过 `dotnet nuget verify --all`，签名类型为 NuGet.org Repository。**以下为正式下载包的 SHA-256**，因此不同于上传前的 unsigned nupkg hash：

| 包 | NuGet.org 下载 SHA-256 |
| --- | --- |
| PasskeySharp 0.1.0-preview.2 | 54E03D0C93980F898B7B33DDCAB06E366FC1641A7AB1EB960975F5D9D630D1F1 |
| PasskeySharp.Storage.Sqlite 0.1.0-preview.2 | D2F06B00F9FFCAEFC2B0656FF5505CEB0C3295CD60E7F680EB3E52C106AFC50B |

正式页面：[PasskeySharp](https://www.nuget.org/packages/PasskeySharp/0.1.0-preview.2)、[PasskeySharp.Storage.Sqlite](https://www.nuget.org/packages/PasskeySharp.Storage.Sqlite/0.1.0-preview.2)。最终刷新时两包页面的待验证/待索引提示均已消失；上述安装成功以实际 PackageReference restore/run 为准。两个符号包上传均已得到 NuGet 成功响应；本轮没有另外进行 IDE 远程符号调试会话。

证据：`artifacts/validation/0.1.0-preview.2/nuget-org-69820c77096d45e6a1e08a9896d43beb/verification.json`（SHA-256 `603EBAF12234971972A675A48F28385D20E4E386519AEB6E8E2B244F0E89DD3C`）、该目录六份消费者 JSON、`postpublish-install.log`。实际执行脚本位于同级 `publication-tools/verify-nuget.ps1`，复用仓库中 `eng/package-consumer` 的独立消费者。

本次未进入阶段 4，仍为早期预览，不宣称生产可用。实际平台范围保持 Windows x64 / .NET 10、11；其他操作系统、浏览器原生集成、FIDO 认证及外部安全审计不因发布而自动成立。原 candidate.1 及历史发布产物未被重写。
