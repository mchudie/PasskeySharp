# 阶段 3 实现与验证记录

本文件保留阶段 3 初次交付的 368 次测试快照；后续签名边界修复、浏览器/终端实测及候选包验收见 [preview.2 收尾记录](preview-2-review.md)。其中“未提交”“未打包”“UI 未操作”等描述是初次快照状态，不代表收尾结果。

- 日期：2026-12-02。
- 状态：实现及自动化验收完成，待维护者审阅；不进入阶段 4。
- 源码基线：`661f205e29b76f8dbc7a4afda88cd1db5925855d` 加本次尚未提交的阶段 3 工作区变更。可复核的文件 SHA-256 清单见本地 `artifacts/validation/phase-3/source-manifest.json`；不把基线提交冒充本次实现提交。
- 开发版本：`0.1.0-preview.2`，没有构建新 NuGet 包或执行发布。既有 preview.1 的包、符号与原验证记录保持不变。
- 平台：Windows `10.0.26300`、win-x64；SDK `11.0.100`、MSBuild `18.12.2`；测试运行时 `.NET 10.0.15` 与 `.NET 11.0.0`。RP demo 实际运行在 ASP.NET Core 10.0.15；不声称对 ASP.NET Core 11 的 RP 进程单独验收。

实现选择见 [ADR 0003](../decisions/0003-stage-3-vault.md)，运行和嵌入方法见 [演示指南](../stage-3-demo.md)。主包继续提供高级 SDK；可选 SQLite 实现含数据库、加密保护与本地密码 UV，没有拆出空包或额外接口程序集。

## 依赖与执行结果

新增 Microsoft.Data.Sqlite 10.0.15、BouncyCastle.Cryptography 2.7.0；SQLitePCLRaw 2.1.13 为传递依赖。独立 verifier 为 Fido2 4.3.3。各项目的 `packages.lock.json` 记录完整固定依赖和 content hash，许可补充在 [第三方声明](../../THIRD-PARTY-NOTICES.md)。

实际执行：

```powershell
dotnet restore PasskeySharp.slnx --locked-mode --verbosity minimal
dotnet build PasskeySharp.slnx -c Release --no-restore --verbosity minimal
dotnet test PasskeySharp.slnx -c Release --no-build --no-restore --logger 'trx;LogFilePrefix=phase-3-final' --results-directory artifacts/test-results/phase-3-final --verbosity minimal
dotnet list PasskeySharp.slnx package --vulnerable --include-transitive --format json
git diff --check
```

还原通过；Release 构建 **0 warning / 0 error**。测试最终结果：

| 测试项目 | net10.0 | net11.0 | 覆盖重点 |
| --- | --- | --- | --- |
| PasskeySharp.Core.Tests | 40/40 | 40/40 | 协议字节、授权、受保护凭据恢复/绑定 |
| PasskeySharp.IntegrationTests | 110/110 | 110/110 | 既有 SDK/Fido2、上下文、输入及拒绝路径回归 |
| PasskeySharp.Storage.Tests | 34/34 | 34/34 | 保险库、密码 UV、真实 RP/进程、故障与秘密检查 |
| 合计 | **184/184** | **184/184** | **368 次执行，0 失败，0 跳过** |

Rider 对新增/修改的核心存储和 demo 主要文件未返回 error 级诊断；编译/测试结果作为正式依据。依赖漏洞查询成功，NuGet.org 返回结果未列出当前锁定依赖的已知漏洞；这不是安全审计证明。

本地证据目录：

- `artifacts/validation/phase-3/summary.json`：运行环境、TRX 汇总、KDF 测量、旧产物 hash。
- 同目录 `build.log`、`tests.log`、`dependency-audit.json`。
- 同目录 `restart-1.json`、`restart-2.json`、`secret-scan-1.json`、`secret-scan-2.json`，从最后两次完整闭环复制，分别保留实际 PID/credential ID 和扫描文件名。
- 同目录 `kdf-net10.json`、`kdf-net11.json`。
- `artifacts/test-results/phase-3-final/`：6 份最终 TRX；`artifacts/phase-3-tests/`：隔离测试数据库、RP 日志与原始证据。

`artifacts` 不入 Git，包含可丢弃测试数据与测试 TLS 证书；摘要和文档不保存 passkey 私钥或密码。重新运行会生成新 PID、随机 ID、目录和计时。

## P01–P12 验收对应

| 编号 | 结果 | 实际证据与边界 |
| --- | --- | --- |
| P01 | 通过 | `BothProcessesRestartAndOriginalCredentialsLoginAcrossAccountsAndRps`：真实 Kestrel HTTPS、Fido2、cookie 登录；注册客户端退出，RP 重启，新客户端解锁同库，用同 ID 登录。两个账号及第二个 RP 均通过 |
| P02 | 通过 | 错密码、未解锁、missing file、CreateNew 已存在均拒绝；原库 hash 不变，不创建/覆盖新库；空闲超时实际清理 session |
| P03 | 通过 | 测试中解密得到本次随机 PKCS#8，只在内存中生成 raw/base64/base64url 检测串；扫描 DB/WAL/SHM、RP DB、实际 RP 日志、响应/异常与隔离目录的所有文件。密码检查 UTF-8/UTF-16LE；零命中。额外确认 vault 中没有明文 RP/账号/credential ID |
| P04 | 通过 | metadata/secret 的 ciphertext 与 GCM tag 分别翻位，record_id 修改，header salt/KDF/version 修改，Core 的错误 key/context 和混配 envelopes 均拒绝；不重建或“修复”凭据，认证数据损坏锁库 |
| P05 | 通过 | read-only SQLite 拒绝写入；真实 `SQLITE_FULL`（内部测试 page quota 触发，非填满宿主磁盘）及提交前注入 I/O 异常/取消都回滚，原凭据可用，注册不会返回成功 |
| P06 | 通过 | 父测试进程在 writer 的 BeforeCommit / AfterCommit 检查点真正 Kill 子进程；重新打开验证旧记录或已提交新记录，恢复后的原密钥可签名。提交后响应丢失不等于回滚 |
| P07 | 通过 | 同库并发任务、三个独立写进程保留各账号；确认期间另一连接插入 exclude 凭据，保存事务最终拒绝；跨 RP 候选隔离及发现式账号选择分别覆盖 |
| P08 | 通过 | 注册和跨进程/重启断言的 counter 均为 0；注册 flags=77 (UP/UV/BE/AT)、断言 flags=13 (UP/UV/BE)，BS=0 |
| P09 | 不适用 | 既定设计选择固定 0，不实现递增 counter；本项不是被跳过的失败测试，也不宣称回滚检测 |
| P10 | 通过 | 改密后同一凭据通过独立 verifier，旧密码失效、原实例锁定、另一打开实例失效；提交失败仍可用旧密码恢复；原有更高 KDF 成本不会被默认参数降低 |
| P11 | 通过 | 实际 RP 拒绝 replay、expired、wrong session；错会话不消耗正确会话的 challenge。另验证 CSRF 拒绝和未登录用户不能给既有账号追加凭据 |
| P12 | 通过 | 用户确认期间删除或替换所选凭据，SDK 再读时以 CredentialChanged 拒绝；lock→unlock 也不能复用旧授权/旧 store view |

附加检查：终端 Consent 与 VaultUserInteraction 的组合确实执行密码验证，不把 `yes` 当作 UV；prompt 返回的密码数组被清零。错误 UV 密码拒绝注册并触发本实例重试退避。Argon2id 计算通过 [RFC 9106 §5.3 标准向量](https://www.rfc-editor.org/rfc/rfc9106.html#section-5.3)。

## 实际重启证据样例

最终一次闭环的 `restart-1.json` 记录：

| RP / 账号 | 注册 Client PID | 登录 Client PID | credential ID 一致 |
| --- | --- | --- | --- |
| localhost / alice | 32744 | 12032 | 是 |
| localhost / bob | 10772 | 48760 | 是 |
| example.net / alice | 52508 | 51872 | 是，与 localhost 的 alice 不同 |

RP 也退出并由新 PID 启动；对应 ready 文件和 RP 日志在 `secret-scan-1.json` 列出。每个登录调用 `/api/me` 得到认证成功，并验证账号和 credential ID。RP 不引用认证器项目，不接收本地保险库密码；签名由新客户端进程从持久化密文恢复。

自动化合成了 UP/consent，以便无人值守测试；密码 KDF、AES 解密、ECDSA、网络会话、SQLite、公钥验证均为真实执行。人工终端输入和浏览器点击未在本轮逐项操作；页面只做了 HTTPS 获取/内容 smoke check。因此这里验收的是实际 SDK→独立 RP 协议闭环，不是浏览器原生 Passkey 接入或手工 UI 全路径验收。

## KDF 测量与实现修正

最终 Release 回归中的单次观测，默认 `Argon2id v1.3 / 64 MiB / t=3 / p=4`：

| 运行时 | 创建保险库 | 解锁 | 单次 UV 验证 |
| --- | --- | --- | --- |
| .NET 10.0.15 | 713.8 ms | 315.1 ms | 189.0 ms |
| .NET 11.0.0 | 295.8 ms | 272.7 ms | 229.7 ms |

这是同时运行测试的本机观测，包含调度/JIT/建库等成本，不是稳定延迟、跨平台基准或生产性能承诺。实际宿主需在其硬件上评估密码交互成本。

实现期间发现并修复：等待 gate 取消时密码拷贝的清理、锁库后重解锁仍复用旧批准的风险、空闲计时器的竞态、改密默认参数可能降低已有成本、以及 Windows Schannel 无法加载 ephemeral TLS 私钥。最后一项按 [Microsoft 的说明](https://learn.microsoft.com/en-us/dotnet/core/extensions/sslstream-troubleshooting#handshake-failed-with-ephemeral-keys)在 Windows 使用不含 PersistKeySet 的默认加载，RP 正常退出时 Dispose；测试不用全局忽略证书错误，而是匹配测试证书指纹与主机名。

## 发布产物与工作区

本阶段没有执行 pack、NuGet upload、Tag 修改或 GitHub Release。原 OIDC 发布工作流、发布说明与 eng/pack-preview.ps1 保持原状。旧产物 SHA-256 再次核对一致：

| 文件 | SHA-256 |
| --- | --- |
| PasskeySharp.0.1.0-preview.1.nupkg | CC60E567626C46D3BDDE83DBD251C2901AE0135468A39FACFA83CC469D8C41FE |
| PasskeySharp.0.1.0-preview.1.snupkg | D15B612A1CC7F9EC44751A0A6D4F7D43BC27F7412D02F7E3F6D92470775DC748 |
| 原 verification.json | 76EB7B8BF2DBEFC0DB46C632FEDB255723063DFC417EAF4A3714022EDE2F940C |

新适配器目前没有独立 NuGet 产物，不能把旧 preview.1 的安装/SourceLink 验证当成阶段 3 包验证。本轮变更留在工作区供审阅，未提交/推送。

## 已知限制与下一步

仍为早期开发预览；只验证 Windows x64。Linux、macOS、原生浏览器接入、手工 UI 全路径、AOT/trimming/WASM、恶意 SQLite 文件 fuzz、外部安全审计与 FIDO 认证尚未完成。密码保护不能阻止有进程访问权的攻击者、系统转储、整库旧快照回滚/删除或弱密码离线猜测；本实例退避可被新实例绕过。改密不销毁攻击者持有的旧副本。内存擦除是尽力而为。

格式 v1 暂无迁移、备份、恢复和密码重置；不要使用此预览保存不可丢失的正式账号凭据。SQLite 为记录级加密，大小/数量等流量信息可见；同步 I/O 与 KDF 不保证立即响应取消。签名读取后的外部删除/改密无法撤回已产生响应。demo RP 仅用于本地验证，不承担生产账号管理或长期数据清理。

建议先审阅本记录与格式/生命周期决策，按指南人工走一次终端和网页闭环，再确定是否准备阶段 3 的新预览包。后续阶段 4 按既定计划评估第二独立 verifier、算法扩展和加密备份导入；本阶段没有提前实现这些功能。
