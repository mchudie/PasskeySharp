# 阶段 4 最终审阅与本地提交记录

- 日期：2026-12-02。
- 范围：从 `5972031f51b80b9a38516553e4cb73b97ab95568` 起的全部阶段 4 变更，以及本次审阅修复；本记录随阶段 4 本地 Git 提交保存。
- 版本：`0.1.0-preview.3` 开发源码，仍为早期预览，不宣称生产可用。
- 结论：本次审阅范围内无未解决的阻断问题，可以提交本地 Git。没有推送远端、创建发行 Tag、构建或发布新 NuGet 包，也没有进入阶段 5。
- 首轮实现、C01–C12 对照与实际终端操作证据见[首轮验收记录](phase-4-results.md)。该记录中的 482 次测试是历史快照；本次最终结果为 496 次。

## 审阅范围与结果

审阅了三算法协商与签名、COSE/SPKI/PKCS#8 编码、受保护凭据恢复、Client/Authenticator 职责及授权边界、扩展拒绝语义、SQLite v1→v2 升级、加密备份及冲突导入、BS 状态、会话失效、CLI、独立验证器、包消费程序、锁定依赖和发布脚本变更。

高级 SDK 继续使用 RegisterAsync / AuthenticateAsync / ToJson。原有公共构造函数保留；主包保持一个实现程序集，仅新增 BouncyCastle 作为 Ed25519 基础设施，SQLite 仍为可选适配器。没有新增任意消息签名、明文私钥导出或自动批准入口。

备份导入先验证全部内容，再在单一数据库事务中合并；不同密钥或账号绑定冲突导致整批回滚。导出文件发布与数据库 BS 提交不能跨资源原子完成：文件已发布但提交未确认时，保留文件并返回 BackupStateNotRecorded。这是已实现并验证的恢复边界，不把它描述成全局事务。

## 发现与修复

| 问题 | 修复 | 定向验证 |
| --- | --- | --- |
| 管理调用在等待内部门锁后才取得当前 session。若排队期间完成锁库及重新解锁，旧调用可能借用新会话继续执行 | ExportBackupAsync、ImportBackupAsync、MarkBackupsUnavailableAsync、UpgradeAsync 和 ChangePasswordAsync 在等待前捕获 session，链接其取消 token；取得门锁后复核 epoch | ManagementQueueTests 对五种操作复现原问题；修复后锁库/重新解锁使旧调用取消或拒绝，不生成导出文件、不恢复已删除凭据、不改密 |
| 导出临时文件创建失败后，清理逻辑不能区分该文件是否由本次操作创建 | 抽出内部 BackupFileWriter，只有 CreateNew 成功后才持有清理责任；导出层只清理成功接管的临时文件 | BackupFileTests 验证同名既有文件内容保持不变、提前取消不创建文件 |

两类定向回归共 7 项，在 net10.0、net11.0 分别通过；随后包含在最终全量测试中，不重复累计。另统一了新代码的一处局部函数命名，并补充调用时会话绑定、受信备份目录和改密后仍需重新解锁的文档说明。

原有“密码验证完成后、实际签名前发生锁库/改密/重新解锁/删除”的签名租约回归继续通过；管理调用修复没有改变签名的授权检查与提交顺序。

## 最终执行结果

实际平台为 Windows x64，SDK 11.0.100，运行时 .NET 10.0.15 / .NET 11.0.0。锁定 Python 环境为 Python 3.14.9、python-fido2 2.2.1、cryptography 50.0.2。

```powershell
uv sync --locked --project eng/python-verifier --link-mode copy
dotnet restore PasskeySharp.slnx --locked-mode
dotnet clean PasskeySharp.slnx -c Release --verbosity quiet
dotnet build PasskeySharp.slnx -c Release --no-restore
dotnet test PasskeySharp.slnx -c Release --no-build --no-restore -p:TestTfmsInParallel=false --logger "trx;LogFilePrefix=phase4-review" --results-directory artifacts/validation/phase-4/final-review/test-results --blame-hang-timeout 90s
```

干净 Release 构建：**0 warning / 0 error**。

| 测试项目 | net10.0 | net11.0 |
| --- | --- | --- |
| PasskeySharp.Core.Tests | 53/53 | 53/53 |
| PasskeySharp.IntegrationTests | 123/123 | 123/123 |
| PasskeySharp.Storage.Tests | 72/72 | 72/72 |
| 合计 | 248/248 | 248/248 |

**496 次通过，0 失败，0 跳过。** 包含 Fido2.NetLib 与独立 python-fido2 对 ES256、RS256、pure Ed25519 的实际注册/认证验签、三算法备份后新进程恢复、真实 preview.2 旧库升级、密码与会话边界、错误输入、事务故障和秘密扫描。

Rider 对重点修改文件未报告 error；捕获变量的提示已结合 await、门锁和资源生命周期人工检查，其他提示为代码风格建议。PowerShell 打包脚本及工作流内 5 个脚本块通过语法解析；发布工作流仍仅由 workflow_dispatch 手动触发，未执行远端运行。Git diff 空白检查通过。

重新计算已发布 preview.2 的主包、SQLite 适配器及两个符号包 SHA-256，四项均与原发布 manifest 一致。本次没有生成新发行产物。包消费程序的阶段 4 更新在首轮验收中做过两个 TFM 的独立工程编译检查；**没有将其描述为新版实际 NuGet PackageReference 安装验证**。

本地证据目录为 `artifacts/validation/phase-4/final-review/`：还原/构建/测试日志、6 个 TRX、静态检查及旧包哈希结果、最终 summary.json 和源码 SHA-256 清单。提交后在本地 summary.json 记录实际 commit；这些运行产物由 .gitignore 排除，仓库保留本审阅记录与可重复执行的测试。

## 保留的限制

本次没有重新执行首轮已记录的交互式终端演示；相应代码路径由最终全量回归覆盖。Linux、macOS、AOT/trimming/WASM、远端 CI、新版 NuGet 安装和在线 SourceLink 尚未验证；只有本地提交，不能声称该提交已可在线取源。

仍无外部安全审计或 FIDO 认证。备份是项目自有格式；密码遗失不可恢复，外部副本不能全局撤销，也不保证检测整库回滚。可信宿主负责管理同意、客户端上下文及备份目录；进程内私钥擦除仍为尽力而为。

后续是否推送、准备候选包、发布或进入阶段 5，均由维护者另行安排。本次仅完成阶段 4 最终审阅、修复、回归与本地提交。
