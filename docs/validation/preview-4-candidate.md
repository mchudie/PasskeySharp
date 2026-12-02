# 0.1.0-preview.4 本地候选包验证

这是本地候选阶段记录。后续真实业务实验与正式发布已完成，实际发行提交和包哈希见 [preview.4 发布记录](preview-4-publication.md)。

- 日期：2026-12-02。
- **包的源码提交：`6f369228e77e23a2aee0d80638bf3d4724f79395`**。
- 版本：`0.1.0-preview.4`，本地候选，未上传 NuGet、未创建发布、未 push。
- 定向审阅：[passkey-data-final-review.md](passkey-data-final-review.md)。
- 机器可读结果：[preview-4-package-verification.json](preview-4-package-verification.json)。

本记录在候选源码之后提交。产品代码、示例及消费 C# 代码与上述提交一致；收尾另将已验证的串行还原设置固化到打包脚本，不重新生成或改写本次候选包。

## 源码验证

候选提交前完成定向修复和完整回归，打包流程又从干净提交执行锁定恢复、Python 固定向量、Release 构建和全量测试。

| 测试集 | net10.0 | net11.0 |
| --- | ---: | ---: |
| Core | 77 | 77 |
| Integration | 190 | 190 |
| Storage | 98 | 98 |
| 合计 | 365 | 365 |

两运行时共 **730 通过，0 失败，0 跳过**。构建 0 warning / 0 error。原有 SDK、SQLite、整库备份/升级、本地 API 和 Python 验证器均在回归中。Python 另核对四种密钥配置 × 三种 PasskeyData 形式的核心、AEAD 和公钥一致性。

## 实际 NuGet 包消费验证

使用实际生成的 nupkg、PackageReference、明确 package source mapping 和各自空的 `.packages` 缓存。没有用 ProjectReference 的结果代替包验证。此前消费程序的 ProjectReference 预编译只用于发现编译错误，不计入下表。

| 场景 | net10.0 | net11.0 | 核对内容 |
| --- | --- | --- | --- |
| main-only | 通过 | 通过 | 仅主包；新增 PasskeyData API 存在；不引入 SQLite、ASP.NET Core、Open XML |
| main | 通过 | 通过 | 三算法注册、账号字段提交、三种保护形式、新进程新 challenge、原公钥验签、认证不写回、错误材料与篡改拒绝 |
| sqlite | 通过 | 通过 | 三个单凭据导出 API、单凭据幂等导入、单独 BS 管理、原整库备份/恢复和进程持久化 |
| example | 通过 | 通过 | 将同一份示例代码改为引用实际包后重新编译，业务数据库与 CSV/XLSX 输出、XLSX 导入新库、认证 |

共 **8 组实际包消费通过**。主包单凭据流程包含 18 个新认证进程（3 算法 × 3 形式 × 2 运行时），先删除原账号记录，再使用导出的单条凭据和新的 RP options 认证。原 RP 公钥保持不变。未加密恢复不提供密码或业务密钥；认证适配器不提供保存回调。

SQLite 实际 native 版本为 3.54.1。两个包中的 README/XML 新 API 文档、许可、条目白名单、PDB、SourceLink 提交映射和嵌入源码校验通过。主包 21 个、SQLite 包 13 个产品源码与提交中的 Git blob 一致。加载的 SDK DLL 与包内字节一致；四个完成消费的独立缓存里的 PasskeySharp 包及 SQLite 场景里的适配器包，其 SHA-256 均与候选产物一致。

## 产物

本地产物目录：`artifacts/packages/0.1.0-preview.4-candidate.1/`。

| 文件 | SHA-256 |
| --- | --- |
| PasskeySharp.0.1.0-preview.4.nupkg | 224E26BF803377A1FAE5D801DAA244F197EBF40ED01C7FE74E428ADC69BA11CE |
| PasskeySharp.0.1.0-preview.4.snupkg | 67E20AEB9B486B691B06901AB85C728F3229C640BC401BA88DF5A051A6C43C9F |
| PasskeySharp.Storage.Sqlite.0.1.0-preview.4.nupkg | FA50F074EF318B24BD75655020617DAA7B044A779D97B9CB95851F1E943EEF80 |
| PasskeySharp.Storage.Sqlite.0.1.0-preview.4.snupkg | E66377B99A13247459605099F3B93F3A6F9C1453B947F3868224E0F54E48BCBF |

运行证据位于 `artifacts/validation/0.1.0-preview.4/`，包括每种模式/运行时的 JSON、`pack-candidate-1.log`、`consumer-retry.log` 和重放脚本。包目录内的 `verification.json` 保存本次合并验证清单。

## 冷缓存还原的恢复过程

初次脚本已完成源码验证、生成全部包，并通过 main-only/main 的四组消费。SQLite 隔离还原随后长时间停在依赖解析，未产生包缓存；已确认官方源返回 HTTP 200。只停止了命令行和父子关系都核实属于本任务的还原 PID 38244，没有停止其他开发任务。

保留原包及四组已通过结果，重放同一脚本的剩余消费者阶段和相同 C# 代码。仅为还原添加 `--disable-parallel` 并设置进程内 `MSBUILDDISABLENODEREUSE=1`，仍使用原包源映射、新独立缓存、相同版本和审计设置。SQLite 还原约 26 秒完成，示例约 14 秒完成，剩余四组通过。没有降级依赖、关闭审计或以源码引用替代新包。这个恢复设置已固化到 `eng/pack-preview.ps1`，后续完整运行继续从干净提交开始。

## GraphTokenFetcher 与发布边界

[最小接入准备](../integrations/graph-token-fetcher.md) 和 [账号字段适配器](../../samples/PasskeySharp.PortabilityExample/AccountFieldCredentialStore.cs) 已就绪；适配器也参与了实际包消费测试。下一步在 GraphTokenFetcher 中实现字段写回与宿主 UV，然后用此包进行真实的“账号字段保存 → 导出 → 恢复 → 新会话认证”。

本轮没有修改 GraphTokenFetcher 工作区、读取其账号秘密或运行真实 Microsoft 账号。合成 Fido2 RP 的接受结果不等于 Microsoft 已接受新业务实现。完成下一阶段业务验证后再发布预览版本。

XLSX 证据始终是 **Open XML SDK 往返**，没有启动实际 Excel 打开保存；GraphTokenFetcher 自身 MiniExcel 写回仍待验证。平台实测限 Windows x64 / .NET 10.0.15、11.0.0。其他 OS、物理设备、AOT/trimming、CXF/CXP/CDP 适配和生产安全认证未覆盖。SourceLink 仅验证映射、嵌入源码及哈希，没有对本地未推送提交做远程下载验证；也没有宣称 NuGet.org 上已能安装 preview.4。
