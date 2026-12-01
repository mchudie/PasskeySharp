# 0.1.0-preview.2 候选产物记录

**历史候选记录：candidate.1 在首次托管发布前发现原生 SQLite WAL 重开缺陷；未上传。请以[正式发布记录](preview-2-publication.md)中的修复后提交和产物为准，不再上传下列历史候选。**

日期：2026-12-02。候选包及独立 PackageReference 验收通过；NuGet 发布由维护者另行决定。审阅发现、签名边界修复与浏览器/终端记录见 [收尾审阅](preview-2-review.md)。

## 源码与构建

- 候选包对应源码提交：`f902063ba57fddd7509c16aa18caf495126aabe7`。
- 版本：两个包均为 `0.1.0-preview.2`，均目标 net10.0。
- 本记录是包生成后的文档变更；该文档的提交不是包的 SourceLink 提交，不应据此重新构建或混用产物。
- 本轮未 Git push、未创建 tag/Release、未上传 NuGet.org。

从干净且已提交的工作区实际执行：

```powershell
./eng/pack-preview.ps1 -Version 0.1.0-preview.2 -PackageDirectory artifacts/packages/0.1.0-preview.2-candidate.1
```

脚本完成锁定恢复、CI 模式 Release 构建、全量测试、两个包及符号打包、独立消费验证。构建零警告/错误。Core 40、Integration 110、Storage 42，net10.0/net11.0 各一轮，共 **384 次通过**，无失败或跳过。

默认 `artifacts/packages/0.1.0-preview.2` 已有提交 `661f205` 的旧主包产物，本轮没有覆盖。**本次候选以 `0.1.0-preview.2-candidate.1` 目录及下表 hash 为准**。preview.1 的既有 nupkg/snupkg hash 也保持原值。

## 产物

目录：`E:\Projects\DotNet\OpenSource\PasskeySharp\artifacts\packages\0.1.0-preview.2-candidate.1`

| 文件 | 大小（字节） | SHA-256 |
| --- | --- | --- |
| PasskeySharp.0.1.0-preview.2.nupkg | 278833 | CED6FB13568289E88BBFCADB35056C14A1D5D328ECED94A513809A34CD47D1B9 |
| PasskeySharp.0.1.0-preview.2.snupkg | 40609 | 666D0571477C669B83BFF00863BFBEDC2F3EA175FE8DB8FB96DE4A03E01CC12A |
| PasskeySharp.Storage.Sqlite.0.1.0-preview.2.nupkg | 56593 | 42991918F6103BEDEE5722256F2FB5C60C4269694C5DAD89534C897A5B267F88 |
| PasskeySharp.Storage.Sqlite.0.1.0-preview.2.snupkg | 27044 | CCBEC88D5912D7F4D24864BF9214F89564D54433AB656B6CA809A1EE545305F0 |
| verification.json | 6102 | 1F302435B79AB93EF251DEE835DC9CD819F40D3AD8E1B1E3C11DF1CD5AB8016C |

`PasskeySharp` 仍为主入口，实际内容为一个 PasskeySharp.dll；运行时直接依赖仅 Nager.PublicSuffix 和 System.Formats.Cbor。适配器包只有 PasskeySharp.Storage.Sqlite.dll，依赖 PasskeySharp、Microsoft.Data.Sqlite、BouncyCastle.Cryptography。没有空包或被额外拆分的 Core/WebAuthn 程序集。

主包许可为 MIT AND MPL-2.0（PSL 数据），适配器原创代码为 MIT；两者都包含 README、LICENSE、第三方声明、XML 文档、PDB，符号包 PDB 与主包对应字节一致。

## 实际包消费

脚本将已提交的消费工程复制到三个独立目录，每个使用空缓存及明确的本地包源映射。产品依赖均为 PackageReference，不存在 ProjectReference；加载 DLL 的 SHA-256 与本次 nupkg 内容一致，缓存中的 nupkg 也匹配本次产物。

| 场景 | net10.0 | net11.0 |
| --- | --- | --- |
| MainOnlyConsumer，只引用 PasskeySharp，检查整个依赖图 | 通过；无 SQLite/BC | 通过；无 SQLite/BC |
| 主包 + Fido2 独立 verifier：注册、两种认证、默认拒绝、篡改拒绝 | 通过 | 通过 |
| 只引用适配器 + Fido2：创建保险库、保存凭据、注册进程退出、新进程 allow-list/discoverable 登录 | 通过 | 通过 |

适配器消费中，net10.0 的注册/认证 PID 为 35612/60264；net11.0 为 47348/32672，各自保持同一 credential ID，成功使用新进程及磁盘保险库，未重新注册。

主包 16 个、适配器 8 个产品源码文件的内嵌内容与 PDB checksum、SourceLink 提交映射及提交内 Git blob 一致。此检查是本地核对；未推送候选提交，**不宣称在线取源通过**。

日志和 JSON 结果位于 `artifacts/validation/0.1.0-preview.2/`：`pack.log`、`main-only-net10.0.json`、`main-only-net11.0.json`、`main-net10.0.json`、`main-net11.0.json`、`sqlite-net10.0.json`、`sqlite-net11.0.json`；真实 UI 验收记录在 `ui-demo/verification.json`。这些本地文件被 Git 忽略，勿用旧目录中的同版本包替代。

## 发布前仍需决定或验证

仍为早期预览；只实际验证 Windows x64 上的 .NET 10/11。未验证 Linux/macOS、AOT/trimming/WASM、浏览器原生 provider、外部网站兼容性和正式安全审计。备份、迁移、找回密码、防整库回滚不在本阶段能力中。

源码提交推送后才能在线验证 SourceLink。NuGet.org 的适配器名称/所有权和 Trusted Publishing 范围、实际 GitHub Actions 环境与上传均未验证；原主包策略不能自动视为已授权新增适配器。发布流程说明见 [publishing.md](../nuget/publishing.md)。本地验收通过并不替代维护者的发布决定。
