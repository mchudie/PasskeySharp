# 0.1.0-preview.4 发布与正式源验证记录

- 日期：2026-12-02（Asia/Shanghai）。
- 发行源码：`9bceff72e137f5c9200dc3222f210add969bd2f4`。
- Tag：[v0.1.0-preview.4](https://github.com/mchudie/PasskeySharp/tree/v0.1.0-preview.4)。
- [GitHub 预览 Release](https://github.com/mchudie/PasskeySharp/releases/tag/v0.1.0-preview.4)：prerelease=true，未标为稳定 latest。
- NuGet：[PasskeySharp](https://www.nuget.org/packages/PasskeySharp/0.1.0-preview.4)、[PasskeySharp.Storage.Sqlite](https://www.nuget.org/packages/PasskeySharp.Storage.Sqlite/0.1.0-preview.4)。
- 机器可读结果：[preview-4-publication.json](preview-4-publication.json)。

## 来源与验证

功能和真实服务范围见 [发行说明](preview-4-release.md)。本地候选、源码审阅、实际包消费及 GraphTokenFetcher 真实独立实验均已完成；最终发行提交只更新发布文档，产品 C# 代码与真实实验使用的候选一致。没有重复登录真实账号或扩大验证范围。

| 运行 | 源码 | 结果 |
| --- | --- | --- |
| [#9 仅验证](https://github.com/mchudie/PasskeySharp/actions/runs/46891648909) | 9bceff7 | 全量测试、八组实际包消费、产物校验和 NuGet OIDC 认证通过，不上传 |
| [#10 正式发布](https://github.com/mchudie/PasskeySharp/actions/runs/46893677886) | 9bceff7 | 从同一提交重新构建并通过所有检查，上传两个包及两个符号包 |

两次运行均为 0 warning / 0 error；Core 77、Integration 190、Storage 98，各在 net10.0/net11.0 执行，共 **730 通过，0 失败、0 跳过**。八组消费为 main-only/main/sqlite/example × 两运行时。两个运行的四个包逐项内容一致；发布记录使用 #10 的实际文件哈希。

## 实际上传

复用既有 `publish-nuget.yml`、`nuget` 环境、两个包 ID 和 Trusted Publishing；没有新增长期 API key 或扩大权限。

北京时间 **21:49:01–21:49:10**，NuGet 依次接收主包、主包符号、SQLite 包、SQLite 符号。GitHub artifact ID 为 **15610723662**，ZIP digest 为 `4cffba404b4ea5499e9bd36b3cc2dd2cb528b9f27d834f14505bcf581316ee28`。

| 上传前文件 | SHA-256 |
| --- | --- |
| PasskeySharp.0.1.0-preview.4.nupkg | B7E7A1A758651A1C90124B480591A4E1C85BD4073FD94B24B4E2C7414F5102DB |
| PasskeySharp.0.1.0-preview.4.snupkg | 34E4C496E1DEFF03F73BF25D5F7E70ABD5B251C1AEC45EDB9625577FA1851A36 |
| PasskeySharp.Storage.Sqlite.0.1.0-preview.4.nupkg | 57636FA6273A02787EFE894CDCF55703212609082AE4624A40C7EAE27B286170 |
| PasskeySharp.Storage.Sqlite.0.1.0-preview.4.snupkg | 56593705565CD370A4DD68511DE561189FC45CAFC6D4992FB43B7CF55CB4761E |

正式产物位于 `artifacts/validation/0.1.0-preview.4/release/publish-run-10/`。Release 仅附这四个文件和 SHA256SUMS.txt，不附账号、原始报文、内部测试目录或验证缓存。

## 正式源与符号验证

NuGet 索引出现后，使用仅包含 `https://api.nuget.org/v3/index.json` 的配置和四个独立空缓存重新安装；未配置本地产物源，清空 fallback folders，并核实 `.nupkg.metadata` 的实际源。

| 正式源消费 | .NET 10.0.15 | .NET 11.0.0 |
| --- | --- | --- |
| main-only：主包 API 与依赖边界 | 通过 | 通过 |
| main：三算法/三种形式、账号字段、新进程新 challenge | 通过 | 通过 |
| sqlite：单凭据与原有备份/恢复 | 通过 | 通过 |
| example：业务数据库和 CSV/XLSX 示例 | 通过 | 通过 |

八组正式源消费全部通过。下载包与 #10 原始产物逐项比较，除 NuGet 添加的 `.signature.p7s` 外内容一致；两个包均通过 `dotnet nuget verify --all`，签名类型为 NuGet.org Repository。整体 ZIP 哈希因仓库签名而不同，不将其误报为内容变化。

| NuGet.org 下载包 | SHA-256 |
| --- | --- |
| PasskeySharp 0.1.0-preview.4 | 8C1D7827D52F674B2883E2DE6BE1E310D54BFD008FF3DD025E89CC745D68242B |
| PasskeySharp.Storage.Sqlite 0.1.0-preview.4 | 69CE1DC08E6D0F3D792CB785246633730ACE08FAE09DB0387EF890DCE46272D9 |

证据：`artifacts/validation/0.1.0-preview.4/release/nuget-org-8fd975940bee42abbb81dc983eae94bd/verification.json` 及该目录中的八份消费结果。

正式产物的 34 个 SourceLink 文档已经在线下载，均 HTTP 200 且 SHA-256 与 PDB 匹配，URL 固定到发行提交。候选产物也已独立执行相同检查。

两个原始 snupkg 已从 NuGet.org 下载，其 PDB 与上传文件一致。使用 `GUID.ToString("N").ToUpperInvariant() + "FFFFFFFF"` 组成规范的 portable PDB 符号键后，两个 PDB 均从符号服务器实际下载成功，HTTP 200，逐字节与正式包一致：

| PDB | SHA-256 |
| --- | --- |
| PasskeySharp.pdb | 50579B54B7E9F217C9345535E5C58987B91B1C7D7D7AEA47C1C30CDA9F874EAC |
| PasskeySharp.Storage.Sqlite.pdb | 4DDB43BCF33C367C4A5EF7FB17DCEA235E565EFAD7C0C362B4DAEA1C1616B0FA |

初始小写 GUID 查询持续返回 404；最终改用规范大写键验证通过。同时间对照中小写仍为 404，大写为 200，因此不把该 404 解释为符号未上传。没有重传或改写任何发布包。证据为 `publish-sourcelink.json`、`symbols-online.json`、`symbol-case-control.json`；这些是实际远程下载核对，不声称另做过 IDE 交互调试。

## 范围

发布两个 SDK NuGet 包；API 宿主、示例和测试随版本化仓库源码提供。当前 SDK/包验证限 Windows x64 / .NET 10、11；真实外部服务实验限 Microsoft 个人账号 / ES256 / Windows x64 / .NET 11。

表格证据包括 Open XML SDK 和 MiniExcel 库往返，没有实际 Excel 应用打开保存。其他 OS、企业租户、物理设备、AOT/trimming、浏览器 provider、CXF/CXP/CDP 适配及生产安全/FIDO 认证未验证。不将受控实验的本地密码 UV 视为硬件触摸或生物识别证明。
