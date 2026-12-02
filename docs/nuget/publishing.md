# 手动发布 NuGet 包

发布入口：[GitHub Actions / Publish NuGet](https://github.com/mchudie/PasskeySharp/actions/workflows/publish-nuget.yml)。

工作流只响应 `workflow_dispatch`，从 `main` 分支运行。推送代码、创建 tag 和发布 GitHub Release 都不会自动推包。

维护者已安装并授权 GitHub CLI。扩展未覆盖的 Actions/Workflow/Release 操作优先使用 `gh` / `gh api`，例如 `gh workflow run publish-nuget.yml --repo mchudie/PasskeySharp --ref main -f version=0.1.0-preview.3 -f publish=false`。仅在扩展、CLI 和 API 均无法满足需求时才使用浏览器；发布仍需维护者明确授权。

## 运行方式

1. 将要发布的源码、包说明和 release notes 提交到 `main`。
2. 打开发布入口，点击 **Run workflow**，分支选 `main`。
3. 填写 `version`，例如 `0.1.0-preview.3`。使用三段数字，可加小写预发布后缀；不接受 `v` 前缀、前导零或 `+` 构建元数据。
4. `publish` 默认不勾选：构建、测试、打包、验证实际包，并检查 NuGet OIDC 登录，**不会上传包**。
5. 正式发布时勾选 `publish`。该次运行会重新执行完整验证，然后按顺序上传 `PasskeySharp`、`PasskeySharp.Storage.Sqlite`，以及它们同名的 `.snupkg` 符号包。两包上传不是原子事务；适配器失败时不能把已成功上传的主包覆盖重发。

版本从输入贯穿构建、程序集、包文件名、独立消费验证和校验清单，不会改写仓库中的 `Directory.Build.props`。维护者应在相应版本的源码提交中更新文档和 release notes。

已经发布到 NuGet.org 的版本不能覆盖；正式发布应选择尚未使用的版本。工作流有意不使用 `--skip-duplicate`，避免把重复版本误报为成功。包上传成功后，NuGet 的验证和索引仍可能需要时间。

## 一次性配置

GitHub 仓库的 **Settings → Environments → nuget**：

- Deployment branches and tags 使用 **Selected branches and tags**，只允许 Branch `main`。
- Environment variable：`NUGET_USER=mchudie`，这是 NuGet 用户名。
- 无需保存 `NUGET_API_KEY` secret。

NuGet.org 的 **Trusted Publishing** 策略：

| 字段 | 值 |
| --- | --- |
| Policy Name | `PasskeySharp-GitHub` |
| Package Owner | `mchudie` |
| CI/CD Provider | GitHub Actions |
| Repository Owner | `mchudie` |
| Repository | `PasskeySharp` |
| Workflow File | `publish-nuget.yml` |
| Environment | `nuget` |
| Scopes | Push new packages and package versions |
| Glob Patterns and Packages | `PasskeySharp` 与 `PasskeySharp.Storage.Sqlite`，逐行精确列出 |

2026-12-02 按维护者发布授权，在 NuGet.org 已登录的 mchudie 账户中将现有 Active 策略更新为上表范围，以允许 SQLite 适配器首次发布。没有使用通配符，没有启用 unlist/relist 或 staging；仓库、工作流与 nuget 环境限制保持不变。两包所有者均已在线核实为 mchudie，[运行 #4](https://github.com/mchudie/PasskeySharp/actions/runs/46767627787) 已完成 OIDC 认证和两包及符号上传。工作流文件改名、仓库迁移或环境改名时，需要同步更新信任策略。

## 验证与产物

构建任务运行 `eng/pack-preview.ps1 -Version <version>`，执行锁定依赖恢复、独立 Python 向量检查、Release 构建、全部测试、两个包的打包，以及 .NET 10/11 上四种隔离消费场景：仅主包不引入 SQLite/ASP.NET Core/Open XML；主包通过账号字段和三种 PasskeyData 形式完成独立 RP 新进程认证；SQLite 包验证单凭据管理及原有备份/恢复；完整业务示例改用实际 PackageReference 后完成数据库与 CSV/XLSX 往返。每个场景独享空缓存和 package source mapping。验证还包含包身份、许可、README/XML 文档、新增 API、包条目白名单、符号、SourceLink、嵌入源码及实际加载程序集的 hash。

preview.3 继续只发布两个 SDK NuGet ID。API 宿主的 IsPackable 明确为 false；它与 Python 示例通过版本 tag 的仓库源码交付，不提供新 NuGet 包、安装器或跨平台二进制包。源码归档保留研究和测试供开发使用；这些内容及内部 artifacts 不进入 NuGet/符号负载。后者的 PDB 只嵌入对应产品 C# 源码及编译器生成文件。

构建任务没有 OIDC 权限。认证/发布任务只下载本次运行的产物，核对源码提交和 SHA-256，再调用官方 `NuGet/login` 换取临时凭据。所有外部 Actions 固定到提交 SHA；发布凭据不写入产物。

每次成功验证会保留一个 `PasskeySharp-<version>` artifact 30 天，包含两个 `.nupkg`、两个 `.snupkg` 和 `verification.json`。清单的 `packages` 数组记录两包校验和，原主包顶层字段继续保留。GitHub Actions Summary 记录输入版本、源码提交和是否实际上传。

本地仍可在已提交的干净工作区执行：

```powershell
# 默认使用 Directory.Build.props 中的版本
pwsh -File eng/pack-preview.ps1
# 为指定版本构建和验证，不上传包
pwsh -File eng/pack-preview.ps1 -Version 0.1.0-preview.4
```

本地脚本不触发 GitHub Actions，也不上传包；远程源码下载不在包消费验证范围内。

脚本拒绝覆盖已存在的候选产物。若修复后需要重做候选，使用 `-PackageDirectory artifacts/packages/<新的候选目录>`；仍保持同一个待发布版本号，但以新清单内的提交和 hash 为准，不混用两次输出。

参考：[NuGet Trusted Publishing](https://learn.microsoft.com/en-us/nuget/nuget-org/trusted-publishing)、[NuGet/login](https://github.com/NuGet/login)、[手动运行工作流](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)。
