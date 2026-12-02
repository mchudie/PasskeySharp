# 阶段 5 实现与验收记录

本文件保留首轮实现/验收快照。维护者随后已认可该结果并授权最终审阅和 preview.3 发布；下文“未提交/未发布”描述的是首轮结束时状态，不代表后续发行状态。

- 日期：2026-12-02。
- 调研提交：`c893c04eb18b1baf065a718f453266bf56c8d018`，仅包含已认可的 Chromium 调研及研究导航。
- 阶段 5：基于上述提交的未提交工作区实现；不把新 API 代码误记为 c893c04 的内容。本地 summary/source-manifest 保存最终文件指纹，供后续审阅。
- 版本：0.1.0-preview.3 开发源码，仍为早期预览。
- 平台：Windows x64，SDK 11.0.100，运行时 .NET 10.0.15 / .NET 11.0.0。
- 设计及使用：[ADR 0005](../decisions/0005-stage-5-local-api.md)、[阶段 5 指南](../stage-5-guide.md)、[Python 示例](../../samples/PasskeySharp.Api.Python/client.py)。

## 实现范围

新增实际可运行的 PasskeySharp.Api：HTTPS localhost、精确 Host/对端检查、本地交互配对、opaque Bearer token 摘要存储、RP/Origin/scopes 绑定、有界操作队列、一次性结果领取、取消/锁库/撤销、实际能力描述、非秘密状态及日志事件、加密备份上传/下载和受保护 OpenAPI。

主 SDK 的协议实现、公共调用形式和可选 SQLite 边界保持不变。API 是单独宿主，不作为主包依赖，不新增空包、测试模式、虚拟认证器接口、CTAP2 或浏览器 provider。没有推送、NuGet 上传或远端部署。

## 审阅发现及修复

1. **锁库取消回调重入队列。** 新增测试发现，在逐项取消排队操作时，取消回调可能同步恢复 worker，使后续条目进入本地提示。worker 现在在执行入口再次检查锁库状态；并发锁库用计数跟踪，全部完成前不接纳新操作。回归在修复前两个运行时均观察到 4 次提示，修复后仅原有 1 次提示，后续队列均取消。
2. **初始化取消的秘密缓冲所有权。** 最终检查把 init 的首个密码输入和确认都纳入 try/finally；首次输入 Esc 立即退出，确认阶段异常也清理已取得的密码数组。实际终端验证未创建目录/保险库，最终 CLI headless 回归两个运行时均通过。
3. **结果与状态生命周期。** 已验证真实密码证明完成后撤销配对、锁库再解锁或取消均不能领取签名；只知道其他应用的 operation ID 也不能读取、取消或领取。成功备份管理自身刷新 session 时不恢复其他旧操作。

另检查了导入文件摘要与不可修改请求快照、上传文件句柄释放、结果和日志的秘密边界、既有 SDK 包输入与依赖方向；没有为这些验证增加产品测试开关。

## 自动化结果

锁定环境准备、完整 Release clean/build 均成功；完整构建 **0 warning / 0 error**。先执行完整解决方案回归取得 616 次通过；补充凭据列表/删除用例后，重新执行受影响的 IntegrationTests。最新各项目结果如下，定向测试的重复执行不叠加：

| 项目 | net10.0 | net11.0 |
| --- | --- | --- |
| Core.Tests | 53/53 | 53/53 |
| IntegrationTests | 184/184 | 184/184 |
| Storage.Tests | 72/72 | 72/72 |
| 合计 | 309/309 | 309/309 |

**最新回归合计 618 次通过，0 失败，0 跳过**。其中本次新增 API 测试为每个运行时 38 项，涵盖实际密码验证、三算法独立 RP 验签、备份恢复、凭据管理和请求边界。现有协议、Python 独立 verifier、SQLite 故障与跨进程测试保留通过。

最初的全量测试后补强 CLI init 的取消清理并规范该文件 LF 行尾；最终重新构建仍为 0 warning / 0 error，执行真实终端 Esc 取消及两个运行时的 CLI headless 定向回归，随后上述 IntegrationTests 全部重跑通过。定向重复执行不另计入 618。

```powershell
uv sync --locked --project eng/python-verifier --link-mode copy
dotnet restore PasskeySharp.slnx --locked-mode
dotnet clean PasskeySharp.slnx -c Release --verbosity quiet
dotnet build PasskeySharp.slnx -c Release --no-restore
dotnet test PasskeySharp.slnx -c Release --no-build --no-restore -p:TestTfmsInParallel=false --logger "trx;LogFilePrefix=phase5" --results-directory artifacts/validation/phase-5/test-results --blame-hang-timeout 90s
```

开发中曾因 E 盘空间耗尽导致构建失败。仅清理了仓库 artifacts/validation 下旧消费者工程可重新生成的 bin/obj，释放约 751 MiB；保留原包、源码、manifest、测试记录和调研资料。恢复空间后的上述构建/测试结果才作为验收结果。

## A01–A14 对照

| 编号 | 结果与证据 |
| --- | --- |
| A01 | 无 token/伪造 token 拒绝，撤销 token 重启后仍失效；没有 HTTP bootstrap/pair 入口；错误 scope 在操作执行前拒绝 |
| A02 | 配对仅允许精确 RP/Origin，Origin 来自本地授予；错误 RP 拒绝；vaultPath/外层 origin 等未知字段拒绝；整库备份权限单独明确授予 |
| A03 | 仅 authenticate 的应用不能注册、列表、删除、导入导出或锁库；不存在通用签名路由 |
| A04 | 外层私钥/flags/counter/hash/UV/test 字段拒绝；重复 JSON 属性拒绝；正常协议结果仍由 Core 生成 |
| A05 | 实际 Kestrel 只监听 HTTPS localhost；端点覆盖配置、非 loopback 对端、错误 Host、普通 HTTP 拒绝 |
| A06 | 合法 token 也不能通过恶意/任意 Origin、null Origin、Sec-Fetch-Site 或表单调用；无 cookie 鉴权、无 CORS 放行 |
| A07 | 入队请求快照不可 PATCH；修改调用方对象不改变已批准 challenge；只有实际本地授权进入执行；领取结果至多一次 |
| A08 | 其他配对即使知道 operation ID，GET/DELETE/result 都返回 404；自己的已领取结果返回 410 |
| A09 | 真实密码证明后取消/锁库/重新解锁/撤销均无可领取签名；RP 期限及排队容量、并发锁库回归通过 |
| A10 | Python 标准库示例经真实 HTTPS 调用，服务终端确认及密码验证，独立 python-fido2 接受 Ed25519 注册/认证 |
| A11 | 独立工程通过实际 PackageReference 安装本地生成的主包/适配器；两运行时验证，主包无 SQLite/ASP.NET 依赖，适配器完成进程重启及备份恢复 |
| A12 | 自动化新 runtime/host 丢弃旧操作，保留配对与凭据；另有 API 服务及 Python RP 进程均退出重启后的同凭据登录实测 |
| A13 | health/capabilities/OpenAPI 需要 token；状态和日志不包含测试密码/token；OpenAPI 声明 Bearer，能力描述不等同于 UV 结果 |
| A14 | 实际产品可执行文件在输入/输出重定向时退出，拒绝 headless 自动批准；模拟仅在既有测试装配内，产品无 JSON/配置测试开关 |

## 实际终端与跨语言闭环

使用服务真实的 init、pair、serve 命令，终端掩码输入可丢弃密码。Python 通过样例 Client 调用 API，独立 python-fido2 2.2.1 / cryptography 50.0.2 持有 RP 公钥和账号状态：

1. 本地确认配对并发放测试应用 token，服务以锁定状态启动。
2. Python 请求 unlock；密码只在服务终端输入。
3. 使用 RP 新 options 注册 Ed25519 凭据，RP 独立验证成功。
4. 认证时输入错误密码被拒绝；另一个认证在终端按 Esc 被拒绝。
5. Python 进程退出，API 服务进程退出。
6. 新 API 进程打开同一库并保持锁定；新 Python 进程只从文件读取 RP 公钥/账号绑定。
7. 重新确认解锁及认证，RP 验证同一 credential ID、公钥与 user handle，未重新注册。

TLS 校验始终开启；仅导出现有 localhost 证书的公开 PEM 供 Python 信任，未导出证书私钥。两次 Python PID 为 11356 和 25916；本地证据在 `artifacts/validation/phase-5/live/verification.json`。测试 token 通过掩码输入传递，没有写入命令行、验证 JSON 或源码。

HTTP 三算法全覆盖来自自动化独立 Fido2.NetLib 验证；本次实际终端/Python API 流程选择 Ed25519，不能据此说手动跑过所有算法、所有浏览器或所有系统。

## 实际 SDK 包消费与来源

本阶段未改动两个 SDK 的 C# 协议/存储源码及其项目文件。为 A11，先确认 SDK 的包输入仍与 c893c04 一致，再直接生成本地验证包；随后才更新根文档里的 API 宿主说明。未调用要求整体干净源码的发行脚本，未更改其约束，也没有把未提交 API 打进 SDK 包。

这些包的 SDK 源码提交为 `c893c04eb18b1baf065a718f453266bf56c8d018`。它们仅用于安装验证，**不是阶段 5 的发行候选，也不包含 API 宿主**。后续发行仍需整体审阅/提交后按 eng/pack-preview.ps1 与发布工作流生成和验证最终产物。

| 本地验证包 | SHA-256 |
| --- | --- |
| PasskeySharp.0.1.0-preview.3.nupkg | CB89D5F4F194B24082A921C9C100FF316F5FC9232147E576407A0BB392F4C5AB |
| PasskeySharp.0.1.0-preview.3.snupkg | 7B3067760EA437EF2140505713EA0E140B21541197F8C327C08203C134D75034 |
| PasskeySharp.Storage.Sqlite.0.1.0-preview.3.nupkg | AA16F8CAB1A855FC2BFCA8E9D32F222C28BFA9880807E67E3A0D3E1F68C45337 |
| PasskeySharp.Storage.Sqlite.0.1.0-preview.3.snupkg | 62B75E6793505F9F5B9C81C20D381D1675080159BF47B59E07F6D97ECCFC6EDF |

包位置：`artifacts/validation/phase-5/sdk-packages/`。消费者分别位于新建的系统临时目录，使用独立空 .packages 缓存和明确包源映射；没有 ProjectReference。main-only、main、sqlite 各自在 net10.0/net11.0 运行通过。检查实际加载 DLL、nupkg 字节、许可/README/XML、PDB 对应关系、内嵌源码哈希与 SourceLink 提交映射；未验证在线 SourceLink 取源。

主包三算法注册、两种认证和篡改拒绝通过；SQLite 包从注册进程退出后重新打开并登录，再在新进程/新库导入加密备份并使用原凭据登录。主包 assets 同时确认无 SQLite、Microsoft.AspNetCore 包或 Microsoft.AspNetCore.App 框架引用。

## 其他检查与剩余边界

Rider 对 API 重点文件未报告 error。实际解析的新增依赖元数据为 MIT：Microsoft.AspNetCore.OpenApi 10.0.15、Microsoft.OpenApi 2.13.0、测试用 TestHost 10.0.15；仅 API/测试引用。当前 NuGet 已知漏洞查询未列出锁定依赖漏洞，结果不等于外部安全审计。

当前仅验收 Windows x64。本轮没有实际浏览器驱动/跨源页面测试，浏览器相关防护通过真实请求头/对端与中间件测试验证；服务明确拒绝网页直接调用。Linux、macOS、Docker、AOT、远端 CI、在线 SourceLink、长时间负载和外部安全审计仍未验证。

保持单用户、单保险库、原生客户端、交互终端范围；结果一次领取失败需调用方处理，已提交副作用无法回滚。加密备份持久保留并有配额，需要维护者归档；无自动同步、密码找回、外部副本撤销或全局回滚检测。虚拟认证器/浏览器适配/CTAP2/系统接入继续作为独立后续方向。

证据汇总目录：`artifacts/validation/phase-5/`，包括 build/restore/test 日志、TRX、live 证据、包消费 JSON、依赖许可/漏洞查询、summary.json 和源码文件 SHA-256 清单。阶段 5 实现保留在工作区供维护者审阅，不追加到研究提交，也未推送或发布。
