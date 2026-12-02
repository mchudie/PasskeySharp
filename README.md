# PasskeySharp

**0.1.0-preview.4 早期预览，不宣称生产可用。SDK 支持完整单凭据序列化、可选加密和单凭据迁移；独立本地 API 宿主通过版本化仓库源码提供。API 与保险库格式仍可能变化，仅使用可丢弃测试凭据。**

PasskeySharp 是可以直接嵌入普通 .NET 进程的 WebAuthn 软件认证器 SDK。最低目标 .NET 10；目前实际验证范围为 Windows x64 上的 .NET 10/11。

主入口 **PasskeySharp** 包与 **PasskeySharp.dll** 包含 Core 与 WebAuthn 两层实现；没有空门面包，也不要求另外安装 Core/WebAuthn 子包。阶段 3 新增可选的 **PasskeySharp.Storage.Sqlite** 源码项目，将数据库与密码派生依赖隔离于主库。

## 使用方式

调用方通过自己的合法网站会话取得标准 WebAuthn options，SDK 生成完整响应，再由调用方提交。HTTP、cookie/会话、RP challenge 生命周期和业务登录逻辑由调用方负责。

```csharp
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;

// userInteraction 是宿主提供的真实确认/验证机制。
// options JSON 和 cancellationToken 来自调用方的业务流程。
using var credentials = new InMemoryCredentialStore();
var passkeys = new PasskeyClient(
    credentials,
    new FixedClientContextProvider("https://login.example.com"),
    userInteraction);

var registration = await passkeys.RegisterAsync(registrationOptionsJson, cancellationToken);
string registrationJson = registration.ToJson();

var authentication = await passkeys.AuthenticateAsync(authenticationOptionsJson, cancellationToken);
string authenticationJson = authentication.ToJson();
```

调用方无需自行构造 CBOR、COSE、AuthenticatorData 或 ClientDataJSON。输入接受标准 publicKey options 或含 publicKey 的外层对象；输出采用无 padding 的 base64url，并包含 Level 3 注册 JSON 的 authenticatorData、publicKeyAlgorithm 和 SPKI publicKey 字段。

[可运行 SDK 示例](samples/PasskeySharp.SdkExample/Program.cs)提供终端确认适配。它不实现用户身份验证、不发起网站 HTTP、不保存私钥文件：

```powershell
dotnet run --project samples/PasskeySharp.SdkExample -- --help
dotnet run --project samples/PasskeySharp.SdkExample -- https://login.example.com
```

## 安装与预览包

预览包：[PasskeySharp](https://www.nuget.org/packages/PasskeySharp/0.1.0-preview.4)、[PasskeySharp.Storage.Sqlite](https://www.nuget.org/packages/PasskeySharp.Storage.Sqlite/0.1.0-preview.4)。按需安装指定版本，变更见 [CHANGELOG](CHANGELOG.md)：

```powershell
dotnet add package PasskeySharp --version 0.1.0-preview.4
# 需要持久化时，适配器会同时依赖主包
dotnet add package PasskeySharp.Storage.Sqlite --version 0.1.0-preview.4
```

实际发布提交、上传与下载校验和、NuGet.org 隔离缓存安装、在线 SourceLink/PDB 结果见 [preview.4 发布记录](docs/validation/preview-4-publication.md)；此前的原生 SQLite 修复与历史产物见 [preview.2 发布记录](docs/validation/preview-2-publication.md)。打包后的独立消费测试由 [eng/pack-preview.ps1](eng/pack-preview.ps1)运行，使用实际 PackageReference、隔离缓存和明确的包源映射。

后续版本通过 [Publish NuGet](https://github.com/mchudie/PasskeySharp/actions/workflows/publish-nuget.yml) 手动触发发布。填写版本号，默认只验证包与 NuGet OIDC 身份认证；勾选 `publish` 后才上传。配置、产物和本地用法见[发布说明](docs/nuget/publishing.md)。

## 阶段 3：持久化与本地密码验证

源码中的 SQLite 适配器以 Argon2id 派生 KEK、AES-256-GCM 包裹随机 DEK，分别加密凭据元数据和私钥。支持显式创建/打开、解锁、空闲锁定、改密、事务保存与重启恢复。错误密码、损坏或缺失文件不会触发自动新建。VaultUserInteraction 将真实同意与每次本地密码证明组合，已解锁不等于本次 UV。

调用方只需安装可选 PasskeySharp.Storage.Sqlite 包，将高级接口的 store 换为 SqliteCredentialStore，并提供可信上下文和交互；注册、认证、JSON API 保持不变。不要求运行任何服务，单独安装主包不会引入 SQLite。可运行的独立 RP 与本地 Client、SDK 嵌入例子和重启步骤见[阶段 3 演示指南](docs/stage-3-demo.md)，实现选择见[保险库决策](docs/decisions/0003-stage-3-vault.md)。

真实进程测试让 Client 退出、RP 重启后用原凭据登录，并覆盖多账号、多 RP、只读/空间不足、事务提交点强杀、并发、改密、篡改及秘密扫描。详细范围和证据见[阶段 3 验证记录](docs/validation/phase-3-results.md)。

## 安全边界

阶段 4 新增 RS256、pure Ed25519、加密备份/原子导入和显式 v1→v2 保险库升级。使用方式见[阶段 4 指南](docs/stage-4-guide.md)，格式与安全取舍见 [ADR 0004](docs/decisions/0004-stage-4-algorithms-backups.md)，C01–C12 对照见[验收记录](docs/validation/phase-4-results.md)，后续修复与完整回归见[最终审阅记录](docs/validation/phase-4-final-review.md)。这些是当前源码能力，不是已发布 preview.2 的能力。

- 未提供 IUserInteraction 时默认拒绝。CallbackUserInteraction 可接入宿主自己的异步交互逻辑；请求暴露完整的 UserVerification 偏好。
- 必须返回本次 OperationId 和真实 consent/UP/UV。确认点击不等于 UV；required UV 无法满足时拒绝。自动批准只存在于测试。
- IClientContextProvider 必须从受信宿主/会话获得 Origin。字符串本身不是网站身份证明，不能直接信任任意调用者的 options。低级 SoftwareAuthenticator API 仅供受信 Client 使用。
- HTTPS DNS 与完整离线 PSL 域边界校验；HTTP localhost 必须显式允许。显式 null、重复字段、无效 Unicode 和错误类型不会被当成安全默认值。
- 取消是协作式的：异步上下文/交互等待受期限控制，但 SDK 不能强制中断任意同步阻塞的宿主代码。自定义回调/store 应及时异步返回、配合 CancellationToken、释放未完成交互。store 已提交后取消不会回滚保存。
- 调用方拥有并 Dispose store；同一进程中可让多个 SDK 对象复用 store。默认 InMemoryCredentialStore 随进程退出丢失；可选 SQLite store 保存认证加密记录。preview.4 增加经过授权的完整单凭据导出，见 [PasskeyData](docs/passkey-data.md)。
- 锁库/改密使既有授权会话失效；元数据查询不解密私钥。密码验证的重试退避只对当前实例生效，不能代替强密码或阻止离线尝试。整库旧快照回滚、已返回的私钥内存副本和系统转储不在保护保证内。
- 纯软件进程不能提供硬件不可导出保证，未取得 FIDO 认证。

## 阶段 5：受控本地 API

PasskeySharp.Api 是独立的 HTTPS loopback 宿主，以版本化仓库源码交付，不进入 SDK NuGet 包，也不另发 API NuGet 或平台二进制包。应用通过本地终端配对并获得受限令牌；注册、认证和管理操作绑定调用者、精确 RP/可信 Origin、原保险库会话和期限。密码及确认只在服务终端发生，结果由所属应用一次领取。服务还提供实际能力描述、非秘密操作状态、受保护 OpenAPI 和 Python 示例。

启动与请求流程见[阶段 5 指南](docs/stage-5-guide.md)，设计边界见 [ADR 0005](docs/decisions/0005-stage-5-local-api.md)，实测范围见[阶段 5 验收记录](docs/validation/phase-5-results.md)。普通 SDK 消费无需启动 API，主包不引入 ASP.NET Core。该服务目前要求真实本地交互，不提供测试开关、网页 CORS 接入或匿名 token bootstrap。

## 当前版本支持剖面（阶段 5 早期预览）

ES256/P-256 + SHA-256、RS256/RSA PKCS#1 v1.5 + SHA-256、pure Ed25519（COSE -8）；none attestation；可发现凭据；RP 隔离；allow/exclude；账号选择；同 RP/user handle 原子替换。counter 恒为 0、BE=1；BS 在新建时为 0，在成功备份/导入后为 1，可由可信宿主在备份不可用时重置。

尚未实现：自动同步、Docker、CTAP、虚拟测试 SDK、浏览器扩展/OS provider。不会自动接管 navigator.credentials。演示 RP 是独立验证网站，其端点不提供私钥签名服务。Chromium 虚拟认证器的后续方向与验收门槛保留在[专题调研](docs/research/05-chromium-virtual-authenticator.md)，不自动扩大当前阶段范围。

仅支持普通显式交互和 platform。注册接受省略 `attestation`、`"none"` 或 `"direct"`，实际始终返回 `fmt: "none"`、空 `attStmt` 和全零 AAGUID，不生成证明签名、证书链或硬件/企业证明。RP 必须按自身策略接受 `none` 才能完成注册；要求受信证明或指定认证器的服务端仍可拒绝。详见 [attestation 请求与服务端策略](docs/stage-4-guide.md#attestation-请求与服务端策略)。

跨源/related origins、conditional/silent mediation、roaming attachment、`indirect` / `enterprise` / 未知 attestation 字符串及强制未实现扩展仍明确拒绝。显式 `null` 和错误类型仍视为无效请求，未知可选扩展不生成虚假结果。

输入上限：JSON 64 KiB / 深度 16，challenge 1–1024 字节，user handle 1–64，credential ID 1–1023，算法/描述符最多 64 项，每 RP 最多 1024 个凭据。Origin 只接受声明的形式，IP、尾随点、未知 PSL 边界及带路径/用户信息的 URL 不在剖面内。

Linux、macOS、AOT、trimming、WASM、真实网站浏览器接入尚未实测，不据跨平台 TFM 宣称兼容。请使用可丢弃的测试凭据，不依赖此版本保存不可丢失的真实账号凭据。

## 项目与验证

preview.4：[单凭据 PasskeyData](docs/passkey-data.md) 支持未加密完整序列化、可选密码或外部密钥保护，三种形式共用 CBOR＋PKCS#8 核心。普通认证不写回；保险库单凭据导入为独立事务，BS 管理与普通序列化分开。[业务数据库与 CSV/XLSX 示例](samples/PasskeySharp.PortabilityExample/README.md) 可直接运行。这些接口从 preview.4 开始提供。真实 Microsoft/单字段迁移验证与发布范围见 [preview.4 发行说明](docs/validation/preview-4-release.md)。

| 位置 | 职责 |
| --- | --- |
| src/PasskeySharp/Core | 认证器、密钥、存储/交互契约、协议字节 |
| src/PasskeySharp/WebAuthn | 高级 SDK、JSON、可信上下文和域校验 |
| src/PasskeySharp.Storage.Sqlite | 可选保险库、事务、密码解锁/UV 与会话失效 |
| src/PasskeySharp.Api | 受控本地 HTTPS 宿主、应用配对与操作生命周期 |
| tests/PasskeySharp.Core.Tests | 编码、签名、隔离、授权、取消、存储与并发 |
| tests/PasskeySharp.IntegrationTests | 独立 Fido2 RP、输入与域策略、SDK 使用体验及 API 安全/生命周期 |
| tests/PasskeySharp.Storage.Tests | 持久化、秘密检查、故障恢复及独立进程闭环 |
| tests/PasskeySharp.ProcessHarness | 仅供测试的自动化子进程，不是产品入口 |
| tests/PasskeySharp.LegacyFixture | 通过已发布 preview.2 创建真实旧库，验证升级兼容性 |
| eng/python-verifier | 固定版本的第二独立 RP 验证器，只用于测试 |
| eng/package-consumer | 无 ProjectReference 的实际 NuGet 安装与符号/许可验证 |
| samples/PasskeySharp.SdkExample | 可选的宿主接入示例 |
| samples/PasskeySharp.Demo.Client | 本地终端确认与真实密码验证 |
| samples/PasskeySharp.Demo.RelyingParty | 独立 Fido2 验证网站，不持有 passkey 私钥 |
| samples/PasskeySharp.Api.Python | 使用标准库和真实 TLS 校验的原生 API 调用方示例 |

global.json 固定 .NET SDK 11.0.100（允许同 feature band 补丁）。产品库仅目标 net10.0；测试/包消费覆盖 net10.0 与 net11.0，因此执行完整验证需这两代运行时。

```powershell
uv sync --locked --project eng/python-verifier --link-mode copy
dotnet restore PasskeySharp.slnx --locked-mode
dotnet build PasskeySharp.slnx -c Release --no-restore
dotnet test PasskeySharp.slnx -c Release --no-build --no-restore -p:TestTfmsInParallel=false
# 已提交、干净工作区：构建、测试、打包和独立包消费；不会上传或 push
pwsh -File eng/pack-preview.ps1
# 指定版本，仍然只构建和验证
pwsh -File eng/pack-preview.ps1 -Version 0.1.0-preview.4
```

SourceLink 绑定实际 Git 提交；主包 PDB 和符号包都嵌入产品源码。GitHub Actions 从 `main` 的对应提交构建发布包。本地打包要求干净的已提交工作区，在线下载源码还要求该提交已推送；内嵌源码也可用于离线调试。包验证检查源码和提交映射，不宣称已经测试远程源码下载。

[架构决策](docs/decisions/0001-stage-2-sdk.md) · [单包决策](docs/decisions/0002-preview-package.md) · [保险库决策](docs/decisions/0003-stage-3-vault.md) · [阶段 3 验证](docs/validation/phase-3-results.md) · [审查与修复](docs/validation/preview-1-review.md) · [实际包验证与校验和](docs/validation/preview-1-release.md) · [阶段 2 原验证记录](docs/validation/phase-2-results.md) · [研究资料](docs/research/README.md)

原创代码采用 [MIT](LICENSE)；PSL 数据保留 MPL-2.0，分发包的 SPDX 表达式为 MIT AND MPL-2.0。包内包含两份许可、第三方声明与 PSL 源数据，详见 [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md)。
