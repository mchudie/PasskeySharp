# PasskeySharp

**0.1.0-preview.1：早期预览版，不宣称生产可用。API 可能发生不兼容变更，凭据仅存于进程内存，退出即丢失。**

PasskeySharp 是可以直接嵌入普通 .NET 进程的 WebAuthn 软件认证器 SDK。最低目标 .NET 10；目前实际验证范围为 Windows x64 上的 .NET 10/11。

一个 **PasskeySharp** 包、一个 **PasskeySharp.dll**，包含 Core 与 WebAuthn 两层实现；没有空门面包，也不要求另外安装 Core/WebAuthn 子包。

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

预览包已发布到 [NuGet.org](https://www.nuget.org/packages/PasskeySharp/)。安装指定版本：

```powershell
dotnet add package PasskeySharp --version 0.1.0-preview.1
```

本地包输出：artifacts/packages/0.1.0-preview.1/PasskeySharp.0.1.0-preview.1.nupkg；符号包为同名 .snupkg。打包后的独立消费测试由 [eng/pack-preview.ps1](eng/pack-preview.ps1)运行，使用实际 PackageReference、隔离 NuGet 缓存和本地 package source mapping，避免误用项目引用或旧缓存。

后续版本通过 [Publish NuGet](https://github.com/mchudie/PasskeySharp/actions/workflows/publish-nuget.yml) 手动触发发布。填写版本号，默认只验证包与 NuGet OIDC 身份认证；勾选 `publish` 后才上传。配置、产物和本地用法见[发布说明](docs/nuget/publishing.md)。

## 安全边界

- 未提供 IUserInteraction 时默认拒绝。CallbackUserInteraction 可接入宿主自己的异步交互逻辑；请求暴露完整的 UserVerification 偏好。
- 必须返回本次 OperationId 和真实 consent/UP/UV。确认点击不等于 UV；required UV 无法满足时拒绝。自动批准只存在于测试。
- IClientContextProvider 必须从受信宿主/会话获得 Origin。字符串本身不是网站身份证明，不能直接信任任意调用者的 options。低级 SoftwareAuthenticator API 仅供受信 Client 使用。
- HTTPS DNS 与完整离线 PSL 域边界校验；HTTP localhost 必须显式允许。显式 null、重复字段、无效 Unicode 和错误类型不会被当成安全默认值。
- 取消是协作式的：异步上下文/交互等待受期限控制，但 SDK 不能强制中断任意同步阻塞的宿主代码。自定义回调/store 应及时异步返回、配合 CancellationToken、释放未完成交互。store 已提交后取消不会回滚保存。
- 调用方拥有并 Dispose store；同一进程中可让多个 SDK 对象复用 store。当前接口不提供持久化或私钥导出。
- 纯软件进程不能提供硬件不可导出保证，未取得 FIDO 认证。

## 当前支持剖面

ES256/P-256 + SHA-256；none attestation；DER 断言签名；可发现凭据；RP 隔离；allow/exclude；账号选择；同 RP/user handle 原子替换。counter 恒为 0，BE=1/BS=0；这是可备份资格 profile，不表示当前已有备份/同步能力。

尚未实现：加密保险库、SQLite、重启恢复、导入导出、RS256/Ed25519、REST、Docker、CTAP、浏览器扩展/OS provider。不会自动接管 navigator.credentials。

仅支持普通显式交互、platform、none；跨源/related origins、conditional/silent mediation、roaming attachment、非 none 证明请求及强制未实现扩展明确拒绝。未知可选扩展不生成虚假结果。

输入上限：JSON 64 KiB / 深度 16，challenge 1–1024 字节，user handle 1–64，credential ID 1–1023，算法/描述符最多 64 项，每 RP 最多 1024 个凭据。Origin 只接受声明的形式，IP、尾随点、未知 PSL 边界及带路径/用户信息的 URL 不在剖面内。

Linux、macOS、AOT、trimming、WASM、真实网站浏览器接入尚未实测，不据跨平台 TFM 宣称兼容。请使用可丢弃的测试凭据，不依赖此版本保存不可丢失的真实账号凭据。

## 项目与验证

| 位置 | 职责 |
| --- | --- |
| src/PasskeySharp/Core | 认证器、密钥、存储/交互契约、协议字节 |
| src/PasskeySharp/WebAuthn | 高级 SDK、JSON、可信上下文和域校验 |
| tests/PasskeySharp.Core.Tests | 编码、签名、隔离、授权、取消、存储与并发 |
| tests/PasskeySharp.IntegrationTests | 独立 Fido2 RP、输入与域策略、SDK 使用体验 |
| eng/package-consumer | 无 ProjectReference 的实际 NuGet 安装与符号/许可验证 |
| samples/PasskeySharp.SdkExample | 可选的宿主接入示例 |

global.json 固定 .NET SDK 11.0.100（允许同 feature band 补丁）。产品库仅目标 net10.0；测试/包消费覆盖 net10.0 与 net11.0，因此执行完整验证需这两代运行时。

```powershell
dotnet restore PasskeySharp.slnx --locked-mode
dotnet build PasskeySharp.slnx -c Release --no-restore
dotnet test PasskeySharp.slnx -c Release --no-build --no-restore
# 已提交、干净工作区：构建、测试、打包和独立包消费；不会上传或 push
pwsh -File eng/pack-preview.ps1
# 指定版本，仍然只构建和验证
pwsh -File eng/pack-preview.ps1 -Version 0.1.0-preview.2
```

SourceLink 绑定实际 Git 提交；主包 PDB 和符号包都嵌入产品源码。GitHub Actions 从 `main` 的对应提交构建发布包。本地打包要求干净的已提交工作区，在线下载源码还要求该提交已推送；内嵌源码也可用于离线调试。包验证检查源码和提交映射，不宣称已经测试远程源码下载。

[架构决策](docs/decisions/0001-stage-2-sdk.md) · [单包决策](docs/decisions/0002-preview-package.md) · [审查与修复](docs/validation/preview-1-review.md) · [实际包验证与校验和](docs/validation/preview-1-release.md) · [阶段 2 原验证记录](docs/validation/phase-2-results.md) · [研究资料](docs/research/README.md)

原创代码采用 [MIT](LICENSE)；PSL 数据保留 MPL-2.0，分发包的 SPDX 表达式为 MIT AND MPL-2.0。包内包含两份许可、第三方声明与 PSL 源数据，详见 [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES.md)。
