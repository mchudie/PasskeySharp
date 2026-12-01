# 03 · 架构与技术栈建议

[返回调研入口](README.md)

本文件保留第一阶段的选型建议。维护者已确认方案，阶段 2 的实际选型、版本和验证见[ADR 0001](../decisions/0001-stage-2-sdk.md)及[依赖记录](../validation/phase-2-dependencies.md)。下文“本阶段”指调研写作阶段；安全契约以 [02](02-protocol-and-security.md) 为准。

## 1. “纯 C#”的可执行定义

建议定义为：**PasskeySharp 的协议、策略和凭据管理使用 C# 实现，核心不要求浏览器、Windows Hello、TPM、USB 设备或 Rust/Node/Python 服务。**

这不等于所有底层计算和可选存储都没有 native 代码：

- .NET 的 ECDsa/RSA/AES 通常使用平台密码提供程序；跨平台 API 与“所有原语都是托管实现”不是同一承诺。
- Microsoft.Data.Sqlite 使用 SQLite native assets；这只影响可选存储包，不应影响无数据库的 Core。
- NSec 使用 libsodium；采用它需承担 native 资产部署。
- 若使用者要求可选算法也采用托管实现，可优先评估 Bouncy Castle，而不是自己写 Ed25519。

[.NET 跨平台密码学说明](https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography)、[NSec 安装与 native 要求](https://nsec.rocks/docs/install)

## 2. 调整初步项目结构

建议保留现有 src/samples/tests 目录，先按职责分模块，再按真正出现的依赖边界分包。

```text
PasskeySharp.slnx
src/
  PasskeySharp.Core/                 # Authenticator、凭据模型、必要契约、协议编码
  PasskeySharp.WebAuthn/             # Client 适配：options/JSON、Origin/RP、clientDataJSON
  PasskeySharp.Storage.Sqlite/       # 阶段 3 增加：事务、保险库文件、加密记录
  PasskeySharp.Api/                  # 阶段 5 增加：受控本地宿主与 OpenAPI
samples/
  PasskeySharp.Demo.RelyingParty/    # 独立 RP；使用 Fido2.NetLib
  PasskeySharp.Demo.Client/          # 受信本地演示；确认/解锁；阶段 3 按需增加
tests/
  PasskeySharp.Core.Tests/
  PasskeySharp.IntegrationTests/     # Client、存储、独立 RP、API；先用分类组织
docs/
  research/                         # 本阶段交付
```

这是分阶段目标，不是在阶段 2 一次建空项目树。最初只需要 Core、WebAuthn 和测试；存储及演示闭环就绪后再创建对应宿主。

| 原设想 | 建议调整 | 原因 |
| --- | --- | --- |
| Passkey.Core | 改名 PasskeySharp.Core，明确 Authenticator 责任 | 不把完整 Client 和 HTTP 请求一起放进核心 |
| 未独立列 Client | 增加 PasskeySharp.WebAuthn | Origin/PSL、JSON 与 clientDataHash 有清楚的信任边界 |
| Passkey.Storage 抽象包 | 初期并入 Core 的契约命名空间 | 只有一个 store 实现时单独 NuGet 容易造成多余版本耦合；出现独立消费需求再拆 |
| Passkey.Storage.Sqlite | 保留，延后到阶段 3 | 数据库与密钥保护实现隔离于 Core |
| Passkey.Api | 保留，延后到授权和持久化稳定后 | 薄 HTTP 宿主，不复制协议实现 |
| Passkey.Tests | 先 Core.Tests + IntegrationTests | 不为每个小模块提前创建大量测试程序集 |
| Passkey.Demo | 明确拆出 RP 角色与本地 Client 角色 | RP 只持有公钥；不能让“同一 demo 内直接拿私钥验证”替代独立流程 |
| Cryptography / Abstractions / Models 多个包 | 暂不全部独立发布 | 首版算法分派可为内部实现；只有扩展点稳定后才承诺外部 provider ABI |

### 2.1 依赖方向

```mermaid
flowchart TD
    Api["PasskeySharp.Api"] --> Client["PasskeySharp.WebAuthn"]
    Api --> Sqlite["PasskeySharp.Storage.Sqlite"]
    Client --> Core["PasskeySharp.Core"]
    Sqlite --> Core
    DemoClient["Demo.Client"] --> Client
    DemoClient --> Sqlite
    DemoRP["Demo.RelyingParty"] --> Fido["Fido2.NetLib"]
    Tests["IntegrationTests"] --> Client
    Tests --> Sqlite
    Tests --> DemoRP
```

Core 不引用 ASP.NET Core、EF Core、Sqlite、Windows interop、Nethereum 或 RP 验证库。RP 项目不引用 Core 取私钥，也不直接打开认证器数据库。传递依赖必须在 CI 中检查，以免以后无意破坏这个边界。

## 3. 先稳定三类契约

具体命名不必在调研阶段冻结，先明确行为：

| 契约 | 需要解决的问题 | 初期不做的扩展 |
| --- | --- | --- |
| CredentialStore / Repository | 同 RP 查找、元数据查询、原子新增/替换、状态更新、版本冲突、存储失败；明确秘密读取的权限与所有权 | 通用 ORM 仓储、任意查询语言、分布式同步协议 |
| UserInteraction / Verification | 本次操作的授权、UP、UV、账号选择、取消、超时；返回实际证据而非请求值 | 任意插件执行、完整桌面 UI 框架 |
| KeyProtection / VaultSession | 解锁/锁定、密钥包装/解包、短时私钥访问、清理、失败行为 | 先做一套 HSM/KMS/TPM 统一平台 |

补充约束：

- 存储元数据查询不应默认加载全部私钥；凭据源中“受保护材料”与“已解锁可签名材料”的生命周期要显式区分。
- 即使 store 是调用方实现，Core 在签名前仍核对返回凭据的 RP/ID/可发现性，避免适配器错误直接变成跨 RP 签名。
- .NET 同进程内的类型和接口不是防恶意代码的沙箱；安全宿主要把不可信调用者放在真正的进程/权限边界外。
- 所有可能等待 UI、文件、数据库的接口都支持 CancellationToken；超时来自宿主策略，不直接相信远端无限 timeout。
- 不设计一个对外通用的 Sign(byte[]) 服务接口。内部密码后端可以有签名原语，但公共产品能力围绕 make/get。
- 固定随机源只用于测试；生产 CSPRNG 不能被配置文件悄悄替换。
- 先保持算法分派与编码器内部可测试；到 Ed25519/第二后端阶段再决定是否公开 provider 接口，不先发布过度通用的抽象。

## 4. .NET 版本与工具链

### 4.1 当前状态

现有 PasskeySharp.Core.csproj 为 net11.0。调研日 .NET 11 已于 2026-11-10 正式发布；.NET 10 为 LTS，.NET 11 为 STS；官方当前列出两者支持均到 2028-11-14。.NET 8/9 已于 2026-11-10 结束支持。因此不能继续套用“.NET 11 还是预览，默认 .NET 8 LTS”的旧建议。[官方支持策略](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core)

### 4.2 推荐选择

- **公共库最小 TFM：net10.0**。普通 .NET 11 消费者可引用；协议核心暂不需要 .NET 11 专有 API，能降低使用门槛。
- **API/演示宿主初期也用 net10.0**，使产品支持矩阵简单。若维护者决定统一 net11.0，也可行，但应明确这是更高最低运行时要求，并重新验证依赖。
- 使用仓库 global.json 固定受支持的稳定 SDK 与滚动策略；可用 .NET 11 SDK 构建 net10.0，但 targeting pack/CI 环境要明确。语言版本跟随目标框架默认，避免 preview。
- 库不为同样一份实现同时发布 net10/net11 资产；只有需要框架特有优化时才增加多目标。CI 仍需有 .NET 11 消费者验证。
- 不承诺 netstandard2.0、.NET Framework、浏览器 WASM、Unity 或 MAUI 全平台支持；等真实消费需求再评估。

这是一项待确认建议，本阶段不把现有 net11.0 工程降级，也不生成 global.json。

## 5. 依赖选择与复用边界

### 5.1 推荐基线

| 目的 | 推荐 | 使用边界与验收 |
| --- | --- | --- |
| ES256 / RS256 / SHA-256 / RNG / AES-GCM | System.Security.Cryptography | 用 BCL，不手写原语；验证 Windows/Linux/macOS 上的 key import/export、DER 和 AEAD |
| CBOR | System.Formats.Cbor | Core 直接依赖；覆盖 CTAP2 canonical、公钥负整数 labels、重复键与长度限制 |
| COSE_Key | 在 CBOR 上写少量 WebAuthn 专用映射 | 只支持已声明 key type/algorithm；不另写通用 COSE 框架 |
| JSON / base64url / HTTP | System.Text.Json 与框架 API | Client/API 处理标准 JSON 投影；Core 主要用明确的字节类型 |
| SQLite | Microsoft.Data.Sqlite | 可选包；显式事务和少量 SQL 即可，初期不需 EF Core |
| API | ASP.NET Core Minimal APIs | 薄端点、认证授权、ProblemDetails、限流、请求大小、取消 |
| OpenAPI | Microsoft.AspNetCore.OpenApi | 生成文档；UI 如需再选，不能把文档 UI 当作安全机制 |
| RP 验证 | Fido2.NetLib | 仅 sample/integration test；锁定真实稳定版并验证其具体行为 |
| 第二独立 RP | python-fido2 | 独立进程/容器测试；使用当前版本 API，自建简单 JSON 测试适配而非复制旧测试调用 |
| .NET 测试 | xUnit；ASP.NET Core TestHost/WebApplicationFactory | 正常/负向/故障用例；测试框架版本与 TFM 配套核对 |
| 浏览器端测试 | Playwright .NET；必要时 Chromium CDP WebAuthn | 自有 RP 的 baseline 和后续桥接测试，不把 CDP 自带认证器当成 PasskeySharp |
| 包与依赖治理 | Directory.Packages.props、lock file、SourceLink、SBOM | 开发阶段固定具体稳定版本，不使用浮动版本发行 |

CBOR 依据是 [.NET CborConformanceMode 实现](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Formats.Cbor/src/System/Formats/Cbor/CborConformanceLevel.cs)，并非只凭包名推测；OpenAPI 的一方支持见 [ASP.NET Core 文档](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/openapi/overview?view=aspnetcore-10.0)。

### 5.2 Ed25519 与密码 KDF

**优先候选：BouncyCastle.Cryptography。** 本次读到 Ed25519Signer 和 Argon2BytesGenerator，后者检查并支持 Argon2id；根许可是 MIT。可在阶段 3 为 Argon2id 引入到保险库实现，阶段 4 为 Ed25519 增加受控算法适配。不要因为依赖包支持大量算法就全部暴露给 RP。

来源：[Ed25519Signer](https://github.com/bcgit/bc-csharp/blob/404d3d88ef51e66cb3574c17b7efa5a903ab4eac/crypto/src/crypto/signers/Ed25519Signer.cs)、[Argon2BytesGenerator](https://github.com/bcgit/bc-csharp/blob/404d3d88ef51e66cb3574c17b7efa5a903ab4eac/crypto/src/crypto/generators/Argon2BytesGenerator.cs)、[MIT](https://github.com/bcgit/bc-csharp/blob/404d3d88ef51e66cb3574c17b7efa5a903ab4eac/LICENSE.md)。

**备选：NSec.Cryptography。** API 聚焦、可做 Ed25519；MIT，包含/派生 libsodium 的部分为 ISC。代价是 native asset/RID/架构适配；不是“纯托管”的替代。采用时需在支持的容器与 arm64 环境实测加载与密钥生命周期。[NSec 许可](https://nsec.rocks/license)、[部署要求](https://nsec.rocks/docs/install)

本次还检索了 [.NET 11 的 System.Security.Cryptography 公共 API 源文件](https://github.com/dotnet/runtime/blob/v11.0.0/src/libraries/System.Security.Cryptography/ref/System.Security.Cryptography.cs)：有组合算法中引用 Ed25519 的名字和 X25519，但未见可直接替代上述库的通用独立 Ed25519 签名公共类。X25519 是密钥协商，不是 Ed25519。不能因系统版本是 11 就承诺 BCL 已覆盖独立 EdDSA 跨平台签名。

### 5.3 域与 Public Suffix List

可评估 Nager.PublicSuffix 作为 .NET 解析候选，许可 MIT；本次只核实其入口用法与许可，**尚未完成其解析器实现、PSL 更新及 IDNA 边界审阅**，因此不是已经批准的安全依赖。阶段 2 应用固定 PSL 向量验证后再选定。必须支持离线快照和完整列表，不在每次签名时下载远端列表，也不只使用 ICANNOnly 示例。

[候选用法](https://github.com/nager/Nager.PublicSuffix/blob/33ff36876529dddcd00916ad5dcb3f32a8a60926/README.md)、[候选许可](https://github.com/nager/Nager.PublicSuffix/blob/33ff36876529dddcd00916ad5dcb3f32a8a60926/LICENSE.md)、[PSL 数据及更新规则](https://publicsuffix.org/list/)

PSL 数据本身按 MPL-2.0 管理，和解析库的 MIT 许可分开。发布列表快照时记录版本/来源/许可，并建立随包更新流程；不要为了零依赖只维护一个手写常见顶级域白名单。

### 5.4 不建议的首版依赖

| 候选 | 不作为首版核心依赖的原因 |
| --- | --- |
| 整个 Nethereum | 链上业务模型及 ABI/RPC/Signer 依赖；标准注册仍需自己实现 |
| DSInternals.Win32.WebAuthn 整包 | Windows TFM；低级响应工具没有代替授权与保险库 |
| passkey-rs FFI | 违背核心 C# 定位，增加 Rust/native 打包和 ABI 成本；其安全策略仍需适配 |
| KeePass/KeePassPasskey | 产品与 GPL 集成约束，核心不应依赖密码管理器 UI/数据库 |
| System.Security.Cryptography.Cose 作为完整 WebAuthn 层 | COSE_Sign1 与 WebAuthn assertion 的消息格式不同 |
| 自写 CBOR、EC、RSA、Argon2 | 重复实现成熟基础设施，扩大安全审计面 |
| EF Core / MediatR / 完整 CQRS / 插件总线 | 当前单库、少量操作没有证明其必要性 |
| SQLCipher 默认发行 | 不是不能用，而是先明确 app-level AEAD 即可；其 native 分发和支持另评估 |
| 大量自动兼容格式导入器 | 每一种格式都增加解析、版本、安全和许可证维护成本 |

### 5.5 版本锁定与维护责任

本报告固定的是**研究源码快照**，不是一份可直接 restore 的包清单。正式开发首日执行一次依赖选型记录：实际 NuGet 稳定版本、对应仓库 tag/commit、支持 TFM、直接/传递许可、漏洞公告与 native 资产。若稳定包尚不具备所需能力，优先缩小首版范围或选稳定替代；只有必要时才固定上游源码版本，并说明维护成本。

## 6. 本地 API 的产品边界

建议 API 使用 WebAuthn JSON options/response 的标准二进制投影，保持跨语言可用；同时加入它自己的操作/权限外层。REST 契约不是 WebAuthn 或 CTAP 的标准传输。

| 概念操作 | 业务职责 | 安全要求 |
| --- | --- | --- |
| 创建凭据操作 | 验证调用权限，建立操作，交给 Client/Core | 绑定 RP/Origin/账号及用户授权；不允许自报 flags |
| 认证操作 | 按 allow list/发现规则选择并签名 | 有效调用凭据 + 当前操作授权；锁库时拒绝 |
| 获取操作结果/取消 | 短时异步交互，便于等待本地确认 | 校验操作拥有者、期限、一次性结果策略 |
| 列出/删除凭据 | 凭据管理，不是签名 API 的附带权限 | 元数据最小化；删除须再次授权 |
| 导入/导出 | 版本化加密备份 | 独立 scope、重新验证、限额、原子导入；不接受任意磁盘路径 |
| 锁库/状态 | 生命周期和非敏感健康信息 | 不通过状态接口泄露账号或密钥存在性 |

正式路线和 schema 在阶段 5 设计；现阶段先冻结安全要求，避免太早承诺错误的 HTTP 形状。错误分类需要区分无权限、未解锁、取消/超时、无可用凭据、算法不支持、存储失败，但对外不泄露过多凭据存在性信息。

## 7. Demo 与端到端边界

建议自有 RP 使用 Razor Pages 或简单 HTML + Minimal API，后端使用 Fido2.NetLib。不需要先上 Blazor、复杂前端状态库或通用账号系统。

必须分清三种结果：

| 测试层 | 能证明什么 | 不能证明什么 |
| --- | --- | --- |
| PasskeySharp Client → Core → 独立 RP | 注册/认证消息、签名和服务端兼容性 | 浏览器会自动调用本地软件认证器 |
| RP 页面 → 显式本地受信客户端/配对桥接 → PasskeySharp | 自有网站操作流程、授权与持久化闭环 | 任意第三方网站无改造可用 |
| navigator.credentials → OS provider/扩展/CTAP → PasskeySharp | 原生浏览器接入兼容性 | 自动获得硬件安全性或所有 RP 接受 |

阶段 3 优先做前两层，明确标注 demo 中的本地调用桥接。生产模式不能把认证器私钥存放到公开 RP 服务器；若进程都在开发机上，也保持独立的数据库、凭据和角色。

Playwright/CDP 的虚拟认证器可以给自有 RP 建立基线；它使用 Chromium 自己的认证器引擎，测试成功不能列为 PasskeySharp Core 已通过。即使把 PasskeySharp 导出的密钥导入 CDP，也只验证转移/格式及浏览器侧兼容，不代表后续签名由本库执行。

## 8. 跨平台、NuGet 与 Docker

### 8.1 支持矩阵

首发验证 Windows、Linux、macOS 的 Core/Client/SQLite；分别覆盖 x64 和实际能提供测试环境的 arm64。没有跑过的组合必须标为“未验证”，不能因为 TFM 是 net10.0 就标“全平台支持”。

平台差异重点：密码提供程序的导入/导出格式、AES-GCM、SQLite native 资产、文件锁、路径权限、时钟/取消、OS secret provider、容器缺少交互 UI。Core 支持 Linux 不代表 Windows Provider 能在 Linux 工作；Docker 主要承载 Linux API 服务与测试环境。

### 8.2 发行要求

- NuGet：MIT、README/XML 文档、SourceLink、确定性构建、符号包、包依赖清单、语义版本；稳定前用明确 prerelease 版本。
- 公共 API 不暴露第三方库的私钥对象、数据库连接或可随意改写的 byte[] 属性；必要的字节值做好所有权约定与复制。
- Docker：多阶段构建、受支持的最小运行时、非 root、只读应用文件系统、单独数据卷和 secret 挂载、最小网络暴露、无私钥入镜像/构建缓存。
- 容器正常重启必须恢复同一保险库；丢失数据卷和丢失 KEK 分别给出可解释的失败。健康检查不解锁保险库、不返回凭据列表。
- headless 模式需要外部受信的授权/验证流程，或者明确的测试 profile；不得为了 Docker 方便默认启用 AlwaysApprove。
- Native AOT、trimming、单文件、自包含发行先不承诺；等第三方密码库/JSON/native 资产验证完毕再增加测试。

## 9. 后续收益验证

若阶段 2 能用极少代码安全包裹一个现有 MIT 实现，并且不破坏跨平台与依赖边界，可以重新评估“复用局部源文件”而非继续重写。判断标准应是删除了多少维护责任、是否保留独立 verifier，以及是否仍需要实现同一套授权/存储边界，不能仅比较代码行数。

若主要需求最终变成“在 Windows 浏览器中立即管理 KeePass 密钥”，优先评估现有 KeePassPasskey/Windows provider 生态；那是另一种项目目标。当前用户要求的通用 MIT SDK 与受控本地 API，则适合本文的分层方案。
