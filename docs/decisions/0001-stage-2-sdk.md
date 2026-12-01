# ADR 0001：阶段 2 软件认证器与通用 SDK

- 状态：**已接受**
- 确认日期：2026-12-02
- 决策来源：维护者在本项目对话中明确认可调研结论、D01–D10、项目结构、MIT、net10.0 最低目标、.NET 11 验证及阶段计划，并补充通用 SDK 易用性要求。
- 适用范围：阶段 2；不授权提前实施阶段 3–7。
- 背景：[调研入口](../research/README.md)。

后续修订：[ADR 0002](0002-preview-package.md) 将两层合并到一个 PasskeySharp 发布程序集；本记录中的两项目安排是阶段 2 初始物理结构，逻辑职责保持不变。

## 已确认决策及本阶段落点

| 决策 | 确认内容 | 阶段 2 落点 |
| --- | --- | --- |
| D01 | Client 与 Authenticator 分层 | Core 处理密钥、凭据作用域、授权和签名；WebAuthn 处理可信 Origin、标准 options 与完整 JSON 响应 |
| D02 | ES256、none、可发现凭据、真实授权契约、单保险库 | 仅 ES256；none；默认创建 discoverable；进程内 store；无 UI/系统认证器强依赖 |
| D03 | 缺少授权实现时拒绝 | DenyUserInteraction 默认；自动 UP/UV 仅在测试；宿主 callback 返回真实交互结果 |
| D04 | 可备份 profile、固定 0 counter、真实 BE/BS | BE=1、BS=0、counter=0；本阶段无备份或同步功能，不声称已经备份 |
| D05 | net10.0 最低目标，验证 .NET 11 | 两个库仅目标 net10.0；测试同时目标 net10.0/net11.0；SDK 固定 11.0.100 |
| D06 | 成熟基础设施优先 | BCL ECDsa/SHA-256/RNG，System.Formats.Cbor，Nager.PublicSuffix + 离线完整 PSL |
| D07 | 不将完整 Nethereum、Windows interop、Rust FFI 带入 Core | 两个 SDK 不引用这些项目；Fido2 仅在独立 RP 测试端 |
| D08 | 持久化采用独立密钥保护/加密记录 | 留待阶段 3；当前只持有内存秘密，可 Dispose，无明文文件保存/导出接口 |
| D09 | REST 不做无授权任意签名 | 本阶段没有 REST；Core 也不暴露通用任意数据签名方法 |
| D10 | 原生浏览器/OS provider/CTAP 后续另做 | 本阶段 SDK 与自包含命令行使用示例；不接管 navigator.credentials |

## 补充决策 D11：SDK 易用性是首要验收项

PasskeySharp 是可以嵌入普通 .NET 进程的基础类库。调用方自行取得网站 options，并管理 HTTP、cookie、会话、challenge 的 RP 端状态和业务流程。SDK 接收标准 options JSON，执行协议及授权，返回可直接提交给网站的完整响应。

公开高级入口确定为：

- PasskeyClient.RegisterAsync(optionsJson, cancellationToken)
- PasskeyClient.AuthenticateAsync(optionsJson, cancellationToken)
- 返回对象的 ToJson() 生成标准 JSON；调用方不需构造 CBOR、COSE、authenticatorData 或 clientDataJSON。
- 可信上下文通过 IClientContextProvider 注入；已知会话 Origin 的宿主可以用 FixedClientContextProvider。
- 用户授权通过 IUserInteraction 或 CallbackUserInteraction 接入宿主自己的机制。UI、控制台、浏览器、REST、Windows Hello 均不是库的强制条件。
- ICredentialStore 由调用方注入并控制生命周期。阶段 2 默认可用 InMemoryCredentialStore；重新创建 SDK 对象但复用同一 store 可以继续使用凭据，退出进程则丢失。

SDK 不能凭一个 Origin 字符串证明真实网页来源；固定上下文只适用于能够信任自身会话的宿主。用户同意不等于用户验证；required UV 不能满足就拒绝。这样保持高级接口简洁，同时没有削弱已确认的职责和信任边界。

## 范围与有意取舍

- 两个产品项目、两个测试项目和一个小型 SDK 使用示例；不拆出单独 Storage.Abstractions 或 Cryptography 包。
- 只提供内存存储；不实现 SQLite、密码 KDF、密钥包装、导入导出、REST、NuGet 发行、Docker、RS256 或 Ed25519。
- 默认全部创建可发现凭据；residentKey discouraged 是偏好，不强制创建非可发现凭据。
- 对缺省/空 pubKeyCredParams 执行 WebAuthn L3 的默认算法列表；明确提供且不支持的算法不能回退。
- 首版只输出 none；非 none attestation 请求、roaming attachment、conditional/silent mediation、跨源/related origins、强制未实现扩展明确拒绝。
- 只对 HTTPS DNS Origin 及显式允许的 HTTP localhost 提供支持；拒绝 IP、尾随点、未知 PSL 边界等超出首版剖面的输入。这是保守剖面，不声称完整浏览器 Client 一致性。
- 高级 JSON 输入上限 64 KiB、深度 16；challenge 1–1024 字节、user handle 1–64 字节、credential ID 1–1023 字节；算法和描述符列表至多 64 项。
- 用户交互的 OperationId 由 Core 新建，结果必须匹配；输入对象快照不可由调用者事后改变。
- 默认无任意签名/私钥导出公开能力。可信 store 返回短期、可清理的 CredentialSource 副本，Core 在选择后再次检查 RP/ID/账号绑定。
- 生产没有 AlwaysApprove。示例 ConsoleConsent 只做真实终端确认，不实现 UV；其字符串输入测试明确属于模拟。

## 依赖与构建决定

固定包版本、来源和许可见 [依赖记录](../validation/phase-2-dependencies.md)；每个项目提交 packages.lock.json。采用 xUnit v3、VSTest 适配器运行，以兼容当前 Rider 与常规 dotnet test；不自建测试框架。完整 PSL 包含 ICANN 和 PRIVATE、通配与例外规则，随包离线嵌入；不为每次 SDK 操作发起网络请求。

当前验证以 Windows x64 上的 .NET 10/11 为准。跨操作系统发行矩阵在阶段 6，不提前声称 Linux/macOS 已实测。

## 阶段 2 新增易用性验收

| 编号 | 条件 | 证据 |
| --- | --- | --- |
| U01 | 注册只需标准 JSON + 构造一次 SDK + RegisterAsync + ToJson | WebAuthnCompatibilityTests.StandardServerOptionsProduceAcceptedRegistrationAndAuthentication |
| U02 | 登录只需标准 JSON + AuthenticateAsync + ToJson | 同上，并由独立 RP 验签 |
| U03 | 支持标准 publicKey options 与完整 publicKey 外层对象 | PublicKeyEnvelopeAndDiscoverableLoginNeedNoLowLevelConsumerKnowledge |
| U04 | 无 HTTP 服务/浏览器/桌面 UI/系统认证器也能使用 | 普通 .NET 测试进程及 SdkExample；产品无这些依赖 |
| U05 | 重新构造 SDK 后复用同一 store，凭据仍可使用 | 同一独立 RP 完整往返测试；不等于进程重启持久化 |
| U06 | 安全默认不因易用性降低 | DefaultInteractionRejectsSdkCall、RequiredUvCannotBeSatisfiedByPresenceAlone |
| U07 | 提供完整可编译、可运行的宿主授权示例 | samples/PasskeySharp.SdkExample；ExampleInteractionTests |
| U08 | HTTP、会话、RP 重放保护不被隐藏进 SDK | SDK 只接收/返回协议数据；无网站请求代码 |

修改这些决策需要新的 ADR 或明确后续确认；本记录不是后续全部功能已完成的声明。
