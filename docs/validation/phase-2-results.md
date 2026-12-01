# 阶段 2 实现与验证记录

日期：2026-12-02（Asia/Shanghai）

状态：**阶段 2 已完成；未进入阶段 3。**

本记录保留阶段 2 初始实现的历史结果；后续审查修复和单包发布见[预览版审查](preview-1-review.md)。这里的 248 次执行及两个库结构不是预览版的新验证结果。
依据：[已确认 ADR 0001](../decisions/0001-stage-2-sdk.md)、[M01–M14 原验收标准](../research/04-roadmap-and-acceptance.md)、用户追加的高级 SDK 易用性要求。

## 1. 本阶段实现

- PasskeySharp.Core：ES256/P-256 密钥生成、COSE 公钥、none attestation、DER 断言签名；RP 与凭据绑定；allow/exclude；discoverable selection；同 RP/user handle 原子替换；固定 0 counter、BE=1/BS=0。
- InMemoryCredentialStore：线程安全，复制并拥有凭据源、元数据查询不暴露私钥、读取短期副本、Dispose 清理私钥缓冲；每 RP 1024 个凭据容量，达到容量时旧凭据仍可用且可替换同账号。
- PasskeySharp.WebAuthn：RegisterAsync / AuthenticateAsync + ToJson；接收标准 options JSON 或 publicKey 外层对象，生成完整标准响应。调用方不需要了解 CBOR、COSE、AuthenticatorData、ClientDataJSON。
- 可信上下文与交互：IClientContextProvider、FixedClientContextProvider、IUserInteraction、CallbackUserInteraction；缺省拒绝，实际 UP/UV 分离，OperationId 绑定、取消及超时。
- 域与输入：HTTPS/显式 localhost、IDNA、完整离线 PSL，拒绝危险域关系、重复字段、超限/畸形输入和未实现的强制安全能力。
- SdkExample：可选的纯控制台宿主示例，只做本次确认，不声称用户验证；不用 REST、浏览器或系统认证器。
- MIT、net10.0 最低目标、SDK/包锁定文件、第三方声明与本验收记录。

无 SQLite、加密保险库、密码/PIN 验证器、导入导出、RS256/Ed25519、REST、Docker、NuGet 发布或浏览器/CTAP 接入代码。

## 2. 实际验证环境与结果

环境：Windows x64，系统 API 报告版本 10.0.26300；.NET SDK 11.0.100。测试分别编译/运行在 net10.0 与 net11.0；两个产品库均只编译为 net10.0。机器安装的对应稳定运行时为 .NET 10.0.15 与 11.0.0。

| 验证项 | 结果 |
| --- | --- |
| 锁定依赖恢复 | 成功；五个项目，packages.lock.json 不漂移 |
| 全解决方案 Release 构建 | 成功，0 警告、0 错误 |
| Core.Tests / net10.0 | 30 通过，0 失败，0 跳过 |
| Core.Tests / net11.0 | 30 通过，0 失败，0 跳过 |
| IntegrationTests / net10.0 | 94 通过，0 失败，0 跳过 |
| IntegrationTests / net11.0 | 94 通过，0 失败，0 跳过 |
| 合计 | **124 个测试用例 × 2 个运行时 = 248 次执行，全部通过** |
| SDK 示例 Release 编译与 --help 运行 | 成功；真实确认逻辑另由受控输入的示例适配器测试覆盖 |
| NuGet 直接及传递依赖漏洞查询 | 官方源未报告已知漏洞；见独立依赖记录 |
| Rider 定向诊断 | 所检查关键文件没有 IDE 错误；保留少量风格建议/防御性 null 检查提示，不影响 CLI 编译 |
| 产品依赖/模拟器检查 | src 中无测试自动批准实现、Fido2、ASP.NET Core、SQLite 或系统认证器依赖 |
| 文档与差异检查 | 本地链接、UTF-8、Markdown 表格/代码块及 git diff --check 检查 |

机器环境与最终四份 TRX 的计数/hash 保存于 [phase-2-test-summary.json](phase-2-test-summary.json)。其中 sourceManifestSha256 基于按路径排序的 src/tests/samples 下源代码、项目、锁定 JSON 与 PSL 数据，以及 global.json、两个 Directory props、NuGet.Config、解决方案文件计算；不包括 bin/obj 和文档。

没有将开发迭代期间的测试次数累加进最终数字。未创建 Git commit；验证对象是本次完成的工作区。

## 3. 可复现命令与原始结果位置

```powershell
dotnet restore PasskeySharp.slnx --locked-mode
dotnet build PasskeySharp.slnx -c Release --no-restore

dotnet test tests/PasskeySharp.Core.Tests/PasskeySharp.Core.Tests.csproj -c Release --no-build --no-restore
dotnet test tests/PasskeySharp.IntegrationTests/PasskeySharp.IntegrationTests.csproj -c Release --no-build --no-restore

dotnet run --project samples/PasskeySharp.SdkExample -c Release --no-build --no-restore -- --help
dotnet list PasskeySharp.slnx package --vulnerable --include-transitive --format json --no-restore
```

最终测试实际额外使用 --results-directory artifacts/test-results/phase-2 和 TRX logger；日志保存在当前工作区：

- artifacts/validation/phase-2/release-build.log
- artifacts/validation/phase-2/core-tests.log
- artifacts/validation/phase-2/integration-tests.log
- artifacts/test-results/phase-2/core_net10.0_20261202034111.trx
- artifacts/test-results/phase-2/core_net11.0_20261202034111.trx
- artifacts/test-results/phase-2/integration_net10.0_20261202034113.trx
- artifacts/test-results/phase-2/integration_net11.0_20261202034113.trx

artifacts 为本地产物，不加入源码版本控制；克隆后用上述命令重新生成。提交的 JSON 摘要保留了本次最终 TRX 的校验和。TRX 文件名由工具时区生成，不能用文件名时间替代本记录的用户时区。

测试命令为 VSTEST_ARTIFACTS_DIRECTORY 设置了仓库 artifacts/vstest 路径，以避免 runner 回落到私有临时目录的提示。初始普通沙箱恢复/Release 写目录被权限限制阻断；经工具允许的提权重试成功，没有降低编译或测试标准。

## 4. M01–M14 验收映射

| 标准 | 关键实现/测试证据 | 结论 |
| --- | --- | --- |
| M01 标准注册和认证 | WebAuthnCompatibilityTests.StandardServerOptionsProduceAcceptedRegistrationAndAuthentication；Fido2 4.3.3 实际验签 | 通过；包含 UV preferred/required 测试 profile |
| M02 错公钥/篡改 | IndependentRpRejectsDifferentRegisteredPublicKey、IndependentRpRejectsTamperedAssertion | 通过；challenge/origin/type/authData/signature/userHandle 均有拒绝用例 |
| M03 RP 隔离 | AllowListMismatchDoesNotFallBackAndWrongRpCannotUseCredential、AStoreReturningOtherRpMetadataCannotAuthorizeIt、SourceIsRecheckedAfterSelection | 通过；store 和 Core 双重校验 |
| M04 排除列表 | ExcludedCredentialIsNeverReplacedEvenWhenUserApproves、ExclusionDeclinedDoesNotDiscloseExcludedError、SaveAtomicallyRechecksExcludesAndReplacementIsSafe | 通过；批准不意味着忽略排除，提交还会原子复查 |
| M05 allow list | AllowListMismatchDoesNotFallBackAndWrongRpCannotUseCredential | 通过；无任意同 RP 凭据回退 |
| M06 可发现与账号选择 | DiscoverableSelectionIsExplicitAndScoped、NonDiscoverableCredentialRequiresAnAllowList | 通过；多账号需选定；外部不获私钥 |
| M07 替换与并发 | ReplacingSameRpUserPreservesOtherAccounts、ConcurrentSameUserCreationLeavesOneCompleteCredential、ReplacementDuringPromptInvalidatesSelection | 通过；容量满时也允许同账号替换 |
| M08 拒绝/取消/超时 | MissingInteractionDeniesCreationAndDoesNotWrite、CancellationWhileUncooperativeInteractionWaitsCannotCommitLater、TimeoutBoundsContextAndUncooperativeInteraction、CancelledSdkCallDoesNotConsultTheProvider | 通过；授权/提交前取消无写入，提交边界见下文 |
| M09 真实 UV 要求 | ConsentPresenceAndRequiredVerificationAreEnforced、RequiredVerificationIsAlsoEnforcedForExistingCredentials、RequiredUvCannotBeSatisfiedByPresenceAlone | 通过；模拟 UV 仅用于测试，示例拒绝 required UV |
| M10 Origin/RP | ClientPolicyTests 的域/PRIVATE/通配/例外/IDN/端口/恶意后缀/localhost/跨源用例 | 通过；按声明的保守支持剖面 |
| M11 格式与签名 | CosePublicKeyMatchesIndependentP256GeneratorVector、RegistrationAndAssertionHaveCorrectFlagsCounterAaguidAndDerSignature + 独立 RP | 通过；固定 COSE 向量、DER、端序、flags、AAGUID、counter |
| M12 协商和输入 | UnsupportedAlgorithmsFailBeforeUserInteraction、ForeignRpExclusionAndUnsupportedPreferredAlgorithmDoNotBlockEs256、InputValidationTests | 通过；不支持的明确列表不回退；L3 空列表默认单独测试 |
| M13 扩展 | UnsupportedSecurityRequirementsAreNotSilentlyDowngraded、PublicKeyEnvelopeAndDiscoverableLoginNeedNoLowLevelConsumerKnowledge | 通过；credProps 有真实结果，未知可选扩展无虚假输出 |
| M14 安全默认 | Release 产品源及依赖检查，默认拒绝测试，自动批准只在 tests | 通过；没有生产 AlwaysApprove 或配置开关 |

源码定位：[Core 验收](../../tests/PasskeySharp.Core.Tests/AuthenticatorTests.cs)、[编码向量](../../tests/PasskeySharp.Core.Tests/EncodingTests.cs)、[存储边界](../../tests/PasskeySharp.Core.Tests/StoreBoundaryTests.cs)、[独立 RP](../../tests/PasskeySharp.IntegrationTests/WebAuthnCompatibilityTests.cs)、[Client 策略](../../tests/PasskeySharp.IntegrationTests/ClientPolicyTests.cs)、[输入验证](../../tests/PasskeySharp.IntegrationTests/InputValidationTests.cs)。

取消是协作式操作：提交前取消不保存；若 store 已提交而调用随后取消，可能已有本地凭据但不返回成功结果，不能声称已回滚。自定义 store 必须履行取消/原子保存契约；SDK 不把恶意或违约的同进程 store 当作可隔离的不可信服务。在途读取的短期副本也不是硬件撤销机制。

## 5. 高级 SDK 易用性验收

| 验收项 | 实际结果 |
| --- | --- |
| 标准注册 options → 单次 RegisterAsync → 完整响应 | 成功，由独立 RP 接受 |
| 标准认证 options → 单次 AuthenticateAsync → 完整响应 | 成功，由独立 RP 接受 |
| 调用方不接触低级协议编码 | 高级往返测试和示例只配置 SDK、上下文、store、交互器，并传 JSON |
| 标准 publicKey 外层对象 | 成功；测试同时覆盖直接 options 对象 |
| 普通 .NET 进程运行 | 成功；整个测试流程没有启动 REST、浏览器、桌面 UI 或系统认证器 |
| 重建 SDK 对象后继续登录 | 成功；复用同一内存 store 即可 |
| 宿主自己管理 HTTP/会话 | SDK 无网站通信；标准响应由调用方自行提交 |
| 可插拔真实交互示例 | ConsoleConsent 的明确同意/拒绝、required UV 拒绝均通过受控输入测试 |
| 调用方错误不能轻易伪造 flags | 普通 JSON 中的 flags/userVerified/signCount 不控制输出；UV 由可信回调实际结果决定 |

示例由 [Program.cs](../../samples/PasskeySharp.SdkExample/Program.cs) 和 [ConsoleConsent.cs](../../samples/PasskeySharp.SdkExample/ConsoleConsent.cs) 组成；[ExampleInteractionTests](../../tests/PasskeySharp.IntegrationTests/ExampleInteractionTests.cs) 明确把 StringReader 输入视为模拟，不作为现实用户在场证明。

## 6. 支持剖面与已知限制

1. **数据生命周期**：凭据仅在当前进程内存中，没有加密持久化或重启恢复；此项不是阶段 3 的持久化闭环。私钥 buffer 会尽力清零，不能保证托管/native 内存完全没有副本。
2. **用户验证**：库只定义和执行可信验证结果契约，未实现密码/PIN/生物识别；示例只做确认。攻击者已控制宿主进程时，库无法证明传入的 Origin 或验证结果真实。
3. **算法/证明**：仅 ES256 和 none；无证书证明、无 FIDO 认证。none 注册没有 attestation 签名，后续 assertion 证明持有私钥。
4. **备份/计数**：BE=1、BS=0、counter=0；没有同步、导出或单调计数模式，不保证所有 RP 的业务策略接受。
5. **域范围**：HTTPS DNS；显式开启 HTTP localhost。IP、尾随点、未知 PSL 边界、任意 URL path/query/fragment/userinfo、跨源/related origins 都拒绝；保守于完整浏览器标准的部分已公开。
6. **协议范围**：总是创建 discoverable；支持 none、platform、普通显式交互；没有 roaming attachment、conditional/silent mediation、AppID、credProtect、PRF、largeBlob 或 CTAP。credProps 只在注册请求时返回实际 rk=true。
7. **资源上限**：JSON 64 KiB / 深度 16；challenge 1–1024 字节；user handle 1–64；credential ID 1–1023；算法/描述符列表最多 64；展示文本最多 1024 UTF-8 字节；每 RP 最多 1024 个凭据；操作最大 120 秒。
8. **标准默认与严格输入**：缺省/空算法列表采用 L3 默认，只有 ES256 实现；base64url 输入要求规范、无 padding；重复字段、非法 Unicode、错误类型和超限输入拒绝。
9. **测试覆盖边界**：本次 Windows x64 两代运行时实测；没有 Linux/macOS、AOT、WASM、真实网站浏览器或硬件安全验证。独立 RP 为 Fido2 4.3.3；第二实现 verifier 在后续阶段。
10. **发行状态**：项目引用可用；没有 NuGet 发布、REST 或 Docker 产物。生产/测试依赖隔离与许可见 [依赖记录](phase-2-dependencies.md)。

本次未使用第三方真实账号或保存真实 Passkey。自动 UP/UV 都是标识清楚的测试 fixture，不是对真实身份验证能力的声称。

## 7. 下一阶段建议

继续保持高级 API 不变的使用体验，进入阶段 3 时优先完成：

1. 设计 CredentialSource 与受保护持久化材料之间的接口，加入成熟 AEAD/KDF/密钥保护实现；不要为实现存储而默认开放明文私钥导出。
2. 用可选 SQLite 包实现保存/替换/故障恢复，并定义密码解锁及真实本地 UV 适配。
3. 用独立自有 RP 建立注册→保存→认证器与 RP 进程都重启→登录的闭环；加入损坏、错误密码、磁盘故障、提交边界与恢复测试。
4. 保留当前 M/U 验收用例作为回归基线，再扩展阶段 3 P01–P12；算法扩展、公共 REST 和浏览器原生接入仍按原计划延后。

本次完成后停在阶段 2；未擅自启动上述后续工作。
