# PasskeySharp 技术调研与可行性分析

调研日期：2026-12-02（Asia/Shanghai）

项目状态：本文保留第一阶段调研快照；D01–D10 已于 2026-12-02 获维护者确认，见[架构决策](../decisions/0001-stage-2-sdk.md)及[阶段 2 实现记录](../validation/phase-2-results.md)。调研中后续阶段的功能仍不代表已经实现。

项目名称：**PasskeySharp**；计划许可证：**MIT**。

## 结论与立项建议

**建议继续，但先做范围明确的 ES256 软件认证器闭环，再建设面向真实凭据的安全产品。** 密钥生成、签名、CBOR 编码都有可用的 .NET 基础设施；主要工作在协议状态机、可信客户端上下文、用户授权、凭据生命周期以及故障恢复。无需自己实现椭圆曲线、RSA、AES 或通用 CBOR 编解码器。

“.NET 没有软件 WebAuthn 认证器”不成立。本次源码审阅确认：

- `webauthn-interop` 已包含能够生成注册和认证响应的 `SoftwareAuthenticator`，不能只把它归类为 Windows Hello 包装器；但发布项目面向 Windows，且策略、存储、授权仍由宿主承担。
- Nethereum 已包含不依赖浏览器的软件 P-256 认证器，但其注册返回公钥坐标和凭据句柄，签名结果面向链上验证，不是完整的 WebAuthn 注册与凭据管理 SDK。
- KeePassPasskey 已实现 C# 软件密钥、凭据存储和 Windows 原生提供程序集成，但受 Windows 集成方式及 GPL-3.0-or-later 许可约束。
- 额外发现 `keinPlan/virtual-fido`：C# CTAP2 软件认证器及可插拔存储，浏览器接入依赖 Windows 虚拟 USB；当前快照未发现明确许可证，不能作为已获授权的代码来源。

上述判断均有固定提交的源码链接，详见[源码审阅](01-source-audit.md)。更准确的差异化定位是：**MIT、面向普通 .NET 应用、核心不依赖操作系统认证 API、提供正确授权语义和可持久化凭据生命周期的软件认证器 SDK，并通过受控本地 API 提供跨语言接入。** 这是本次检索范围内的定位判断，不是对整个生态不存在其他实现的证明。

## 建议先确认的设计决策

| 编号 | 建议 | 原因 |
| --- | --- | --- |
| D01 | 分开设计 Authenticator 核心和 WebAuthn Client 适配层 | Authenticator 接收 RP ID 与 clientDataHash；Origin 来源、域校验和 clientDataJSON 属于 Client 的责任 |
| D02 | MVP 为 ES256、`none` attestation、可发现凭据、真实授权接口、单个保险库 | 能覆盖有用户名及无用户名登录；避免先做完整 CTAP、证书证明和多租户服务 |
| D03 | 默认拒绝缺失授权实现；测试模拟器只存在于测试装配 | API token、解密成功、`userVerification: required` 都不能直接变成 UP/UV=true |
| D04 | 默认面向可备份的软件凭据；计数器固定 0；BE/BS 按真实生命周期管理 | 避免多副本计数器倒退；BE 在创建时固定，BS 不能仅因写入本地数据库而置位 |
| D05 | 核心与 API 建议以 `net10.0` 为最小目标，在 .NET 10/11 上验证 | 覆盖两代仍受支持的运行时；现有 `net11.0` 骨架本阶段不修改 |
| D06 | 优先 BCL 密码学、System.Formats.Cbor、Microsoft.Data.Sqlite | 自己实现 WebAuthn 专用组装与策略，不重写基础密码算法和 CBOR |
| D07 | 不直接依赖完整 Nethereum、Windows interop 或 Rust FFI 作为 Core | 避免链上模型、Windows TFM 或本机部署约束进入核心 |
| D08 | SQLite 加密记录 + 独立密钥保护；导出默认加密 | SQLite 默认不加密；数据库文件与解密主密钥不能一起明文落盘 |
| D09 | REST 仅提供注册、认证、管理等受限操作 | 不暴露通用 `sign(data)`、任意 `clientDataHash`、调用方指定 flags 的端点 |
| D10 | 浏览器扩展、OS Provider、CTAP2 另列后续阶段 | REST API 本身不会被浏览器的 `navigator.credentials` 自动发现 |

D04 中的“可备份”是产品策略，不是仅凭私钥可导出就声称已经同步；细节见[备份与计数器策略](02-protocol-and-security.md)。D05 也不是因为 .NET 11 尚未稳定，或 .NET 10 的剩余支持期更长：官方当前列出两者支持均至 **2028-11-14**；选择 .NET 10 的理由是 SDK 使用覆盖和较低的运行时最低要求。[官方支持策略](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core)

## 文档导航

| 文档 | 内容 |
| --- | --- |
| [01 · 源码、生态与许可证审阅](01-source-audit.md) | 七个指定项目的真实实现路径、四个新增候选、覆盖矩阵、复用边界和固定 SHA |
| [02 · 协议职责与安全设计](02-protocol-and-security.md) | Client / Authenticator / RP 边界，数据格式，授权、存储、导入导出及本地 API 威胁模型 |
| [03 · 架构与技术栈](03-architecture-and-dependencies.md) | 项目结构调整、依赖方向、.NET 版本、密码学与存储库选择、跨平台发行边界 |
| [04 · 分阶段计划与验收](04-roadmap-and-acceptance.md) | 阶段交付物、可执行验收条件、负向测试矩阵、停止条件和待决事项 |
| [05 · Chromium 虚拟认证器专题](05-chromium-virtual-authenticator.md) | 阶段 4 之后的补充源码研究：测试能力、职责边界、与当前 SDK 的差距及阶段 5 扩展建议；不改变既有决策 |

建议评审顺序：本页的 D01–D10 → 02 的安全边界 → 04 的阶段门槛；需要核实依据时查 01 和 03。

## 调研方法、证据等级与限制

1. 通过 GitHub API 读取默认分支提交、目录树、具体源文件、项目依赖文件、许可证和代表性测试；关键链接固定到提交 SHA，避免后续分支移动改变结论。
2. 对指定项目检查从输入到密钥生成、凭据选择、响应组装及签名的实际路径，而非仅列 README 特性。文件过长时进行符号和相关分支的定向审阅；不宣称逐行审计整个仓库。
3. 将结论区分为“源码已观察到的行为”“根据源码推导的接入风险”“PasskeySharp 的建议”。拥有测试代码、CI 配置或协议枚举，不等于本次执行验证成功，也不等于完整标准兼容。
4. 本阶段**未运行上游测试、未构建这些第三方项目、未执行跨平台兼容测试、未对上游出具安全审计或漏洞认定**。阶段 2/3 将补上动态证据；本阶段交付的是有源码依据的可行性分析。
5. 源码分支能力不能直接等同于已发布 NuGet 能力。例如本次 Fido2.NetLib 快照的构建属性仍带有 `4.0.0-beta3`，使用其新功能前须核对实际稳定包。[构建属性](https://github.com/passwordless-lib/fido2-net-lib/blob/c42427451437d19c2a98b39bf40265807176e575/Directory.Build.props#L1-L20)
6. 检索包含 GitHub 的 `webauthn`、`passkey software`、`fido2 authenticator` 与 C# 条件，NuGet 相关检索，以及官方项目文档的交叉定位。检索结果不穷尽所有私有、未索引和新发布项目。

本次仅新增 `docs/research/` 文档。仓库原有 `.gitignore`、解决方案、`net11.0` Core 空类及 IDE 文件保持原状；未安装依赖、修改产品代码或创建发布产物。

## 规范与时间基线

- WebAuthn Level 3：采用本次核实的 [2026-08-25 Recommendation](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/)，不把编辑草案与已发布版本混用。
- CTAP：本次查到 [CTAP 2.3 Proposed Standard，2026-02-26](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html)。首版不据此声称实现完整 CTAP2。
- 算法编号：以 [IANA COSE 注册表](https://www.iana.org/assignments/cose) 与 [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html) 为依据；ES256/EdDSA 的兼容编号与新编号需要分别协商，不能仅改枚举名称。
- 外部链接和生态结论反映 2026-12-02 的观察；正式开发锁定依赖时重新核对版本、许可证及安全公告。
