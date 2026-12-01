# 01 · 源码、生态与许可证审阅

[返回调研入口](README.md)

日期：2026-12-02。以下为静态源码审阅；“有实现/有测试”均指固定快照中存在相应代码，未经本次运行验证。安全意见描述接入边界，不是对第三方项目的完整安全结论。

## 1. 固定源码快照

| 仓库 | 分支 | 本次审阅提交 |
| --- | --- | --- |
| 1Password/passkey-rs | main | [6bc94256b02232bbc49e53e592e37f9c266b6ace](https://github.com/1Password/passkey-rs/commit/6bc94256b02232bbc49e53e592e37f9c266b6ace) |
| lachlan-ibm/virtual-passkey | development | [525c04e1fe3cf877869f6751a0fdbfb712ceedf5](https://github.com/lachlan-ibm/virtual-passkey/commit/525c04e1fe3cf877869f6751a0fdbfb712ceedf5) |
| bodik/soft-webauthn | master | [ff1c9096d7165ca54317be3785773de139f65438](https://github.com/bodik/soft-webauthn/commit/ff1c9096d7165ca54317be3785773de139f65438) |
| yusei36/KeePassPasskey | master | [1fe45cd0cef5a663780b9e922c65b739479d0dee](https://github.com/yusei36/KeePassPasskey/commit/1fe45cd0cef5a663780b9e922c65b739479d0dee) |
| passwordless-lib/fido2-net-lib | main | [c42427451437d19c2a98b39bf40265807176e575](https://github.com/passwordless-lib/fido2-net-lib/commit/c42427451437d19c2a98b39bf40265807176e575) |
| MichaelGrafnetter/webauthn-interop | main | [6a305d0a071103fe6a5ed8c3b03e01dc71366a91](https://github.com/MichaelGrafnetter/webauthn-interop/commit/6a305d0a071103fe6a5ed8c3b03e01dc71366a91) |
| Nethereum/Nethereum | master | [cde9ee8d69a08f700398abfd5a8c5d1a7bbdfd3f](https://github.com/Nethereum/Nethereum/commit/cde9ee8d69a08f700398abfd5a8c5d1a7bbdfd3f) |
| keinPlan/virtual-fido | master | [1112f017954e23e1a93a639e7574c7c5c01e6e31](https://github.com/keinPlan/virtual-fido/commit/1112f017954e23e1a93a639e7574c7c5c01e6e31) |
| dodobrands/WebAuthn.Net | main | [5a9d833dcd41f5c812a3289a6bd00d3f5b5f246e](https://github.com/dodobrands/WebAuthn.Net/commit/5a9d833dcd41f5c812a3289a6bd00d3f5b5f246e) |
| gebogebogebo/WebAuthnModokiDesktop | master | [d8adb6391233b9b1136c744bf0bb3672ee87ce44](https://github.com/gebogebogebo/WebAuthnModokiDesktop/commit/d8adb6391233b9b1136c744bf0bb3672ee87ce44) |
| krzysztof90/Fido2Authenticator | main | [bc607c925a9c9b134ca35f1bcc66474e26703477](https://github.com/krzysztof90/Fido2Authenticator/commit/bc607c925a9c9b134ca35f1bcc66474e26703477) |

Nethereum 全仓递归树请求失败后，改用指定提交下的 Nethereum.WebAuthn 目录及逐文件读取；未将失败当作“没有相关实现”。KeePassPasskey 使用用户提供的网站所指向的 yusei36/KeePassPasskey，不混同其他同名插件。

## 2. 覆盖范围总览

| 项目 | 源码中的角色 | 注册 / 认证输出 | 实际算法范围 | 存储与授权边界 | 对本项目的处理 |
| --- | --- | --- | --- | --- | --- |
| passkey-rs | 分离 Client、Authenticator、types、crypto、transports | none attestation；assertion；CTAP 命令模型 | 已读两个后端均有 P-256、Ed25519、ML-DSA；本次列表未见 RS256 | 可插拔 store、用户验证；示例 store 不等于生产保险库 | 首要架构参考，按规范独立实现 |
| virtual-passkey | Node 内存软件认证器兼 Client 数据组装 | packed self-attestation；assertion | ES256、RS256、Ed25519，另含 ML-DSA-44 实验路径 | Map；PKCS#8；flags 和 Origin 有测试式简化 | 协议样例与互操作对照，不移植安全默认值 |
| soft-webauthn | 单凭据测试模拟器 | none；ES256 assertion | ES256 | 单实例一个凭据；没有完整授权、域校验和存储 | 学习最小消息格式与独立验证方法 |
| KeePassPasskey | Windows passkey provider + KeePass 插件 | none；assertion | ES256、RS256、Ed25519 | KDBX / ProtectedString；IPC；多种确认方式 | 功能设计参考；不复制 GPL 代码到 MIT 产品 |
| webauthn-interop | Windows client 包装 + 软件响应工具 | packed self-attestation；assertion | EC、RSA；导入的 Ed25519 可用于断言签名，生成与注册 COSE 构造仍有 TODO | 私钥、flags、counter 由调用方提供 | 评估少量 MIT 工具代码；整包不进入跨平台 Core |
| Nethereum.WebAuthn | 面向智能账户的 WebAuthn 签名抽象 | 注册仅返回坐标/句柄；认证返回 R/S 等链上模型 | P-256 | 内存单密钥；没有标准凭据仓储和交互策略 | 可参考 P-256 编码；不作为通用认证器依赖 |
| Fido2.NetLib | RP 验证器；另有 CTAP 客户端模块 | 验证客户端响应；CTAP 模块发送命令 | 验证多算法，具体能力须匹配包版本和后端 | RP 保存的是公钥记录 | 推荐独立服务端验证依赖 |

算法名称出现在 enum、类型或 README 中不足以算“支持”。本表依据实际生成/签名分支；也不把验证算法支持当作生成算法支持。

## 3. 1Password/passkey-rs：架构参考价值最高，但不能照搬

### 3.1 调用路径与扩展点

注册链路是 Client.register → RpIdVerifier.assert_domain → build_client_data → Authenticator.make_credential → CredentialStore.save_credential。认证链路对应 Client.authenticate → 凭据查询 → check_user → 可选计数器更新 → 私钥签名 → Client 封装 JSON 结果。Client 传给认证器的是 clientDataHash，而非让认证器猜 Origin。见 [Client 实际组装流程](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-client/src/lib.rs#L339-L575)、[注册实现](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-authenticator/src/authenticator/make_credential.rs#L18-L184)、[认证实现](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-authenticator/src/authenticator/get_assertion.rs#L26-L160)。

Authenticator 对 store、用户验证和密码后端分别泛型化；UserValidationMethod 的结果分别含 presence 与 verification，check_user 根据能力、请求及结果决定 flags。凭据模型与 HTTP/SQL 无关。这种“协议 + 注入能力”的方向适合 PasskeySharp，但无需照搬全部 Rust crate 和 trait 数量。见 [Authenticator 与 check_user](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-authenticator/src/authenticator.rs#L83-L289)、[用户验证契约](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-authenticator/src/user_validation.rs#L33-L82)、[存储契约](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-authenticator/src/credential_store.rs#L48-L78)。

RpIdVerifier 处理 HTTPS、显式 localhost 放行、域后缀边界、Public Suffix List 和 related origins。Android 路径还有远端 assetlinks 验证待补的注释，不能把一个 feature 名称等同于完整平台信任验证。见 [域校验与相关来源](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-client/src/rp_id_verifier.rs#L76-L262)。

### 3.2 已观察到的协议范围

- make_credential 返回 fmt=none；有算法选择、resident-key 能力判断、用户检查、扩展处理与存储调用。
- get_assertion 对 allow list 与 RP 查询结果签名；支持可选 counter。默认新凭据不启用 counter。
- get_info 声明 FIDO_2_0、FIDO_2_1，同时 pin_protocols 为空；make/get 的 PIN 参数有拒绝分支。因此不能称其实现了完整 CTAP PIN/UV 协议。
- RustCrypto 与 aws-lc 后端都列出 ES256/ESP256、EdDSA/Ed25519、ML-DSA-44/65/87；不能沿用早期文章中“只有 ES256”的描述。本次算法生成列表未见 RS256。
- PRF / hmac-secret 有对应模块和处理入口；本次未完整审计其密钥派生与所有扩展组合，不给出“完整 Level 3”结论。

依据：[get_info](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-authenticator/src/authenticator/get_info.rs#L19-L41)、[RustCrypto 算法分派](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-crypto/src/rust_crypto/mod.rs#L417-L449)、[aws-lc 算法分派](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-crypto/src/aws_lc_rs/mod.rs#L481-L514)、[PIN / 扩展 / none](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-authenticator/src/authenticator/make_credential.rs#L81-L176)。

### 3.3 必须独立复核的安全语义

**排除列表不是可靠的现成行为模板。** make_credential 在查到排除凭据后调用 InformExcludedCredentialFound，但成功返回时没有必然终止，而会继续请求创建授权。对应测试明确期望继续创建、store 数量变为 2。宿主可以在该提示回调里拒绝，但 Core 的通用实现不应把“命中排除列表后必须终止”的正确性留给 UI 回调。此处是固定快照的源码观察，不代表 1Password 产品如何配置这些接口。见 [命中后的控制流](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-authenticator/src/authenticator/make_credential.rs#L24-L65)、[assert_excluded_credentials 测试](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-authenticator/src/authenticator/make_credential/tests.rs#L82-L142)；核对 [WebAuthn authenticatorMakeCredential](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/#sctn-op-make-cred)。

**测试 store 不能用于生产。** MemoryStore 的 find_credentials 把 RP 和 user handle 参数命名为未使用参数，只按凭据 ID 查找；Option<Passkey> 路径也留下 RP 过滤 TODO。MemoryStore 无 allow list 时并不枚举 RP 的可发现凭据，却宣告 ForcedDiscoverable。这些代码明确适合测试，不能作为 PasskeySharp 默认 in-memory store 的实现模板。PasskeySharp 即使是内存实现也必须执行 RP 隔离和 discoverability 筛选，并在核心签名前再次校验凭据绑定。见 [测试存储实现](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-authenticator/src/credential_store.rs#L81-L174)。

私钥模型以 COSE key 持有，源码还有 Zeroize TODO；有 Debug 脱敏设计，但不是已完成的私钥内存擦除保证。备份 flags 的 Default 是 BE|BS，不能在尚无备份服务的本项目里不加判断地照搬。见 [私钥与内存处理说明](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-types/src/passkey.rs#L18-L38)、[备份 flags 默认值](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-types/src/ctap2/flags.rs#L25-L28)。

### 3.4 许可证、跨平台和复用结论

Cargo.toml 明确为 **MIT OR Apache-2.0**，仓库同时有两份许可证；GitHub 元数据只显示 Apache-2.0 不足以否定 MIT 选项。若移植具体代码，需核实该文件及第三方生成内容是否适用同一许可，并保留归属。见 [workspace 许可声明](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/Cargo.toml#L13-L22)、[MIT 文本](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/LICENSE-MIT)、[Apache 文本](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/LICENSE-APACHE)。

CI 配置包含 Linux、Windows、macOS 和 WASM 构建相关任务；这只是上游配置证据，不是本次测试结果。Rust FFI 会引入 ABI、native asset、平台打包和内存所有权成本，不建议成为“纯 C# 核心”的默认实现。[CI 配置](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/.github/workflows/ci.yml)

可借鉴：分层、可注入授权与 store、错误分类、域校验测试思路。应独立实现：严格 RP 隔离、排除列表终止、保险库事务、可靠备份状态、REST 权限及 .NET 公共 API。

## 4. virtual-passkey：消息流程清楚，安全策略简化明显

### 4.1 实际行为

credentialCreate 选择算法/生成或读取私钥，生成 128 字节随机 ID，组装 authData、clientDataJSON、packed 自签 attestation，再写入 Map。credentialGet 根据 RP 和 allow list 找凭据，更新内存 counter，拼接 authData 与 clientDataHash 后签名。支持导入内存对象和导出 PKCS#8 文件。见 [创建与认证路径](https://github.com/lachlan-ibm/virtual-passkey/blob/525c04e1fe3cf877869f6751a0fdbfb712ceedf5/src/index.ts#L308-L564)、[导入导出接口](https://github.com/lachlan-ibm/virtual-passkey/blob/525c04e1fe3cf877869f6751a0fdbfb712ceedf5/src/index.ts#L567-L623)。

helpers.ts 的实际分支有 ES256、RSA-2048/RS256、Ed25519，以及依赖 @noble/post-quantum 的 ML-DSA-44。ES256 使用 Node 默认 DER 签名；Ed25519 使用不额外指定摘要的签名调用。它自行实现有限 CBOR/COSE 编码，不宜为了“参考”而在 .NET 中再造通用编码器。[算法与签名](https://github.com/lachlan-ibm/virtual-passkey/blob/525c04e1fe3cf877869f6751a0fdbfb712ceedf5/src/helpers.ts#L40-L215)、[CBOR 编码器](https://github.com/lachlan-ibm/virtual-passkey/blob/525c04e1fe3cf877869f6751a0fdbfb712ceedf5/src/cbor.ts)、[COSE 编码](https://github.com/lachlan-ibm/virtual-passkey/blob/525c04e1fe3cf877869f6751a0fdbfb712ceedf5/src/cose.ts)、[依赖声明](https://github.com/lachlan-ibm/virtual-passkey/blob/525c04e1fe3cf877869f6751a0fdbfb712ceedf5/package.json)

### 4.2 不能照搬的部分

- Origin 根据 RP ID 拼成 https://RP，而不是从可信 Client 上下文获得；在实际 Origin 为子域或包含非默认端口时不成立。
- authData 直接置 UP/UV；注册置 BE，认证再置 BS，没有对应的用户验证或备份状态证明。
- CreationOptions 虽声明 excludeCredentials、userVerification、residentKey 和 attestation 等属性，已读创建路径没有完整执行相应约束，且总是 packed self-attestation。
- get 的 PKCS#8 覆盖路径检查算法，未在该路径证明导入私钥仍匹配原注册公钥。原始私钥文件不是加密保险库。
- Map 数据、计数器和私钥对象没有数据库事务或进程重启恢复语义。

这些是该辅助实现相对于目标产品的缺口，不表示其作为测试工具没有价值。关键依据：[Origin 与固定 flags](https://github.com/lachlan-ibm/virtual-passkey/blob/525c04e1fe3cf877869f6751a0fdbfb712ceedf5/src/helpers.ts#L19-L35)、[注册/认证 flags](https://github.com/lachlan-ibm/virtual-passkey/blob/525c04e1fe3cf877869f6751a0fdbfb712ceedf5/src/helpers.ts#L105-L156)、[可替换签名密钥](https://github.com/lachlan-ibm/virtual-passkey/blob/525c04e1fe3cf877869f6751a0fdbfb712ceedf5/src/index.ts#L444-L462)。

许可证为 [MIT](https://github.com/lachlan-ibm/virtual-passkey/blob/525c04e1fe3cf877869f6751a0fdbfb712ceedf5/LICENSE)；Node crypto 所支持算法还取决于其运行环境。适合作为跨语言样例和预期数据对照，不适合作为生产安全策略移植源。

## 5. soft-webauthn：小而可读的测试设备

SoftWebauthnDevice 只保存一组 credential_id、private_key、rp_id、user_handle、sign_count。create 仅接受 ES256 与 none，get 检查请求 RP 等于保存的 RP，生成标准拼接目标并签名。create 使用固定 UP+AT，get 固定 UP；没有真实用户手势。create 会覆盖原密钥，allow/exclude list、UV、Origin 与 RP 关系、加密持久化均不是完整实现。[完整测试设备](https://github.com/bodik/soft-webauthn/blob/ff1c9096d7165ca54317be3785773de139f65438/soft_webauthn.py)

tests/test_interop.py 把生成结果交给 python-fido2 的 Fido2Server.register_complete / authenticate_complete。这种“认证器输出由另一套 RP 代码验证”的测试方向值得采用。该测试使用的接口对应其依赖时代；setup.py 限制 fido2>=1.0,<2.0，不能直接当作今天 python-fido2 2.x 的可运行示例。[独立服务端验证测试](https://github.com/bodik/soft-webauthn/blob/ff1c9096d7165ca54317be3785773de139f65438/tests/test_interop.py)、[依赖范围](https://github.com/bodik/soft-webauthn/blob/ff1c9096d7165ca54317be3785773de139f65438/setup.py#L15-L19)

许可证为 [MIT](https://github.com/bodik/soft-webauthn/blob/ff1c9096d7165ca54317be3785773de139f65438/LICENSE)。Python + cryptography 的可移植性有参考价值，但并非 .NET 运行时依赖。建议只借鉴消息结构与测试方式。

## 6. KeePassPasskey：真实凭据产品的集成案例

### 6.1 分层与密钥路径

Provider 通过 Windows Plugin Authenticator API 接收请求、解码 CBOR、校验请求签名、请求用户确认，再通过命名管道调用 KeePass 插件。插件负责数据库状态、RP/credential ID 筛选、生成/使用私钥；Provider 使用 Windows API 编码响应。这是“平台 Client → Provider → 凭据宿主”的架构，不是可以直接抽出 NuGet 即成为跨平台认证器的现成包。[Provider 调用路径](https://github.com/yusei36/KeePassPasskey/blob/1fe45cd0cef5a663780b9e922c65b739479d0dee/src/KeePassPasskeyProvider/Authenticator/PluginAuthenticator.cs#L40-L301)、[插件凭据/签名处理](https://github.com/yusei36/KeePassPasskey/blob/1fe45cd0cef5a663780b9e922c65b739479d0dee/src/KeePassPasskeyPlugin/Ipc/RequestHandler.cs#L195-L286)

PasskeyKeyHelper 使用 Bouncy Castle 生成 EC/RSA/Ed25519 密钥、PeterO.Cbor 组装 COSE；私钥按 PKCS#8 放入 ProtectedString。PasskeyEntryStorage 将其写入 KPEX_PASSKEY_* 字段并复用 KDBX 存储机制。注册返回 none，认证 counter 在该路径固定为 0。[密钥、COSE 与签名](https://github.com/yusei36/KeePassPasskey/blob/1fe45cd0cef5a663780b9e922c65b739479d0dee/src/KeePassPasskeyPlugin/Passkey/PasskeyKeyHelper.cs)、[受保护的凭据字段](https://github.com/yusei36/KeePassPasskey/blob/1fe45cd0cef5a663780b9e922c65b739479d0dee/src/KeePassPasskeyPlugin/Storage/PasskeyEntryStorage.cs#L217-L246)、[none attestation](https://github.com/yusei36/KeePassPasskey/blob/1fe45cd0cef5a663780b9e922c65b739479d0dee/src/KeePassPasskeyProvider/Authenticator/PluginAuthenticator.cs#L559-L577)

### 6.2 值得学习与需要保持距离的安全设计

值得学习：私钥与凭据元数据的分层读取；释放临时私钥 byte buffer 的努力；IPC 调用方身份检查；确认界面显示 RP ID；签名过程中私钥留在 KeePass 插件。ClientVerifier 在 Release 路径按预期 MSIX package family 验证管道客户端，不是“只要连上本地管道就信任”。[IPC 客户端验证](https://github.com/yusei36/KeePassPasskey/blob/1fe45cd0cef5a663780b9e922c65b739479d0dee/src/KeePassPasskeyPlugin/Ipc/ClientVerifier.cs)、[Windows Hello 校验](https://github.com/yusei36/KeePassPasskey/blob/1fe45cd0cef5a663780b9e922c65b739479d0dee/src/KeePassPasskeyProvider/Authenticator/UserVerification/WindowsHelloUserVerifier.cs)。

不能把该产品的 UI 策略直接当作通用 UV 契约：DialogUserVerifier 的路径是用户批准；WindowsHelloUserVerifier 才执行平台 UV 请求及签名验证；共享 AuthenticatorData 构造器则固定加入 UP/UV。因此是否满足 UV 语义要结合验证模式、保险库解锁及宿主策略分析。PasskeySharp 应让实际 UserPresence / UserVerification 结果驱动 flags，不能把两个结果合并为一个 Approved。[确认对话框](https://github.com/yusei36/KeePassPasskey/blob/1fe45cd0cef5a663780b9e922c65b739479d0dee/src/KeePassPasskeyProvider/Authenticator/UserVerification/DialogUserVerifier.cs)、[固定 flags 的构造器](https://github.com/yusei36/KeePassPasskey/blob/1fe45cd0cef5a663780b9e922c65b739479d0dee/src/KeePassPasskeyShared/AuthenticatorData.cs#L26-L50)。

存储后是否立即落盘还取决于 KeePass 自动保存配置；“新增了内存条目”不等于“崩溃后可恢复”。此点对 PasskeySharp 注册成功返回前的持久化门槛很有借鉴意义。[刷新与条件保存](https://github.com/yusei36/KeePassPasskey/blob/1fe45cd0cef5a663780b9e922c65b739479d0dee/src/KeePassPasskeyPlugin/Storage/PasskeyEntryStorage.cs#L233-L246)。

### 6.3 许可与平台

源码头标明 **GPL-3.0-or-later**，根目录是 GPLv3 许可文本。不能因其使用的 Bouncy Castle 为 MIT，就认为整个插件可复制成 MIT；也不能通过机械翻译或改名规避衍生作品义务。独立采用 Bouncy Castle 与按公开规范实现是另一回事。[根许可证](https://github.com/yusei36/KeePassPasskey/blob/1fe45cd0cef5a663780b9e922c65b739479d0dee/LICENSE)、[文件级 SPDX](https://github.com/yusei36/KeePassPasskey/blob/1fe45cd0cef5a663780b9e922c65b739479d0dee/src/KeePassPasskeyShared/AuthenticatorData.cs#L1-L2)

项目含 net48 KeePass 插件及面向 Windows 的 Provider；桌面 UI 使用跨平台框架不改变其 Windows COM / WebAuthn / MSIX 依赖。见 [插件项目](https://github.com/yusei36/KeePassPasskey/blob/1fe45cd0cef5a663780b9e922c65b739479d0dee/src/KeePassPasskeyPlugin/KeePassPasskeyPlugin.csproj)、[Provider 项目](https://github.com/yusei36/KeePassPasskey/blob/1fe45cd0cef5a663780b9e922c65b739479d0dee/src/KeePassPasskeyProvider/KeePassPasskeyProvider.csproj)。结论：只作行为与产品架构参考，不作为本项目默认依赖。

## 7. webauthn-interop：已有真正的软件响应实现

### 7.1 不是只有 P/Invoke

SoftwareAuthenticator.MakeCredential 接收 RP、user、challenge、算法、AAGUID、counter、flags、私钥，调用 CredentialPublicKey.Build，生成 attested credential data、clientDataJSON，再对拼接数据签名，输出 packed self-attestation。GetAssertion 生成完整 assertion 响应。这是实质的软件认证器能力，不调用 Windows Hello 才能完成签名。[注册及认证实现](https://github.com/MichaelGrafnetter/webauthn-interop/blob/6a305d0a071103fe6a5ed8c3b03e01dc71366a91/Src/DSInternals.Win32.WebAuthn/Cryptography/SoftwareAuthenticator.cs#L14-L185)

GenerateKeyPair 直接使用 ECDsa.Create 或 RSA.Create(2048)，覆盖 P-256/P-384/P-521 和 RSA 分支；Ed25519 生成仍是 TODO。现代 TFM 下，导入的 Ed25519 私钥通过自定义 Ed25519 : AsymmetricAlgorithm + NSec 签名；这不是 .NET 自带 Ed25519 API。不能将“导入后可以签名”写成“已经完整支持 EdDSA 凭据生成”。[生成、导入与签名](https://github.com/MichaelGrafnetter/webauthn-interop/blob/6a305d0a071103fe6a5ed8c3b03e01dc71366a91/Src/DSInternals.Win32.WebAuthn/Cryptography/SoftwareAuthenticator.cs#L186-L376)、[NSec 包装](https://github.com/MichaelGrafnetter/webauthn-interop/blob/6a305d0a071103fe6a5ed8c3b03e01dc71366a91/Src/DSInternals.Win32.WebAuthn/Cryptography/Ed25519.cs)。

测试包含 ES256/RS256 响应结构、签名验证、私钥 PEM 往返及创建后认证等。它们是有用的对照材料，但主要是本库与密码 API 的自洽验证，不能代替独立 RP 兼容测试。[软件认证器测试](https://github.com/MichaelGrafnetter/webauthn-interop/blob/6a305d0a071103fe6a5ed8c3b03e01dc71366a91/Src/DSInternals.Win32.WebAuthn.Tests/SoftwareAuthenticatorTester.cs)

还有一处必须区分：CredentialPublicKey.Build 只实现了 ECDsa 和 RSA 的公钥构造，末尾保留 EdDSA TODO 并抛出异常。因此导入 Ed25519 后的断言签名能力，不能推导出 MakeCredential 已能用该密钥生成标准注册响应。[公钥构造的分支与限制](https://github.com/MichaelGrafnetter/webauthn-interop/blob/6a305d0a071103fe6a5ed8c3b03e01dc71366a91/Src/DSInternals.Win32.WebAuthn/COSE/CredentialPublicKey.cs#L208-L272)

### 7.2 与 PasskeySharp 的剩余距离

该工具层让调用方自己提供私钥、凭据 ID、counter 和 flags；没有提供一套完整的 RP 隔离凭据库、并发更新、用户手势策略和保险库解锁流程。CollectedClientData.Create 可以根据 hostName/RP 合成 Origin；构造合法 JSON 不等于证明此调用真的来自该 Origin。见 [Origin 组装](https://github.com/MichaelGrafnetter/webauthn-interop/blob/6a305d0a071103fe6a5ed8c3b03e01dc71366a91/Src/DSInternals.Win32.WebAuthn/FIDO/CollectedClientData.cs#L61-L138)。

可复用边界必须按文件评估：

| 内容 | 建议 |
| --- | --- |
| DER ECDSA 签名格式、EC/RSA 公钥 COSE 字段映射 | 可参考；若复制少量 MIT 代码，保留版权并增加独立向量验证 |
| SoftwareAuthenticator 整体 | 不直接当作生产核心；它混合 Client 数据构造与 Authenticator 输出，并把关键策略留给调用方 |
| Bitwarden / KeePassXC / Credential Exchange 模型 | 后续独立适配器的研究对象；本次只确认文件存在，未审计这些解析器，不作直接复用承诺 |
| Windows WebAuthn API、平台管理功能 | 如以后做 Windows Client/Provider 集成可单独评估 |
| 整个 NuGet 包 | 不推荐作为跨平台 Core 依赖 |

原因不仅是命名：其 csproj 目标为 **net10.0-windows、net8.0-windows、net48**，还引用身份、事件日志、CNG、NSec 等组件。部分密码学源文件可移植，不代表发布程序集就是跨平台产品。许可证本身是 MIT，所以主要阻碍是架构和平台，而非禁止复用。[TFM 与依赖](https://github.com/MichaelGrafnetter/webauthn-interop/blob/6a305d0a071103fe6a5ed8c3b03e01dc71366a91/Src/DSInternals.Win32.WebAuthn/DSInternals.Win32.WebAuthn.csproj#L3-L57)、[MIT 许可证](https://github.com/MichaelGrafnetter/webauthn-interop/blob/6a305d0a071103fe6a5ed8c3b03e01dc71366a91/LICENSE)

## 8. Nethereum：最近似的跨平台签名类，但不是通用注册器

### 8.1 实际源码说明了用途

SoftwareWebAuthnAuthenticator 构造时生成一把 P-256 密钥和凭据 ID。CreateCredentialAsync 接收 options，却只返回这把既有密钥的 X/Y、句柄与 UV 配置；没有建立新凭据记录，也不产生 attestationObject/clientDataJSON。[构造与注册返回值](https://github.com/Nethereum/Nethereum/blob/cde9ee8d69a08f700398abfd5a8c5d1a7bbdfd3f/src/Nethereum.WebAuthn/SoftwareWebAuthnAuthenticator.cs#L19-L45)

GetAssertionAsync 使用调用方传入的 rpId 计算 hash，设置 UP 及可配置 UV，递增内存 counter；将签名拆为 R/S 并做 low-S 归一化，返回 WebAuthnAssertion。传入 credentialId 被用作返回值，方法内没有验证其等于本实例的凭据 ID，也没有绑定已注册 RP。用于测试/链上签名抽象可以理解，但直接开放为本地认证服务会失去凭据作用域约束。[认证路径](https://github.com/Nethereum/Nethereum/blob/cde9ee8d69a08f700398abfd5a8c5d1a7bbdfd3f/src/Nethereum.WebAuthn/SoftwareWebAuthnAuthenticator.cs#L47-L82)

WebAuthnResponseParser 有 DER→R/S、SPKI/COSE P-256 解析及曲线检查；WebAuthnValidatorFormat 做链上签名编码。这些后续调用解释了为什么该软件类返回 R/S，而不是标准浏览器响应中的 DER signature。PasskeySharp 不能直接把 R||S 当作 ES256 assertion signature。[解析和 low-S](https://github.com/Nethereum/Nethereum/blob/cde9ee8d69a08f700398abfd5a8c5d1a7bbdfd3f/src/Nethereum.WebAuthn/WebAuthnResponseParser.cs#L27-L100)、[链上编码](https://github.com/Nethereum/Nethereum/blob/cde9ee8d69a08f700398abfd5a8c5d1a7bbdfd3f/src/Nethereum.WebAuthn/WebAuthnValidatorFormat.cs)。

### 8.2 依赖与复用决定

Nethereum.WebAuthn 目标覆盖 net6/8/9/10，但引用 ABI、Signer、Signer.EIP712、RPC、Util 项目。为了一个 P-256 签名类拉入这些依赖，不符合通用软件认证器的边界。其 MIT 许可允许在履行归属义务后复用适用代码；更合理的是参考其格式转换测试需求，优先用 BCL API 自己完成小范围映射。[目标框架和依赖](https://github.com/Nethereum/Nethereum/blob/cde9ee8d69a08f700398abfd5a8c5d1a7bbdfd3f/src/Nethereum.WebAuthn/Nethereum.WebAuthn.csproj#L4-L28)、[MIT 许可证](https://github.com/Nethereum/Nethereum/blob/cde9ee8d69a08f700398abfd5a8c5d1a7bbdfd3f/LICENSE.md)。

因此差异化不能写成“首个无浏览器 C# Passkey 签名器”，应强调**完整标准注册响应、每 RP/用户凭据生命周期、可信授权、加密持久化与通用集成契约**。

## 9. Fido2.NetLib：独立 RP 验证器，不是要重写的对象

AuthenticatorAttestationResponse 处理注册响应验证；AuthenticatorAssertionResponse 验证挑战、Origin、RP hash、用户/凭据关系、flags、公钥签名和 counter 等。源码中的备份检查明确拒绝 BS=1/BE=0，支持与注册时 BE 比对；counter 的当前实现对非递增值有拒绝策略。PasskeySharp 应通过真实 verifier 配置测试，而不能假设所有 RP 都对计数器和备份采用相同策略。[注册验证](https://github.com/passwordless-lib/fido2-net-lib/blob/c42427451437d19c2a98b39bf40265807176e575/Src/Fido2/AuthenticatorAttestationResponse.cs)、[认证验证](https://github.com/passwordless-lib/fido2-net-lib/blob/c42427451437d19c2a98b39bf40265807176e575/Src/Fido2/AuthenticatorAssertionResponse.cs#L124-L354)。

CredentialPublicKey 用不同密钥类型和算法进行验证，项目引用 System.Formats.Cbor、条件 NSec 等。因此将它作为测试/样例 RP 依赖，可以避免自己同时实现签名方与验证方造成同一种错误互相通过。不要把 Fido2.Models 的 RP 公钥存储记录误当成认证器私钥记录。[公钥验证](https://github.com/passwordless-lib/fido2-net-lib/blob/c42427451437d19c2a98b39bf40265807176e575/Src/Fido2/Objects/CredentialPublicKey.cs)、[验证端依赖](https://github.com/passwordless-lib/fido2-net-lib/blob/c42427451437d19c2a98b39bf40265807176e575/Src/Fido2/Fido2.csproj)。

当前仓库还有 Fido2.Ctap2。FidoAuthenticator.MakeCredentialAsync / GetAssertionAsync 调用 ExecuteCommandAsync，再解析设备响应；名称里的 Authenticator 不表示它负责在内存里生成、持久化私钥。它可作为未来 CTAP 客户端测试工具，而不是替换 PasskeySharp Core。[发送 CTAP 命令](https://github.com/passwordless-lib/fido2-net-lib/blob/c42427451437d19c2a98b39bf40265807176e575/Src/Fido2.Ctap2/Devices/FidoAuthenticator.cs#L8-L35)。

根 LICENSE 为 MIT。发布时应锁定经过验证的 NuGet 稳定版；不能仅因 main 分支出现 L3/新算法相关测试文件就宣传稳定包支持。独立第二验证器可选 python-fido2，也可评估 WebAuthn.Net；前者增加语言与实现多样性。[许可证](https://github.com/passwordless-lib/fido2-net-lib/blob/c42427451437d19c2a98b39bf40265807176e575/LICENSE.txt)、[版本属性](https://github.com/passwordless-lib/fido2-net-lib/blob/c42427451437d19c2a98b39bf40265807176e575/Directory.Build.props)。

## 10. 额外检索到的 .NET 实现

### 10.1 keinPlan/virtual-fido：确实存在 C# CTAP2 软件认证器

这不是名称相似的 RP 库。Fido2Authenticator 的源码包含：

- ES256 算法筛选、排除列表、用户存在 gate、MakeCredential；
- allow list 与可发现凭据查询、GetNextAssertion；
- credProtect 分级及 PIN 协议相关校验；
- 通过 IFido2SecretManager 生成凭据、递增 counter、签名；
- 独立的内存、文件、TPM、mTLS 存储相关项目。

见 [软件认证器主体](https://github.com/keinPlan/virtual-fido/blob/1112f017954e23e1a93a639e7574c7c5c01e6e31/VFido.Core/Device/Ctap2/Authenticator/Fido2Authenticator.cs#L12-L294)、[项目依赖](https://github.com/keinPlan/virtual-fido/blob/1112f017954e23e1a93a639e7574c7c5c01e6e31/VFido.Core/VFido.Core.csproj)。

其默认 presence 缺省为 AlwaysApproveUserPresenceGate，应视为测试/无界面宿主的显式策略风险，不能照搬为真实凭据产品默认值。该路径对命中 excludeList 提前报错，也提示我们要验证凭据存在性隐私。[默认 gate 与排除路径](https://github.com/keinPlan/virtual-fido/blob/1112f017954e23e1a93a639e7574c7c5c01e6e31/VFido.Core/Device/Ctap2/Authenticator/Fido2Authenticator.cs#L32-L74)、[自动批准实现](https://github.com/keinPlan/virtual-fido/blob/1112f017954e23e1a93a639e7574c7c5c01e6e31/VFido.Core/Device/Ctap2/Authenticator/AlwaysApproveUserPresenceGate.cs)。

架构上包含 CTAP HID、USB/IP、VHCI；README 明确 Windows 和虚拟 USB 驱动要求。文件后端等设计值得后续研究，但本次只定向审阅认证器主体与文件层入口，未审计全部 PIN、网络服务、证书及持久化密码学实现。[部署要求与结构](https://github.com/keinPlan/virtual-fido/blob/1112f017954e23e1a93a639e7574c7c5c01e6e31/README.md#L46-L63)、[文件层入口](https://github.com/keinPlan/virtual-fido/blob/1112f017954e23e1a93a639e7574c7c5c01e6e31/VFido.SecretManager.FileBasedSecretStore/FileStorage.cs)。

**许可结论：未确认。** 本次递归树没有 LICENSE/COPYING/NOTICE 文件，GitHub license 字段为空。源码可见不等于已授权重用；不要复制、翻译移植或把它加入发行依赖。后续若要复用，需要明确授权或上游正式许可证。本报告仅用其证明生态现状和比较设计路线。

### 10.2 WebAuthn.Net：另一个 RP 库

DefaultRegistrationCeremonyService 的 BeginCeremonyAsync / CompleteCeremonyAsync 创建 RP options、验证客户端响应并存储公钥；认证服务验证断言。它处理的是服务端 ceremony，非持有私钥的软件认证器。可以作为第二 .NET 验证器候选；生产 Core 无需依赖。[注册服务](https://github.com/dodobrands/WebAuthn.Net/blob/5a9d833dcd41f5c812a3289a6bd00d3f5b5f246e/src/WebAuthn.Net/Services/RegistrationCeremony/Implementation/DefaultRegistrationCeremonyService.cs#L235-L715)、[认证服务](https://github.com/dodobrands/WebAuthn.Net/blob/5a9d833dcd41f5c812a3289a6bd00d3f5b5f246e/src/WebAuthn.Net/Services/AuthenticationCeremony/Implementation/DefaultAuthenticationCeremonyService.cs)、[MIT 许可证](https://github.com/dodobrands/WebAuthn.Net/blob/5a9d833dcd41f5c812a3289a6bd00d3f5b5f246e/LICENSE)。

### 10.3 两个容易混淆的客户端项目

| 项目 | 实际读取到的行为 | 为什么不构成通用软件认证器替代 |
| --- | --- | --- |
| WebAuthnModokiDesktop | credentials_create 组装 CTAP 请求并 SendAndResponse | 通过 HID/NFC 调用认证设备；不能将其 credential 创建 API 理解为自身生成与管理私钥 |
| Fido2Authenticator | Native.cs 导入 fido_dev_open、fido_dev_get_assert 等 native 函数 | libfido2 风格设备客户端；不是无设备的软件凭据引擎 |

源码：[CTAP 请求发送](https://github.com/gebogebogebo/WebAuthnModokiDesktop/blob/d8adb6391233b9b1136c744bf0bb3672ee87ce44/Source/WebAuthnModokiDesktop/WebAuthnModokiDesktop/credentials_create.cs#L35-L85)、[native 设备调用](https://github.com/krzysztof90/Fido2Authenticator/blob/bc607c925a9c9b134ca35f1bcc66474e26703477/Native.cs#L7-L28)。这里只作角色甄别，未完成依赖链与维护状态审计，不列为直接依赖建议。

ASP.NET Core Identity 的 Passkey 支持和浏览器虚拟认证器也应另作分类：前者服务于 RP 登录，后者用于测试浏览器/网站；都不自动提供可嵌入普通 .NET 进程的私钥保险库。[Identity Passkey 文档](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/passkeys/?view=aspnetcore-10.0)、[Chrome 虚拟认证器](https://developer.chrome.com/docs/devtools/webauthn)

## 11. 许可证与复用决策汇总

| 来源 | 本次许可依据 | 允许考虑的方式 | 本项目决定 |
| --- | --- | --- | --- |
| passkey-rs | workspace：MIT OR Apache-2.0；两份许可文本 | 选择适用许可后的复用；按文件检查附加说明 | 参考架构；必要小范围移植可选 MIT，保留声明 |
| virtual-passkey / soft-webauthn | 各自 LICENSE：MIT | 代码或测试材料可在履行归属义务后使用 | 参考消息结构；不复制不安全默认值 |
| webauthn-interop | LICENSE：MIT | 独立工具文件复用或可选 Windows 依赖 | 不整体依赖；先验证最小源文件复用收益 |
| Nethereum | LICENSE.md：MIT | 可复用适用工具代码 | 不引入链上依赖树 |
| KeePassPasskey | 文件 SPDX：GPL-3.0-or-later | 按 GPL 发布的组合、另获授权等需另评估 | MIT 产品不直接包含其代码；参考公开行为与规范 |
| Fido2.NetLib / WebAuthn.Net | 根许可证：MIT | 作为独立 RP 依赖 | 样例与测试使用 |
| virtual-fido | 未见明确许可 | 不能假定开源授权 | 不复制、不链接发行 |
| BouncyCastle.Cryptography | 上游 LICENSE.md：MIT | 包依赖/适配器 | Ed25519、Argon2id 的候选 |
| NSec | MIT；libsodium 部分 ISC | 包依赖并满足 native 分发要求 | 备选，不作为纯托管偏好的首选 |
| Public Suffix List | MPL-2.0 数据文件 | 单独分发数据并保留许可证/来源及修改义务 | 不把列表复制后改为 MIT |
| python-fido2 | 根许可 BSD-2-Clause，仓库另有第三方许可 | 独立测试进程；完整包许可清单需保留 | 第二实现验证器候选 |

依赖许可依据：[Bouncy Castle](https://github.com/bcgit/bc-csharp/blob/404d3d88ef51e66cb3574c17b7efa5a903ab4eac/LICENSE.md)、[NSec 及 libsodium](https://nsec.rocks/license)、[PSL 许可](https://github.com/publicsuffix/list/blob/c65e8b3e1e823bd6027a6532769b51d05e6c107e/LICENSE)、[python-fido2 主许可证](https://github.com/Yubico/python-fido2/blob/9d5991d6785e20bd487c8b6c996df6ce2226642a/COPYING)。

MIT 项目可以使用符合条件的宽松许可组件，但“可以组合分发”不等于“可以删除原作者声明并把一切改成 MIT”。Apache-2.0 还涉及其 NOTICE、修改标注和专利条款；GPL 兼容方向也不能反过来理解为 GPL 代码可被重新许可为 MIT。以上是本项目的工程筛选策略，具体文件许可优先于仓库徽章。[Apache-2.0 原文](https://www.apache.org/licenses/LICENSE-2.0)、[GNU 许可组合说明](https://www.gnu.org/licenses/license-compatibility.html)

正式采用任何直接/传递依赖前，记录包名、版本、来源 commit、SPDX、native assets、NOTICE/归属文本和已知安全公告。本阶段没有复制第三方产品代码，因而不以此报告替代未来发行的 THIRD-PARTY-NOTICES 或 SBOM。

## 12. 对立项的实际影响

1. **已有轮子要用在正确层。** BCL/成熟密码库负责算法，CBOR 包负责通用序列化，现有 RP 库负责验证；PasskeySharp 负责这些组件之间的协议、安全策略和生命周期。
2. **真正的工作不是再写一个 SignData 包装。** 需要解决 Origin 信任、严格 RP 绑定、UP/UV、discoverable selection、并发与落盘、导出克隆语义、默认拒绝的服务授权。
3. **上游测试行为不一定是标准行为。** passkey-rs 的 exclude 分支、virtual-passkey 的固定 flags、Nethereum 的链上模型，都要求独立规范断言。
4. **浏览器集成与 SDK 是不同产品能力。** 用户目前要求的跨平台 SDK/本地 API 可先交付；透明接入现有任意网站必须另做平台提供程序、扩展或 CTAP 传输。
5. **仍有可验证的差异化空间。** 目前找到的候选分别受到平台、许可证、测试用途或业务模型约束；这支持继续做范围清晰的项目，不支持宣传“生态首个”“完全兼容所有 RP”或“等价硬件安全密钥”。
