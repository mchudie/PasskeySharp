# 02 · 协议职责与安全设计

[返回调研入口](README.md)

以下设计是 PasskeySharp 的建议契约，尚未实现。规范锚点采用 [WebAuthn L3](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/)；实现参照是 [passkey-rs 的 Client 调用路径](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-client/src/lib.rs#L339-L575) 与[独立 RP 验证路径](https://github.com/passwordless-lib/fido2-net-lib/blob/c42427451437d19c2a98b39bf40265807176e575/Src/Fido2/AuthenticatorAssertionResponse.cs#L124-L354)。本文件不是标准全文的替代品；各扩展以其自身规范为准。

## 1. 三方职责与信任边界

| 事项 | RP 服务端 | WebAuthn Client / 平台 | Authenticator |
| --- | --- | --- | --- |
| challenge | 生成不可预测值，绑定会话/操作，过期且成功使用后失效 | 保持字节含义并写入 clientDataJSON | 接收其所在客户端数据的 hash；不生成 RP challenge |
| Origin | 与 RP 允许的精确 Origin 集合比对 | 从可信调用上下文取得，校验与 RP ID 的关系 | 常规底层操作只得到 clientDataHash，无法独立还原或验证 Origin |
| RP ID | 配置并验证 rpIdHash | 执行域作用域、安全上下文等校验 | 将密钥绑定到 RP ID；创建、查询、签名前强制检查 |
| clientDataJSON | 解析收到的数据，校验 type/challenge/origin 等 | 生成并保留原始 UTF-8 字节，计算 SHA-256 | 将 hash 与 authData 一起用于签名 |
| 私钥 | 不持有 | 不应读取或记录 | 生成、保存、使用；受控导出另属管理能力 |
| 用户交互 | 定义 required/preferred 等要求并检查结果 | 协调 UI、取消、超时和选择 | 执行授权/验证并报告真实 UP、UV |
| 凭据范围 | 验证账号与公钥/凭据绑定 | 传递 allow/exclude，处理 UI 和扩展映射 | 筛选 RP、凭据 ID、可发现性和用户；不跨 RP 使用密钥 |
| 浏览器策略 | 部署合适的站点策略 | secure context、iframe/Permissions Policy、topOrigin、mediation | 不负责浏览器页面策略 |
| 重放 | 检查 challenge 的时效、会话和一次性 | 限制本地操作有效期 | 限制一次授权的使用；不声称单靠签名或 counter 消除 RP 重放 |

因此初步设计中的“Core 校验 RP ID、Origin”应拆开：**Core 保证凭据 RP 绑定；Client 保证可信上下文及域关系；宿主/API 保证调用者权限。** RP 仍须独立验证完整响应。把这些逻辑放在同一个静态类里会掩盖调用方必须承担的信任责任。

```mermaid
flowchart LR
    RP["RP：挑战与独立验证"]
    C["受信 Client：Origin、clientDataJSON"]
    A["Authenticator：RP 绑定、授权、签名"]
    S["凭据存储与密钥保护"]
    U["用户交互 / 本地验证"]
    RP -->|"WebAuthn options"| C
    C -->|"RP ID + clientDataHash + 选项"| A
    A --> S
    A --> U
    A -->|"authData、签名、凭据 ID"| C
    C -->|"注册 / 认证 JSON 响应"| RP
```

这里的“受信”是部署前提，不能由调用者自己传一个 trusted=true 获得。库处于恶意宿主进程中时，无法证明对方传入的 Origin 是真实网页，也无法阻止它绕开库读取进程内私钥。进程内 API 不是对恶意同进程代码的隔离边界。

## 2. 标准响应与实现剖面

### 2.1 注册路径

建议 MVP 按如下顺序组织：

1. Client 解析标准 options；执行字节字段、算法列表、user handle、RP/Origin 等校验，生成不可变的操作上下文。
2. 核心在当前保险库范围查找 excludeCredentials；只对同 RP 的匹配凭据处理排除结果，且在向外暴露存在性前执行必要的用户交互。
3. 命中排除列表时终止；不能把用户同意误解为“忽略排除列表继续注册”。
4. 从 RP 提供的有序列表中选择实际支持且被本地策略允许的算法。没有交集则失败；不悄悄替换算法编号。
5. 收集授权和所需 UV，生成新密钥对与随机 credential ID，构造公钥 COSE_Key。
6. 创建凭据记录并成功持久化，再返回注册结果。同 RP/user handle 的可发现凭据替换必须原子化，不能因第二次写入失败破坏原凭据。
7. MVP 返回 none attestation；客户端仍返回合法 attestationObject，其中含 authData 和空 attStmt。none 不表示“没有注册公钥数据”，但不提供 attestation 签名或硬件来源证明；不要为它虚构一个注册签名。私钥持有能力由后续 assertion 验签验证。

数据路径可对照 [passkey-rs make_credential](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-authenticator/src/authenticator/make_credential.rs#L114-L184)。排除列表和数据存储语义必须采用本项目独立测试，见[源码差异分析](01-source-audit.md)。

### 2.2 认证路径

1. Client 验证 options 与可信上下文，构造一次性操作。
2. 有非空 allowCredentials 时，候选必须同时匹配当前保险库、RP ID 和其中的凭据 ID；找不到就失败，不能回退到“任意同 RP 凭据”。
3. allowCredentials 为空或缺省时，只从该 RP 的可发现凭据中选择；非可发现凭据不能借此泄露。账号选择要先获授权，不把完整账号清单返回给未授权调用方。
4. 实际完成 UP/UV 后组装 authData，按选定的计数器策略处理状态。
5. 对 authData 与 clientDataHash 的拼接签名，输出 credential ID、authenticatorData、signature、userHandle 等。
6. RP 用保存的公钥和本次 options 独立验证，并消费 challenge；认证器本身不建立 RP 登录会话。

[passkey-rs get_assertion](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-authenticator/src/authenticator/get_assertion.rs#L26-L160) 展示了这一基本消息路径，但其 store 过滤与测试实现不能直接作为安全默认值。

### 2.3 字节格式：先消除常见互操作错误

```text
clientDataHash = SHA-256(原始 clientDataJSON 的 UTF-8 字节)

authenticatorData =
    rpIdHash[32] || flags[1] || signCount[4, big-endian]
    || 可选 attestedCredentialData
    || 可选 authenticator extensions

attestedCredentialData =
    aaguid[16] || credentialIdLength[2, big-endian]
    || credentialId || credentialPublicKey(COSE_Key)

assertion signature 的消息 =
    authenticatorData || clientDataHash
```

这些结构可以用已读的 [C# 软件认证器实现](https://github.com/MichaelGrafnetter/webauthn-interop/blob/6a305d0a071103fe6a5ed8c3b03e01dc71366a91/Src/DSInternals.Win32.WebAuthn/Cryptography/SoftwareAuthenticator.cs#L73-L179) 和 [Python 独立实现](https://github.com/bodik/soft-webauthn/blob/ff1c9096d7165ca54317be3785773de139f65438/soft_webauthn.py) 交叉核对。PasskeySharp 的编码断言如下：

| 项目 | 计划约束 |
| --- | --- |
| JSON 二进制字段 | base64url；输出无 padding；使用明确的解码策略，拒绝非法字符、超限及双重编码 |
| clientDataJSON | 构造一次；返回给 RP 的字节必须就是参与 hash 的字节，不在签名后重新序列化 |
| ES256 | P-256 + SHA-256；输出 ASN.1 DER ECDSA 签名，不能返回 64 字节 P1363 R\|\|S |
| RS256 | SHA-256 + RSASSA-PKCS1-v1_5，至少 RSA-2048；不要误用 PSS |
| Ed25519 | 对上述拼接消息执行纯 Ed25519；不是 Ed25519ph，不在外面再套一次 SHA-256 当成签名消息 |
| COSE_Key | 只输出公钥字段；算法、kty、crv、坐标长度必须一致；不得把私钥 d 放入注册响应 |
| CBOR | 使用成熟编解码器；对 WebAuthn/CTAP 指定的数据选择相应 conformance mode，不将所有 CBOR 一概视为同一种 canonical 格式 |
| AAGUID | none 情况优先全零；其他值使用明确网络字节顺序，不直接依赖 Guid.ToByteArray 的历史混合端序 |
| 长度 | user.id 接受 1–64 字节；新 credential ID 建议 CSPRNG 生成 32 字节；导入 ID 单独检查协议上限，不混淆 user handle 和 ID 长度 |
| 输入解析 | 限制总字节数、列表数量、嵌套层数；拒绝重复安全相关字段、重复 COSE label、尾随数据、错误曲线与不完整 key |

.NET 的 DSASignatureFormat 明确区分 P1363 与 DER；ES256 应显式选择 Rfc3279DerSequence，避免依赖默认值。[.NET 签名格式](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.dsasignatureformat?view=net-10.0)

COSE_Key 是 CBOR 公钥表示，不表示 assertion 需要生成 COSE_Sign1。WebAuthn 的签名目标有自己的定义；引入 System.Security.Cryptography.Cose 不能自动完成该任务。[RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html)、[已读签名拼接](https://github.com/MichaelGrafnetter/webauthn-interop/blob/6a305d0a071103fe6a5ed8c3b03e01dc71366a91/Src/DSInternals.Win32.WebAuthn/Cryptography/SoftwareAuthenticator.cs#L158-L163)

### 2.4 算法兼容编号不能悄悄迁移

首个互操作目标仍为 RP 广泛请求的 ES256 (-7)。随后增加 RS256 (-257) 和 Ed25519 的传统 EdDSA (-8) 表达。当前 IANA 已把 ES256/EdDSA 标为 Deprecated，并登记 ESP256 (-9)、Ed25519 (-19)；这不是说已有 -7/-8 凭据要立刻失效。[IANA COSE 注册表](https://www.iana.org/assignments/cose)、[RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html)

建议为存量协议保留明确兼容支持，将 -9/-19 列入后续协商测试。存储的 alg 必须是创建时协商得到的编号；不可在导入、升级或签名时因为数学密钥相同就把 -7 改成 -9。新算法、后量子分支暂不进入 MVP。

## 3. Origin 与 RP ID 的可信性

### 3.1 校验策略

Client 适配层应接收宿主构造的上下文，而不接受来自普通业务 JSON 的“我就是某网页”声明作为充分证明。需要区分：

- **RP ID**：凭据作用域，例如 example.com，不含 URL scheme、port、path。
- **WebAuthn Origin**：例如 https://login.example.com:8443，保留精确 scheme/host/port。
- **REST 请求 Origin**：调用本地服务的网页来源；可能与逻辑 WebAuthn Origin 不同，不能默认互换。
- **应用身份**：本地 SDK/扩展/桌面宿主的身份及其被授予的 RP/Origin 权限。

以可靠 URL/IDNA 处理和 Public Suffix List 执行域关系检查，不能只用字符串 EndsWith。比如 evil-example.com 不能匹配 example.com，租户站点不能越过 public suffix 获得共享父域权限。PSL 还包含 PRIVATE 部分，不能为方便只使用 ICANN 数据。[WHATWG 域后缀算法](https://html.spec.whatwg.org/multipage/browsers.html#is-a-registrable-domain-suffix-of-or-is-equal-to)、[PSL 数据](https://publicsuffix.org/list/)

MVP 建议：

- 正式 profile 只接受 HTTPS 与允许的精确 Origin；单独配置开发 localhost，不把绑定地址 127.0.0.1 自动当成 RP ID。
- 拒绝 opaque Origin、用户信息、非法 host 和无法按受支持规则解释的上下文；对尾随点等歧义输入可先拒绝，并记录这是产品剖面限制，不能随意删除后重试。
- 缺省 RP ID 在 Client 中从经过验证的 Origin host 推导；Authenticator 端始终收到明确 RP ID。
- 拒绝未实现的跨源 iframe、related origins 和平台原生特殊 Origin 流程；不谎报“完整 Client 兼容”。后续支持时逐项增加证据和测试。
- 若以后实现 related origins 远端获取，必须控制重定向、超时、响应体、缓存及访问内网的风险；不能令任意 RP ID 变成服务端任意 URL 抓取入口。

passkey-rs 的 [RpIdVerifier](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-client/src/rp_id_verifier.rs#L76-L262) 可参考模块划分，仍需以浏览器/标准向量验证 .NET Uri、IDNA 与该规则的差异。

### 3.2 无浏览器不等于自动获得浏览器的来源保证

受信桌面 Client 可以使用明确配置的 RP 与 Origin 完成协议。一个任意调用者传入的 https://bank.example 字符串，即使通过“域与 RP 形式匹配”检查，也不证明请求来自该银行。

本项目可保证：在**受信宿主/已授权调用者**这一前提下，严格执行域绑定和用户授权。它不能保证：恶意宿主、已控制本地用户会话或已获取私钥的人仍然无法伪造客户端数据。这是软件认证器产品定位必须写清的剩余风险。

## 4. 用户存在、用户验证与操作授权

建议接口结果至少区分 consent、presence、verification、验证方式、操作标识和有效期；接口名可以后续确定，但不能只保留一个 Approved。

| 情形 | 计划处理 |
| --- | --- |
| 用户明确点击当前 RP/账号的确认按钮 | 可构成授权和 UP；单独的点击不构成身份验证 UV |
| 本地密码/PIN/生物识别完成了身份校验 | 在满足本地策略且绑定本次操作时可报告 UV；还需满足本次操作的授权语义 |
| 保险库先前已解锁 | 允许缓存解密能力；不自动意味着本次操作完成 UP/UV |
| 调用方提供 API token 或 required=true | 证明调用权限或提出要求；不能据此设置 UV |
| 无交互的 CI | 使用显式测试模拟实现和测试凭据；报告模拟结果，不宣传真实用户验证 |
| 没有用户交互实现、UV required 但不可用 | 默认拒绝，不能降级成 UV=true 或忽略要求 |
| 取消/超时/账号或 RP 变化 | 作废已发出的授权；不得继续返回签名 |

实际 flags 应从验证结果生成；UP、UV 的区别见 [WebAuthn 用户存在/验证定义](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/#user-verification) 及 [passkey-rs check_user](https://github.com/1Password/passkey-rs/blob/6bc94256b02232bbc49e53e592e37f9c266b6ace/passkey-authenticator/src/authenticator.rs#L243-L279)。

首次实现可使用本地命令行确认 + 密码验证，不必先做桌面 UI。正式 API 不通过原请求者可控制的字段获得验证结果。授权需绑定规范化 RP、Origin、操作种类、选定凭据/账号、请求摘要及一次性 operation ID；批准后修改任何绑定项都必须重新授权。用户看见的 RP ID 应明确，不能只显示网站自行提供的 rp.name；所有显示字符串按不可信文本处理。

测试中的自动 UP/UV 可参考虚拟认证器，但必须明确属于测试功能。[Chrome 虚拟认证器](https://developer.chrome.com/docs/devtools/webauthn) 的可配置 UV 不构成真实生产用户验证证据。

## 5. 备份、可发现性与计数器

### 5.1 推荐的默认凭据策略

PasskeySharp 以可导出、可迁移的软件凭据为主要场景。建议创建时确定以下属性并持久化：

| 属性 | 默认建议 | 必须维护的约束 |
| --- | --- | --- |
| discoverable | true | 无 allow list 时仅查询可发现凭据；同 RP/user handle 的替换行为需定义并原子化 |
| BE（backup eligible） | 可跨设备备份的 profile 为 1 | 创建时确定，此后不更改；本地不可备份 profile 可为 0，但不能后来直接翻成 1 |
| BS（backup state） | 新建尚无备份为 0 | 只有备份生命周期提供可信状态时才改变；BS=1 必须 BE=1 |
| signCount | 固定 0 | 明确表示没有使用计数器；不能用“每次启动重新归零的递增计数器”冒充单调计数 |
| AAGUID | none 输出使用全零 | 不借用商业/硬件认证器 AAGUID；不伪造硬件证明 |

本地保存、持有软件私钥、完成一次签名都不是 BS=1 的充分依据。一次导出也要定义成功落盘/目标确认的边界；未知是否形成持久副本时不要凭猜测声称已备份。导入不应随意重写原有 BE、计数模式和密钥身份。

依据可以交叉检查 [Fido2.NetLib 的 BE/BS 和 counter 校验](https://github.com/passwordless-lib/fido2-net-lib/blob/c42427451437d19c2a98b39bf40265807176e575/Src/Fido2/AuthenticatorAssertionResponse.cs#L268-L336) 与 [WebAuthn backup state](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/#sctn-credential-backup)。本项目选固定 0 是为了与备份/多副本场景一致，不是承诺所有 RP 都接受此策略。

### 5.2 若增加单调计数模式

只有明确不依赖多副本同时工作的凭据 profile 才考虑此模式，并与默认模式分开：

1. 用户授权完成后再进入短事务；不要在等待 UI 时占用 SQLite 写锁。
2. 使用单条原子更新或事务/CAS 为当前凭据预留递增值。
3. 保证持久化完成后才对外返回对应签名；崩溃消耗一个数字但没有返回结果可以接受，重复/倒退不可以。
4. UInt32 溢出时失败或要求重新注册，不能绕回 0。
5. 备份恢复、复制、并发多进程和服务器乱序接收都需要测试；本地原子递增仍不能保证网络到达顺序。
6. 已注册的非零计数凭据不能通过导入静默切成固定 0；应保留策略并提示恢复影响，必要时重新注册。

counter 不是可靠的防重放替代品，也不是克隆证据的充分条件。对于可携带保险库，若攻击者连数据库和所有本地状态一起回滚，没有外部可信锚点就不能保证检测；单纯增加 MAC 或加密不解决回滚。

## 6. 凭据安全存储

### 6.1 保存什么

核心凭据模型建议至少保留：格式版本、credential ID、规范化 RP ID、原始 user handle、协商 alg、公开密钥或可派生信息、受保护私钥、discoverable 属性、BE/BS、计数模式和值、必要扩展秘密、创建/更新时间和并发版本。

用户名和 displayName 是展示数据，不能代替 user handle 作安全主键。Origin 是 Client 的上下文/策略信息，不应简单存为“只有创建时这个完整 Origin 才能使用”，否则会阻断同 RP 下合法子域的使用；实际允许 Origin 由可信 Client 和宿主策略决定。

### 6.2 最小可用的加密设计

建议采用明确的信封加密，而不是“数据库有 Password 字段所以已加密”：

- 用 CSPRNG 生成保险库数据密钥（DEK）；用 AES-256-GCM 加密凭据秘密与敏感元数据。
- 每次写入使用新的 96-bit nonce 与 128-bit tag；同一密钥下不得重用 nonce。把保险库标识、记录标识、格式版本等稳定上下文作为 AAD；需要参与查询的明文索引也要能与解密后的绑定字段校验一致。
- 用户密码经带随机 salt 的 Argon2id 派生包装密钥（KEK），只用于保护 DEK；KDF 参数/版本随 header 保存，并设置输入参数上限以防恶意导入消耗无限内存。
- OS key store 可以作为可选 KEK provider；不强制 Windows DPAPI。真实 headless 部署通过受保护的挂载 secret/外部 secret provider 取得解锁材料，不能把主密钥写进同一数据库或镜像。
- 更改密码优先重新包装 DEK；完整数据密钥轮换另有版本化迁移和失败恢复路径。
- MVP 不默认明文保存 RP、账号等隐私索引。小型保险库可在解锁后于内存筛选；确需索引时使用独立派生密钥的 HMAC 索引，并记录它仍会暴露重复关系/记录数量。
- 所有临时明文尽量用可清零 buffer，及时 Dispose；避免私钥进入 string、异常、日志和诊断快照。托管运行时无法承诺彻底消除所有内存副本。

Argon2id 使用成熟库，参数按支持的最低设备做基准；RFC 9106 的推荐 profile 和测试向量可作为起点，不在此固定一个声称适合所有机器的成本。[RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html)、[Bouncy Castle Argon2 实现](https://github.com/bcgit/bc-csharp/blob/404d3d88ef51e66cb3574c17b7efa5a903ab4eac/crypto/src/crypto/generators/Argon2BytesGenerator.cs)

SQLite 默认没有数据库加密。推荐先用应用层认证加密控制秘密进入数据库前的形式；SQLCipher 可后续另评估，其 native 包、构建和许可不是自动得到的能力。[Microsoft.Data.Sqlite 加密说明](https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/encryption)

### 6.3 持久化与故障要求

- Core 只依赖存储/密钥保护契约；SQLite 适配器提供事务、唯一性、并发版本和明确定义的提交语义。
- 创建成功必须表示可恢复的保存已经完成；保存失败不能返回看似成功的凭据注册响应。
- 更换同 RP/user handle 凭据、更新 counter、导入多条数据都要有明确原子边界。取消发生在提交后时，应记录已经提交的状态，不能假装已回滚；不要在批准后取消仍返回签名。
- 验证断电/强杀后的恢复，关注数据库、WAL、备份、副本和临时文件；明文不能先写临时文件再“移动进加密库”。
- AEAD tag 错误或私钥/元数据不一致时失败，不自动生成新密钥替换，以免不可恢复地破坏账号。
- 解锁、空闲锁定、失败尝试限速、进程退出后的状态清理应单独测试。
- 默认文档不承诺安全擦除 SSD、旧备份或 OS swap；删除凭据也不会撤销 RP 端已经登记的公钥。

## 7. 导入与导出

单独的 PKCS#8 PEM 不构成完整 Passkey 备份。恢复同一凭据至少还要恢复 credential ID、RP ID、user handle、alg、discoverability、备份属性、计数策略和扩展秘密；只用同一私钥注册一个新 ID 不叫原凭据恢复。

建议首版提供版本化的**加密备份格式**，公开描述 schema 和密码学参数。它是 PasskeySharp 格式，不宣称是标准密码管理器互换格式。导出与删除须有独立管理权限和再次确认，默认不给 REST 调用方任何明文私钥导出能力。

导入流程应当：

1. 在解密前限制文件大小、KDF 参数、记录数；解密后严格解析版本与必要字段。
2. 验证每条私钥可导入，公钥可重建，alg/curve/长度匹配，RP ID 和 user handle 有效；忽略或拒绝策略须按字段说明，不能丢弃未知关键扩展秘密却报告完整恢复。
3. 同一 credential ID + 同一密钥/元数据可作为幂等重试；同 ID 不同密钥/绑定拒绝整个事务。不要静默覆盖。
4. 在临时内存状态验证全部内容，再原子提交；异常或崩溃不得留下半批凭据。
5. 不从导入文件接受 API token、信任 Origin 白名单、自动批准策略或用户验证证据；凭据数据不能自动扩大宿主权限。
6. 保留 BE 和 counter 语义。恢复旧备份、跨设备复制带来的 RP 计数器告警要在导入结果中明确呈现。
7. 导出的秘密不进入 shell 命令行、日志、遥测或通用错误响应；HTTP 不接受任意服务端文件路径作为导入/导出参数。

后续再评估 KeePassXC/Bitwarden 等适配器与 FIDO CXF/CXP。官方页面当前列出 CXF 1.0 Proposed Standard/Errata，CXP 仍标为 Working Draft；“能读某种 JSON”不能等价于实现完整安全交换协议。[FIDO Credential Exchange 发布页](https://fidoalliance.org/download-credential-exchange-specifications/)

## 8. 本地 REST API 的最低安全契约

### 8.1 身份、授权和用户交互三层都要存在

建议服务默认只绑定 loopback，使用 HTTPS；部署可优先采用受 OS ACL 保护的本地 IPC 作为桌面宿主连接方式。非 loopback 的容器/远程访问是另外的部署 profile，需要显式配置身份、TLS、访问范围和审计，不能沿用“在 localhost 所以可信”的判断。

第一版采用单用户保险库、少量已配对应用的模型即可，不先做完整 OAuth 服务或多租户平台：

- 应用通过受控本地配对流程取得可撤销、分作用域的调用凭据；不能由匿名 HTTP 请求自动领取全权 token。
- 分别授予 create、assert、list、export/import、delete 等权限；还要绑定允许的 RP、Origin 和保险库。管理权限不从 assert 权限自然推导。
- 凭据和 token 仅存于权限受控的位置；短期会话可轮换。关闭服务、锁库、撤销应用时定义未完成操作如何处理。
- 每次操作的人工/本地验证由服务信任的 UI/验证器完成；API 调用方不能自报 UP、UV、BS、counter 或签名算法。
- 不开放 sign(data)、sign(hash)、任意 raw clientDataHash 或可覆盖私钥的签名端点；低级 Core 契约只供明确可信的 Client 集成使用。

### 8.2 浏览器与本地服务的额外检查

CORS 不是认证，也不阻止所有请求到达服务。网页可以触发简单请求，非浏览器程序可以伪造 Origin；本地服务仍须逐请求认证和授权。[ASP.NET Core CORS 说明](https://learn.microsoft.com/en-us/aspnet/core/security/cors?view=aspnetcore-10.0)

建议同时实施：

- 精确的 Host 与 Origin 允许集合，拒绝不支持的 Host、null Origin 和未配对网页；保留明确的原生客户端无 Origin 流程。
- 不使用 wildcard CORS；写操作限定 JSON、认证头和固定 schema，拒绝 GET 修改状态及表单式签名请求。
- 若 UI 使用 cookie 会话，加入 CSRF 防护；只校验 Referer 或只检查 preflight 不够。
- DNS rebinding 测试覆盖 Host 校验、loopback 绑定、TLS 和权限校验；HTTPS 私有网络访问行为另列浏览器兼容测试，不依赖某浏览器弹窗替代本服务鉴权。
- 返回 no-store，限制 body/队列/速率/超时；错误响应使用稳定的 ProblemDetails 分类，不泄露密钥、账号是否存在及内部异常。
- OpenAPI UI 默认只在开发或经过身份保护的管理面提供；示例中不嵌入真实 token 和密钥。
- 日志记录操作 ID、应用、受控 RP 摘要、结果和授权类别；默认不记 challenge、user handle、原始签名、私钥或完整凭据列表。

### 8.3 操作绑定与并发

“开始操作 → 展示可信提示 → 批准 → 执行/取结果”可用短时 operation ID 关联。operation ID 不是授权凭据，结果读取仍要验证拥有者。每个授权只消费一次，并与请求摘要绑定；取消、过期、锁库和应用撤销都使其失效。

排队与并发控制以保险库和凭据为边界，避免跨调用者复用授权。UI 等待不能持有数据库事务；执行前重新检查凭据版本和授权仍有效，避免确认后凭据被删除/替换的竞态。

## 9. 威胁模型与剩余风险

| 威胁 | 计划防护 | 不能夸大的保证 |
| --- | --- | --- |
| 恶意网页访问 loopback | 配对应用权限、精确 Host/Origin、CORS/CSRF、真实授权 | loopback 和 CORS 单独都不是安全边界 |
| 未授权本地应用签名 | 调用身份、RP 作用域、独立确认和 OS 文件/IPC 权限 | 同一 OS 用户的恶意软件可能窃取会话或控制交互 |
| 错 RP 或跨保险库凭据访问 | Core 与 store 双重绑定检查 | UI 上显示的友好站点名不能替代 RP 校验 |
| 盗取数据库/备份 | AEAD、KDF、密钥分离、强口令及导出保护 | 弱口令仍可离线猜测；加密不能阻止整库回滚 |
| 修改字段/替换私钥/注入备份 | AAD、严格导入、事务、密钥一致性检查 | 导入不能证明该私钥从未被复制 |
| 伪造 UP/UV | 从可信验证器结果生成 flags，测试模拟隔离 | 不可信宿主可以修改软件，不能等价 TPM/硬件证明 |
| 并发/崩溃/恢复 | 事务、版本检查、计数器策略、故障注入 | 网络乱序及跨副本并行不能靠单机锁解决 |
| 供应链/密码实现缺陷 | 稳定依赖锁定、独立向量、平台测试、漏洞跟踪 | 采用成熟库不等于获得安全认证 |
| 特定 RP 拒绝 | 公开支持剖面，使用独立验证器和真实集成记录 | none、自签或软件可导出密钥可能不符合其硬件/企业证明策略 |

本项目首版不提供硬件级不可导出保证，不声称 FIDO 认证，不生成冒充知名设备的证明链。生成正确的 WebAuthn 字节是兼容性的必要条件；RP 的证明、备份、UV 或设备策略仍可以合理拒绝它。

## 10. 支持剖面必须公开

首个版本只承诺明确支持的组合：标准 create/get JSON、ES256、none、单用户保险库、可发现凭据、显式人工授权及可选真实本地 UV、固定 0 counter、受控 Origin/RP。

可选未知扩展可按规范忽略，且不伪造对应输出；宿主/RP 通过已知选项表达的强制安全要求无法满足时应拒绝。credProps 可较早实现；credProtect、PRF/hmac-secret、largeBlob、conditional mediation、signal API、related origins、AppID/U2F、企业 attestation、CTAP PIN/UV 等分别排期。接口字段存在不代表功能完成。

后续功能只有同时具备实现、负向测试、独立互操作证据和公开限制说明后才加入支持矩阵。
