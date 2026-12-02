# Chromium 虚拟认证器源码研究与 PasskeySharp 架构评估

- 调研日期：2026-12-02。
- 性质：技术调研和设计建议，**不是新 ADR，不改变已确认的 D01–D10**。调研本身不启动阶段 5。
- 维护者确认：已认可本报告，将 Chromium Virtual Authenticator 保留为未来虚拟认证器及 WebAuthn 测试能力的重要参考；保留第 10 节后续方向与验收标准。随后授权按原计划开展阶段 5，并采纳操作归属与生命周期、实际能力描述、非秘密观察点的建议；不提前创建测试包、空接口或测试开关。其余独立方向待现有开发阶段完成后另行排序。
- Chromium 基线：[`ee172d13ce59b8fc2cc24089768d046324f58270`][revision]，main 提交位置 `1759793`。本文 Chromium 源码链接均固定到该提交。
- PasskeySharp 基线：阶段 4 提交 `b446d95d77b7eee482fcc5517e10e844c32960b9`；开始本轮调研时 HEAD 已是 `3f3d69b3c1317e271166bc38c6a445233b93ab7c`，后者允许 `direct` attestation 偏好，但仍返回 `none`。下文以实际 HEAD 为对照，未修改这两笔提交。
- 证据等级：区分“读到的实现/测试”“从源码推导的影响”“后续建议”。本轮未编译 Chromium、未执行其测试，也未通过 Chrome/Edge 二进制实测 CDP 能力。源码存在某个分支，不等于任意已安装浏览器均支持它。

## 1. 结论

**值得借鉴 Chromium 的测试架构，但不应把它整体移植或直接作为 PasskeySharp 的认证器依赖。** Chromium 虚拟认证器的主要目的，是让浏览器客户端、设备协议和网站流程可以在受控条件下测试。PasskeySharp 的首要目的仍是可嵌入普通 .NET 进程的凭据管理和软件认证器 SDK。二者的正常签名能力有交集，默认信任模型和故障模拟目标不同。

建议保留三条清楚的使用路径：

| 路径 | 执行签名的一方 | 主要价值 | 建议 |
| --- | --- | --- | --- |
| 普通 .NET SDK / 后续本地服务 | PasskeySharp Core | 独立于浏览器、受信交互、加密持久化和备份 | 继续作为主线 |
| 无浏览器的 RP 自动化测试工具 | PasskeySharp 的正常路径，必要时配独立测试响应构造器 | 可复现凭据、正反协议场景、进程恢复、独立 verifier | 后续单列一个小阶段验证需求 |
| 浏览器原生 WebAuthn 端到端测试 | Chromium 虚拟设备 | 实际 navigator.credentials、浏览器策略、页面和登录流程 | 优先复用 Selenium / Playwright；不能记作 PasskeySharp Core 已被浏览器接入 |

阶段 5 **不必增加 CTAP2、虚拟设备管理 API 或通用测试开关**。应在设计时明确操作生命周期、实际能力描述和非秘密观察信息的边界，并防止测试控制进入普通注册/认证 DTO。当前 store、客户端上下文、交互器和会话接口已经提供一部分必要扩展点；不能宣称它们已足以承载任意虚拟认证器。详见第 9 节。

浏览器自动化已有成熟入口：Selenium .NET 提供 `OpenQA.Selenium.VirtualAuth`，Playwright .NET 提供 Chromium 的 CDP session。ChromeDriver 的源码也明确把 WebDriver 虚拟认证器命令转换为 `WebAuthn.*` CDP 命令。因此不建议为了这一方向重写 WebDriver/CDP 客户端。[Selenium .NET 接口][selenium]、[Playwright .NET CDP][playwright]、[ChromeDriver 命令适配][C18]。

## 2. 实际源码阅读范围

调研先固定提交，再下载原始源文件，对以下关键路径、配置字段、处理分支和代表性测试进行定向阅读；不是只读取 README 或生成的 CDP 文档，也不是对整个 Chromium 出具安全审计。

| 层次 | 主要文件 / 符号 | 本次确认的问题 |
| --- | --- | --- |
| CDP 服务端 | `WebAuthn.pdl`、`WebAuthnHandler` | 哪些字段真正对外开放，输入转换、默认值、事件、私钥导入导出 |
| 浏览器环境 | `AuthenticatorEnvironment`、`VirtualAuthenticatorManagerImpl` | 环境归属、frame 继承、创建/删除、生命周期 |
| 虚拟设备接入 | `VirtualFidoDiscoveryFactory`、`VirtualFidoDiscovery`、`VirtualFidoDeviceAuthenticator` | 如何进入正常发现及请求处理链路 |
| 认证器状态 | `VirtualAuthenticator`、`VirtualFidoDevice::State/RegistrationData/PrivateKey` | 状态归属、凭据、算法、模拟控制和密钥处理 |
| 协议模拟 | `VirtualCtap2Device::Config/RequestState/DeviceTransact`、`VirtualU2fDevice` | 命令解析、能力、UP/UV、扩展、计数器和异常响应 |
| 浏览器 Client | `AuthenticatorCommonImpl`、`WebAuthRequestSecurityCheckerImpl`、`client_data_json.cc` | Origin/RP、frame 策略、clientData 和 UI 的职责归属 |
| 测试设施 | CTAP2 单元测试、request handler 测试、AuthenticatorImpl 测试、CDP JS 测试、response fuzzer | 测试如何控制行为，哪些只有内部测试才能设置 |
| 构建与许可 | `device/fido/BUILD.gn`、根 LICENSE、BoringSSL README.chromium | C++ 依赖、测试专用目标、许可复用成本 |

证据索引在第 12 节。本地原始资料及 SHA-256 清单保存在被 Git 忽略的 `artifacts/research/chromium-virtual-authenticator/`；它们不进入产品源码、NuGet 包或本轮 Git 提交。

## 3. 整体架构：控制接口与真实请求链路分离

```mermaid
flowchart TB
    Control[DevTools / CDP / ChromeDriver] --> Env[AuthenticatorEnvironment]
    Env --> Manager[VirtualAuthenticatorManagerImpl]
    Manager --> VA[VirtualAuthenticator：ID 与配置]
    VA --> State[共享 State：凭据与测试状态]
    Manager --> Discovery[VirtualFidoDiscoveryFactory / Discovery]
    Page[页面 navigator.credentials] --> Client[浏览器 Client：Origin、RP、clientData、UI]
    Client --> Handler[MakeCredential / GetAssertion RequestHandler]
    Discovery --> Adapter[VirtualFidoDeviceAuthenticator]
    Handler --> Adapter
    Adapter --> Device[VirtualCtap2Device / VirtualU2fDevice]
    VA -. 构造设备 .-> Device
    Device --> State
```

CDP `enable` 为当前 frame tree node 建立环境。查找 manager 时会向祖先节点查找，因此影响范围不是一个与页面树无关的任意全局 ID。禁用环境或对应 frame node 销毁会移除 manager。manager 按 authenticator ID 保存实例，观察者通知支持正在发现期间的增加/删除。[环境生命周期][C02]、[manager][C03]。

每次浏览器请求构建 discovery factory 时，会检查是否存在虚拟环境；存在则使用虚拟 factory。该 factory 按声明的 transport 选择设备，再交给继承 `FidoDeviceAuthenticator` 的适配器。普通的 make/get handler、CTAP task 及响应处理仍被执行。虚拟 platform 设备还可直接从共享状态提供可发现凭据列表。[factory 切换][C04]、[虚拟发现][C05]、[适配器][C06]。

这不是 JavaScript 简单伪造一个 PublicKeyCredential，也不是安装系统级安全密钥。`internal`、`usb`、`nfc` 等在这里主要是影响浏览器发现、筛选和路由的标签。传输数据直接进入 `DeviceTransact`，没有因此创建 USB HID 设备、NFC 射频链路、BLE 外设或真实 hybrid 配对。源码还特意为测试环境开放正常桌面路径不提供的虚拟 transport；Windows 虚拟 factory 不创建系统 WebAuthn API discovery。[浏览器 transport 选择][C04]、[虚拟 factory][C05]。

值得借鉴的是三类状态分离：

1. **能力配置 Config**：协议版本、是否支持 PIN/UV、算法、容量、扩展及异常行为策略。
2. **跨请求 State**：凭据、PIN 重试、已录入生物信息、BE/BS、计数器和观察者。采用引用计数，多个短生命周期设备对象可共享它。
3. **单次协议 RequestState**：待返回的多条 assertion、RP/凭据枚举和 largeBlob 分片缓冲；新操作会重置，连续命令保留必要状态。

共享 State 让测试具备连续性，但它不是 PasskeySharp 的授权会话：manager 释放后，已有设备引用仍可能持有 State，这是上游明确考虑的生命周期安排。不能用对象引用存活代替“锁库后旧授权失效”。[State][C07]、[RequestState][C08]、[factory 的生命周期说明][C05]。

## 4. 能力配置：CDP 子集与内部测试配置不是一回事

| 能力 | 固定快照的 CDP / 浏览器入口 | 内部虚拟设备实现 | 对 PasskeySharp 的意义 |
| --- | --- | --- | --- |
| 协议 | `u2f`、`ctap2`；CTAP 2.0/2.1/2.2 版本选项 | CTAP2 可额外启用 U2F 双协议 | 现有 SDK 不应声称已实现 CTAP2 |
| attachment / transport | internal 对应 platform；其他支持值映射 cross-platform；U2F 限制为 USB/BLE/NFC | transport 决定发现和部分行为 | 模拟标签与真实传输适配器应分开 |
| resident key | 可配置有/无支持；可注入 resident 或 non-resident 凭据 | 容量、同 RP/user 替换、空 allow-list、GetNextAssertion | 现有 Core 注册固定创建 discoverable，不是完整 profile 引擎 |
| UP/UV | 自动 presence、UV 能力和 UV 成功与否 | 内部 UV、PIN、PIN/UV token、重试与锁定 | 能力、已配置、实际验证结果须分开 |
| 备份与计数器 | 默认/逐凭据 BE、BS；可设置 counter，`-1` 表示没有计数器 | 可变内存状态；断言按状态输出 | 测试字段不能进入真实凭据 API |
| 扩展 | largeBlob、credBlob、minPinLength、PRF、hmac-secret、hmac-secret-mc、cmtgKey | credProtect、largeBlob 两种模型、PIN/UV 相关约束等 | 后续按真实需求逐项实现，不能把字段存在视为已支持 |
| 异常输出 | bogus signature、清零 UV、清零 UP | 任意命令响应覆盖、畸形 CBOR、容量/列表限制、异常扩展等更多开关 | CDP 包装器不能承诺内部 Config 的全部能力 |
| 凭据事件 | added、deleted、updated、asserted | 观察者以及浏览器 signal API 更新路径 | 可参考事件位置，不能照搬含私钥的负载 |

依据：[CDP schema][C01]、[CDP 参数映射及约束][C09]、[ConstructDevice][C10]、[内部 Config][C08]。例如 largeBlob 要求 resident key，若干扩展要求 CTAP 2.1；CDP handler 还限制同一环境只能有一个 internal authenticator。这些是具体实现规则，不是所有认证器必须遵守的通用抽象。

算法也是需要看源码才能准确描述的例子：

- `VirtualFidoDevice::PrivateKey` 当前具备 ES256、RS256、Ed25519，以及 ML-DSA-44/65/87 的生成、签名和公钥编码分支；另有明确的非法测试算法。
- 浏览器 `ConstructDevice` 给出的 advertised algorithms 与底层 `Config` 默认仅 ES256 不同；协商按 RP 请求顺序找到允许且支持的算法。
- PDL 的 `privateKey` 注释仍写 P-256，但实际 `FromPKCS8` 接受多种受支持类型。不能仅凭这句注释判断实际解析器能力；也不能因此承诺各种外部 PKCS#8 都能兼容。
- 读到的 `webauthn-algorithms.js` 正向集合仍是 -7/-8/-257；发现 ML-DSA 实现不等于本轮验证过浏览器发布版、RP 或密码库的相应组合。

见[密钥实现][C11]、[设备构造][C10]、[算法用例][T01]。现阶段没有理由为了追齐上游新增算法而扩大 PasskeySharp 的阶段 5 范围。

**源码枚举不等于完整 CTAP 合规声明。** 当前 `DeviceTransact` 实际分派 getInfo、makeCredential、getAssertion/getNextAssertion、clientPIN、credentialManagement（含 preview）、bioEnrollment（含 preview）、selection 和 largeBlobs；未见该 switch 为 authenticatorReset 或 authenticatorConfig 提供处理分支。内部还有直接设置 PIN/最小长度的测试方法，不能把这些方法等同于实现对应线上命令。[命令分派][C12]。

## 5. 凭据、存储及协议职责

### 5.1 内存模拟状态不等于安全保险库

`RegistrationData` 保存私钥对象、RP ID hash、可选 user/RP 实体、resident 标记、可选计数器、BE/BS、credProtect、HMAC 密钥、blob 和 CMTG 状态；外层是以 credential ID 为键的 map。甚至 non-resident 测试凭据也能以这种方式保存，不能由此推断其实现了真实硬件常见的“密钥材料封装进 key handle”方案。[状态结构][C07]。

CDP `addCredential` 从明文 PKCS#8 建立测试凭据；`getCredential/getCredentials` 经 `BuildCredentialFromRegistration` 返回明文私钥，部分事件复用同样的凭据负载。这方便测试夹具保存/恢复，却没有提供主密码、Argon2id、加密持久化、原子备份或锁库。浏览器虚拟环境的内存存活与客户端自行导出夹具是两件事；这里没有 PasskeySharp 式保险库重启恢复保证。[CDP 凭据组装][C09]、[添加凭据][C10]。

PasskeySharp 应继续保护真实凭据，不为“兼容 CDP 夹具”给普通管理端点增加明文 PKCS#8 导出。将来如提供测试夹具，必须是独立测试类型和测试存储，明确仅用于合成凭据，不能自动读取真实 SQLite 保险库。

### 5.2 Client、Authenticator 和 RP 的边界

| 层次 | Chromium 这条链路 | PasskeySharp 当前对应关系 |
| --- | --- | --- |
| WebAuthn Client | 浏览器取得实际 frame Origin，检查祖先/权限策略及 RP 关系，建立 clientDataJSON、超时与 UI，再发请求 | WebAuthn 层处理 options、Origin/RP、clientDataJSON；上下文真实性依赖受信宿主 |
| Authenticator | 虚拟设备接收 RP / clientDataHash 与协议参数，处理凭据、UP/UV、扩展、authenticatorData 和签名 | Core 提供 make/get 语义，但没有 CTAP 字节协议和设备发现 |
| RP | 网站保存一次性 challenge、账号、公钥，验证响应并建立会话 | 仍由调用方网站/测试 verifier 完成，不归 SDK 管理网站 cookie |

浏览器虚拟设备仍位于 Client 校验之后。`AuthenticatorCommonImpl` 调用 `ValidateAncestorOrigins`、`ValidateDomainAndRelyingPartyID`，再构建 clientData；底层 `VirtualCtap2Device` 不从 TCP 对端、HTTP Origin 或 clientDataHash 反推出“真实网站来源”。因此既不能认为虚拟环境完全绕过浏览器策略，也不能把 Core 的 clientDataHash 入口直接变成本地公开签名端点。[浏览器请求入口][C04]、[安全检查][C13]、[clientData 组装][C14]。

related origins、iframe 权限、conditional mediation、信号 API 等属于浏览器 Client/集成层能力，不应全部列作“虚拟认证器内部实现”。同样，DevTools 没有提供“把本次 make/get 转发到外部 PasskeySharp 并返回结果”的标准 CDP 回调。注册一个 Chromium 虚拟设备后，实际签名来自 Chromium；REST 服务不会因此被 navigator.credentials 发现。[CDP 契约][C01]、[发现适配][C05]。

## 6. UP、UV、BE/BS 与异常签名

`hasUserVerification` 表示设备能力；浏览器包装器用它模拟已录入指纹。`isUserVerified` 控制验证结果。二者不是同一个布尔值。`automaticPresenceSimulation` 默认允许触摸检查立即成功，设 false 则让检查保持未决，并非构造一个“成功但 UP=false”的普通结果。[构造与 presence][C10]、[UV 与取消处理][C12]、[UV 测试][T02]。

挂起、拒绝、取消和畸形响应应分别测试：CTAP2 会保留待完成 callback，Cancel 返回指定取消码；U2F 的 Cancel 是空实现。`SetUserPresence` 更新回调，但没有在 setter 中重放已挂起命令；`isUserVerified` 又会在构造设备时复制到 Config。故不能把控制接口误当作普遍的“让当前请求继续”信号，具体中途变更行为需要按浏览器版本实测。[CTAP2 DeviceTransact/Cancel][C12]、[U2F][C15]、[presence 测试][T03]。

异常输出是另一个独立机制：`unset_up_bit/unset_uv_bit` 在构造 authenticatorData 时生效，然后按该数据签名；因此可以生成“密码学签名正确，但 flags 不满足请求”的响应。`ctap2_invalid_signature` 则把签名替换成 `{0x00}`。这两种错误能检测 verifier 的不同分支，单纯对最终 JSON 翻一个字节不能替代前者。[认证响应组装][C12]、[对应单元测试][T04]、[CDP UV 用例][T05]、[UP 用例][T11]、[签名用例][T12]。

BE/BS 在虚拟环境中是可直接设置的测试属性，甚至可改变既有凭据的 BE。handler 和所读状态构造路径不把 BE=0/BS=1 作为产品级禁止条件；它们可以用于构造违规样本。这里没有执行“备份文件成功落盘才置 BS”的生命周期。PasskeySharp 必须保留 BE 固定、BS 与真实管理结果关联的正常语义，不能把这类修改器放入普通 SDK 或 REST。[flags 设置][C09]、[authenticatorData flags][C16]、[备份属性用例][T06]。

计数器需特别区分：当前 Chromium CDP 的 `signCount=-1` 映射为无计数器，断言固定输出 0；`signCount=0` 是有计数器且初值为 0，后续会递增。ChromeDriver 还把 WebDriver 的 null 转成 CDP 的 -1。PasskeySharp 的正常 profile 固定 0，未来互操作夹具不能不加转换地把两个“0”当作同一策略。[counter 用例][T07]、[ChromeDriver 转换][C18]。

上游的 packed/none/self-attestation 模拟、测试证书与企业证明行为可用于 verifier 测试；源码的 attestation 私钥采用公开示例材料。它不是可证明设备真实性的生产信任根，不应被移植进正式认证器或作为 FIDO 认证依据。[测试证明密钥][C11]、[makeCredential 证明分支][C12]。

## 7. 受控测试：可借鉴的具体模式

| 模式 | 观察到的源码证据 | PasskeySharp 后续适用方式 |
| --- | --- | --- |
| 精确命令故障 | Config 的 `override_response_map` 在执行命令前返回指定状态码/字节；handler 测试注入 clientPIN 故障 | 在测试层区分“拒绝且未产生副作用”和“执行后响应损坏”，不要只抛任意异常 |
| 操作停在指定位置 | presence callback、未决 transact callback、测试任务时间推进 | 对授权前、授权后签名前、存储提交前后设置可等待的测试检查点，避免靠 sleep 猜时间 |
| 能力组合 | resident/UV、PIN token、算法列表、容量、allow/exclude 限制 | 以少量经过验证的场景组合开始，不把数十个任意 bool 暴露成稳定公共 API |
| 真实设备异常 | 非法/缺失 credential、异常扩展、截断 UTF-8、错误取消码、错误证明 | 作为独立的兼容/畸形场景；正常认证器继续严格拒绝 |
| 设备生命周期 | 动态 discovery、移除设备、多虚拟设备、导航中断 | 测试控制对象清理、请求取消与隔离；只有浏览器路线需要完整发现模型 |
| 状态观察 | 最近 make/get 请求、allow/exclude 历史、credential 事件 | 提供脱敏的阶段/结果信息，不能照搬含私钥、完整 user handle 的事件 |
| 解析 fuzz | `ctap_response_fuzzer.cc` 将同一输入送往多个响应解析器 | 对自己的 JSON/备份/PKCS#8 边界做有资源上限的测试；未来有 CTAP 后再扩展 CTAP 语料 |

依据：[Config][C08]、[handler 故障用例][T08]、[测试工厂][C17]、[浏览器导航/超时/错误响应测试][T09]、[response fuzzer][T10]。

需要避免两个测试误区：

- 上游虚拟设备复用了部分真实 CTAP request parser 和响应类型。浏览器和虚拟设备彼此接受，不足以排除同一实现中的共同错误。PasskeySharp 现有 Fido2.NetLib / python-fido2 独立验证应保留；将来浏览器路线还应验证 RP 最终结果，而不只看 JS Promise 成功。
- 上游代码明确留有简化，例如 GetAssertion 不按创建时间排序，模拟内部账号选择时只保留首个结果；U2F 路径也注明使用被测代码解析 APDU。这是测试设施的取舍，不能直接成为通用认证器行为定义。[CTAP2 assertion][C12]、[U2F 实现][C15]。

建议后续统一场景清单至少覆盖：正常注册/认证、无交互/拒绝/取消、UV required 与错误 flags、无效签名、错误 RP/Origin/challenge、resident/allow-list、exclude、容量、计数器倒退/固定 0、BE/BS 非法组合、会话失效、设备移除、fixture 恢复及跨测试隔离。每个用例应注明预期由 Client、Authenticator 还是 RP 拒绝，不能统称“认证失败即可”。

## 8. 与当前 PasskeySharp 的逐项差距

下表依据当前仓库的 [Core](../../src/PasskeySharp/Core/SoftwareAuthenticator.cs)、[高层 Client](../../src/PasskeySharp/WebAuthn/PasskeyClient.cs)、[输入策略](../../src/PasskeySharp/WebAuthn/OptionsParser.cs)、[凭据契约](../../src/PasskeySharp/Core/AuthenticatorContracts.cs)、[会话绑定](../../src/PasskeySharp/Core/CredentialStoreSession.cs)、[签名租约](../../src/PasskeySharp.Storage.Sqlite/SqliteCredentialStore.Usage.cs)与[备份实现](../../src/PasskeySharp.Storage.Sqlite/SqliteCredentialStore.Backup.cs)，不是依据最初功能愿望清单。

| 维度 | Chromium 固定快照 | PasskeySharp 当前实现 | 优先级判断 |
| --- | --- | --- | --- |
| 普通 .NET 嵌入 | C++ 浏览器基础设施；不是 .NET SDK | 高层 JSON API，无需启动浏览器/服务 | 保持差异化 |
| ES256/RS256/Ed25519 | 有实现与相应测试路径 | 已实现，历史阶段 4 有双 verifier 验证记录 | 无需替换基础设施 |
| 新算法 | 还可见 ML-DSA 分支 | 不支持 | 后续按需求评估 |
| WebAuthn 与 CTAP | 浏览器 Client + 实际 CTAP/APDU 命令模拟 | WebAuthn Client + make/get 语义，无 CTAP 编解码/transport | CTAP 单列阶段 |
| 设备/协议 profile | 多设备、transport、CTAP 版本、resident/UV 组合 | 单个进程内 authenticator；高层仅 platform；新建 discoverable | 测试模型另设，不把真实库全部参数化 |
| 真实身份验证 | 测试环境可直接指定 UV 结果 | 宿主交互 + 保险库密码证明，默认拒绝 | 保留当前安全边界 |
| 密钥存储 | 可直接读写明文测试私钥，内存状态 | AES-GCM、Argon2id、版本化 SQLite、加密备份 | Chromium 无法替代本项目存储能力 |
| BE/BS 与 counter | 可修改既有测试状态及计数器 | BE=1、counter=0；BS 跟随备份生命周期 | 违规样本只属于独立测试层 |
| credProtect | 内部持久策略并在断言筛选中执行 | 未实现；可忽略请求无伪造结果，enforce 拒绝 | 有真实需求再做完整生命周期 |
| PRF / blobs / PIN | 对应实现分支和配置 | PRF、blob 存储、CTAP PIN/UV token 未实现 | 不提前塞入阶段 5 |
| attestation | 测试证明、证书、none/self 等模拟 | 固定 none、零 AAGUID；当前 HEAD 接受 direct 偏好 | 不把 direct 接受误写成 packed 支持 |
| signal / conditional / iframe | 浏览器 Client 集成，有虚拟状态辅助 | 没有浏览器 provider；跨源与 conditional 等不支持 | 属于浏览器接入阶段 |
| 异常响应 SDK | CDP 少量开关，内部更丰富 | 测试代码有模拟交互/故障检查点，没有公共虚拟测试 SDK | 可形成后续独立价值 |
| 独立进程持久化 | 没有等价的加密保险库方案 | 已有进程重启、升级和备份恢复验证 | 保留并扩展现有验收 |
| 跨平台声明 | 源码使用平台编译条件；桌面路径不等于 Android 路径 | 产品目标 net10.0；现有实测 Windows x64 / .NET 10、11 | 不从源码或 TFM 推导未经验证的兼容性 |

尤其应承认当前扩展能力的实际限制：`PasskeyClient` 内部直接创建 sealed `SoftwareAuthenticator`；`CredentialInfo.BackupEligible` 固定为 true；counter 在编码层固定 0。现有接口能替换交互器、上下文和存储，**不能无需改动就替换协议引擎、生成 BE=0 凭据或制造违反 required UV 的成功响应**。这种约束对正式 SDK 是合理的；后续测试工具不应通过放松它们来实现异常场景。

## 9. 对阶段 5 的影响与有限预留

结论是**约束和内部边界需要明确，阶段目标不需要扩张**。以下都是待维护者确认的建议，本轮未修改阶段计划或公共 API。

| 建议 | 阶段 5 应如何处理 | 不应提前实现的部分 |
| --- | --- | --- |
| 明确运行环境归属 | 每个操作绑定已配对调用方、保险库、规范 RP/可信 Origin、请求快照、期限和取消状态；操作 ID 不能代替授权 | 全局任意 authenticator ID 管理器 |
| 能力、配置、结果分离 | 从实际实现形成一致的只读能力描述；不把 requested UV 写成实际 UV；如服务需能力响应，返回真实子集 | 可由请求任意修改的算法、BE/BS、counter、PIN 模拟表 |
| 保留操作生命周期 | 服务层集中处理开始、等待授权、执行、完成/取消；沿用会话 token 和签名租约，取消后不能借新会话继续 | 先公开一个全功能工作流引擎 |
| 非秘密观察点 | 有实际诊断需求时，在内部/宿主层观察阶段与错误码；按操作所有者控制可见性 | 包含私钥、主密码、完整响应/账号清单的广播事件 |
| 正式操作与测试控制隔离 | 正式路由/DI 只注册正常组件；恶意请求里的测试字段拒绝或无效，不能改变签名策略 | `EnableUnsafeTesting=true` 或一个普通 API token 即可开启的明文私钥/flags 路由 |
| 保持原 SDK 易用性 | 普通开发者仍传 options 调用 RegisterAsync / AuthenticateAsync；新边界优先在内部形成 | 为未来设想一次性增加多套公共 provider/transport 接口 |
| 避免浏览器依赖倒灌 | 将来的 CDP/WebDriver 适配器留在独立工具/示例层 | 主包依赖 Playwright、Selenium、Chromium 原生 DLL |
| 测试时钟与故障点 | 先利用已有取消与测试检查点；出现具体难以稳定复现的场景后再局部引入可控时间源 | 对外可指定随机种子、伪造密码验证结果或任意签名消息 |

这与现有阶段 5 的 A02/A04/A07/A09/A14 一致：不能因服务端叫“virtual”就跳过 RP scope、请求绑定或真实授权。建议在阶段 5 评审时增加三个具体检查：正式 DI/路由不含测试控制；正式 DTO 不能改变 flags/私钥/counter；取消、锁库或撤销调用方后，不交付过期操作结果。[现有阶段 5 验收](04-roadmap-and-acceptance.md#6-阶段-5sdk-与本地-rest-api-预览)。

是否现在新增 `IAuthenticator`？**不建议仅为将来可能出现的第二实现就公开一个“大接口”。** 当后续 PoC 确实需要替换正常 make/get 实现时，可以从当前明确的语义边界提炼窄接口；先内部化，证明第二实现和错误模型后再审阅公共契约。CTAP 的多命令状态、raw response 故障也不应被硬塞进高层 WebAuthn Client 接口。

是否新增 NuGet 包？本轮不新增。未来如果测试工具有独立 API 和使用者，可考虑 `PasskeySharp.Testing` 承载真实功能；浏览器适配先以示例/工具验证需求。不要建立空的 meta 包、为每个能力增加程序集，或让正式主包反向依赖测试包。

## 10. 后续独立阶段建议及验收门槛

建议把以下工作作为可单独选择的专题，不自动改号或插入现有阶段 5/6/7。

| 专题 | 最小范围 | 验收标准 |
| --- | --- | --- |
| T1：.NET 测试工具 PoC | 无浏览器；合成凭据；正常场景复用主 SDK；可控交互/取消；少量独立负向响应；场景报告 | 不依赖 SQLite 或浏览器即可运行；两套独立 RP 验证器正向接受、负向按预期层拒绝；测试夹具不访问真实保险库；并发案例不串状态 |
| T2：浏览器自动化互操作 | 选 Selenium 或 Playwright 作为成熟驱动；配置 Chromium 虚拟设备；复用场景元数据 | 记录确切 Chrome/Edge/驱动版本；实际 navigator.credentials 注册和登录；验证 RP 结果；验证新 context/frame、导航、移除和清理；明确签名由 Chromium 完成 |
| T3：扩展与畸形响应集 | 从 credProtect、PRF、largeBlob 或计数器中按真实需求选一项；补 signed-invalid-flags 与 damaged-signature 区别 | 规范语义、拒绝策略、持久/备份格式和独立 verifier 均有证据；每种后端不支持的场景明确标为未覆盖，不能静默通过 |
| T4：CTAP2 协议模拟器 | 单独的 CTAP 消息层，先限定版本、命令、PIN/UV 模型和资源上限；不同时做所有 transport | 真正解析/生成命令及错误码；覆盖 stateful continuation、取消、PIN token 权限/RP 绑定；独立 Client 互操作与畸形语料通过 |
| T5：真实浏览器/系统接入 | 在 CTAP transport、扩展/native messaging、OS provider 中选择一条 | 浏览器请求确实到 PasskeySharp 签名；来源与操作绑定、取消及重启闭环实测；不能用 Chromium 自身签名或 JS 替换当作通过 |

T1 可先在仓库测试项目中做实用夹具，收到明确外部使用需求后再产品化。T2 在已有工具足够时可以仅交付示例，无需另造 SDK。T4/T5 的投入和维护成本显著高于增加一个 REST 端点，应保留为后续专门决策。

所有专题都应有两个额外门槛：正式服务不能加载测试控制面；测试报告准确标明“PasskeySharp / Chromium / 响应构造器”哪一方产生了本次签名。只有这样才不会把成熟浏览器测试结果误算为本库的协议兼容证明。

## 11. 复用与许可证

本轮**没有移植、翻译或复制 Chromium 实现进入产品**。建议主要复用架构思路、规范问题清单和测试场景，而继续采用现有 BCL、System.Formats.Cbor、BouncyCastle 等基础设施。

所读 Chromium 原创文件头指向根 BSD-style LICENSE，其内容为 BSD-3-Clause 条件：源码再分发保留版权/条件/免责声明；二进制再分发在文档或材料中保留相应内容；未经许可不使用权利人/贡献者名称为衍生产品背书。MIT 项目可以包含遵守这些条件的 BSD 部分，但不能删掉上游归属后把衍生实现宣称为仅有本项目 MIT 代码。[固定提交 LICENSE][license]。

未来若借用具体代码、测试 fixture 或做 C++→C# 逐段翻译，应逐文件记录原路径、commit、许可证、改动与分发方式，保留必要 NOTICE/LICENSE；语言转换本身不消除来源要求。若只是依据公开规范独立实现，记录规范和设计来源即可，不应混淆成已审阅所有上游版权链。

也不能假设整个 Chromium 依赖树只有 BSD-3-Clause：当前 BoringSSL 元数据列出 Apache-2.0 与 BSD-3-Clause；构建还关联 Chromium base、CBOR、APDU、net、Mojo、data decoder、Blink 等。实际抽取/链接需要另做依赖及文件级许可审查。它既非现成可引用的通用 .NET 包，也没有一个在本轮验证过的稳定外部 ABI；直接引入原生依赖会增加构建、分发和平台验证成本。[构建图入口][C19]、[BoringSSL 元数据][C20]。

“使用现成浏览器做自动化”“链接 Chromium C++”“复制源码到 MIT 产品”是三种不同选择。第一种更适合 T2，但若将来随产品分发浏览器或第三方二进制，仍须检查实际分发许可；本报告不将未发生的打包行为视为已经合规验证。

## 12. 可复核的源码索引与限制

以下链接定位实际源码，正文已引用相关行为。长文件只对所述函数与关联分支做定向审阅。

| 索引 | 文件与重点 |
| --- | --- |
| [C01][C01] | WebAuthn.pdl：experimental domain、配置、凭据、事件和控制命令 |
| [C02][C02] / [C03][C03] | 环境的 frame 生命周期、manager 实例及观察者 |
| [C04][C04] / [C13][C13] / [C14][C14] | 浏览器请求、Origin/RP 校验、clientDataJSON |
| [C05][C05] / [C06][C06] | 虚拟 discovery 注入、platform 凭据查询 |
| [C07][C07] / [C08][C08] | 跨请求 State、凭据、Config 与 RequestState |
| [C09][C09] / [C10][C10] | CDP 到状态的映射；设备构造与管理 |
| [C11][C11] / [C12][C12] / [C15][C15] | 密钥抽象、CTAP2 分派/make/get/PIN/扩展、U2F APDU |
| [C16][C16] / [C17][C17] / [C18][C18] | flags、测试 discovery 工厂、WebDriver/CDP 转换 |
| [T01][T01] / [T02][T02] / [T03][T03] | 浏览器协议层算法、UV 与 presence 测试 |
| [T04][T04] / [T05][T05] / [T11][T11] / [T12][T12] | 单元异常测试、CDP UV/UP/签名输出覆盖 |
| [T06][T06] / [T07][T07] | BE/BS 和 counter 场景 |
| [T08][T08] / [T09][T09] / [T10][T10] | handler 故障、浏览器安全/生命周期回归、fuzz 入口 |

本轮没有执行这些上游用例，没有出具 Chromium 漏洞或完整符合性结论，也没有验证 Edge 对该 main 快照每项功能的支持。CDP `tot` 是移动目标且本域为 experimental；实施浏览器适配时应记录 Browser/Protocol/Driver 版本，并按实际后端能力检查，不能依赖字段名存在就静默启用。

本次调研仅新增本调研文档和研究目录导航；产品代码、锁文件、阶段 4 验证记录与发布产物均保持不变。维护者已授权将两份研究文档独立提交；后续实施与该研究提交分开。本报告仍不是已经实现的功能清单，未来独立方向的具体优先级留待现有开发阶段完成后评估。

[revision]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270
[license]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/LICENSE
[C01]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/third_party/blink/public/devtools_protocol/domains/WebAuthn.pdl
[C02]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/content/browser/webauth/authenticator_environment.cc#51
[C03]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/content/browser/webauth/virtual_authenticator_manager_impl.cc
[C04]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/content/browser/webauth/authenticator_common_impl.cc#369
[C05]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/content/browser/webauth/virtual_fido_discovery_factory.cc#30
[C06]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/device/fido/virtual_fido_device_authenticator.cc
[C07]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/device/fido/virtual_fido_device.h#96
[C08]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/device/fido/virtual_ctap2_device.h#37
[C09]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/content/browser/devtools/protocol/webauthn_handler.cc
[C10]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/content/browser/webauth/virtual_authenticator.cc#135
[C11]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/device/fido/virtual_fido_device.cc#64
[C12]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/device/fido/virtual_ctap2_device.cc#788
[C13]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/content/browser/webauth/webauth_request_security_checker_impl.cc#106
[C14]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/content/browser/webauth/client_data_json.cc
[C15]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/device/fido/virtual_u2f_device.cc#63
[C16]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/device/fido/authenticator_data.cc#23
[C17]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/device/fido/virtual_fido_device_factory.cc
[C18]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/chrome/test/chromedriver/webauthn_commands.cc#130
[C19]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/device/fido/BUILD.gn
[C20]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/third_party/boringssl/README.chromium
[T01]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/third_party/blink/web_tests/http/tests/inspector-protocol/webauthn/webauthn-algorithms.js
[T02]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/third_party/blink/web_tests/http/tests/inspector-protocol/webauthn/webauthn-user-verification.js
[T03]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/third_party/blink/web_tests/http/tests/inspector-protocol/webauthn/webauthn-presence-simulation.js
[T04]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/device/fido/virtual_ctap2_device_unittest.cc#285
[T05]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/third_party/blink/web_tests/http/tests/inspector-protocol/webauthn/webauthn-set-bad-uv-bit.js
[T06]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/third_party/blink/web_tests/http/tests/inspector-protocol/webauthn/webauthn-default-backup-flags.js
[T07]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/third_party/blink/web_tests/http/tests/inspector-protocol/webauthn/webauthn-sign-count.js
[T08]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/device/fido/make_credential_handler_unittest.cc#844
[T09]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/content/browser/webauth/authenticator_impl_unittest.cc#1039
[T10]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/device/fido/ctap_response_fuzzer.cc
[T11]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/third_party/blink/web_tests/http/tests/inspector-protocol/webauthn/webauthn-set-bad-up-bit.js
[T12]: https://chromium.googlesource.com/chromium/src/+/ee172d13ce59b8fc2cc24089768d046324f58270/third_party/blink/web_tests/http/tests/inspector-protocol/webauthn/webauthn-set-bogus-signature.js
[selenium]: https://www.selenium.dev/selenium/docs/api/dotnet/webdriver/OpenQA.Selenium.VirtualAuth.html
[playwright]: https://playwright.dev/dotnet/docs/api/class-cdpsession
