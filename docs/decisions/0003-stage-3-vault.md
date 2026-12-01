# ADR 0003：阶段 3 加密保险库与独立 RP 闭环

- 状态：已实施，待维护者验收。
- 日期：2026-12-02。
- 来源：维护者授权“我们开始阶段3”；承接 [ADR 0001](0001-stage-2-sdk.md)、[ADR 0002](0002-preview-package.md) 及 [P01–P12 验收基线](../research/04-roadmap-and-acceptance.md)。
- 范围：ES256 持久化、本地密码验证、进程重启后的注册/登录闭环；不扩展算法、导入导出、公共 REST 或浏览器 provider。

## 项目与 API

`PasskeySharp` 仍是主入口包和实际包含 Core/WebAuthn 的程序集。调用方继续使用 `PasskeyClient.RegisterAsync(options)`、`AuthenticateAsync(options)` 和 `ToJson()`；HTTP、会话和可信 Origin 仍由宿主负责。

新增有实际实现的可选 `PasskeySharp.Storage.Sqlite` 项目，依赖主项目、Microsoft.Data.Sqlite 10.0.15、BouncyCastle.Cryptography 2.7.0。数据库原生组件和 KDF 依赖不进入主包，也不另建仅含接口的 Storage 程序集。阶段 3 收尾根据维护者追加要求，为主包和适配器生成 `0.1.0-preview.2` 本地候选包及符号包；既有 preview.1 产物不变。NuGet 发布另由维护者决定。

生命周期 API 是 `CreateAsync`、`OpenAsync`、`UnlockAsync`、`LockAsync`、`ChangePasswordAsync`、`Dispose/DisposeAsync`。创建必须显式调用且文件不存在；打开只接纳已有格式，错误密码、损坏或不存在的文件都不会触发自动初始化。`ICredentialStore` 继续承担凭据保存、列举与读取；删除是显式管理操作，宿主负责授权。

Core 增加不依赖数据库的受保护凭据序列化和可选会话契约。`ProtectForStorage` 只返回密文，`ReadProtectedMetadata` 只打开元数据，`FromProtectedStorage` 验证并导入 P-256 PKCS#8。这些是受信存储适配器接口，不是普通 SDK 调用方的必经步骤，也不提供明文私钥导出 API。拥有进程权限和保护密钥的宿主仍能解密，不构成硬件不可导出保证。

## 密钥保护

每个保险库生成随机 256 位数据密钥 DEK。密码通过 Argon2id v1.3、随机 16 字节 salt 派生 256 位 KEK；KEK 用 AES-256-GCM 包裹 DEK。密码不直接加密凭据，也不保存密码验证摘要的第二份副本；解包并验证 header tag 才表示密码正确。

默认参数为 `m=65536 KiB, t=3, p=4`，与 [RFC 9106 §4 的受限内存方案](https://www.rfc-editor.org/rfc/rfc9106.html#section-4)一致；实际延时另见验证记录。接受范围限制在 64–256 MiB、3–10 次、1–4 lanes，解析 header 后、开始 KDF 前检查。新密码要求 12–1024 个 UTF-16 code units，严格 UTF-8 编码，拒绝非法代理项；不做 Unicode 归一化。长度门槛不等于熵保证。

BouncyCastle 使用字节输入的 Argon2 API；调用方拷贝、UTF-8 输入、KEK 和临时 PKCS#8 在所有本方退出路径尽力清零。已检查 [2.7.0 所对应 Argon2 实现](https://github.com/bcgit/bc-csharp/blob/4007498b13582d90ee1eda5d9920c324428b98b3/crypto/src/crypto/generators/Argon2BytesGenerator.cs)：正常结束清理工作块，但不能承诺异常路径、GC/托管字符串、原生密码学组件、分页或进程转储中的全部副本都被擦除。

改密时验证旧密码、保持既有 KDF 成本，用新 salt/nonce 重新包裹同一 DEK，并在单一 SQLite 事务中替换 header。凭据无需解密重写。成功后本实例锁定、旧会话失效；其他实例在下一次数据库操作中发现 header 不一致并锁定。改密不使攻击者持有的旧数据库快照失效。

## 磁盘格式 v1

SQLite `user_version=1`，两张表：`vault_header(id=1, header BLOB)` 与 `credentials(record_id BLOB PRIMARY KEY, metadata BLOB, secret BLOB)`。数据库不含明文 RP、账号、user handle、credential ID 或 PKCS#8；表结构、记录数、密文长度和访问时间仍可观察。这里是记录级加密，不是整库 SQLCipher 加密。

Header 长 120 字节，多字节整数使用 big-endian：

| 偏移 | 长度 | 内容 |
| --- | --- | --- |
| 0 | 4 | `PKSV` |
| 4 | 4 | 版本 1 |
| 8 | 16 | 随机 vault ID |
| 24 / 28 / 32 | 各 4 | KDF memory / iterations / parallelism |
| 36 | 8 | generation，从 1 开始 |
| 44 | 16 | salt |
| 60 | 12 | GCM nonce |
| 72 | 32 | 被包裹的 DEK |
| 104 | 16 | GCM tag |

Header AAD 为字节 `[0,60)`，绑定格式、vault ID、KDF 参数、generation 和 salt。nonce 参与 GCM 认证。generation 用于活动会话变更检测，不是防整库回滚计数器。

每条记录使用随机 32 字节 `record_id`。metadata 与 secret 各自采用独立随机 nonce，格式均为 `version(1)=1 | nonce(12) | tag(16) | ciphertext`。metadata 明文是 canonical CBOR 固定 11 项数组：版本、credential ID、RP ID、user handle、name、displayName、discoverable、algorithm=-7、BE=true、BS=false、counter=0；secret 是 PKCS#8。

两种用途使用不同 AAD 前缀 `PasskeySharp.Credential.v1/{metadata|private-key}\0`，共同绑定 `PasskeySharp.Sqlite.Record.v1\0 || vaultId || recordId`；secret 额外绑定 metadata 密文的 SHA-256。移动记录、修改密文/标签或混配两次加密的元数据与密钥都会验证失败。列举只读取、解密 metadata；最终授权后才读取相应 secret。

上限：主数据库文件 64 MiB、总记录 4096、每 RP 1024、metadata 明文 4096 字节、secret 明文 1024 字节。错误格式/密文失败关闭，不自动修复。恶意 SQLite 文件的全部解析成本、旁路文件总尺寸与操作系统级资源消耗并不受这些应用级上限完整约束。

## 会话、授权与事务

`VaultUserInteraction` 组合宿主的真实同意/账号选择和本地密码提示。`preferred`/`required` 每次重新执行密码验证；仅已解锁或点击确认不能得到 UV。`discouraged` 不要求密码证明，也不输出 UV。提示返回 `char[]` 的所有权转交适配器，使用后清零；取消或错误密码不会降级为免验证成功。密码绝不进入 RP options 或网络协议。

未解锁时拒绝所有凭据操作。默认空闲五分钟自动清理 DEK，活动存储操作刷新计时。`ICredentialStoreSessionProvider` 在每次 ceremony 开始时提供带 epoch 的存储视图及失效 token；锁库、改密、重解锁不能复用先前批准。授权后重新读取所选 credential ID/metadata，删除或替换使原操作失败。

收尾审阅将边界从“读取凭据时”延伸到实际签名。`FromProtectedStorage` 接受可选的同步使用租约工厂，凭据副本保留该工厂。SQLite 在 ECDSA 执行前重新取得 gate、校验 epoch/header 与完整记录密文，并持有短事务直至签名结束。可写连接使用 `BEGIN IMMEDIATE` 与其他实例的改密、删除、替换串行化；已完成的锁库/重解锁使旧调用失败。先取得签名租约时，后续本实例锁库等待短签名结束；这不是撤销已完成签名的承诺。

只读连接不能取得写锁，因此在签名结束后退出读取快照，再次检查最新 header/记录，变更时不返回签名。签名 primitive 可能已经在内部执行，但过期结果被丢弃。已交给受信调用方的私钥内存副本不能被远程清零；系统不是进程安全隔离或跨主机撤销服务。跨实例 Lock/Unlock 只影响该实例，持久化改密/记录变更则在使用租约检查中生效。

使用 SQLite WAL、`synchronous=FULL`、禁用连接池、单实例 gate、写入 `BEGIN IMMEDIATE`。保存事务内重查 exclude、容量和 ID 唯一性，并原子替换同 RP/user handle 的 discoverable 凭据。返回注册成功前必须提交；提交后即使响应丢失/取消，凭据仍可能已经落盘。提交前强杀回滚，提交后强杀保留提交结果。读取是有一致视图的事务。

SQLite I/O 是同步的，busy timeout 默认 5 秒、允许 1–30 秒；取消是协作式的，不能强行终止正在执行的原生调用或 Argon2 工作。密码 KDF 使用后台任务，文件操作保持小而有界；不把 ADO.NET Async 命名当作异步 I/O 保证。参见 [Microsoft.Data.Sqlite 的异步限制](https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/async)。

密码失败的本实例退避为 1、2、4、5 秒；重新打开实例/进程可以绕过，不宣称防离线猜测。离线成本由 KDF 和密码强度承担。SQLite/OS I/O 故障保留原始受控类型或错误码；异常消息不拼接密码、私钥或密文内容。

## Demo 角色与剩余边界

RP 是独立 ASP.NET Core 进程，只有 Fido2 verifier、账号、公钥和 challenge 状态，不引用认证器项目。Client 是本地终端程序，持有保险库和密码。网页与 Client 显式复制 options/response JSON，浏览器会话留在 RP 网页；没有本地签名 HTTP 端点，也没有原生浏览器接管。

RP 仅监听 loopback HTTPS，精确校验 Host/Origin，使用 Secure/HttpOnly/SameSite cookies、内置 antiforgery、一次性且有期限/会话绑定的 challenge，以及实际验证成功后的登录 cookie。RP 重启后浏览器登录票据失效，持久公钥仍用于重新登录。演示 RP 没有生产账户恢复、数据清理和部署加固能力。

counter 固定 0、BE=1、BS=0 延续既定 profile，不因持久化自动设置 BS。本阶段无备份/导入、同步、迁移或防删除/整库回滚保证。仅验证 Windows x64 的 .NET 10/11，不能据目标框架推断其他平台、AOT、trimming、WASM 或浏览器兼容性。仍为早期开发预览，未做外部安全审计或 FIDO 认证。
