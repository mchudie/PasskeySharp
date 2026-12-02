# ADR 0004：阶段 4 多算法、备份与协议边界

- 日期：2026-12-02。
- 状态：按维护者授权实施并完成阶段 4 最终审阅；[审阅及回归记录](../validation/phase-4-final-review.md)随本地 Git 提交保存。未授权推送或发布。
- 承接：[阶段计划 C01–C12](../research/04-roadmap-and-acceptance.md)、[SDK 决策](0001-stage-2-sdk.md)、[保险库决策](0003-stage-3-vault.md)。
- 当前源码版本：0.1.0-preview.3 开发版；没有发布新 NuGet 包。

## 算法与高级接口

保持一个 PasskeySharp 主包/程序集和可选 SQLite 适配器。RegisterAsync、AuthenticateAsync、ToJson 的用法不变；算法按 RP 提供的优先顺序选取第一个支持项。缺省列表仍按 Client 规则为 ES256、RS256。没有可接受项则在用户交互前拒绝，不把未知算法编号解释为其他算法。

| COSE 编号 | 实现及限制 | WebAuthn 签名 |
| --- | --- | --- |
| -7 ES256 | BCL ECDsa，严格 P-256 | ASN.1 DER (r,s)，SHA-256 |
| -257 RS256 | BCL RSA，新建 2048 bit；恢复允许 2048–4096 bit，公钥指数 65537 | PKCS#1 v1.5，SHA-256 |
| -8 EdDSA | 仅 pure Ed25519，BouncyCastle.Cryptography 2.7.0 | 原始消息的 64 字节 Ed25519 签名 |

-9 / -19 不作为别名，也不宣称支持；既有凭据不会被重标算法编号。Ed25519 不混用 Ed25519ph、Ed448 或 X25519。Ed25519 私钥采用 RFC 8410 的 version 0 PKCS#8：算法 OID 1.3.101.112、无参数、内层 32 字节 seed OCTET STRING；拒绝 NULL 参数、尾随数据和其他形式。DER 编解码使用 System.Formats.Asn1，曲线运算使用成熟 BouncyCastle；没有自写曲线算法。

主包因 Ed25519 增加 BouncyCastle 运行时依赖，SQLite 仍只属于可选适配器。此选择复用已经用于 Argon2id 的版本，避免新增算法程序集或强迫使用本机系统认证器。

恢复时先检查 PKCS#8 version 0 和 AlgorithmIdentifier：EC 必须是 id-ecPublicKey 与 P-256 OID，RSA 必须是 rsaEncryption（不能使用 RSA-PSS 限制型标识），Ed25519 必须是其精确 OID 且无参数；此剖面不接收附加 attributes。再按认证元数据的算法选择唯一解析器，检查 key type/curve/size。公钥从私钥导出，不接受另一个未经匹配的公钥。RSA/ECDSA 还执行内部固定消息的一次签名/验签一致性检查。普通调用方没有任意签名或明文私钥导出 API。导入校验中的内部密钥自测不是 RP 授权签名。

## 凭据与保险库版本

Core 的保护 envelope 不变：version byte、nonce、tag、ciphertext，以及用途/上下文 AAD。元数据固定 11 项数组从 v1 扩展到 v2，保存实际算法和 BS；读取 v1 时仍要求 -7、BE=1、BS=0、counter=0。私钥明文上限增加至 4096 字节，以容纳 RSA；元数据上限仍为 4096 字节。

新建 SQLite 保险库的 header format 和 user_version 均为 2。新版本可打开 v1 并认证、查询；普通凭据写入、删除和备份管理要求 v2。UpgradeAsync 在 fresh password proof 后，以单一事务改变 header/user_version，保持 DEK、vault ID 和所有原凭据。旧 SDK 会拒绝 v2，而不会误写不认识的算法或备份状态。升级失败回滚，不提供降级。改密保留原格式，不隐式执行升级。

真实兼容性测试用独立项目安装已发布 0.1.0-preview.2 创建 v1 文件；新 SDK 在升级前后均用原密钥认证，并验证旧 SDK 拒绝升级后的文件。这不是只用新代码伪造旧格式。

## 备份格式 v1

备份仅由 SQLite 适配器提供管理入口，Core 继续独立于文件系统和数据库。ExportBackupAsync / ImportBackupAsync 需要当前保险库密码和备份密码；管理同意由可信宿主获得。CLI 有显式确认和掩码密码输入，备份密码不进入命令行。数组输入在内部复制并清零；调用方仍负责清理自己的数组。

每次导出使用独立随机 256-bit backup key，绝不复用源保险库 DEK。Argon2id 参数继承源库当前成本，按既有范围限额；随机 salt 和 nonce 重新生成。备份头和条目结构：

| 字节/部分 | 内容 |
| --- | --- |
| 0–3 | ASCII PKSB |
| 4–7 | big-endian version=1 |
| 8–11 | big-endian body length |
| 12–131 | 120-byte v2 密钥包装头，使用备份密码包裹独立 backup key |
| body | canonical CBOR array；每条为 [encrypted metadata, encrypted PKCS#8] |
| 最后 32 字节 | HMAC-SHA256，覆盖所有前置字节 |

条目使用 Core AES-256-GCM，上下文为 `PasskeySharp.Backup.Record.v1\0 || backupId || index:u32be`；私钥 envelope 继续绑定元数据密文的 SHA-256。整个文件的 MAC key 由 HKDF-SHA256 派生，salt=backupId，info=`PasskeySharp.Backup.Manifest.v1`。先验证完整 manifest MAC，再解析 CBOR 条目，防止删除、重排或拼接条目；元数据与私钥本身均为密文。

最大文件 64 MiB、最多 4096 条凭据、每个 RP 1024 条；未知格式、非法 KDF 成本、长度不一致、认证失败均拒绝。文件被读入有界缓冲区，并不承诺常数内存；最坏情形还会同时持有密文和解密后的短期密钥副本。

## 原子性、冲突与会话

导入先验证整个备份和全部私钥，再以单一 SQLite 事务进行合并及 header generation 更新：同 ID、算法、RP/user、显示元数据、公钥一致时按已存在处理；同 ID 不同内容拒绝。不同 ID 却冲突于同 RP/user 的 discoverable 凭据也拒绝，避免旧备份悄悄覆盖新凭据。容量、取消、I/O 或后续条目冲突均不留下部分导入。

成功的备份管理及实际格式升级更新 header 并刷新解锁 session，取消旧 operation token；其他实例通过 header 变化检测失效。v2 上的 UpgradeAsync 是经密码验证的无操作，改密则保留既有锁库行为。管理方法在等待内部门锁前绑定调用时的 session/token，并在取得门锁后复核 epoch；排队期间原会话失效，不能借用新会话继续执行。保留阶段 3 签名使用租约，不因新增算法或备份绕过真实授权、记录再校验或锁库边界。

导出先写同目录临时文件并 flush，再以“不覆盖”的 rename 发布文件，最后提交数据库中的 BS。文件与 SQLite 不能跨介质原子提交，因此明确选择保守顺序：若文件已发布而数据库提交未确认，抛 BackupStateNotRecorded，保留有效备份，源库 BS 可能仍为 0。宿主应保留该文件并核查/恢复，不自动覆盖或删除。进程在该窗口崩溃也可能留下这个状态；绝不提前声称文件尚未存在时已经备份。

## BE/BS 与恢复语义

BE 永久为 1，counter 永久为 0；BS 是管理器当前知道的状态，按 [WebAuthn backup state](https://www.w3.org/TR/webauthn-3/#sctn-credential-backup) 语义处理：

- 新凭据 BS=0；单纯持久化到 SQLite 不等于备份。
- 成功导出后源凭据 BS=1；从有效备份导入的凭据 BS=1。
- 宿主确认备份不可用后，可调用 MarkBackupsUnavailableAsync 设为 0；这不删除或撤销外部副本。
- 合法的双副本均可签名，固定 0 counter 不提供克隆检测。旧备份恢复到空库可能恢复旧状态；RP 的撤销和 challenge 生命周期仍由 RP 负责，不声称检测整库回滚。

## 扩展与输入边界

保留实际已实现的 credProps 输出。credProtect 不新增持久策略：合法且未 enforce 的请求可忽略且无输出，enforce=true 拒绝；非法值/类型拒绝。largeBlob required 拒绝，preferred 不伪造成功；AppID 仍不支持。PRF/largeBlob 存储、其他算法及 CTAP/REST 留待后续范围。

继续严格检查 JSON 大小/深度、重复属性、显式 null、Unicode 和 base64url；备份/PKCS#8 增加确定的长度与类型校验。确认 UI 使用转义文本并突出规范 RP ID。宿主自定义 UI 必须安全呈现不可信显示名，不能把 HTML/终端控制序列或双向控制符原样解释为 UI 指令。

## 验证范围

每个算法均经 Fido2.NetLib 4.3.3 与 python-fido2 2.2.1 验证；后者使用独立 Python 进程和 cryptography 50.0.2，测试注册、认证、SPKI/COSE 匹配及负向响应。Ed25519 另有公开 RFC 8032 向量。Python 只用于测试，不成为产品依赖。

仍为 Windows x64 / .NET 10、11 的实测范围。没有生产安全审计、全平台兼容声明、备份密码找回、自动同步或阶段 5 REST；本轮不提交发行包或触发发布。
