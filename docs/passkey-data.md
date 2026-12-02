# 单凭据 PasskeyData（未发布开发功能）

本功能在工作区实现，尚不包含在已发布的 `0.1.0-preview.3` 中。它序列化一条完整软件凭据，和 SQLite 保险库、整库备份、WebAuthn 响应分别版本化。Base64Url 是编码，不是加密。

## 使用

```csharp
using PasskeySharp.Core;

// source 是调用方拥有、已获导出授权的 CredentialSource。
string plain = PasskeyData.SerializeUnencrypted(source);
using var restored = PasskeyData.DeserializeUnencrypted(plain);

string byPassword = PasskeyData.SerializeWithPassword(source, passwordChars);
using var restoredWithPassword = PasskeyData.DeserializeWithPassword(byPassword, passwordChars);

string byKey = PasskeyData.SerializeWithKey(source, key32);
using var restoredWithKey = PasskeyData.DeserializeWithKey(byKey, key32);
```

`plain` 包含私钥；这一段字符串足以恢复凭据，不需要原数据库、设备、业务密钥或密码。`passwordChars`、`key32` 由调用方持有，后者必须是 32 字节高熵密钥。API 不会保管或找回这些材料。`GetProtection` 仅识别未认证的格式提示，不能代替解析、解密或导入校验。

业务程序可以只使用未加密序列化能力，自行加密保存。另有 `SerializeUnencryptedBytes` / `DeserializeUnencryptedBytes(ReadOnlyMemory<byte>)`，直接操作同一 CBOR 核心。返回的明文字节由调用方清零；恢复后的 `CredentialSource` 需要 Dispose。字符串不可可靠清零，不要将完整凭据写入日志、异常消息或常规遥测。

密码方法是同步 CPU 操作，支持取消；异步宿主可放到受控工作队列。密码派生在凭据导出使用租约之前执行，租约覆盖实际读取私钥和形成输出。不要用 UI 或异步交互阻塞使用租约。

## 核心格式 v1

未加密文本为 `psku:` 加无填充、单行、规范 Base64Url。解码结果是 CTAP2 canonical CBOR 的固定长度 9 项数组：

| 索引 | 值 | 语义与限制 |
| --- | --- | --- |
| 0 | `1` | 核心版本 |
| 1 | bstr | 原 Credential ID，1–1023 字节；新建通常 32 字节 |
| 2 | tstr | 原规范 ASCII RP ID，最长 253 字符 |
| 3 | bstr | 原 User handle，1–64 字节 |
| 4 | tstr | 用户名，最长 1024 UTF-8 字节 |
| 5 | tstr | 显示名，最长 1024 UTF-8 字节 |
| 6 | uint | bit 0：discoverable；bit 1：BS；其余位必须为 0 |
| 7 | int | COSE 签名算法：`-7`、`-257`、`-8` |
| 8 | bstr | 完整 PKCS#8 DER 私钥，最长 4096 字节 |

v1 固定 BE=1、签名计数为 0，不重复保存公钥 COSE、SPKI、RP hash、challenge、Origin、时间戳或 AAGUID。公钥从私钥重建。PKCS#8 类型与算法必须一致：P-256；RSA 2048–4096 位且 e=65537；纯 Ed25519，AlgorithmIdentifier 参数必须缺省。继续执行现有密钥导入及一致性检查。当前生成 RSA-2048，RSA-4096 用于导入兼容。

核心最大 8192 字节，加密二进制包最大 8448 字节，文本最大 11269 字符。拒绝额外数组项、尾随数据、非规范 CBOR、非法 UTF-8、非规范 Base64Url、填充和空白；不做 Trim 或密码 Unicode 归一化。

## 可选保护外层 v1

加密文本使用 `pskp:`（密码）或 `pskk:`（外部密钥）。Base64Url 解码后均为：

```text
CBOR [ headerBytes : bstr, sealedBytes : bstr ]
sealedBytes = nonce(12) || ciphertext || tag(16)
```

`ciphertext` 只加密核心 CBOR，不加密 Base64 文本，不套入原 SQLite 双信封。

密码 header 为 canonical CBOR `[1, 1, memoryKiB, iterations, parallelism, salt]`。前两个数字分别为保护版本和套件。套件 1 使用 Argon2id v1.3（0x13）、32 字节输出、严格 UTF-8 密码和 AES-256-GCM，salt 为随机 16 字节。默认成本 65536 KiB / 3 passes / 4 lanes；范围分别为 65536–262144 / 3–10 / 1–4。创建密码为 12–1024 个 .NET UTF-16 code units，恢复接受 1–1024；不做归一化。

外部密钥 header 为 canonical CBOR `[1, 2, salt]`。套件 2 使用 32 字节输入密钥和 HKDF-SHA256，salt 为随机 16 字节，输出 32 字节，info 为 ASCII `PasskeySharp.PasskeyData.Key.v1`，再使用 AES-256-GCM。没有内嵌解锁密钥、Key ID、数据密钥包装或多收件人列表。

两个套件均使用随机 12 字节 nonce、完整 16 字节 tag。AAD 为：

```text
UTF8("PasskeySharp.PasskeyData.Protection.v1\0")
|| ASCII("pskp:" 或 "pskk:")
|| headerBytes（包内原始规范字节）
```

成本参数在 KDF 前验证。可移植 codec 和保险库共用一个进程内 Argon2 队列，至多一个活动任务；这限制活动 KDF 工作区，不承诺整个进程的硬内存上限。排队可取消；BouncyCastle 的活动计算不能中断，但计算结束后检查取消并清理结果，不发布凭据。

错误解锁材料与认证失败使用 `AuthenticationFailed`；格式、资源和版本错误分别报告。显式密码/密钥接口不接受未加密形式，失败不降级解析。

## 版本规则

- 当前 writer 只写核心 v1、保护 v1；reader 只读已定义的 v1。
- 核心与保护版本独立。保护方案改变不意味着凭据字段改变。
- v1 布局和字段语义不可重新解释；新增关键字段、扩展状态或不同密钥编码需新核心版本。
- 旧 reader 对未知版本、套件和保留位安全失败，不丢弃未知字段再重写。
- 后续 reader 应保留 v1 读取能力。仓库固定向量是兼容性基线，不随普通测试重新生成。
- 普通认证不升级格式、不重新加密、不写回 PasskeyData。

## 保险库与导入

```csharp
// 原保险库仍需解锁；导出还要求本次重新验证密码。宿主负责明确的导出授权。
string plain = await vault.ExportCredentialUnencryptedAsync(rpId, id, vaultPassword, ct);
string encrypted = await vault.ExportCredentialWithPasswordAsync(
    rpId, id, vaultPassword, exportPassword, cancellationToken: ct);
string keyed = await vault.ExportCredentialWithKeyAsync(rpId, id, vaultPassword, key32, ct);

using var incoming = PasskeyData.DeserializeUnencrypted(plain);
bool inserted = await destinationVault.ImportCredentialAsync(incoming, destinationPassword, ct);
```

导出绑定调用时的会话，重新认证、限定 RP/ID、检查记录；锁/会话变更后不能借用新的解锁状态。正常读出的 `CredentialSource` 及其 Copy 的序列化也执行原有使用租约。只读保险库可导出，采用和只读签名相同的快照外再校验。

单凭据导入是独立管理事务，不调用带有注册替换语义的 SaveAsync。相同 ID、RP、用户信息、算法、公钥和 discoverable 属性为幂等，不更新目标已有 BS；相同 ID 不同内容、或不同 ID 却冲突于同 RP/user 的 discoverable 凭据均拒绝。新记录保留输入 BS，并按目标保险库密钥重新加密。取消/提交失败不留下部分导入。旧库升级规则和原 SQLite 密文格式不变。

序列化、打开、保护转换及单凭据导出不自动改变 BS。宿主确认备份或共享副本已持久化后，另行调用 `SetCredentialBackupStateAsync`；跨介质两次提交无法成为一个原子事务，失败时保留副本并核实源状态。已有整库备份 API 的 BS 行为不变。

未加密载荷没有来源认证。合法改动 RP、ID、标签甚至替换成另一把合法私钥，可能通过结构校验；业务导入应核对可信预期身份。加密也不能发现整包有效替换或旧包回滚。副本一旦交付，源保险库锁定、改密码或删除记录不能撤销它。WebAuthn 的 RP/Origin/UP/UV 检查继续执行。

没有新增 HTTP 单凭据端点、配对权限或 CDP 私钥通道。CXF 转换和 CDP 合成测试夹具仍是独立方向；此私有 CBOR 格式不宣称符合 CXF。

## 运行与复现

见 [可运行示例](../samples/PasskeySharp.PortabilityExample/README.md)。示例业务表只有 `Id` 与 `PasskeyData TEXT` 两列；Id 是本地行号，不参与凭据恢复。

```powershell
dotnet restore PasskeySharp.slnx --locked-mode
dotnet build PasskeySharp.slnx -c Release --no-restore
dotnet test PasskeySharp.slnx -c Release --no-build --no-restore -p:TestTfmsInParallel=false
dotnet run --project samples/PasskeySharp.PortabilityExample -c Release -f net10.0 --no-build -- measure artifacts/portability/new-measurement
uv run --locked --project eng/python-verifier python eng/python-verifier/verify_passkey_data.py
```

测量包括 ES256、RSA-2048、RSA-4096、Ed25519，每种 20 条正常元数据和 1 条长元数据。三种形式使用相同核心，字符数包含前缀。固定向量位于 `tests/PasskeySharp.Core.Tests/TestData/passkey-data-v1.json`，含公开合成私钥和测试解锁材料，不得用于真实账户。Python 独立检查核心、Argon2id、HKDF、AES-GCM 和公钥身份。

跨进程测试使用父进程的独立 Fido2 RP 验证器：注册子进程持久化后导出，经 XLSX 读回，删除原业务数据库；新子进程只接收单凭据文件（加密形式另带解锁材料）和新的 RP challenge，沿用原注册公钥认证。另有 RSA-4096 独立合成注册及导入后 RP 验签测试。

XLSX 使用 Open XML SDK 创建、验证、读回，并覆盖 shared-string 改写和公式拒绝。这是表格库往返，没有实际启动 Excel。当前实测为 Windows x64 / .NET 10、11；其他 OS、物理设备、原生浏览器 provider、CXF/CDP 和生产安全认证不在声明范围内。
