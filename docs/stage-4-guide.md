# 阶段 4：多算法与加密备份使用指南

这是 0.1.0-preview.3 的多算法与备份 SDK 说明。旧 preview.2 不包含此处新增算法、升级和备份 API。先审阅 [ADR 0004](decisions/0004-stage-4-algorithms-backups.md) 与 [C01–C12 验证记录](validation/phase-4-results.md)；独立本地 API 宿主见[阶段 5 指南](stage-5-guide.md)。

## 测试环境

产品仍目标 net10.0，测试覆盖 net10.0/net11.0。第二独立验证器固定 Python 3.14.9、python-fido2 2.2.1；uv.lock 固定依赖及哈希。

```powershell
uv sync --locked --project eng/python-verifier --link-mode copy
dotnet restore PasskeySharp.slnx --locked-mode
dotnet build PasskeySharp.slnx -c Release --no-restore
dotnet test PasskeySharp.slnx -c Release --no-build --no-restore -p:TestTfmsInParallel=false
```

uv 根据 `.python-version` 使用指定 Python；有独立环境时可用 PASSKEYSHARP_PYTHON 指定解释器，但测试仍检查 python-fido2 版本。缺少验证器会明确失败，不将兼容性测试静默跳过。

## 高级 SDK

RegisterAsync 根据网站 options 的顺序选择 -7（ES256）、-257（RS256）或 -8（pure Ed25519）。AuthenticateAsync 使用保存的算法，无需调用方重新指定；JSON/CBOR/COSE/签名格式由 SDK 完成。-9/-19 不作为别名。

```csharp
var client = new PasskeyClient(vault, trustedClientContext, realUserInteraction);
string registration = (await client.RegisterAsync(registrationOptionsJson, ct)).ToJson();
string authentication = (await client.AuthenticateAsync(authenticationOptionsJson, ct)).ToJson();
```

网站 HTTP、cookie、challenge 和账号逻辑仍由调用方负责。主包新增 BouncyCastle 作为 Ed25519 基础设施，单独安装主包仍不需要 SQLite。

## Attestation 请求与服务端策略

注册 options 中的 `attestation` 是证明传递偏好。WebAuthn [§5.4.7](https://www.w3.org/TR/webauthn-3/#enum-attestation-convey) 中的 `direct` 表示 RP 希望收到认证器原样生成的证明；[§8.7](https://www.w3.org/TR/webauthn-3/#sctn-none-attestation) 允许不支持证明的认证器直接生成 `none`。PasskeySharp 接受原始 `direct` options，继续使用现有的 `none` 编码，无需调用方或服务端把 options 改成 `none`。

| 注册参数 | 当前源码行为 |
| --- | --- |
| 省略 `attestation`、`"none"` 或 `"direct"` | 按既有授权流程注册，实际输出始终为 `none` |
| `"indirect"`、`"enterprise"`、未知字符串或大小写变体 | 继续返回 `UnsupportedFeature` |
| 显式 `null` 或非字符串 | 继续返回 `InvalidRequest` |

实际 `attestationObject` 的 `fmt` 为 `"none"`，`attStmt` 为空 CBOR map，AAGUID 为 16 个零字节。注册公钥和 authenticator data 仍正常返回，但没有 attestation 签名、证书链、硬件来源或企业证明，也不生成 `packed` 自签证明。`attestationFormats` 仍按既有规则校验为有界字符串数组；列出其他格式不会启用它们。Origin/RP、challenge、算法、allow/exclude、扩展、取消/超时及真实同意、UP/UV 的验证与交互契约不变。

服务端是否接受是另一层策略：WebAuthn [§7.1](https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential) 要求 RP 判断 `None` 是否符合自身策略。请求 `direct` 本身不保证注册成功；需要受信证书链、硬件来源、指定认证器或企业证明的 RP 仍可拒绝。此改进不绕过这些策略，也不保证任意真实网站兼容。后续 authentication assertion 的签名仍用于验证凭据私钥持有能力。

集成测试将原始 `direct` options 交给 SDK，并保留独立 RP 的原始请求用于验证；覆盖 Fido2.NetLib 的普通对象和 `publicKey` 包装、python-fido2 的 ES256/RS256/Ed25519 注册与后续认证。Python 验证器显式验证空 `none` 证明、全零 AAGUID，并验证拒绝 `none` 的 RP 策略仍会使同一注册响应失败。其他 attestation 值、默认拒绝、同意/UP/UV、Origin 和 exclude 的边界由回归测试覆盖。

## 保险库升级与备份

新库为 v2。已有 v1 库可以查询、解锁和认证；普通凭据写入/删除及备份操作要求显式 UpgradeAsync。升级前应在所有使用进程退出、数据库关闭的状态下妥善保留旧文件；升级后旧 SDK 拒绝打开。不要手动更改 user_version 或 header 来“降级”。

```csharp
await using var vault = await SqliteCredentialStore.OpenAsync(vaultPath, cancellationToken: ct);
try
{
    await vault.UnlockAsync(masterPasswordChars, ct);
    await vault.UpgradeAsync(masterPasswordChars, ct); // v2 上为经密码验证的无操作
    int exported = await vault.ExportBackupAsync(backupPath, masterPasswordChars, backupPasswordChars, ct);
}
finally
{
    Array.Clear(masterPasswordChars);
    Array.Clear(backupPasswordChars);
}
```

宿主必须先得到明确的导出同意；密码从受信本地提示获得，不使用参数、日志或 HTTP 传递。备份目录应由受信宿主管理，避免其他主体替换目录或文件。ExportBackupAsync 不覆盖既有文件；临时文件创建冲突不会删除已有文件。若返回 BackupStateNotRecorded，备份文件已存在，但源库的 BS 提交结果未确认；保留该文件并重新核查，不能当作“什么都没发生”。

导入到明确创建的新库，或合并到已有解锁库：

```csharp
await using var restored = await SqliteCredentialStore.CreateAsync(newVaultPath, newMasterPasswordChars, cancellationToken: ct);
try
{
    VaultImportResult result = await restored.ImportBackupAsync(backupPath, newMasterPasswordChars, backupPasswordChars, ct);
    // result.Imported / result.AlreadyPresent 不含秘密。
    // 可将 restored 直接交给新的 PasskeyClient；不需转换协议结构。
}
finally
{
    Array.Clear(newMasterPasswordChars);
    Array.Clear(backupPasswordChars);
}
```

同 ID 同内容按已存在处理；密钥/身份或 discoverable 账号绑定冲突整批拒绝，不覆盖新凭据。所有管理方法自行验证当前保险库密码；解锁状态本身不是这次管理授权。导出、导入、标记备份不可用和实际 v1→v2 升级成功后，旧 pending ceremony/session view 失效，新调用可以继续使用刷新后的解锁库。v2 上的 UpgradeAsync 不改变会话；ChangePasswordAsync 仍按既有契约锁库，需要重新解锁。

管理操作在调用时绑定当前解锁会话。如果等待期间发生锁库、改密、重新解锁或其他会话刷新，旧操作会取消或拒绝，不会自动借用新会话继续执行。宿主需要重新取得用户授权后发起新调用。

备份文件最大 64 MiB；KDF 成本先验证后执行；格式、完整性或密码错误不修改目标凭据。保存的是可恢复的加密私钥，备份密码遗失无法找回；没有自动同步、外部副本撤销或防整库回滚保证。

## 可运行终端命令

沿用 [阶段 3 的独立 RP 网站](stage-3-demo.md)。新增命令同样要求真实交互终端，先确认操作，再以掩码方式输入密码：

```powershell
dotnet run --project samples/PasskeySharp.Demo.Client -c Release -- upgrade <vault-file>
dotnet run --project samples/PasskeySharp.Demo.Client -c Release -- export <vault-file> <new-backup-file>
dotnet run --project samples/PasskeySharp.Demo.Client -c Release -- import <vault-file> <backup-file>
dotnet run --project samples/PasskeySharp.Demo.Client -c Release -- forget-backups <vault-file>
```

导出和导入会记录 BS=true。只有宿主确认其备份不可用后才使用 forget-backups；它仅更新 BS，不删除或撤销任何文件、其他保险库或 RP 端凭据。固定 0 counter 不检测双副本，两份有效凭据可同时登录。
