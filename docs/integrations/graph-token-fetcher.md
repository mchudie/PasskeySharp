# GraphTokenFetcher 单字段接入准备

本文保留接入准备时的方案快照。后续 GraphTokenFetcher 已在独立实验中使用同一 preview.4 候选包完成真实微软账号的新进程迁移验证，实验与记录已提交为 `e42b28a18c074f6d7d44bcb3118d2933cb1b19a2`；主产品仍未接入。实际验证范围见 [preview.4 发行说明](../validation/preview-4-release.md)。

## 已核对的实际入口

GraphTokenFetcher 当前提交为 `39746a82a9a2fe1732417b4dc9bfda588e1f7f30`。`tools/passkey-experiment/` 和 `docs/passkey-compatibility-experiment.md` 是该工作区已有的未提交内容，本次仅只读查看，未覆盖它们。

| 入口 | 当前行为 | 最小接入改动 |
| --- | --- | --- |
| `GraphTokenFetcher.Tests/Scenarios/GraphMailClientFixture.cs` / `EmailAccount` | MiniExcel 读取账号；字段为 Email、Password、RecoveryEmail、RecoveryEmailPwd | 新增可空 `string? PasskeyData`；旧表缺列仍可读取 |
| `tools/passkey-experiment/GraphTokenFetcher.PasskeyExperiment.csproj` | 引用 `PasskeySharp.Storage.Sqlite` preview.3 | 新字段模式引用真实 preview.4 主包；旧保险库迁移暂留 SQLite 包 |
| `MicrosoftPasskeyTests.RegisterAsync` | 新建 vault.db，用 DPAPI 保存随机保险库密码，注册后提交真实表单 | 用账号字段适配器在 SaveAsync 内完成持久化，随后提交表单；保留 prepared/submitted 状态与确认逻辑 |
| `MicrosoftPasskeyTests.SignAssertionAsync` | 打开原 vault.db，读取 vault-password.dpapi，解锁后签名 | 读取账号 PasskeyData，构造本次认证的只读适配器；不重新注册或重写字段 |
| `MicrosoftPasskeyProtocol` | 从真实页面转换注册 options 和提交字段 | 保留已核对的字段映射，不重写 WebAuthn/CBOR/签名逻辑 |
| `ExperimentSession.StartFreshSession` | Dispose 旧 Fixture，创建新客户端并重新观察 | 继续使用，确保认证不是沿用原登录 Cookie 的结果 |

当前 Web 主项目的首页仍是占位页，没有现成的账号业务表/仓储可直接增加迁移。不要虚构已有 EF 表或保存 API。最小第一步是给实验使用的账号记录与工作簿建立可靠的写回边界，再考虑正式产品存储。

GraphTokenFetcher 的 AGENTS.md 仍把产品 Passkey 功能标为范围外。本接入准备是维护者在本次对话明确安排的后续工作，不代表已经扩大主产品功能。下一阶段修改其产品代码时同步明确新的范围；本轮保留其 UnsupportedPasskey 行为。

## 可直接复用的账号字段适配器

[AccountFieldCredentialStore.cs](../../samples/PasskeySharp.PortabilityExample/AccountFieldCredentialStore.cs) 仅依赖 PasskeySharp 公共 API，示例项目编译它，隔离包消费流程也将同一个源码文件针对生成的 NuGet 包编译。

```csharp
// 账号模型新增可空字段；原账号/密码/恢复邮箱字段保留。
public string? PasskeyData { get; set; }

// expectedRpId 来自本次可信页面对应的 RP，不从账号邮箱推导。
var store = new AccountFieldCredentialStore(expectedRpId, account.PasskeyData,
    async (expected, next, ct) =>
    {
        // 这是需要在 GraphTokenFetcher 中实现的原子保存边界，不是现有 API。
        bool saved = await SaveAccountFieldIfUnchangedAsync(accountKey, expected, next, ct);
        if (saved) account.PasskeyData = next;
        return saved;
    });
var client = new PasskeyClient(store, trustedContext, hostInteraction);
var result = await client.RegisterAsync(registrationOptionsJson, ct);
// 此时账号字段已持久化，才能向本次真实注册端点提交 result。
```

保存回调必须原子比较原值、提交新值，成功后才返回 true。数据库用事务及条件更新；工作簿用应用内互斥/文件锁、校验仍是同一账号及原值、临时文件写入并安全发布，保留其他列。保存失败或并发修改返回 false/抛错，不能仅修改内存对象或依赖事后事件。

适配器按注册语义处理排除列表及同一 RP/user 的替换；显式 `ImportAsync` 是另一条保守路径：空字段写入，同一身份幂等，已有不同身份拒绝，不自动改变 BS。

认证创建新的只读适配器：

```csharp
var store = new AccountFieldCredentialStore(expectedRpId, account.PasskeyData);
var client = new PasskeyClient(store, trustedContext, hostInteraction);
var assertion = await client.AuthenticateAsync(newOptionsJson, ct);
// 无保存回调；普通认证不应写回 account.PasskeyData。
```

这一适配器是每次操作的字段快照，不提供保险库的闲置锁定和撤销租约。每次操作重新加载账号，跨进程写入依赖持久化回调的原子条件更新。

## 必须保留的协议和授权语义

- `sFidoChallenge` 的 ASCII 字节到 Base64Url 转换保留；不把页面 challenge 当作已经 Base64 编码的值。
- RP ID、User handle、Credential ID 使用服务端给出的真实值；邮箱不是 User handle，也不能决定 RP ID。
- 保留原 attestation 偏好和扩展边界，不能为了通过而伪造支持。
- 未加密 PasskeyData 恢复不需要密码，但这不等于完成了本次用户验证。真实流程的 required UV 必须由明确的宿主验证器完成，不能因为读到字段、完成反序列化或点击同意就置 UV=true。
- 现有实验的 VaultUserInteraction 依赖旧保险库密码；移除保险库后，须注入独立的受信本地验证方式。只把协议测试中的自动授权保留在合成测试里。
- 保留 prepared/submitted/服务端确认状态。仅保存字段或 HTTP 200 不足以证明注册完成，响应丢失时不能自动覆盖字段再次注册。
- 复用现有客户端生命周期和代理规则；失败后结束该尝试，不能在同一失败代理上增加隐式重试。

## 旧实验凭据迁移

1. 经授权解锁旧保险库，并通过 `ExportCredentialUnencryptedAsync` 导出准确的 RP/ID。
2. 校验恢复后的 ID、公钥和 User handle，与旧记录一致，再原子写入账号字段。
3. 导出账号工作簿或 CSV，再导入新位置；比较字段逐字节一致。
4. 新进程不提供 vault.db、DPAPI 密码文件或旧 Cookie，只加载该字段，开启新客户端和新 challenge 认证。
5. 核对正确账号的服务端结果与 Graph token。完成前保留旧文件；迁移不等于删除/撤销旧副本。

CSV/XLSX 中原样保存单行字符串，不 Trim、不多次 Base64 编码，不在认证后自动重新加密。如果选择 SDK 可选加密，需另管解锁材料；业务自行加密则先解密得到未加密 PasskeyData 再调用 SDK。

## 下一阶段业务验收与发布顺序

1. 使用本轮实际生成的 preview.4 nupkg，记录 SHA-256、加载版本和独立缓存路径，避免继续加载旧 preview.3 或 ProjectReference。
2. 在 GraphTokenFetcher 的隔离实验中接入字段适配器和写回回调，先测试旧账号缺列、并发冲突、保存失败和重复导入。
3. 获准的真实账号按现有限制串行运行；保留 `.secrets/auth-capture/email-verification-usage.json` 的当日次数保护，不因换文件、代理或目录重置。
4. 验证“账号字段保存 → 导出 → 新位置恢复 → 新会话新 challenge 认证”，记录源字段/导出/恢复的相等结果、原 Credential ID、公钥和服务端接受结果；普通认证后的字段仍相同。
5. Microsoft 必须实际接受该凭据并发放正确账号的预期 token，才算真实业务闭环。不能把 PasskeySharp 的合成独立 RP 验证写成 Microsoft 成功。
6. 业务闭环通过后再发布预览版本；本轮仅完成本地候选包及接入准备，没有执行发布或真实账号验证。

本轮表格结果是 Open XML SDK 往返；GraphTokenFetcher 的 MiniExcel 写回与实际 Excel 打开保存仍需分别验证。当前平台证据仅 Windows x64 / .NET 10、11，目标实验使用 .NET 11，未声明其他平台已通过。
