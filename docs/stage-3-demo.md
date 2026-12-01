# 阶段 3：运行独立 RP 与持久化 SDK 示例

当前源码包含可选的 SQLite 保险库和两个独立演示进程；主包与适配器已以 0.1.0-preview.2 发布到 NuGet.org。仅使用可丢弃测试账号、测试密码和测试目录。协议仍为 ES256/none，示例不接管 `navigator.credentials`。

## 构建

在仓库根目录执行。global.json 使用 SDK 11.0.100；完整测试还需要 .NET 10 与 .NET 11 运行时。产品和两个 demo 目标 net10.0。

```powershell
dotnet restore PasskeySharp.slnx --locked-mode
dotnet build PasskeySharp.slnx -c Release --no-restore
dotnet test PasskeySharp.slnx -c Release --no-build --no-restore
New-Item -ItemType Directory -Path artifacts/demo -Force
```

RP 需要浏览器信任的 HTTPS 开发证书。由开发者自行完成本机准备：

```powershell
dotnet dev-certs https --trust
```

本次自动化验证没有安装证书或修改系统信任库，使用隔离测试证书与精确证书指纹验证。若选择自备证书，RP 可接收 `--Certificate <test.pfx>`；该开发参数只支持无密码的可丢弃测试 PFX。不要将正式证书放进仓库。

## 注册与重启后登录

1. 在终端 A 启动 RP：

   ```powershell
   dotnet run --project samples/PasskeySharp.Demo.RelyingParty -c Release --no-build -- --Database artifacts/demo/rp.db --Port 7263
   ```

   浏览器访问 `https://localhost:7263`。这份 `rp.db` 只保存 RP 端状态和公钥。

2. 在终端 B 显式创建保险库。文件已存在会失败，不覆盖：

   ```powershell
   dotnet run --project samples/PasskeySharp.Demo.Client -c Release --no-build -- init artifacts/demo/vault.db
   dotnet run --project samples/PasskeySharp.Demo.Client -c Release --no-build -- respond artifacts/demo/vault.db https://localhost:7263
   ```

   密码通过本地掩码输入，不接受命令行密码、环境变量密码或重定向输入。`respond` 先解锁保险库，再等待 `register / authenticate / lock / unlock / quit`。

3. 网页输入新账号 `alice`，点击“新账号注册 options”。复制 options，在终端输入 `register` 并粘贴单行 JSON。核对 RP/Origin/账号，输入 `yes`，再输入本次 UV 密码。将输出响应 JSON 粘贴回原网页会话，点击“验证响应”；成功后网页显示已登录账号。

4. 在终端 B 输入 `quit`，确保 Client 退出。终端 A 用 Ctrl+C 停止 RP，再用同一命令、同一 `rp.db` 和端口重启。新建 Client 进程，用同一 `vault.db` 解锁。刷新网页取得新会话；输入 `alice` 点击“登录 options”，在终端选择 `authenticate`，完成确认与密码验证并提交。无需重新注册。

5. 用新测试账号 `bob` 重复注册。网页“无用户名登录 options”会让 Client 展示当前 RP 的账号候选。登录响应必须由开始该 operation 的浏览器会话提交；options 默认 120 秒过期，失败后重新获取。

RP 和保险库使用不同文件，不能互换。Origin 是宿主核对后提供的可信上下文，不应从未知 JSON 自动提取。自行测试第二个域名时还需本机 DNS/hosts、匹配证书和 RP 配置；自动化测试通过专用 loopback 连接器验证 `example.net`，不修改机器 hosts 或 DNS。

给已有账号添加凭据必须先登录；已列入 exclude 的本地凭据会阻止重复注册。改密码运行：

```powershell
dotnet run --project samples/PasskeySharp.Demo.Client -c Release --no-build -- change-password artifacts/demo/vault.db
```

改密成功后重新解锁。无密码重置/恢复/导入导出。默认空闲五分钟锁库，进行中的确认会失效；收到锁定错误后先 `unlock` 再重新获取 options。

## 嵌入普通 .NET 程序

阶段 3 可引用 `src/PasskeySharp.Storage.Sqlite/PasskeySharp.Storage.Sqlite.csproj`，或从 NuGet.org 安装 `PasskeySharp.Storage.Sqlite --version 0.1.0-preview.2`，同时获得主库。独立使用主包不会引入 SQLite。SDK 不需要启动 demo、REST、桌面 UI 或浏览器。宿主仍提供受信上下文、真实同意与密码提示：

```csharp
using PasskeySharp.Storage.Sqlite;
using PasskeySharp.WebAuthn;

// 在独立的初始化流程中调用 CreateAsync，切勿捕获打开失败后自动创建新库。
await using var vault = await SqliteCredentialStore.OpenAsync(vaultPath, cancellationToken: ct);
char[] unlockPassword = await ReadPasswordFromTrustedHostAsync(ct);
try { await vault.UnlockAsync(unlockPassword, ct); }
finally { Array.Clear(unlockPassword); }

var interaction = new VaultUserInteraction(
    vault,
    hostConsentAndAccountPicker,
    // char[] 的所有权交给适配器；每次 preferred/required UV 都重新提示和验证。
    (request, cancellation) => PromptLocalPasswordAsync(request, cancellation));
var client = new PasskeyClient(vault, trustedClientContext, interaction);

var registrationJson = (await client.RegisterAsync(registrationOptionsJson, ct)).ToJson();
var authenticationJson = (await client.AuthenticateAsync(authenticationOptionsJson, ct)).ToJson();
```

上例中的提示函数、options、context、ct 都由宿主提供，不是自动批准实现。实际终端组合见 [Demo.Client](../samples/PasskeySharp.Demo.Client/Program.cs)；无需调用方理解 CBOR、COSE 或密码格式。宿主负责清理传入 Create/Unlock/ChangePassword 的原数组；VaultUserInteraction 负责清理它接管的提示结果数组。

宿主应区分 `VaultException`（锁定、认证失败、会话变更、格式问题、重试退避）、`PasskeyException`（协议/授权拒绝）、`OperationCanceledException` 和文件/SQLite 错误，失败时不提交“成功”给 RP。SQLite 写事务提交后若通信中断，可能留下 RP 尚未登记的本地凭据；本阶段不自动删除或修复这类状态。

## 验证入口

`tests/PasskeySharp.Storage.Tests` 包含真实进程闭环、SQLite 提交点强杀、实际 SQLITE_FULL、密文篡改与秘密扫描。`PasskeySharp.ProcessHarness` 是仅供测试的自动化客户端；自动批准只存在于测试项目，不是供产品宿主选择的运行模式。

测试原始结果在 `artifacts/phase-3-tests` 和 `artifacts/test-results/phase-3`，该目录被 Git 忽略。测试 TLS 密钥是可丢弃证书，和 passkey 私钥不同；报告不包含解锁密码或明文 passkey 密钥。详细结果见 [阶段 3 验证记录](validation/phase-3-results.md)，协议与格式边界见 [ADR 0003](decisions/0003-stage-3-vault.md)。
