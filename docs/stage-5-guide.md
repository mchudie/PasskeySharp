# 阶段 5：受控本地 REST API

本指南对应 0.1.0-preview.3，早期预览，不宣称生产可用。API 宿主和 Python 示例以版本化仓库源码交付，不属于两个 SDK NuGet 包，也不另发 API NuGet、安装器或平台二进制包；直接嵌入 .NET 的使用方式保持不变。设计边界见 [ADR 0005](decisions/0005-stage-5-local-api.md)，发行变更见 [CHANGELOG](../CHANGELOG.md)。

## 准备与启动

需要 .NET 10 运行时、仓库固定 SDK，以及可输入密码的本地终端。服务只绑定 HTTPS localhost；使用可信 localhost 证书。开发环境可按 ASP.NET Core 指南准备开发证书，禁止为了运行示例而关闭客户端 TLS 校验。

```powershell
dotnet restore PasskeySharp.slnx --locked-mode
dotnet build PasskeySharp.slnx -c Release --no-restore
dotnet dev-certs https --check
# 本机尚未信任开发证书时，由维护者执行：dotnet dev-certs https --trust
dotnet run --project src/PasskeySharp.Api -c Release --no-build -- init <private-service-directory>
dotnet run --project src/PasskeySharp.Api -c Release --no-build -- pair <private-service-directory> MyClient https://login.example.com example.com register,authenticate,vault.unlock
dotnet run --project src/PasskeySharp.Api -c Release --no-build -- serve <private-service-directory> 5298
```

init 要求新目录或空目录，创建新的加密 vault.db；不覆盖现有保险库。现有凭据可通过阶段 4 的加密备份导入。选择仅本地用户可管理的目录，Windows 文件继承该目录 ACL；Unix 新建目录/文件使用 0700/0600。

pair 显示应用名、精确 Origin/RP、scopes，并要求确认和当前保险库密码。成功只显示一次应用 ID 与 token，维护者将 token 交给该应用的安全存储；磁盘配对文件只保存摘要。令牌丢失则撤销并重新配对，没有匿名找回接口。

服务启动时保险库锁定。调用 /v1/vault/unlock 后，服务终端会询问用户；密码不会通过 HTTP 发送。注册/认证也会分别询问用户，preferred/required UV 使用新的保险库密码证明。终端 Esc 拒绝当前提示；Ctrl+C 结束服务。程序拒绝重定向输入/输出的 headless 启动，不提供自动批准模式。

## 权限与请求契约

所有接口，包括 health、capabilities 和 OpenAPI，要求 `Authorization: Bearer <token>`。令牌仅放请求头，不放 URL。只接受原生客户端；拒绝 Origin、Sec-Fetch-Site 和 query 参数，不启用 CORS/cookie。不支持代理或任意监听地址覆盖。

| Scope | 权限范围 |
| --- | --- |
| register / authenticate | 配对的精确 RP，可信 Origin 固定来自配对记录 |
| credentials.read / credentials.delete | 同一 RP 的元数据/删除；仍需本地确认与密码 |
| backup.export / backup.import | **整个保险库**的加密备份，不限于签名 RP；终端明确提示 |
| vault.lock / vault.unlock | 整库锁定/请求本地解锁 |
| pairings.revoke | 撤销其他应用的整库管理权限；任何应用均可撤销自身 |

服务只有一个固定保险库，不接受 vaultPath。注册 options 的 rp.id、认证 options 的 rpId 必须显式提供且与配对值相同。SDK 继续执行域/PSL 与协议校验。应用凭据代表宿主授权，不证明其真的持有网站会话；合法网站 options 获取、cookie、challenge 和响应提交仍由调用方管理。

```json
{
  "options": {
    "rpId": "example.com",
    "challenge": "<来自 RP 的 base64url challenge>",
    "userVerification": "required"
  }
}
```

options 可为标准 publicKey options 或带 publicKey 的外层对象。外层 DTO 拒绝未知属性；所有 JSON 层级拒绝重复字段。不能提交 origin、password、privateKey、flags、counter、clientDataHash、userVerified 或测试开关来控制服务。WebAuthn 中未知的可选扩展沿用 SDK 的忽略/拒绝规则，不伪造成功。

## 接口与操作流程

| 方法 / 路径 | 用途 |
| --- | --- |
| GET /v1/health | 受保护、无保险库内容的存活信息 |
| GET /v1/capabilities | 实际支持算法/profile/限制，不代表本次已获授权 |
| GET /openapi/v1.json | 由 ASP.NET Core 生成的 OpenAPI，声明 Bearer 认证 |
| POST /v1/registrations、/v1/authentications | JSON `{ "options": ... }`，创建异步操作 |
| GET /v1/operations/{id} | 仅所属应用可读状态 |
| POST /v1/operations/{id}/result | JSON `{}`，领取一次结果；重复领取返回 410 |
| DELETE /v1/operations/{id} | 取消自身操作并丢弃未领取结果 |
| POST /v1/credentials/query | JSON `{}`，本地确认后返回配对 RP 的最小凭据摘要 |
| DELETE /v1/credentials/{id} | 本地确认后删除配对 RP 中的指定凭据 |
| POST /v1/backups/export | JSON `{}`，本地输入主密码与新备份密码；结果为加密二进制 |
| POST /v1/backups/import | application/octet-stream 的加密 PKSB 字节；密码仍在服务终端输入 |
| POST /v1/vault/lock、/v1/vault/unlock | JSON `{}`；锁库立即取消未领取操作，解锁需要本地确认 |
| DELETE /v1/pairings/{id} | 撤销自身，或持有 pairings.revoke 时撤销其他应用 |

创建成功返回 202、Location 及 operationId/expiresAt。调用方轮询状态；succeeded 后领取结果，再将完整 WebAuthn JSON 响应提交给自己的 RP。浏览器不会自动发现这个 REST API，示例没有调用系统认证器或 navigator.credentials。

状态为 queued、awaitingAuthorization、executing、succeeded、failed、cancelled、expired、consumed。请求在入队时形成不可修改快照，没有“修改已批准请求”或 HTTP approve 路由。状态/日志只提供操作标识、阶段和固定错误码；账号信息只在已授权的凭据结果或本地确认中出现。

请求体接收单独受 120 秒上限、应用撤销、断线及服务停止约束；接收后创建的操作包括排队最长 120 秒。RP options 更短的期限由 SDK 继续执行，触发时可能报告 cancelled。取消后会等待本地交互任务实际收尾，再显示下一提示。锁库、会话变化、撤销应用、取消及超时使旧结果不可领取；领取前还通过原 session view 复核数据库 header，以发现其他 SDK 实例的改密。服务重启丢弃操作与批准，保留加密凭据和配对记录，并回到锁定状态。

mayHaveCommitted=true 表示可能已产生持久化副作用，应核对保险库/RP 状态，不能据取消或断线盲目重试。已经开始交付的结果无法撤回；一次领取后客户端在下载中断时也不能再次领取同一结果。

常见 HTTP 状态：400 输入错误（Host 也可能由框架返回 400）、401 无有效配对、403 上下文或 scope 不允许、404 操作不存在/不属于当前应用、409 锁库或结果不可领取、410 已领取、413 超限、415 错误 Content-Type、429 容量/限流。operation 内部失败通过固定 error 字段报告，不回传异常栈或密码。

## 备份与本地维护

导出结果通过 /result 下载为 application/octet-stream；正常响应头为 `PasskeySharp-Backup-State: recorded`，若有效文件已发布但 BS 提交未确认则为 `backup_state_unconfirmed`。必须保留后一种文件并核查，不把它当作没有发生导出。

服务在私有 backups 目录保留持久加密副本，不在结果过期、取消或下载后删除。最多 8 个文件、每文件最多 64 MiB；容量不足时需本地维护者停止服务，妥善归档/核实副本后整理。不要直接删除最后一份副本并假定 BS 会自动感知；阶段 4 的 MarkBackupsUnavailableAsync 是明确的整库状态管理，不会撤销外部副本。

导入只接收加密字节，不接受磁盘路径；暂存文件在操作结束后清理，进程异常留下的上传在下次启动清理。导入仍先验证所有条目，再以单事务合并，冲突不覆盖原凭据。服务实例之间的加密备份恢复不转移应用 token 或待处理操作。

离线撤销要求停止服务后执行：

```powershell
dotnet run --project src/PasskeySharp.Api -c Release --no-build -- revoke <private-service-directory> <application-id>
```

在线撤销使用上述 DELETE 接口。两条路径都会使旧 token 失效；没有重启后恢复旧批准的机制。

## Python 调用方示例

[client.py](../samples/PasskeySharp.Api.Python/client.py) 只使用 Python 标准库。它通过 getpass 获取应用 token，保持 TLS 校验，并在服务终端等待真实授权。地址必须是规范的 https://localhost:<port>，不允许用户信息、路径、query 或 fragment；不跟随 HTTP 重定向、不使用环境代理，防止令牌被转发。可用 --ca-file 指定可信 localhost 公开 PEM 证书；不接受关闭校验的参数。

```powershell
python samples/PasskeySharp.Api.Python/client.py capabilities
python samples/PasskeySharp.Api.Python/client.py unlock
python samples/PasskeySharp.Api.Python/client.py register --options registration-options.json
python samples/PasskeySharp.Api.Python/client.py authenticate --options authentication-options.json
python samples/PasskeySharp.Api.Python/client.py export --file new-backup.pskb
python samples/PasskeySharp.Api.Python/client.py import --file backup.pskb
```

每次 options 必须来自调用方自己的合法 RP 会话，示例不代管网站 HTTP。加密备份输出使用新文件创建，不覆盖已有文件。独立 RP 验证、进程重启及实际平台证据见[阶段 5 验证记录](validation/phase-5-results.md)。

## 验证与边界

```powershell
uv sync --locked --project eng/python-verifier --link-mode copy
dotnet restore PasskeySharp.slnx --locked-mode
dotnet build PasskeySharp.slnx -c Release --no-restore
dotnet test PasskeySharp.slnx -c Release --no-build --no-restore -p:TestTfmsInParallel=false
```

本地单用户、单保险库、交互终端是当前范围。尚无浏览器集成、虚拟测试包、CTAP2、OS provider、Docker 或远程部署支持；Linux/macOS、外部安全审计和 FIDO 认证不能由这份指南推定。普通 SDK 消费仍无需启动 API，也不会因本地服务新增依赖而引入 ASP.NET Core。
