# ADR 0005：阶段 5 本地 API、调用归属和生命周期

- 日期：2026-12-02。
- 状态：首轮验收、最终审阅及 preview.3 发布已完成；首轮结果见[阶段 5 验证记录](../validation/phase-5-results.md)，最终证据见[发布记录](../validation/preview-3-publication.md)。
- 前置：Chromium 调研及导航已独立提交 `c893c04eb18b1baf065a718f453266bf56c8d018`；保留其未来方向，当前不实现虚拟认证器、浏览器适配、CTAP2 或系统 provider。
- 版本：0.1.0-preview.3；早期预览，不声明生产可用。NuGet 仍只发布主包与 SQLite 适配器，API 宿主和 Python 示例以版本化仓库源码交付。

## 宿主与依赖

新增实际可运行的 PasskeySharp.Api，目标 net10.0，ASP.NET Core Minimal APIs。主 SDK 仍只有 PasskeySharp.dll，SQLite 仍为可选适配器；API 是依赖二者的宿主，不是主包依赖，也不建立空包或通用认证器接口。

复用 ASP.NET Core 的认证/授权、中间件、限流和 Microsoft.AspNetCore.OpenApi 10.0.15，测试使用 TestHost 10.0.15。操作排队使用有界 Channel 和 BackgroundService；没有新增任务总线、ORM、Identity/OAuth 平台。依赖版本以中央配置及锁文件为准。

## 本地应用身份与可信上下文

首版服务面向本地原生调用方。只监听 HTTPS localhost，精确检查 Host 和对端 loopback，拒绝 URL/Kestrel 端点覆盖，不处理 forwarded headers。拒绝 Origin、Sec-Fetch-Site 和 query 参数；没有 CORS 放行或 cookie 认证。网页直接接入留待浏览器适配方向，不以 CORS 代替鉴权。

init/pair/revoke CLI 要求真实交互终端。pair 需要本地明确确认及保险库密码，生成随机 256-bit opaque token，仅在本地显示一次；文件只保存 SHA-256 摘要。没有匿名 bootstrap、HTTP 配对授权或通过请求提交密码的入口。服务及离线 CLI 使用独占文件租约，运行期间不能同时用离线 CLI 修改配对配置。

每个配对绑定一个精确 HTTPS Origin、一个 RP ID 和所授 scopes。服务固定管理自己的一个保险库，没有 HTTP vaultPath。签名 options 必须包含匹配的显式 RP ID；可信 Origin 来自本地配对记录，仍由 SDK 验证域与 PSL。配对证明应用被宿主授权，不证明应用提交的 options 确实来自某网站；调用方仍负责合法 RP 会话和 HTTP 业务流程。

register/authenticate/credentials.read/credentials.delete 仅作用于该 RP。backup.export、backup.import、vault.lock、vault.unlock、pairings.revoke 是明确的整库管理权限，pair CLI 和备份确认都会说明其不受签名 RP 限制。应用可撤销自身；具有 pairings.revoke 的应用可撤销其他配对。运行时撤销先持久化，再取消关联操作；重启后仍无效。

## 本地授权与操作状态

HTTP 建立操作时复制请求 JSON，绑定配对对象、操作种类、原解锁 session、期限和取消 token；操作 ID 不是权限凭证。所有正常操作用同一 worker 依次进入终端确认，避免密码提示互相覆盖。密码只在服务终端输入并尽力清零；真实 passkey UV 复用 VaultUserInteraction，令牌不能成为 UV。

最终审阅补充：Core 取消等待后，worker 还要等待真实本地交互任务结束，才可释放其秘密缓冲并进入下一提示。HTTP 输入接收绑定配对撤销和宿主停止并限时。结果领取先用捕获的 session view 复核持久 header，再在同一临界区复核所有者、期限和一次性状态；其他进程已改密的旧结果不得交付。

查询状态仅返回 operation ID、kind、state、expiry、固定错误码和 mayHaveCommitted；不返回 options、账号或密码。状态包括 queued、awaitingAuthorization、executing、succeeded、failed、cancelled、expired、consumed。结果仅允许操作所属应用一次领取。status 和标准 ILogger 阶段事件构成非秘密观察点，不新增公共观察者总线。

每个操作最长 120 秒，包括排队；Core 仍遵守 options 中更短的期限。队列最多 8 条，最多保留 32 个操作，每个应用最多 4 个活动操作；失效记录在宽限后清理。普通 API 限流为每应用每分钟 300 次、无排队限流。输入 JSON 最大 128 KiB，内部 WebAuthn options 仍受 SDK 的 64 KiB 等边界约束。

锁库会取消所有未领取操作和结果；计数跟踪保证并发锁库完成前不接纳新操作。配对撤销、取消、超时和原 session 失效均阻止结果领取。备份管理自身成功刷新会话后，只将该管理操作绑定到新 session，不恢复其他旧操作。关闭服务丢弃所有内存操作和批准，重启从锁定状态开始。

结果领取是一次性交付的边界，已经开始交付的 HTTP 响应不能撤回。取消也不能回滚已经提交的注册、删除或导入；mayHaveCommitted 用于提醒调用方核对状态，而不是盲目重试。用户关闭连接后，已接纳的锁库请求仍完成。

## 加密备份管理

HTTP 只接收/返回加密 PKSB 备份字节，不接受主密码、备份密码或任意文件路径。导入流最多 64 MiB，同时上传最多 2 个，使用服务私有 uploads 目录中的随机文件名；完整验证和事务合并复用阶段 4 实现。

导出写入服务私有 backups 目录并保留持久副本，随后可一次性下载。结果过期、下载中断、取消或服务重启不会自动删除已发布备份，避免服务明知唯一副本被删除却保留 BS=true。最多保留 8 个备份并限制容量；后续整理由本地维护者处理，本阶段没有任意文件管理 API。

若阶段 4 返回 BackupStateNotRecorded，有效备份仍保留，下载响应使用 PasskeySharp-Backup-State: backup_state_unconfirmed。普通成功为 recorded。调用方应保留文件并核查源库状态，不把这类部分成功视为无副作用。导入失败清理本次上传，不覆盖原凭据。未知格式和 KDF 成本仍受既有边界限制。

## 安全和发行边界

没有认证器测试模式、自动批准配置、明文私钥导出、任意消息签名、flags/counter 控制接口、浏览器 provider 或 CTAP 实现。公开能力信息描述实际算法/profile，不表示本次已获得用户授权。

本地用户/宿主和其管理的目录属于信任边界；同用户恶意进程、调试器或改写配对文件不能靠 C# 类型或 loopback 防御。Unix 新建目录/文件采用 0700/0600，Windows 继承宿主目录 ACL；维护者必须选择仅本地用户可管理的目录。内存擦除仍为尽力而为。

阶段 5 首版拒绝无交互启动；外部可信交互宿主及 Docker 运行模式需后续单独验证。API 仅验证本阶段实际平台，不因 net10.0 或依赖可移植而宣布全平台可用。

基础设施依据：[ASP.NET Core OpenAPI](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/openapi/aspnetcore-openapi?view=aspnetcore-10.0)、[Kestrel endpoints](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/servers/kestrel/endpoints?view=aspnetcore-10.0)、[rate limiting](https://learn.microsoft.com/en-us/aspnet/core/performance/rate-limit?view=aspnetcore-10.0)。
