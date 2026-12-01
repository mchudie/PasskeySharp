# 0.1.0-preview.2 候选准备与阶段 3 收尾

日期：2026-12-02。维护者要求审阅签名时序、实际操作浏览器/终端、覆盖 SQLite 包消费，并提交源码后生成本地候选包。本阶段不发布 NuGet、不创建 Release、不进入阶段 4。

## 审阅与修复

| 发现 | 处理与验收 |
| --- | --- |
| 旧实现仅在读取凭据时检查数据库，读出私钥副本后到签名之间，另一连接的改密/删除可能不被发现 | 新增短签名使用租约，实际用钥前重新检查会话、header、完整记录密文；本实例 gate 与可写 SQLite 事务持续到签名结束。旧副本在 Copy 后仍保留保护工厂 |
| 只读连接不能取得写锁 | 保持只读认证可用，在退出快照后复核最新 header/记录；变更时丢弃结果。明确这是结果释放检查，不声称能撤回已经执行的密码学 primitive |
| 签名时序用例不足 | 真实密码 UV 和私钥恢复后注入 lock、unlock、同连接/另一连接改密、另一连接删除，确认未获得使用租约；另验证已取得租约时 Lock 等待、只读正常认证及只读期间改密拒绝 |
| 打包脚本和独立消费者只覆盖主包 | 适配器启用独立实装包和符号包；三个隔离消费场景分别验证依赖边界、协议流程和跨进程持久化，均使用实际 PackageReference |
| 重跑脚本可能覆盖旧候选 | 目标目录存在 nupkg/snupkg/verification.json 时拒绝，要求使用新候选目录 |

主包仍是 `PasskeySharp`，只有 Core/WebAuthn 命名空间划分，没有空门面包。可选 `PasskeySharp.Storage.Sqlite` 包具有实际实现及数据库依赖。租约是受信存储适配器的底层能力，不增加高级 RegisterAsync/AuthenticateAsync 的调用步骤。详见 [ADR 0003](../decisions/0003-stage-3-vault.md)。

## 浏览器与终端实际验收

使用本机 in-app Chromium 浏览器、真正的 Windows 交互式终端（ConPTY）运行 Demo.Client，密码通过 Console.ReadKey 掩码输入；不使用测试授权 provider，也未给 Demo.Client 增加重定向密码或自动批准模式。按指南信任已有 localhost 开发证书，浏览器通过正常 HTTPS 验证，没有绕过安全警告。

RP 地址 `https://localhost:7263`，独立 RP 数据库和保险库位于 `artifacts/validation/0.1.0-preview.2/ui-demo`。演示时显式设置 RP challenge 有效期 300 秒，以容纳工具间手动交接；SDK 单次交互仍采用 options 的 60 秒超时。

| 操作 | 观察结果 |
| --- | --- |
| 显式创建保险库，交互输入及确认密码 | 成功创建，输入被掩码 |
| 浏览器获取注册 options，终端确认并输入真实密码，响应提交回原浏览器会话 | 显示 success=true、当前登录 preview2-browser |
| 获取认证 options，输入错误的 UV 密码 | NotAllowed，响应日志行数保持 1，没有生成新响应 |
| 再次认证，在密码提示按 Escape | NotAllowed，仍无新响应；终端可继续使用 |
| 正确密码完成认证，提交浏览器 | success=true |
| Client quit 完全退出，终止并重启 RP，重新启动 Client 打开同一保险库 | 浏览器刷新后“尚未登录”；原账号无需重新注册即可成功登录 |
| 最终源码重新构建后再运行新 Client/RP 认证 | 同一个 credential ID 再次成功，确认签名租约不会破坏正常终端流程 |
| 新 Client 进程输入错误解锁密码 | 提示认证失败并 exit 1，不创建新库或返回响应 |

成功注册及所有登录使用同一 credential ID：`oF2nGzbZrJ0xcw2yU84sWenPVIsiz820VbBbYY0sHbA`。RP 的显示字段采用普通 base64，末尾 padding 不改变标识字节。公开响应记录在 `client-output.log`、`client-after-restart.log`、`client-final.log`；它们不包含密码或私钥。网页成功状态通过实际 DOM/截图观察；不是只调用 HTTP 接口替代浏览器。

## 测试与包验收

提交前 Release 构建 0 warning / 0 error；全量测试 Core 40、Integration 110、Storage 42，各在 net10.0/net11.0 执行一次，共 **384 次通过、0 失败、0 跳过**。其中签名边界新增 8 个用例，双运行时通过。TRX 位于 `artifacts/validation/0.1.0-preview.2/test-results`。Rider 对本轮关键修改未报告 error 级诊断，打包脚本及工作流内 PowerShell 语法检查通过。

候选打包按 `eng/pack-preview.ps1` 从干净、已提交工作区执行；最终源码提交、包路径、包消费结果与 SHA-256 另记 [候选产物记录](preview-2-release.md)。该记录在产物验收后提交，可能是源码提交之后的文档提交，不能混淆两者。

## 仍未验证

Windows x64、.NET 10/11 是实际验证范围。其他 OS、AOT/trimming/WASM、主流外部网站、浏览器原生 provider/扩展、外部安全审计及 FIDO 认证仍未完成。没有备份、迁移、找回密码或防整库回滚保证。

新增适配器的 NuGet.org 名称/所有权和 OIDC 发布授权未在线验证，GitHub 托管工作流未实际运行，候选提交未推送前也不声称 SourceLink 在线取源通过。此次源映射、PDB 校验和及 Git blob 核对在本地进行。已完成的签名不能撤销；本实例锁库不代表其他已解锁实例被全局锁定。
