# 0.1.0-preview.3 最终审阅与发行门槛

本记录针对阶段 5 首轮实现做发行前重新审阅。基线为研究提交 c893c04 之后的阶段 5 工作区；源码提交及实际上传包 SHA-256 由后续工作流 manifest / 发布记录确定。历史本地 SDK 验证包不作为本次发行候选。

## 审阅结果与修复

| 项目 | 发现及处理 | 验证 |
| --- | --- | --- |
| 授权任务生命周期 | Core 的取消等待可先于真实本地交互完成，旧提示/秘密缓冲可能与下一操作重叠。worker 现在等待实际授权任务收尾后释放秘密并继续；终端在输出/读键前检查取消 | 修复前下一提示提前进入；修复后慢取消回调不与下一提示重叠 |
| 跨实例会话失效 | 已完成但未领取的结果只检查内存 token，另一 SDK 实例改密不会立即取消该 token。领取前现用捕获的 store view 复核持久 header，再在锁内复核一次性状态与所有者 | 另一实例改密后领取原结果由 200 改为 409，无 clientDataJSON；并发领取只有一方成功 |
| 输入接收与撤销 | JSON/备份流接收只绑定连接断开；应用撤销后仍可能占据上传槽。输入现绑定配对撤销、宿主停止和独立 120 秒预算 | 两条慢输入路径在撤销后结束，临时上传删除，没有进入用户提示 |
| Python 端点与重定向 | 字符串前缀允许 localhost 用户信息段接远端 authority；默认重定向也可能转发 Bearer。现严格接受规范 localhost URL、限制请求路径并拒绝重定向，关闭错误响应 | 非本地/歧义 URL 在联网前拒绝；两个真实 localhost HTTPS 测试端点确认重定向目标未收到 token |

前四个 .NET 定向用例在修复前均失败，保留在本地 before-fixes.trx；修复后双运行时通过。Python 的证书、密钥和 token 均为测试进程临时生成/使用，不来自用户保险库。产品没有增加测试模式或新功能入口。

同时复核了 RP/Origin 绑定、scope 分离、原 session 与请求快照、锁库并发、签名租约、一次性交付、HTTPS/Host/对端限制、取消后已提交副作用、备份保留和秘密日志边界。已识别的阻断问题均已修复；结果领取仍有明确线性化边界，已经开始交付的响应不能被撤回。

## 完整回归

锁定 Python/.NET 环境、Release clean/build 成功：0 warning / 0 error。

| 项目 | net10.0 | net11.0 |
| --- | --- | --- |
| Core.Tests | 53/53 | 53/53 |
| IntegrationTests | 190/190 | 190/190 |
| Storage.Tests | 72/72 | 72/72 |
| 合计 | 315/315 | 315/315 |

完整解决方案回归 **630 次通过，0 失败，0 跳过**，不是把重复定向执行累加所得。包含独立 Fido2/python-fido2 验证、真实密码证明之后的取消/锁库/撤销、旧库升级、备份新进程恢复以及上述最终审阅用例。Rider 对重点修改未报告 error；发布工作流通过 actionlint，打包 PowerShell 语法通过。

证据：artifacts/validation/0.1.0-preview.3/review/ 下的构建日志、full-tests 六份 TRX 和 test-summary.json。首轮真实 HTTPS/Python/终端及服务重启证据继续保存在阶段 5 验收记录，不把本轮静态复核描述成再次执行全部手动流程。

## API、包内容和许可

公共 SDK 的 RegisterAsync / AuthenticateAsync 用法保持不变；API 修复仅收紧原有授权/传输边界。PackageReference 的独立消费验证继续覆盖主包、主包三算法、SQLite 的新进程恢复及备份导入。新增检查禁止主包引入 SQLite、ASP.NET Core 或 ASP.NET shared framework。

发行对象明确为 PasskeySharp、PasskeySharp.Storage.Sqlite 两个 NuGet 包及其符号包。API 宿主 IsPackable=false，和 Python 示例一起通过版本化仓库源码交付；不新增 NuGet ID、安装器、容器或平台二进制包。源码仓库/归档保留研究与测试供开发使用；它们不属于运行时 NuGet 负载。

包条目采用允许列表：仅本程序集 DLL/XML/PDB、NuGet 必要元数据、README、许可证/第三方声明，以及主包的原始 PSL 数据与 MPL 许可。符号包仅允许对应 PDB 和 NuGet 必需元数据；PDB 已有产品源码路径及 Git blob/hash 校验。研究、测试项目、内部验证产物、API 宿主不能混入 SDK 包。

原创代码仍为 MIT；主包因包含 PSL 数据声明 MIT AND MPL-2.0。BouncyCastle 是主包的 Ed25519 依赖，不再把“无 BC”当作主包边界。新增 API 的 OpenAPI 依赖仅存在于源码宿主及测试，许可说明与实际元数据一致。README、阶段 4/5 指南、CHANGELOG、NuGet README 和发布说明已统一版本与交付方式。

## 发布执行约束

复用 publish-nuget.yml、nuget 环境及原有 Trusted Publishing，仅使用既有两个精确包名。先执行仅验证运行，再执行正式发布运行；正式运行如果重建，以该次通过独立包消费验证的实际产物及 manifest 为准。上传后从 NuGet.org 的空隔离缓存重新验证，核对仓库签名、负载内容、SourceLink 在线校验及符号。

本记录不提前声称上传成功。实际 run、提交、包 SHA-256、官方源安装及在线符号结果在发布完成后另行保存。仍为早期预览；真实验证范围为 Windows x64，SDK .NET 10/11，独立 HTTPS 宿主 .NET 10 与双运行时集成管线。Linux、macOS、Docker、AOT、原生浏览器集成、FIDO 认证及外部安全审计不在本次声明范围。没有开始下一阶段。

后续结果：#7 候选验证、#8 正式发布及官方源安装/在线符号验证均已完成，详见[发布记录](preview-3-publication.md)；实际发行源码为 428f487，不是早期本地验证包对应的提交。

首次仅验证运行 #5（46857210628）在 Python 环境准备时停止，未构建/打包/上传：固定 uv 0.13.1 的下载清单仅含至 Python 3.14.8，而本机已有锁定的 3.14.9，掩盖了 CI 冷启动差异。修复为在现有 uv 步骤前，使用固定 SHA 的官方 actions/setup-python v7.1.0 显式安装 .python-version 指定的 3.14.9；官方 Python 发行清单已确认有 Windows x64 构建。产品代码、Python patch、验证器依赖和发布授权范围均未改变，后续候选重新执行全部验证。

运行 #6（46859068678）确认上述环境修复成功，构建 0 warning / 0 error；备份集成测试在两个运行时触发 HTTP 429。原因是测试夹具以 10 ms 间隔轮询，CI 密码派生较慢时耗尽真实的 300/minute 限额。夹具改为与原生 Python 示例一致的 500 ms 轮询、60 秒测试等待预算；不放宽产品限流、120 秒操作期限、密码策略或任何断言。后续候选仍重新执行完整回归和实际包消费。
