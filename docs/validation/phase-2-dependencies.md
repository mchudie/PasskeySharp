# 阶段 2 依赖与许可证记录

日期：2026-12-02。以下版本来自实际恢复后的 NuGet 元数据和 packages.lock.json，不把研究分支能力等同于发布包能力。

这是阶段 2 初始快照。预览版现已采用一个产品项目/包，依赖版本不变；当前发布结构和许可内容见[ADR 0002](../decisions/0002-preview-package.md)及[第三方声明](../../THIRD-PARTY-NOTICES.md)。

## 直接依赖

| 包 | 固定版本 | 作用域 | 包声明许可证 | NuGet 元数据记录的源码提交 |
| --- | --- | --- | --- | --- |
| System.Formats.Cbor | 10.0.15 | Core | MIT | dotnet/dotnet：8e0f8ed2312954727f8919d7d1c2f78b483b4ee7 |
| Nager.PublicSuffix | 3.8.0 | WebAuthn | MIT | 33ff36876529dddcd00916ad5dcb3f32a8a60926 |
| Fido2 | 4.3.3 | 仅 IntegrationTests | MIT | 1f46c0757bbe8149bdf31b09b991e26c8fb72e8b |
| xunit.v3.mtp-off | 4.0.3 | 仅测试 | Apache-2.0 | 384aa7f0b49f7c41e41df57516afd79de83359db |
| xunit.runner.visualstudio | 4.0.1 | 仅测试 | Apache-2.0 | 0f7d528729972578553fb146cbde5f95b316cdc4 |
| Microsoft.NET.Test.Sdk | 18.12.0 | 仅测试 | MIT | 8c03f23cd7df6ab28c3f1e3d112dea978eae8b0c |

版本统一在 [Directory.Packages.props](../../Directory.Packages.props)；五个项目分别保留锁定文件。验证使用 dotnet restore --locked-mode。

包来源：[CBOR](https://www.nuget.org/packages/System.Formats.Cbor/10.0.15)、[Nager](https://www.nuget.org/packages/Nager.PublicSuffix/3.8.0)、[Fido2](https://www.nuget.org/packages/Fido2/4.3.3)、[xUnit](https://www.nuget.org/packages/xunit.v3.mtp-off/4.0.3)。

## 产品依赖边界

- Core：System.Formats.Cbor + .NET BCL。
- WebAuthn：Core、Nager.PublicSuffix；后者引入 Microsoft.Extensions.Configuration.Abstractions、Logging.Abstractions、DependencyInjection.Abstractions、Primitives（当前均解析为 10.0.3 / MIT）。不创建 DI 容器，不用其 HTTP rule provider。
- SDK 不引用 ASP.NET Core、Fido2、NSec、libsodium、Nethereum、Windows WebAuthn、SQLite、Bouncy Castle。
- Fido2 仅用于独立 RP 测试，其 NSec.Cryptography 25.4.0（MIT）、libsodium 1.0.20.1（ISC）以及其他 Microsoft.* 传递依赖不进入产品引用链。
- 测试 xUnit v3 采用实际包声明的 Apache-2.0，不沿用旧 xUnit 版本的许可假设。
- 本次读取了锁定图中所有非 Project 包的 nuspec 许可：只有 MIT、Apache-2.0、ISC；无未知许可。嵌入的 PSL 另外按 MPL-2.0 管理。

## PSL 与域解析器选择

已实际审阅 Nager 3.8.0 对应提交中的 DomainParser、DomainInfo、TldRuleParser、StaticRuleProvider、BaseRuleProvider、IdnMappingDomainNormalizer 及树查找代码。它支持通配、例外和 PRIVATE 规则；其默认根规则对未知后缀返回空，本 SDK 将该结果作为拒绝条件，并将限制写入支持剖面。

SDK 在调用 Nager 前自行完成 Origin URI、IDNA/ASCII、IP/尾随点/路径/用户信息等限制，并验证 RP 与 Origin 的 registrable domain 一致及带点后缀边界。解析库不替代可信 Origin 来源。

- 数据：[publicsuffix/list](https://github.com/publicsuffix/list/tree/c65e8b3e1e823bd6027a6532769b51d05e6c107e)
- 固定提交：c65e8b3e1e823bd6027a6532769b51d05e6c107e
- 仓库文件：src/PasskeySharp.WebAuthn/Data/public_suffix_list.dat
- SHA-256：457C31334137A1EB0759A4B81C87D0EECD4E1F6D3EE25A05B7C2837CBC2AA7F2
- 许可：[MPL-2.0 原文](../../third-party/publicsuffix/LICENSE)
- 范围：完整 ICANN 与 PRIVATE；未删减规则，离线嵌入；没有按操作下载列表的代码。
- 验证覆盖：com/co.uk、github.io/s3.amazonaws.com PRIVATE 边界、kawasaki.jp/ck 通配与例外、IDN、大小写、端口、恶意字符串后缀和未知后缀。
- 更新方式：维护者随版本更新快照、记录来源/hash、重跑边界测试并保留许可；不把远端自动更新引入当前签名流程。

## 漏洞检查与界限

实际执行：

```powershell
dotnet list PasskeySharp.slnx package --vulnerable --include-transitive --format json --no-restore
```

nuget.org 源对五个项目返回**未报告已知漏洞**，命令退出码 0；[原始命令结果](phase-2-nuget-audit.json)随记录保存。这只是查询日 NuGet 公告数据库的结果，不代表密码学安全审计或对未公开问题的保证。

恢复/构建开始时普通沙箱拒绝网络访问或创建输出目录；经允许的工具提权重新执行成功。未通过关闭审核、修改 ACL、忽略 NuGet 漏洞诊断或删掉安全测试来取得通过结果。
