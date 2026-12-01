# 阶段 2 代码审查与预览发布准备

日期：2026-12-02。目标：修复阶段 2 实现并准备 0.1.0-preview.1；不开展阶段 3。

## 审查范围与方法

检查全部产品 C# 源文件、公共契约与所有权、JSON/Origin/编码/签名路径、内存存储与并发、用户授权/取消、测试 fixture、示例、项目引用、锁定依赖、许可和发布配置。对关键问题先增加回归测试，确认现有实现失败，再修复并执行独立 RP 验证。

这属于源码与功能审查，不是第三方密码库的完整审计、渗透测试或 FIDO 认证。PSL 作为固定第三方数据使用，未声称逐条验证全表的现实域名状态。

## 发现及处理

| 编号 | 实际问题 | 处理与证据 |
| --- | --- | --- |
| R01 | 已知 options 的显式 null 被 Present 当成缺省；allowCredentials=null 会进入 discoverable 分支，UV/算法等也会取默认 | 区分缺省与非法 null，解析前拒绝；六个顶层 null 回归用例均曾在旧实现失败，另补嵌套要求检查 |
| R02 | Uri 会规范化 /a/..、/. 和空 userinfo；旧逻辑只看规范化后的路径/UserInfo | 在 URI 解析结果之外检查原始 Origin authority；旧实现接受的三个用例改为拒绝。没有将它夸大成已证明的跨域签名漏洞 |
| R03 | 注册 JSON 缺少 L3 authenticatorData/publicKeyAlgorithm，以及 ES256 可提供的 SPKI publicKey | 从同一凭据生成并返回，检查与 attestationObject 一致；独立 SPKI 验证器验签后续 assertion |
| R04 | 原始非配对 UTF-16 抛出运行时 ArgumentException，而非可处理的协议异常 | 严格 UTF-8 长度验证并统一为 InvalidRequest；旧行为由回归测试重现 |
| R05 | 授权器只能收到 required 布尔值，无法区分 preferred 和 discouraged | 新增完整 UserVerification 偏好，保留 RequireUserVerification；创建/认证分别验证 |
| R06 | 命中 exclude 时仍要求新建凭据所需 UV，混淆隐私披露手势与真正创建 | 排除披露只要求实际 consent/UP；同意后仍终止并返回 CredentialExcluded，不创建密钥 |
| R07 | 已知可选 hints/attestationFormats/transports 的错误类型被忽略 | 增加有限大小的字符串数组校验，未知合法提示仍不虚构能力 |
| R08 | 示例直接使用 Console.In.ReadLineAsync，可能同步阻塞而无法及时配合取消 | 示例采用仅限交互终端的可取消按键读取；SDK 明确自定义宿主的协作式取消契约 |
| R09 | 两个产品程序集不利于当前单一 SDK 发布；无正式包元数据/许可内容 | 合并为一个实际实现程序集/包，保持逻辑分层；MIT 与 MPL 数据分别保留 |
| R10 | 没有提交/remote 时无法得到可追踪 SourceLink | 配置用户确认的地址；在实际源码提交后构建，校验提交映射与内嵌源；远端源码抓取另标未验证 |
| R11 | 实际打包时，无扩展名 LICENSE 的 PackagePath 被 NuGet 解释成目录，形成 LICENSE/LICENSE | 改为目录 PackagePath，包检查强制验证根 MIT 和第三方 MPL 路径；同时让验证器使用 XML 流识别 NuGet 自带 BOM |

最初新增的 13 个定向审查用例在旧实现中有 11 个失败、2 个通过，验证了问题不是纯推测。现有的 Fido2 标准 options fixture 在收紧后仍可使用；测试中的“缺省 RP ID”改为真正省略 id 字段，并另保留显式 null 拒绝测试。

主要回归代码：[PreviewReviewTests](../../tests/PasskeySharp.IntegrationTests/PreviewReviewTests.cs)、[Core 验收](../../tests/PasskeySharp.Core.Tests/AuthenticatorTests.cs)、[编码向量](../../tests/PasskeySharp.Core.Tests/EncodingTests.cs)。L3 字段依据：[WebAuthn JSON 定义](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/#dictdef-authenticatorattestationresponsejson)。

## 未扩展的范围

内存凭据、ES256、none、counter=0、BE=1/BS=0 的既定 profile 保持。没有 SQLite、密钥保险库、导入导出、其他算法、HTTP 服务或浏览器接入。接口只能在受信宿主的前提下执行校验；同进程恶意代码、已泄露的私钥或伪造的宿主授权不在其隔离保证内。

没有将初步编译/单元测试通过等同于生产安全。所有 README、包描述和 release notes 均标注早期预览、API 不稳定、内存生命周期、未验证平台。

## 发布与验证方式

[ADR 0002](../decisions/0002-preview-package.md) 说明单包、许可与 SourceLink 决策。执行 eng/pack-preview.ps1 时要求已有干净源码提交，锁定恢复、Release 构建、全部测试、打包，再在独立缓存中的真实 PackageReference 消费项目运行 .NET 10/11 验证。

该消费程序检查：

- 只有一个 lib/net10.0/PasskeySharp.dll，只有 Cbor/Nager 两个直接运行时依赖。
- 名称、预览版本、README、许可表达式、MIT/MPL 原文、第三方声明、PSL 源数据 hash 和 XML API 文档。
- 消费项目 assets 将 SDK 标为 package；隔离缓存的 nupkg 和实际加载 DLL 与生成包字节相同。
- 主包与符号包 PDB 相同、PDB 身份匹配 DLL。
- SourceLink URL 指向真实源码提交；产品源码完整嵌入且与 PDB checksum、本地 Git blob 相同。
- 独立 Fido2 注册、两种认证模式、默认拒绝及签名篡改拒绝。

最终结果保存于 artifacts/packages/0.1.0-preview.1/verification.json 及发布验证记录；该文件由实际包消费运行生成。用户手动上传 nupkg/snupkg，本任务不上传包或推送 Git。

初次私有仓库读取返回 404/缺少本机凭据。维护者随后公开仓库，本次已重新核实 GitHub API private=false，git ls-remote 成功且当前没有提交引用。这里不宣称尚未推送的本地提交已可在线下载；源码嵌入和本地提交映射是分别验证的事实。
