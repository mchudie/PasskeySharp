# ADR 0002：首个预览版采用单一 PasskeySharp 包与程序集

- 状态：已接受并实施
- 日期：2026-12-02
- 来源：维护者要求审查阶段 2、准备 0.1.0-preview.1，优先保留 PasskeySharp 主入口并避免不必要的独立程序集或空包。
- 承接：[ADR 0001](0001-stage-2-sdk.md)。本决策调整物理发布结构，不改变 Client/Authenticator 职责边界，不进入阶段 3。

## 发布结构

一个产品项目 src/PasskeySharp/PasskeySharp.csproj，生成一个实际包含实现的 PasskeySharp.dll 和一个 PasskeySharp NuGet 包。

Core 与 WebAuthn 继续按目录和命名空间分层：

- PasskeySharp.Core：软件认证器、授权/存储契约、密钥与协议组装。
- PasskeySharp.WebAuthn：普通开发者使用的 PasskeyClient、高级 JSON 接口、可信上下文与域校验。

不发布 PasskeySharp.Core / PasskeySharp.WebAuthn 子包，也不创建只转引依赖的 PasskeySharp 空包。当前两层没有独立版本或独立部署需求，物理拆分会增加安装与版本管理成本。以后确有独立消费需求再重新评估。

## 公共 API 与预览边界

保留 RegisterAsync、AuthenticateAsync、ToJson，避免将协议编码转嫁给调用方。增加完整 L3 注册 JSON 字段，向授权器传递完整 UserVerification 偏好；已存在的 RequireUserVerification 便利属性继续可用。

所有公开类型和成员随包提供 XML 文档。低级 SoftwareAuthenticator 是受信客户端接口，不能自行证明 Origin 或用户验证结果。自定义回调与 store 必须异步返回并配合取消；不能将超时承诺理解为可强制中断任意宿主代码。

包名 PasskeySharp，版本 0.1.0-preview.1；API 不稳定，内存凭据不可持久保存，不宣称生产可用、FIDO 认证或未实测平台兼容性。

## 许可与来源

原创代码继续采用 MIT。嵌入的完整 Public Suffix List 保持 MPL-2.0，因此分发包声明 MIT AND MPL-2.0，并带上 MIT、第三方声明、PSL 完整许可和未修改的 PSL 源数据。这不将原创代码重新许可为 MPL。

使用 SDK 自带 SourceLink，不增加运行时或多余的 SourceLink NuGet 依赖。RepositoryUrl 为维护者确认的 https://github.com/mchudie/PasskeySharp；包与 PDB 绑定实际本地 Git 提交，并嵌入全部产品 C# 源码。

仓库最初为私有，维护者随后将其公开；已通过 GitHub API 核实 private=false，并通过 git ls-remote 确认当前远端尚无提交引用。本任务执行本地 commit，不执行 push，因此生成包所对应提交的在线源下载仍未验证。本地包验证逐项比对 SourceLink 映射、PDB/DLL 标识、内嵌源码 checksum 和本地提交 blob；推送相同提交后才具备在线获取这些源码的前提。

## 实际包消费验证

eng/package-consumer 是独立 PackageReference 工程，无 ProjectReference。发布脚本将它复制到 artifacts，使用仅允许从本地生成源解析 PasskeySharp 的 source mapping，以及全新的隔离 NuGet 缓存。

在 .NET 10/11 上运行注册、allow-list 认证、discoverable 认证、默认拒绝与篡改拒绝；并检查包内容、实际加载 DLL hash、许可证、README、XML 文档、SourceLink 和符号包。

包由用户手动上传。脚本不包含上传、API key 或 Git push。
