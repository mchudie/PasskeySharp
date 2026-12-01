# 0.1.0-preview.1 发布验证结果

日期：2026-12-02（Asia/Shanghai）
状态：**早期预览包已生成并通过本次检查；未上传 NuGet.org，未推送 Git，未进入阶段 3。**

## 产物与源码身份

| 产物 | 工作区路径 | 字节数 |
| --- | --- | ---: |
| 主包 | artifacts/packages/0.1.0-preview.1/PasskeySharp.0.1.0-preview.1.nupkg | 270856 |
| 符号包 | artifacts/packages/0.1.0-preview.1/PasskeySharp.0.1.0-preview.1.snupkg | 36517 |
| 自动验证清单 | artifacts/packages/0.1.0-preview.1/verification.json | 由验证脚本生成 |

**包对应的源码提交：d5374a428b8948d931d29e3213e12c913f0835a7。** 后续记录结果的文档提交不改变这些已验证的包；SourceLink、nuspec 和程序集 InformationalVersion 均指向上述源码提交。

SHA-256：

- nupkg：CC60E567626C46D3BDDE83DBD251C2901AE0135468A39FACFA83CC469D8C41FE
- snupkg：D15B612A1CC7F9EC44751A0A6D4F7D43BC27F7412D02F7E3F6D92470775DC748

结构化结果：[preview-1-release.json](preview-1-release.json)。artifacts 是本地产物，不提交二进制包到 Git；源码与验证逻辑已提交。

## 检查结果

| 项目 | 结果 |
| --- | --- |
| 锁定恢复 | 通过，无依赖锁漂移 |
| CI 模式 Release 构建 | 通过，0 编译警告、0 错误 |
| Core / .NET 10 | 34 通过，0 失败/跳过 |
| Core / .NET 11 | 34 通过，0 失败/跳过 |
| Integration / .NET 10 | 110 通过，0 失败/跳过 |
| Integration / .NET 11 | 110 通过，0 失败/跳过 |
| 合计 | 144 个回归用例，两个运行时共 288 次执行，全部通过 |
| 实际 nupkg 独立消费 / .NET 10.0.15 | 通过 |
| 实际 nupkg 独立消费 / .NET 11.0.0 | 通过 |
| 运行环境 | Windows x64，系统 API 版本 10.0.26300，SDK 11.0.100 |
| NuGet 已知漏洞查询 | 未报告已知漏洞；[查询结果](preview-1-nuget-audit.json) |
| 线上 SourceLink 源码下载 | 未验证：本地源码提交尚未 push；未用此项冒充通过 |

仅声明上述实际环境和剖面；不宣称生产安全、FIDO 认证或 Linux/macOS/AOT/WASM/真实浏览器集成已验证。

## 实际包消费的独立性

eng/package-consumer 被复制到 artifacts/validation/0.1.0-preview.1 下的新目录；使用自己的构建属性和 PackageReference，没有 ProjectReference。

恢复过程使用全新的 .packages 目录和 source mapping，PasskeySharp 只能从刚生成的本地源取得。程序比较了缓存 nupkg 的 SHA-256 与生成文件，并比较实际加载的 PasskeySharp.dll 字节与包中 DLL，避免用到旧缓存或仓库项目输出。

验证内容：

1. 未配置交互器时拒绝，不生成凭据。
2. 使用明确标识的测试授权模拟器生成完整注册响应，由 Fido2 4.3.3 独立验证。
3. 新建 SDK 对象并复用同一内存 store，分别完成 allow-list 和 discoverable 认证，均由 RP 验签。
4. 修改签名后，独立 RP 拒绝。
5. L3 注册字段、SPKI 公钥结构和 ES256 算法标识存在且正确。

这些是测试流程，不是真实用户身份验证，也不是进程重启持久化验证。

## 包、许可和符号

实际 nupkg 包含：

- lib/net10.0/PasskeySharp.dll：唯一产品实现程序集，无 Core/WebAuthn 子程序集或空门面。
- PasskeySharp.xml：公开 API XML 文档。
- PasskeySharp.pdb：portable PDB，和 snupkg 中的 PDB 完全相同，身份与 DLL 匹配。
- README.md：明确早期预览、内存生命周期、API 不稳定和未验证能力。
- LICENSE、THIRD-PARTY-NOTICES.md、third-party/publicsuffix/LICENSE。
- third-party/publicsuffix/public_suffix_list.dat：未修改的 MPL 数据源，与既定 SHA-256 一致。

原创代码 MIT；PSL 数据 MPL-2.0；包声明 MIT AND MPL-2.0。实际包检查发现并修复了无扩展名 LICENSE 被打进重复目录的问题，未仅凭 csproj 文本判断许可文件已正确分发。

只有 System.Formats.Cbor 和 Nager.PublicSuffix 两个直接运行时依赖。Fido2、NSec、libsodium、xUnit 等验证依赖不进入产品包依赖表。

SourceLink URL 绑定 d5374a4 提交；14 个产品 C# 文件全部嵌入，并逐项匹配 PDB checksum 和该提交的 Git blob。编译器生成的 C# 源文件也随 PDB 内嵌。SourceLink 由 SDK 内置能力提供，没有增加运行时 SourceLink 包。

仓库已由维护者公开，本次核实了公开状态。在线下载仍需要将**相同的源码提交**推送到仓库；本任务没有执行 push。PDB 已包含源代码，可离线检查和调试。

## 修复记录与手动发布

完整问题、修复及回归证据见 [审查报告](preview-1-review.md)，发布结构见 [ADR 0002](../decisions/0002-preview-package.md)。

维护者可手动上传上述 nupkg 及相应 snupkg；上传前核对本记录的校验和，并按需推送记录的源码提交以启用在线 SourceLink 获取。不要把新的构建结果与这里记录的已验证字节混为一谈。

当前仍只适合使用可丢弃的测试凭据；内存凭据退出即丢失，没有持久化、保险库、其他签名算法、REST 或浏览器提供程序。
