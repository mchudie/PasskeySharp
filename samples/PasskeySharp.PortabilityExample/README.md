# 业务数据库与表格示例

此示例默认保存**未加密的完整私钥凭据**，请使用合成凭据体验 demo/measure。主 SDK 不依赖 SQLite 或 Open XML，这两个依赖仅用于示例。

从仓库根目录运行：

```powershell
dotnet run --project samples/PasskeySharp.PortabilityExample -f net10.0 -- demo artifacts/portability/my-demo
```

输出目录必须为空。命令生成三种算法的合成注册，保存至 `business.db` 的 PasskeyData TEXT 字段，导出 `credentials.csv` 和 `credentials.xlsx`，将 XLSX 导入新的 `restored.db`，再进行认证。不会打印私钥，自动授权仅用于显式 demo/measure 路径。

业务接入命令：

```powershell
# options 来自调用方合法取得的 RP 请求；公开响应写到 stdout，由调用方提交给 RP。
dotnet run --project samples/PasskeySharp.PortabilityExample -f net10.0 -- register business.db registration-options.json https://login.example.com
dotnet run --project samples/PasskeySharp.PortabilityExample -f net10.0 -- authenticate business.db authentication-options.json https://login.example.com
dotnet run --project samples/PasskeySharp.PortabilityExample -f net10.0 -- export business.db exported.xlsx
dotnet run --project samples/PasskeySharp.PortabilityExample -f net10.0 -- import another.db exported.xlsx
```

register/authenticate 在控制台取得明确同意，不模拟 UV；需要 UV 的请求必须接入真实验证器。这里不会替调用方访问网站或重新注册已导入凭据。`SaveAsync` 先提交 SQLite 事务再返回；认证不调用 SaveAsync。业务批次导入先校验，再以单一事务执行，不静默替换已有账户凭据，重复导入为幂等。

表格只有 `PasskeyData` 一列；XLSX 显式写文本，不使用公式，读回支持 inline/shared string。CSV 使用 UTF-8 和带引号字段。文件不覆盖既有路径。输入有 64 MiB 文件、4096 行、单值 11269 字符和 XML part 字符限制，之后仍执行凭据校验。表格库往返与实际 Excel 打开保存是不同验证范围。

`BusinessCredentialStore` 接受一对 serializer/deserializer，可替换成 SDK 可选保护或业务自身的加密。例如使用调用方持有的 `key32`：

```csharp
var store = new BusinessCredentialStore(path,
    source => PasskeyData.SerializeWithKey(source, key32),
    data => PasskeyData.DeserializeWithKey(data, key32));
```

委托与密钥生命周期由业务程序管理。SDK 字节接口也允许先序列化核心 CBOR，再自行加密。表格 helper 识别 SDK 的三种前缀；自定义外层应配套自己的表格校验。

这是小型业务存储示范：它扫描记录取得元数据，大量凭据可增加独立索引，但索引不能成为恢复必需项。它不提供保险库的锁定、闲置失效和签名/导出使用租约；需要这些保证时使用 `SqliteCredentialStore`。

尺寸复现：

```powershell
dotnet run --project samples/PasskeySharp.PortabilityExample -f net10.0 -- measure artifacts/portability/my-measurement
```

结果包含 `measurements.json`（不含私钥）和 `vectors.json`（明确标识的合成私钥与测试解锁材料）。每个算法测量 20 条正常元数据及 1 条长元数据；RSA-4096 经标准 PKCS#8 导入，SDK 的 RSA 新建尺寸仍为 2048。不要自动替换仓库固定测试向量。

详细格式和安全边界见 [PasskeyData](../../docs/passkey-data.md)。

## 已有账号字段接入

`AccountFieldCredentialStore` 是仅依赖主 SDK 的小型适配器，绑定一个 RP 和账号字段快照。
注册通过 `saveIfCurrent(expected, next, ct)` 原子提交；回调返回成功后 SDK 才返回注册响应。
省略回调即只读认证，不会写回字段。显式 `ImportAsync` 对空字段写入、重复凭据幂等、不同身份冲突拒绝。
该适配器不提供保险库锁定或 UV；需要由业务注入真实交互/验证提供者。

[GraphTokenFetcher 接入准备](../../docs/integrations/graph-token-fetcher.md) 对照其现有实验和账号类型列出了最小改动。
`eng/pack-preview.ps1` 还会在空包缓存中用实际 nupkg 编译此适配器和完整示例；这与源码 ProjectReference 测试分别记录。
