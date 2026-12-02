# 0.1.0-preview.4 发行说明与发布前验证

日期：2026-12-02。维护者已授权按既有流程发布两个 SDK 包。本文固定功能和验证边界；CI 运行、实际上传及正式源安装的结果另记，不提前宣称发布成功。

后续发布及正式源、符号、SourceLink 验证已完成，详见 [preview.4 发布记录](preview-4-publication.md)。

## 功能

- 完整单凭据 PasskeyData：未加密 `psku:`、可选密码 `pskp:`、可选外部密钥 `pskk:`，共用 canonical CBOR＋PKCS#8 核心。
- 未加密字段可以独立恢复，不需要原数据库、保险库、设备、DPAPI 文件或业务密钥。Base64Url 仅是编码。
- 保留原 SQLite 密文与整库备份格式，新增重新认证的单凭据导出、冲突检查与事务导入、独立 BS 管理。
- 注册保存完成后才返回；普通认证不改写凭据。密码派生有资源边界，取消传递至共享 KDF；相同 BS 设置为无操作。
- 业务账号字段、数据库、CSV/XLSX 示例，固定合成向量和独立 Python 保护格式验证。

格式与 API 见 [PasskeyData](../passkey-data.md)，定向审阅见 [最终审阅记录](passkey-data-final-review.md)。本版没有新增任意数据签名、HTTP 私钥端点、浏览器/系统 provider 或 CXF/CDP 转换。

## 已完成的候选验证

候选产品代码提交 `6f369228e77e23a2aee0d80638bf3d4724f79395`，后续 `b8be64325f3d32551b96c79c0974b3726786d1a0` 只补验证记录和串行还原设置。

- Core 77、Integration 190、Storage 98，分别运行 net10.0/net11.0，合计 730 通过、0 失败、0 跳过。
- 8 组实际 PackageReference 消费通过，覆盖主包依赖边界、三种格式的新进程认证、SQLite 新旧管理 API、完整示例。
- 34 个产品源码的嵌入内容、PDB、SourceLink 提交映射及包/程序集哈希已离线核对。
- RSA-4096 导入、长 Unicode 元数据、输入/KDF 限制、错误材料和篡改、并发冲突和事务回滚已覆盖。

历史候选包及哈希见 [本地候选记录](preview-4-candidate.md)。正式 CI 会从最终提交重建，正式发布记录使用实际上传产物的哈希，不沿用历史候选的文件哈希。

## GraphTokenFetcher 真实独立实验

GraphTokenFetcher 的实验和记录已提交为 `e42b28a18c074f6d7d44bcb3118d2933cb1b19a2`。该实验使用上述候选源码对应的真实 NuGet 包，SHA-256 为 `224E26BF803377A1FAE5D801DAA244F197EBF40ED01C7FE74E428ADC69BA11CE`，与本地候选一致，没有使用 SDK ProjectReference。

已验证：账号字段在注册返回前原子持久化；MiniExcel 2.0.1 的 XLSX/CSV 往返；原存储排他锁定期间，新进程从导入字段恢复；没有旧保险库、DPAPI 文件或 Cookie；新会话、新 challenge，原 Credential ID、公钥和 User Handle 保持一致，没有重新注册。微软签发访问/刷新令牌，Graph `/v1.0/me` 确认正确账号。认证前后字段和导入工作簿哈希不变。

恢复凭据发生在读取本地 UV 密码之前；签名操作另行完成真实本地密码验证，错误密码拒绝。测试 Passkey 已清理，原账号验证方式保持不变。7 项本地检查和 1 项真实账号集成场景通过，未发现需由 SDK 修复的问题。本轮发布不重复真实账号登录，不复制账号、令牌、完整报文或真实私钥到本仓库。

真实外部服务覆盖范围是 **Windows x64 / .NET 11 / Microsoft 个人账号 / ES256**；GraphTokenFetcher 的正式业务代码和主解决方案没有因此接入 Passkey。不能据此宣称企业租户、所有算法或任意网站兼容。

## 发布及边界

从最终提交依次运行 `publish=false` 和 `publish=true`，复用既有 `nuget` 环境、Trusted Publishing 和包 ID。发布后核对 NuGet.org 索引、隔离安装、仓库签名、符号服务器和远程 SourceLink；GitHub Release 标记为 prerelease，不标为稳定 latest。

表格验证包括 Open XML SDK 和 MiniExcel 库往返，**没有实际 Excel 应用打开保存**。SDK 的功能测试限 Windows x64 / .NET 10、11；其他 OS/物理设备、AOT/trimming、浏览器 provider、FIDO 认证和生产安全审计未验证。仍为早期预览，不宣称生产可用。
