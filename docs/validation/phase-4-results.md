# 阶段 4 实现与首轮验收记录

- 日期：2026-12-02。
- 基线：已发布 preview.2 之后的文档提交 `5972031`；本记录保存最终审阅前的阶段 4 实现与验收快照。后续修复、最终回归和本地提交范围见[最终审阅记录](phase-4-final-review.md)。
- 开发版本：0.1.0-preview.3，目标 net10.0；未构建或发布本阶段正式 NuGet 包，也未进入阶段 5。
- 实际平台：Windows x64，.NET SDK 11.0.100；运行时 .NET 10.0.15、.NET 11.0.0。
- 设计与使用：[ADR 0004](../decisions/0004-stage-4-algorithms-backups.md)、[阶段 4 指南](../stage-4-guide.md)。

该轮本地可复核摘要为 `artifacts/validation/phase-4/summary.json`，当时工作区源码 SHA-256 清单为同目录 `source-manifest.json`；它们不会将未提交代码误记为基线提交的内容。最终审阅后的证据另存于 `artifacts/validation/phase-4/final-review/`。

## 实现摘要

Core 增加统一算法选择、RS256、pure Ed25519、受保护的多算法凭据恢复及动态 BS。高层 RegisterAsync / AuthenticateAsync / ToJson 保持原有调用形式。主包增加 BouncyCastle 作为 Ed25519 基础设施；数据库仍只在可选适配器中。

SQLite 新建库采用 v2，已有 v1 库可先读取/认证，经明确 UpgradeAsync 后写入新格式。新增加密备份、原子冲突检测导入，以及可信宿主对备份不可用状态的更新。成功管理操作刷新会话、使旧授权失效。每次管理操作验证当前主密码；CLI 有明确同意和本地掩码密码输入。

保留 credProps；可忽略且未 enforce 的 credProtect 不生成结果，强制需求拒绝，非法类型拒绝。扩展、JSON、CBOR、PKCS#8、文件大小和 KDF 成本均有明确拒绝边界。

## 执行结果

该轮已执行锁定 Python 环境准备、.NET 还原、完整 Release 构建及双运行时测试，完整构建 **0 warning / 0 error**。

| 项目 | net10.0 | net11.0 |
| --- | --- | --- |
| Core.Tests | 53/53 | 53/53 |
| IntegrationTests | 123/123 | 123/123 |
| Storage.Tests | 65/65 | 65/65 |
| 合计 | 241/241 | 241/241 |

该轮全量结果：**482 次通过，0 失败，0 跳过**，包含补强后的旧备份空库恢复、三算法备份秘密扫描和 PKCS#8 算法标识检查。此前定向回归的重复执行不叠加到该计数。该轮 TRX 位于 `artifacts/validation/phase-4/final-test-results`，历史与补充 TRX 位于 `test-results`、`targeted`。最终审阅新增的回归不包含在此历史计数中。

```powershell
uv sync --locked --project eng/python-verifier --link-mode copy
dotnet restore PasskeySharp.slnx --locked-mode
dotnet build PasskeySharp.slnx -c Release --no-restore
dotnet test PasskeySharp.slnx -c Release --no-restore -p:TestTfmsInParallel=false
```

第二验证器为 Python 3.14.9 / python-fido2 2.2.1 / cryptography 50.0.2。其实际 register_complete / authenticate_complete 负责 Origin、RP hash、challenge、UP/UV 和签名检查；测试还比对 SPKI 与 COSE 公钥，并确认五类篡改均拒绝。使用源码和依赖元数据核实入口，未复制 verifier 到产品中。

## 协议兼容矩阵

| 算法 / 编号 | Fido2.NetLib 4.3.3 | python-fido2 2.2.1 | 备份后新进程恢复 |
| --- | --- | --- | --- |
| ES256 / -7 | 注册及两种认证通过 | 注册/认证/SPKI 通过 | 通过 |
| RS256 / -257 | 注册及两种认证通过 | 注册/认证/SPKI 通过 | 通过 |
| pure Ed25519 / -8 | 注册及两种认证通过 | 注册/认证/SPKI 通过 | 通过 |

每项均在 net10.0/net11.0 执行。-9/-19 未被声明支持；仅验证拒绝/跳过它们并正确选择后续支持项。没有据此声明任意外部网站或浏览器原生 API 兼容。

## C01–C12 对照

| 编号 | 结果与证据 |
| --- | --- |
| C01 | 三种算法均通过 AlgorithmCompatibilityTests 与 PythonVerifierTests，两套独立 RP 验证器均实际验签 |
| C02 | AlgorithmSecurityTests 构造认证有效但算法错误的存储 envelope；拒绝类型重标、P-384 冒充 P-256、弱 RSA、RSA-PSS 私钥冒充 RS256、Ed25519 NULL 参数和三类 PKCS#8 尾随数据 |
| C03 | [RFC 8032 §7.1](https://www.rfc-editor.org/rfc/rfc8032#section-7.1) 公开空消息向量逐字节匹配；RFC 8410 PKCS#8、SPKI 与恢复后签名通过，未使用 ph 模式 |
| C04 | 确认按 RP 顺序选算法，未知编号不回退成另一个算法；-9/-19 不是 -7/-8 的别名 |
| C05 | BackupProcessTests 让源客户端导出后退出，新进程、新目录、新保险库导入并用同 ID 和公钥通过 RP 认证；另有实际终端 RS256 备份闭环 |
| C06 | BackupSecurityTests 覆盖错误主密码/备份密码、版本、KDF 超限、错误长度、密文/MAC 翻位、截断和超大文件；目标原凭据保持可用 |
| C07 | 三算法重复导入返回 AlreadyPresent、不增加凭据；同 ID 不同密钥拒绝，并回滚该批次前面已经写入的新凭据；discoverable 账号冲突也不覆盖 |
| C08 | 新建 BS=0；导出与导入后 BS=1；宿主标记不可用后恢复为 0；BE 恒为 1；BE=0/BS=1 的认证元数据拒绝 |
| C09 | 源与导入副本均可用固定 0 counter 认证；旧备份不会覆盖当前不同凭据，但导入空库可恢复旧 ID/密钥。清楚记录不提供全局回滚/克隆检测 |
| C10 | 已有严格 JSON 边界回归保留，新增恶意控制符/bidi 的终端转义检查、扩展类型拒绝、认证 envelope 的 128 次确定性翻位语料；不是完整 fuzz campaign |
| C11 | 对 ES256/RSA/Ed25519 的 DB/备份扫描完整 PKCS#8、私钥分量、base64/base64url、主密码与备份密码；结合原有 WAL/SHM、响应和异常扫描，无明文命中；metadata 查询仍不解密私钥 |
| C12 | credProps 输出来自实际行为；可忽略的 credProtect/largeBlob preferred 无伪造结果，enforce/required 拒绝；非法类型/取值在交互前失败 |

## 兼容性与事务边界补充

PasskeySharp.LegacyFixture 安装实际已发布 preview.2 NuGet 包生成 v1 文件；当前版本升级前可认证，普通写入返回 UpgradeRequired。升级提交失败保持旧会话有效；成功后原密钥仍可认证，旧 SDK 拒绝打开 v2。没有拿新格式模拟旧库替代兼容测试。

取消导入回滚所有记录和 header。导出文件发布后注入数据库提交失败会返回 BackupStateNotRecorded，文件仍可在目标库解密导入，源 BS 保守地保持原值。这一文件系统/数据库边界没有被描述为跨资源原子事务。

已验证备份完成会使正在确认的签名操作失败；阶段 3 的“密码验证后锁库、改密、重新解锁、删除”签名租约测试全部保留通过。

## 实际终端与工具检查

通过真实交互终端执行 init → respond/register（RS256）→ export → 另一个库 init → import → respond/authenticate。每步使用本地掩码密码及明确确认，导出和导入均报告一条凭据。新客户端从目标库认证后，由独立 Python verifier 校验原始 options 和响应，确认 ID 相同、BE=1/BS=1。证据在 `artifacts/validation/phase-4/cli-demo/verification.json`；没有使用真实网站账号或把密码写入证据文件。

Rider 对核心修改未返回 error 级诊断；NuGet 已知漏洞查询未列出当前锁定依赖漏洞。Python 分发许可元数据已核实：BSD-2-Clause、Apache-2.0 OR BSD-3-Clause、MIT-0、BSD-3-Clause，仅用于测试。

包消费程序已更新三算法/备份场景，并在临时 ProjectReference 工程中分别编译两个 TFM；这只是编译检查，**不等同于本阶段真实 NuGet 包安装验证**。该轮结束时尚未提交；本地最终审阅及提交范围见[最终审阅记录](phase-4-final-review.md)。旧 preview.2 产物及发布记录保持原样，CI 工作流只更新了固定 Python 验证器准备步骤，未触发远端运行，也未打包或发布新版本。

## 已知限制与下一步

仅支持列明的三种算法和严格 PKCS#8 剖面；RSA 新建固定 2048 bit，导入只接受 2048–4096 bit 与指数 65537；Ed25519 不接收所有可能的外部私钥封装。备份格式为项目自有版本，不是密码管理器通用交换格式。只对当前 profile 的 BE=1 凭据提供恢复。

导出到文件与更新数据库不可能成为单一 ACID 事务；失败窗口可能留下有效备份和未确认 BS。备份遗失不能自动感知，宿主负责状态更新。密钥在解锁和签名期间进入进程内存，擦除是尽力而为。没有密码找回、自动同步、全局撤销或完整回滚检测。

Linux、macOS、AOT/trimming/WASM、外部安全审计、FIDO 认证、新版包安装及远端 CI 尚未作为本阶段结果验证。是否准备新预览包由维护者另行决定；阶段 5 REST 不在本次交付范围。
