# 单凭据可移植性实现与验证

这是首轮实现记录。最终定向审阅、修复后的 730 项回归与实际包消费结果见 [preview.4 候选验证](preview-4-candidate.md)。

- 日期：2026-12-02。
- 源码基线：`eee3fb7e96478aed1f08d2cfc64cfdf4f16a6403`，加本轮工作区实现；没有发布新包。
- 环境：Windows x64，.NET SDK 11.0.100，测试运行时 .NET 10.0.15 / 11.0.0。
- 格式、API、限制：[PasskeyData](../passkey-data.md)；决策：[ADR 0006](../decisions/0006-single-credential-portability.md)。

## 完整回归

`dotnet restore PasskeySharp.slnx --locked-mode --disable-parallel` 成功；Release 全解决方案构建 0 warning / 0 error。

| 测试集 | .NET 10 | .NET 11 |
| --- | ---: | ---: |
| Core | 77 | 77 |
| Integration | 190 | 190 |
| Storage | 93 | 93 |
| 合计 | 360 | 360 |

完整回归 **720 通过，0 失败，0 跳过**。TRX 位于本地忽略目录 `artifacts/portability/regression/`。现有 SDK、SQLite、旧库升级、整库备份、真实密码验证、本地 API 和 Python 验证器均保留在回归范围内。

最后收紧外层 CBOR 规范编码与 XLSX 资源限制后，重新构建为 0 warning / 0 error；追加执行 Core 77 × 2 与 Portable 18 × 2，共 **190 次通过**。这批是重复复核，不计作新增独立用例。TRX 位于 `artifacts/portability/final-checks/`。

## 可移植性闭环

`PortableCredentialTests.IndependentRpAcceptsANewChallengeAfterExportXlsxAndNewProcessRestore` 覆盖 ES256、RS256、Ed25519 × 未加密、密码、外部密钥，共 9 组/运行时：

1. 父进程中的独立 Fido2 RP 产生注册 options。
2. 子进程在业务数据库提交 PasskeyData，返回注册响应并导出单个包。
3. RP 验证注册，保存原公钥；包经 XLSX 保存和读回。
4. 删除原业务数据库和原导出路径，把包放到新目录。
5. 新子进程只接收该包、对应解锁材料（未加密时均为空）和新 challenge。
6. RP 用原注册公钥验证认证，ID 保持相同，计数为 0，原字符串不变。

每组有不同的注册/认证 PID 和 `portable-evidence.json`，位于各测试隔离目录。RSA-4096 另由独立合成注册编码器建立 RP 记录，然后导入 SDK 完成认证；SDK 新建 RSA 仍为 2048 位。

## 边界覆盖

- 规范 CBOR/Base64Url、核心/保护版本、未知位、截断和尾随数据。
- 外部密钥包逐字节确定性变异；错误密码/密钥、头部/nonce/密文/tag 篡改、保护方式降级拒绝。
- 算法与密钥不匹配；RSA-4096；最大 ID/RP/用户字段和 UTF-8 元数据。
- KDF 成本上下界、输入尺寸、预取消、共享活动 Argon2 队列；不承诺强制中断正在执行的密码派生。
- 导出需要重新认证，源对象/Copy 在锁定、删除、改密后不能经新接口导出；排队管理不能采用重新打开的会话。
- 保险库事务提交失败回滚、身份冲突、幂等导入和独立 BS 管理；业务表批量导入冲突回滚。
- 原始未加密数据没有来源认证，合法元数据变更可被接受，这是已明确的格式语义。

## XLSX 与业务示例

示例 `demo artifacts/portability/demo-1` 已运行：三种算法注册提交到业务 TEXT 字段，经 CSV/XLSX 输出、新数据库导入后完成认证。

Open XML SDK 3.5.1 覆盖创建、保存、关闭、重新打开、schema 验证，以及 inline-string 转 shared-string 后再读回。CSV 使用 UTF-8，逐字符串相等。长 Unicode 元数据、RSA-4096、公式拒绝及导入校验均有测试。

这证明的是**表格库往返**，没有运行 Microsoft Excel 应用打开/保存。业务示例有扫描式元数据查找及独立的输入限额，不具备保险库的锁定/使用租约语义；文档已明确其适用范围。

## 实测尺寸

使用仓库示例 `measure`，每种算法 20 条正常元数据和 1 条长元数据，共 84 条。每条的三种形式共用同一核心，解密后逐字节比较。完整原始数据见 [passkey-data-measurements.json](passkey-data-measurements.json)。

正常元数据：32 字节 ID、32 字节 handle、`example.com`、`alice@example.com`、`Alice`，discoverable=true，BS=false。表内为 **二进制字节 / 字符数**，字符数包含五字符前缀；密码为 Argon2id 64 MiB / 3 / 4，外部密钥为 HKDF-SHA256，二者均用 AES-256-GCM。

| 算法 | 未加密 | 密码 | 外部密钥 |
| --- | ---: | ---: | ---: |
| ES256 | 248 / 336 | 309 / 417 | 301 / 407 |
| RSA-2048 | 1329–1332 / 1777–1781 | 1390–1393 / 1859–1863 | 1382–1385 / 1848–1852 |
| RSA-4096 | 2486–2489 / 3320–3324 | 2547–2550 / 3401–3405 | 2539–2542 / 3391–3395 |
| Ed25519 | 158 / 216 | 218 / 296 | 210 / 285 |

长例使用 64 字节 handle、1023 UTF-8 字节用户名、1024 UTF-8 字节显示名，ID 和 RP 不变：

| 算法 | 未加密 | 密码 | 外部密钥 |
| --- | ---: | ---: | ---: |
| ES256 | 2309 / 3084 | 2370 / 3165 | 2362 / 3155 |
| RSA-2048 | 3392 / 4528 | 3453 / 4609 | 3445 / 4599 |
| RSA-4096 | 4548 / 6069 | 4609 / 6151 | 4601 / 6140 |
| Ed25519 | 2219 / 2964 | 2280 / 3045 | 2272 / 3035 |

RSA DER 长度随密钥有小幅波动，表中的范围是样本范围。字段更长会增加长度；不把样本尺寸作为协议最大值。

## 固定向量与独立实现

`tests/PasskeySharp.Core.Tests/TestData/passkey-data-v1.json` 固定四种密钥配置的三种形式，明确包含公开的合成私钥及测试解锁材料。C# 兼容测试验证恢复、同公钥与未加密规范编码稳定；不自动重新生成文件。

`uv run --locked --project eng/python-verifier python eng/python-verifier/verify_passkey_data.py` 已通过：4 个向量 × 3 种形式，由 Python cryptography/Fido2 CBOR 独立核对 Argon2id、HKDF、AES-GCM、核心内容与 PKCS#8 公钥。

未覆盖：实际 Excel 应用、其他 OS/物理设备、真实第三方软件的导入界面、CXF/CXP/CDP 适配、AOT/trimming、生产安全审计或 FIDO 认证。没有扩大现有 HTTP API 权限，也没有发布新 NuGet。
