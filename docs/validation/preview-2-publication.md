# 0.1.0-preview.2 发布记录

日期：2026-12-02。发布以 candidate.1 的已验收实现为基础；发现的发布阻断问题在上传前修复，并重新验证实际产物。

## 首次托管运行发现的问题

[运行 #2](https://github.com/mchudie/PasskeySharp/actions/runs/46765216272) 从 e4aa1e3 构建；它与原候选 f902063 的产品源码树相同。构建通过，但强杀进程后重开保险库的测试出现 SQLite I/O 错误，发布 job 被自动跳过，没有上传任何包。

本地重复原测试成功复现，捕获扩展码 **1546 / SQLITE_IOERR_TRUNCATE**。实际原生引擎为 SQLite 3.53.3，与上游已确认的 [Windows WAL 共享内存映射重开问题](https://sqlite.org/forum/info/ba7afbd0e81501118563617430fe06d0aca052e55ece2b0d457f8e16fcf85bba)一致：进程退出时，锁可能先于共享内存映射释放，下一连接截断 shm 失败。上游维护者给出修复 7c103a0b7d。

新增 Windows 专用回归用例，显式保留无 SQLite DMS 锁的 shm 映射后重开数据库：旧依赖稳定失败。升级为 SQLitePCLRaw.bundle_e_sqlite3 **3.0.5**，明确要求原生 `SQLite` **3.54.1**，新回归和原强杀测试均通过。采用维护者提供的原生包，未自行补丁 SQLite、未删除 WAL/shm、未吞掉 I/O 异常、未绕过测试。3.54.1 还包含 [3.54.0 后续修复](https://sqlite.org/changes.html)。SQLitePCLRaw 许可仍为 Apache-2.0，SQLite 包的 LICENSE.txt 声明 public domain。

适配器与 RP demo 更新依赖和 lockfile；主包不引入 SQLite，保险库格式、ES256 实现、授权策略和高级 API 不变。包消费测试增加实际原生版本检查。原 candidate.1 保留原始字节作为历史依据，不再作为可上传产物。

## 授权及源码可获取性

第二次发布尝试 [运行 #3](https://github.com/mchudie/PasskeySharp/actions/runs/46766841807) 已通过 SQLite 缺陷回归，但一个完整闭环用例在测试 RP 的 15 秒冷启动等待中超时，未进入 WebAuthn 验签；上传仍被阻止。为适应共享 runner，发布测试改为按 TFM 顺序执行，存储测试最多并行两个 collection；显式并发写入测试仍保留内部并行。仅测试 RP 启动等待改为 60 秒，超时输出有界诊断；产品授权、challenge 与操作超时均未修改。

f902063 与 e4aa1e3 已推送。原候选 PDB 的 24 个产品源码文件在线下载均为 HTTP 200，SHA-256 与 PDB 匹配；记录为 `artifacts/validation/0.1.0-preview.2/sourcelink-online-candidate.json`。

NuGet 的 mchudie 账户现有 Active 策略 PasskeySharp-GitHub 已限定两个精确包名并允许新包/版本，保留 repository、publish-nuget.yml 与 nuget 环境限制。运行和上传继续复用现有 OIDC 流程，无长期 API key。

最终成功运行、修复后源码提交、实际上传及 NuGet 下载校验和、在线源码和安装验收结果在完成后追加于此。
