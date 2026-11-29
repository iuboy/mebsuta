# Migration Guide

当前世系自 v0.1.0-0 重新起算（2026-11-08），版本恒为 `v0.1.<patch>-<rev>`；
旧世系（v0.1.0–v0.8.0 及 monorepo 时代）无兼容关系，迁移说明见 CHANGELOG
末尾的历史记录。

## 当前破坏性变更迁移（v0.1.0-21…43）

### v0.1.0-43：深度分析修复
- **NUL 可见替换**：`textutil.SanitizeText` 与全部净化管线把 NUL 从
  静默剥除改为替换 U+FFFD（`a\x00b` 落库/落盘为 `a�b`）。按
  "NUL 被删除"假设做内容比对的下游需同步——替换形态可审计、可grep。
- **JSON 大小预算含换行**：`StdoutConfig/FileConfig.MaxRecordBytes`
  的判定改为整行（含换行）≤ 预算，对齐文档承诺。预算设得极紧的部署
  会看到截断提前 1 字节发生。
- **不可编码属性逐属性隔离**：JSON/syslog JSON/database 中编码失败
  的值替换为 `"<unserializable: 原因>"` 标记（此前整组属性清空）；
  解析这些输出的下游应把该标记视为"该值不可序列化"，其余键照常可信。
- **database 拨号上界 10s**：`OpenGorm` 共用路径默认 10s 超时（DSN
  自带 `connect_timeout` 时不叠加）——不可达主机此前按 OS TCP 超时
  （实测 75s）才失败。
- **AsyncHandler 新增 `Flush(timeout)`**：`mebsuta.Flush` 现在覆盖
  异步缓冲（此前异步未刷记录对统一 Flush 不可见）。语义为"排空已
  入队"，与 syslog 一致。
- **stdout 写失败可观测**：断管/磁盘满现在限频上报 ErrorHandler 并
  计入 `Dropped()`（此前完全静默）。无 ErrorHandler 定制的部署行为
  不变（默认写 stderr）。
- **syslog 重连/marshal 上报限频**：断连期间上报从逐条 1:1 收敛为
  每秒至多一次；以逐条上报计数做告警的运维面板需改用 `Dropped()`
  计数器。
- **内联组/空组名/空键语义对齐 slog 官方 handler**：
  `slog.Group("", …)` 的子键此前被静默丢弃，现在保留；嵌套空键叶子
  仍清洁丢弃且不再产生 `g.` 尾点键。

### v0.1.0-41：回归检查补查
- mbta 属性形态对齐其它 sink：`time.Duration` → int64 纳秒、`time.Time`
  → RFC3339Nano、map/切片 → JSON 文本、`[]byte` → UTF-8 字符串（此前为
  `%v` 文本/bytes）。按旧形态解析的下游需同步。
- prombridge：非有限（NaN/Inf）的 counter 样本不再发出。

### v0.1.0-40：全量审查修复
- `WithAsync`/`WithSampling`/`WithMetrics`/`WithContextExtractor` 删除（静默降级与 fail-fast 不相容）：手工包装用 `NewAsyncHandler` 等 `New*`；链式组合继续用 `Use*` 顶层选项——装饰器构造错误现在经 `New` 传播。
- `StdoutConfig`/`FileConfig` 新增 `AddSource`（默认关闭）：JSON 输出的 `source` 键默认不再出现，需要调用点归因的部署显式开启。
- 钳制改拒绝：database `BatchSize`/`RetryDelay`/`MaxRecordBytes`、mbta `BatchSize`/`RetryDelay`/`MaxRetries`、根包 `MaxRecordBytes` 超上限——越界值以 `*ConfigError` 拒绝（`MaxRecordBytes` 另有 128 字节下限）。
- AUDIT 波段化：`level >= LevelAudit` 渲染 "AUDIT" 并参与审计字段提升。
- audit：`event_type` 键值对前置到属性首位；悬空键透传为 `!BADKEY`；空 `EventType` 回退 `system`。
- database：`Dropped()` 不再包含超限截断（改查 `Truncated()`）。
- JSON 属性值净化：非法 UTF-8 → U+FFFD、NUL 剥除/转义改写（合法输入零差异）。

### v0.1.0-22：错误处理器形态
- `DefaultErrorHandler` 读写改函数：读 `DefaultErrorHandler()`、写
  `SetDefaultErrorHandler(fn)`（nil 恢复 stderr 写入）。

### v0.1.0-24：保留窗语义
- `filerotate.Writer.SetMaxAgeDays` / `mebsuta.SetFileMaxAge`：0 与其他
  负值拒绝；关闭按龄清理传 `filerotate.UnlimitedAge(-1)`。

### v0.1.0-25：syslog 默认格式
- `syslog.Config.RFC5424 bool` 更名 `RFC3164 bool` 且语义反转：默认
  RFC5424。原 `RFC5424: true` 直接删除该字段；显式 RFC3164 传
  `RFC3164: true`。

### v0.1.0-26：契约统一
- `mebsuta.SetLevel`/`SetFileMaxAge` 首参 `*slog.Logger` →
  `slog.Handler`（传 `logger.Handler()`）。
- `AsyncDropped` 删除 → `mebsuta.Dropped`（walk 对全图求和）。
- 根包 handler 的 `setErrorHandler` → 导出 `SetErrorHandler`。
- `mebsuta.Info/Debug/Warn/Error` 及 Context 版删除（直接用 slog）。
- syslog/mbta 关闭后 `Handle` 返回 error（此前 nil）；越界
  `BufferSize`/`RetryDelay` 以 `*ConfigError` 拒绝（此前钳制）。

### v0.1.0-27：metrics 收敛
- `metrics.Metrics` 仅保留 `NewMetrics` + HandlerMetrics 三方法；
  `IncLogWrite`/`IncBatchWrite`/`SetBufferUsage` 等 13 个 mutator 删除。

### v0.1.0-29：遥测门面
- `mebsuta.StartSpan/Counter/Histogram/Gauge` 删除 →
  `telemetry.Telemetry` 同名实例方法（`tel.StartSpan(...)` 等）。

### v0.1.0-30：TLS 共享结构
- `syslog.Config.Secure/TLSSkipVerify` → `TLS *mebsuta.TLSConfig`。
- `telemetry.Config.TLSCAFile/TLSCertFile/TLSKeyFile/TLSServerName` →
  `TLS *mebsuta.TLSConfig`。
- `mbta.Config.CAFile/CertFile/KeyFile/ServerName/InsecureSkipVerify` →
  `TLS *mebsuta.TLSConfig`。

### v0.1.0-34：database 关闭后写入与丢弃可见
- database handler 关闭后 `Handle` 返回 error（此前静默 nil，0.1.0-26
  统一契约的补全）；积压满的丢弃同样返回 error。依赖"丢弃静默成功"
  的调用方改为接受返回值或显式忽略。
- 丢弃报告文本 "backlog full: …" → 队列统一文案 "buffer full, …"。

### v0.1.0-35：async 缓冲满丢弃可见
- async handler 非 Error 级缓冲满丢弃从静默 nil 变为返回 error（四个
  网络 handler 契约收口）。关闭后写入文案 "async handler is closed,
  log dropped" → "queue closed, …"；溢出文案 → "buffer full, <LEVEL>
  record dropped"。

### v0.1.0-39：AUDIT 行文本与 syslog Network 校验
- database 日志表 `level` 列的 AUDIT 行从 `"ERROR+4"` 改为 `"AUDIT"`
  （B7 唯一映射的 database 侧补全）；按 `level` 文本消费的下游同步，
  `severity_number` 列不受影响。
- syslog `Config.Network` 非法值（非 tcp/tcp4/tcp6/udp/udp4/udp6/unix）
  以 `*ConfigError` 构造期拒绝——此前拨号期才失败。
- database 记录消息入库前清洗：非法 UTF-8 → U+FFFD、NUL 剔除。

完整的逐版本明细见 [CHANGELOG](../CHANGELOG.md)。
