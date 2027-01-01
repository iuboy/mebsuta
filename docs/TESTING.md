# Testing Matrix

本矩阵追踪 Mebsuta Go 实现的行为覆盖。每个行为应保持充分测试。

## Required Checks

合并前必须运行：

```bash
go test -race -count=1 ./...
go vet ./...
gofmt -s -l .
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
staticcheck ./...   # go install honnef.co/go/tools/cmd/staticcheck@2026.2.2
```

`govulncheck` 需要联网更新漏洞数据。

## Behavior Coverage

| Behavior | Priority | Go Coverage | Status | Notes |
| --- | --- | --- | --- | --- |
| JSON record contains message, level, and nested attributes | P0 | `TestFileHandler_JSONFormat`, `TestStdoutHandler_JSONFormat` | covered | `time/level/message/attributes` 契约 |
| Audit JSON promotes reserved metadata fields | P0 | `TestContractJSONHandler_AuditFieldPromotion`, `audit.TestAuditEvent_ExplicitType` | covered | `event_type`, `actor`, `success` 为顶层字段 |
| Grouped JSON attributes use dotted keys under attributes | P1 | `TestStdoutHandler_WithGroup`, `TestFileHandler_WithGroup`, `TestAsyncHandler_WithGroup` | covered | JSON 不为 group 创建嵌套对象 |
| Text output contains message and attributes | P1 | `TestFileHandler_ConsoleFormat`, `TestStdoutHandler_TextFormat` | covered | Text 输出为人可读格式 |
| Level filtering drops lower-severity records | P0 | `TestFileHandler_LevelFilter`, `TestStdoutHandler_LevelFilter` | covered | Audit 必须通过 Error-level handler |
| Audit records pass through Error-level filtering | P0 | `TestWithSampling_AuditAlwaysRecorded`, `audit.TestLevelAudit_Value` | covered | SPEC 要求 Audit >= Error severity |
| File handler writes concurrently without record loss | P0 | `TestFileHandler_ConcurrentWrites` | covered | 显式并发写入测试 |
| Log file permissions are restricted to `0600` on Unix | P0 | `TestFileHandler_FilePermissionsRestricted`, check in `filerotate.TestWriter_SizeRotation` | covered | `SPEC.md` 要求 |
| Size-based rotation creates backups and a fresh active file | P1 | `filerotate.TestWriter_SizeRotation` | covered | 活跃文件权限必须保持受限 |
| Rotation failure cooldown (persistent failure stays bounded) | P1 | `filerotate.TestWriter_RotationFailureCooldown` | covered | 0.1.0-40：冷却窗内跳过重试 |
| Residual compression skips when `.gz` exists | P2 | `filerotate.TestCompressResidual_SkipsWhenGzExists` | covered | 0.1.0-40：守卫经 root.Stat |
| Backup retention by count | P1 | `filerotate.TestWriter_LogicalBackupCount` | covered | |
| Gzip compression of rotated logs | P1 | `filerotate.TestWriter_Compress`, `filerotate.TestCompressResidual` | covered | 使用临时文件后 rename |
| Close is idempotent | P0 | `TestFileHandler_Close` | covered | 适用于所有 closeable handler |
| Writes after close do not panic | P0 | `TestFileHandler_Close` | covered | 适用于所有 closeable handler |
| Sampling initial and thereafter behavior | P1 | `TestWithSampling_BasicSampling`, `TestWithSampling_WarnSampled`, `TestWithSampling_WindowReset` | covered | |
| Sampling preserves error and audit records | P0 | `TestWithSampling_AuditAlwaysRecorded`, `TestAuditBand_SamplingExemptsBand` | covered | SPEC 要求；0.1.0-40 起豁免边界为审计波段 |
| Async handler drains queued records on close | P1 | `TestAsyncHandler_Close` | covered | Close 是持久化边界 |
| Async drops on full buffer without blocking | P0 | `TestAsyncHandler_DropOnFull` | covered | 不能无限阻塞 |
| Async close is idempotent | P0 | `TestAsyncHandler_Close` | covered | |
| Writes after close return error and count as dropped | P0 | `database.TestHandler_HandleAfterClosedReturnsError`, async group 路径（handler_async_test.go），syslog/mbta 关闭后写入测试 | covered | 0.1.0-26 统一契约；File 侧写入失败经 `Dropped()` 计数 |
| Multi handler isolates failures and panics | P0 | `TestSafeMultiHandler_PanicRecovery` | covered | 子 handler 失败不影响其他输出 |
| Multi handler does not cause data races | P0 | `TestSafeMultiHandler_AllEnabled` (with race detector) | covered | `-race` 验证 |
| Syslog RFC formatting | P2 | `TestFormatMessage_RFC3164`、`TestFormatMessage_RFC5424Default`（表驱动）、`TestHandler_JSONInMessage_PromotesAuditFields` | covered | 0.1.0-40：JSON-in-message 提升审计字段、预算保 envelope |
| Syslog UTF-8 sanitization and truncation | P0 | `TestSafeMessageForLog`, `TestCleanHostname`, `TestEscapeSDValue_UnicodeLineBreaks` | covered | 避免 invalid UTF-8；SD-PARAM 与 MSG 同一行终止集合 |
| Syslog JSON payload budget keeps the envelope | P0 | `TestTruncateJSONPayload_KeepsEnvelope`, `TestTruncateJSONPayload_EscapeSafe` | covered | 0.1.0-40 取代事后文本切割 |
| Database table name validation | P0 | config tests in `config_test.go` | covered | 防止 SQL 注入 |
| Database close flushes queued records | P1 | `TestCloseAll_*` (indirect) | covered | |
| Database concurrent close/write safety | P0 | `TestSafeMultiHandler_*` (multi wrapper) | covered | 不能 panic |
| Sensitive DSN masking | P0 | config sanitizer tests in `config_test.go` | covered | 不泄露密码 |
| Signing-key masking in `database.Config` JSON | P0 | `database.TestConfig_MarshalJSONMasksSigner` | covered | 0.1.0-40：signer 不经 JSON 泄漏 |
| Data-exception batches bisect instead of retrying | P1 | `database.TestFlush_PoisonIsolationSalvagesBatch` | covered | 0.1.0-40：毒丸定位，好记录成批获救 |
| NUL-free JSON for jsonb columns | P0 | `database.TestRecordToDBEntry_FieldsFreeOfNulEscape` | covered | 0.1.0-40：叶子净化 + marshal 兜底 |
| User ErrorHandler panic containment | P0 | `handlerkit.TestReportError_ContainsCallbackPanic` | covered | 0.1.0-40：上报入口统一恢复 |
| Re-entrant ErrorHandler does not deadlock | P0 | `TestFileHandler_ReentrantErrorHandlerNoDeadlock` (unix) | covered | 0.1.0-40：错误回调异步派发 |
| Nil error handler does not panic | P0 | `TestErrorHandler_NilSilent` | covered |
| Construction failure closes already-built handlers | P1 | `TestNew_FailureClosesBuiltHandlers` | covered | 0.1.0-40：fd/连接池不再泄漏 |
| Decorator construction failures propagate from `New` | P0 | `TestNew_DecoratorFailurePropagates`, `TestNew_NilDecoratorArgsRejected` | covered | 0.1.0-40：静默降级退役 |
| Plane `Enabled` consults the audit plane | P1 | `TestPlaneRouter_EnabledConsultsAuditPlane` | covered | 0.1.0-40 |
| Plane presets survive late plane markers | P2 | `TestPlane_PresetSurvivesLatePlaneMarker` | covered | 0.1.0-40 |
| OTLP handler resolves LogValuer before emit | P0 | `otlp.TestHandler_ResolvesLogValuer` | covered | 0.1.0-40：脱敏 LogValuer 不再泄漏 |
| Non-finite floats produce valid JSON | P0 | `TestFileHandler_JSONFormat_NonFiniteFloats` | covered | NaN/Inf 处理 |

## Priority Definitions

- **P0**: Security and correctness invariants. Must be covered before merge. Missing P0 coverage is a release blocker.
- **P1**: Lifecycle and durability behavior. Should be covered. Missing P1 coverage must be tracked as a follow-up issue.
- **P2**: Protocol details and integrations. Nice to have. Gaps are documented.

## Coverage Status

- **covered**: 有完整测试覆盖
- **partial**: 覆盖不完整（见 Notes）
- **missing**: 无测试覆盖

覆盖率以 `go test -race -count=1 -cover ./...` 实时输出为准（本地运行；CI 不跑覆盖率，只跑 race 单元检查），不再手工维护快照表。

## Open Coverage Gaps

No open P0 coverage gaps are currently tracked.

## 测试基础设施约定（0.1.0-42）

- **失败不降级**：环境故障（拨号失败、端口耗尽）是失败，不是跳过。
  `t.Skip`/`t.Logf + return` 会让回归在 CI 上间歇性地从未运行，且输出
  里混在 `ok` 中看不出来。对已知的瞬时故障用带重试的构造
  （`dialOrFail` 已随 0.1.0-43 删除——由 `holdServer` 夹具保证初始拨号
  成功，见 syslog 的 `mustNewHandler`），重试耗尽才失败。
- **等待要可控**：需要把 worker 停在某个状态时，用可注入的闸门
  （mbta 的 `retryGate`）而不是秒级超时 + 固定 `sleep`。固定 sleep
  在负载下会漂移，且让测试变慢。
- **离线优先**：不碰连接的代码路径用离线夹具（mbta 的
  `newOfflineHandler`），不跑 QUIC 握手。
- **注入点不得改变生产语义**：注入字段保持未导出、构造函数不设置，
  并用测试钉住默认行为（`TestRetryAfter_ProductionDefaultIsRealTimer`）。

## Adding New Behavior

当添加新功能时：

1. 更新 `SPEC.md` 如果行为应成为契约的一部分
2. 添加测试
3. 在本矩阵中添加一行
4. 更新 `CHANGELOG.md`
