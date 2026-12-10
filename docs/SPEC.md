# Mebsuta Behavior Specification

本文档定义 Mebsuta Go 实现必须保持的行为契约。

## Scope

Mebsuta 是基于 `log/slog` Handler 构建的 Go 结构化日志库。核心差异化：审计级别 (LevelAudit) + 合规输出格式 (GB/T 22239, GM/T 0054)。

规范覆盖 handler 行为、输出格式、安全属性和生命周期语义。

## API Contract Design Notes

JSON 契约使用一个稳定的 envelope：

- `time`, `level`, `message`, `attributes` 为必选字段
- `event_type`, `actor`, `success` 为审计可选字段
- Mebsuta 使用 `message` 而非 `msg`，与 OpenTelemetry Logs Data Model 对齐
- RFC 5424 syslog transport 保持独立；嵌入 syslog 的 JSON（JSONInMessage）
  使用相同契约——审计波段的 event_type/actor/success 同样提升为顶层键
  （0.1.0-40 起；syslog 侧预设与记录属性在入口合并，提升仅发生在审计
  波段，保守于根包规则）。超预算输出保证 envelope 完整且恒为合法 JSON。

## Contract Evolution

`Required`

机器可读契约在此列出（JSON 字段名、级别顺序、数据库列名和 syslog JSON
payload 格式）。自 2026-11-08 世系重置起，本项目默认允许破坏性变更、无兼
容承诺（见 VERSIONING.md 与 AGENTS.md）；下列"major version"分类的语义相应
调整为：这些条目属于**契约面**，任何触碰都必须在 CHANGELOG 对应小节逐条
列明，供消费方（mebsuta-forwarder database source、审计工具等）同步修正。

`Allowed without listing`

- 添加可选的顶层字段
- 添加可选的 attributes
- 添加新的 `event_type` 值
- 添加新的 handler 配置选项（带保留行为的默认值）

`Contract surface — CHANGELOG 必须逐条列出`

- 删除或重命名必选 JSON 字段
- 在顶层 JSON 和 `attributes` 之间移动字段
- 改变级别顺序或过滤语义
- 改变 close/flush 持久化保证
- 改变数据库 schema 列

## Levels

`Required`

级别按严重性排序：

1. `Debug`
2. `Info`
3. `Warn`
4. `Error`
5. `Audit`（`LevelAudit = Error + 4`，非 slog 标准级别）

**Pass/fail criteria:**
- 配置为 `Warn` 的 handler 必须丢弃 `Debug` 和 `Info` 记录，接受 `Warn`、`Error` 和 `Audit` 记录
- `Audit` 记录必须通过配置为 `Error` 级别的 handler（Audit >= Error severity）

## Structured Records

`Required`

记录必须包含：

- timestamp
- level
- message
- 用户提供的 attributes

`Recommended`

- caller/module 数据
- 审计元数据

**Pass/fail criteria:**
- JSON 输出必须包含 `time`, `level`, `message`, `attributes` 键
- 用户提供的 attributes 必须出现在 `attributes` 下且值正确
- 通过 Sampling 或 Async 后 attributes 保持不变

## JSON Output

`Required`

JSON 输出必须是 line-delimited：每条记录一个 JSON 对象。

Required keys:

- `time`
- `level`
- `message`
- `attributes`

Optional top-level keys:

- `event_type` for audit events
- `actor` for audit actor identity
- `success` for audit success state
- `source` for the call site（`StdoutConfig`/`FileConfig.AddSource`，
  0.1.0-40 起默认关闭、开启后按 PC 缓存）

顶层键由 Mebsuta 保留。具有预留名称的 attributes 在类型匹配时提升为顶层字段：

- `event_type`: string
- `actor`: string
- `success`: boolean

提升规则按级别区分信任锚：

- **AUDIT 波段记录**（`level >= LevelAudit`，0.1.0-40 起波段化判定）：preset attributes（`WithAttrs` 在 logger 构造期设置）与 record attributes（单次调用携带）均可提升；同名冲突时 preset 值胜出，record 值保留在 `attributes` 中作为证据。
- **非 AUDIT 级记录**：仅 preset attributes 提升。record 级同键 attributes 一律留在 `attributes` 下——普通日志站点不能伪造 `actor`/`event_type`/`success`。

类型不匹配的值（如 `event_type` 非 string）不提升，保留在 `attributes` 下。其他用户 attributes 必须保留在 `attributes` 下。分组 attributes 使用点分隔键扁平化，例如 `request.id`；分组内的预留键不参与提升。

当 attributes 因数量上限、键长上限或嵌套深度上限被丢弃/截断时，JSON 输出在 `attributes._truncated` 写入 `true` 作为缺省标记（与 syslog handler 的 `_truncated` PARAM-NAME 对齐）；未发生截断时该键不存在。

**单条记录大小预算（0.1.0-36 起）**：`StdoutConfig`/`FileConfig` 的 `MaxRecordBytes`（0 = 不限，默认）限制单条记录编码后的大小；取值须 `>= 128`（envelope 最小开销）且 `<= 8MiB`，越界以 `*ConfigError` 拒绝（0.1.0-40）。JSON 路径两级兜底——超预算一半的字符串值先被 UTF-8 安全截断（标记置位、其余属性保留）；编码后仍超限时首先丢弃可选的 `source`、attributes 整体替换为 `{"_truncated":true}`、消息截断，行保证不超预算（envelope 键 time/level/message/attributes 恒在，审计契约字段保留）。console 路径超限行文本截断并追加 `[truncated]` 标记。

### JSON Schema

Canonical log record shape:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://mebsuta.dev/schemas/log-record.v1.json",
  "type": "object",
  "required": ["time", "level", "message", "attributes"],
  "additionalProperties": true,
  "properties": {
    "time": { "type": "string", "format": "date-time" },
    "level": { "type": "string", "enum": ["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "AUDIT"] },
    "event_type": { "type": "string" },
    "message": { "type": "string" },
    "source": { "type": "string" },
    "actor": { "type": "string" },
    "success": { "type": "boolean" },
    "attributes": {
      "type": "object",
      "additionalProperties": true
    }
  }
}
```

### Examples

Normal record:

```json
{"time":"2026-05-21T14:00:00Z","level":"INFO","message":"request completed","attributes":{"request.id":"abc","status":200}}
```

Audit record:

```json
{"time":"2026-05-21T14:00:00Z","level":"AUDIT","event_type":"login","message":"user login","actor":"user:42","success":true,"attributes":{"ip":"127.0.0.1"}}
```

**Pass/fail criteria:**
- 输出解析为有效 JSON（每行一个对象），支持 string, int, float, bool, nil
- 非有限浮点值（NaN, +Inf, -Inf）不能产生 invalid JSON
- Audit helpers 必须设置 `event_type`；兼容 helpers 默认为 `system`

## Text Output

`Required`

Text 输出必须包含：

- timestamp
- level
- message
- attributes（可读的 key-value 形式）

Text 格式细节（分隔符、时间戳格式、attribute 排序）不是稳定的机器契约。

**Pass/fail criteria:**
- Text 输出包含记录消息字符串
- Text 输出包含级别字符串表示
- Text 输出包含至少一个用户提供的 attribute

## File Handler

`Required`

File handler 必须：

- 尽可能创建父目录
- 追加到现有日志文件
- 每次写入一条记录，并发写入不交错
- Unix 平台使用受限文件权限：`0600`
- `Close` 幂等（后续调用返回 nil error）
- 关闭后忽略写入，不 panic

**Pass/fail criteria:**
- `Close()` 后，第二次 `Close()` 返回 nil
- `Close()` 后，`Handle()` 返回 error 且计入 `Dropped()`（不 panic）——0.1.0-26 起统一契约
- 多 goroutine 并发 `Handle()` 不丢失记录
- `stat()` 日志文件在 Unix 上显示 mode `0600`

Rotation:

`Required`

- 支持按大小轮转
- 轮转后创建新的活跃日志文件
- 新活跃文件保持 `0600` 权限
- 支持最大备份数清理

`Recommended`

- 支持按时间轮转
- 支持最大保留天数
- 支持 gzip 压缩

**Pass/fail criteria:**
- 写入超过 `MaxSizeMB` 后，存在备份文件且活跃文件是新的
- 备份数不超过 `MaxBackups`
- 压缩备份必须是有效 gzip 并解压为原始内容
- 轮转后的新文件在 Unix 上有 `0600` 权限

## Syslog Handler

> **维护模式（0.1.0-7 起）**：syslog 为第二支持——维持可用、维持测试、不
> 再投入新特性。第一支持的网络输出为 OTLP（`mebsuta/otlp` +
> `mebsuta/telemetry`）、数据库落库（含事务一致双写）与 MBTA 通道；本地
> 输出（stdout/file）层级不变。存量部署不受影响。

`Required`

消息必须：

- 从 facility 和 level 推导 priority
- 避免 invalid UTF-8 输出
- 截断超长消息时不破坏 UTF-8

`Recommended`

- 清理 hostname 和 tag 值为协议安全形式
- 支持 RFC3164 和 RFC5424 格式化

Go 支持 TLS 传输和网络发送。

**Pass/fail criteria:**
- 截断输出必须是有效 UTF-8
- Priority 值必须等于 `facility * 8 + severity`

## Database Handler

`Required`

Database handler 必须：

- 使用前验证表名（仅允许字母、数字、下划线，允许数字开头，支持 `schema.table` 限定名）
- 配置时批量写入
- 关闭时刷新队列中的记录
- `Close` 幂等
- 并发 close/write 时避免 panic
- 通过配置的 error handler 上报内部失败

`Recommended`

- 输出包含 time, level, message, 结构化字段
- 支持审计元数据

**Pass/fail criteria:**
- 包含特殊字符的表名必须被 `Validate()` 拒绝
- `Close()` 后，所有在 `Close()` 前提交的记录必须存在于数据库（前提：数据库可达。若数据库不可达且 flush 重试耗尽，记录通过 ErrorHandler 报告丢失）
- `Close()` 后，第二次 `Close()` 返回 nil
- `Close()` 后，`Handle()` 返回 error 且计入 `Dropped()`（不 panic）——0.1.0-26 起统一契约，database 侧 0.1.0-34（队列迁移）补全
- 积压满的丢弃与 flush 批次丢失都计入 `Dropped()`；丢弃报告限频（每秒至多一次）

### OTel 对齐 schema 契约（0.1.0-5 起）

日志表列集以 `database.LogsTableDDL` 为单一事实源；外部消费方
（mebsuta-forwarder 的 database source、合规审计工具）按此对齐：

| 列 | 语义 |
|----|------|
| `id` | ULID 记录身份：幂等去重键 + 单调游标（`ORDER BY id` 增量消费） |
| `time` / `observed_time` | 事件时间（slog Record.Time）/ 入库时间 |
| `level` / `severity_number` | 严重性文本 / OTel 数值严重性（`mebsuta.SeverityNumber`，LevelAudit→21） |
| `msg` / `fields` | 记录体 / 展平属性文档（jsonb） |
| `trace_id` / `span_id` | 发射上下文的追踪关联（hex；span 外为空串） |
| `service_name` | 资源标识（`Config.ServiceName`） |
| `relayed_at` | 事务性双写投递标记：NULL=pending，非空=已投递 |
| `record_hash` / `signature` / `sign_algo` | 防篡改签名（签名覆盖 time/level/msg/fields 的规范形；`id`、`observed_time`、`severity_number`、`trace_id`、`span_id`、`service_name`、`relayed_at` 属路由/关联元数据，**不在**签名面内——`relayed_at` 必须可变以支持重投） |

### 事务性双写语义（ConsistencyConfig）

`Required`

- **非 2PC 边界（明示）**：OTLP 端点不参与分布式事务。保证是"DB 为事
  实源的事务性 outbox"：行与投递标记同库同事务路径；OTLP 侧"同步优先 +
  异步对账"的最终不丢；投递 at-least-once，消费方按 `id` 幂等去重。
- 默认关闭（`Enabled=false`）：行为与纯 sink 完全一致，`relayed_at` 恒
  NULL，无扫描器。
- `Enabled=true` 时必须配置 `RelayTo`（`Validate` 拒绝缺失）。
- DB 事务失败 ⇒ 记录不落库且不投递（DB 是闸门，不产生单侧记录）。
- 提交成功、中继或标记失败 ⇒ 行保持 pending，由后台扫描器（默认 30s，
  可关）或外部消费方对账补投。

**Pass/fail criteria:**
- 同步模式：flush 提交后同一批次完成投递并标记
- 吞吐模式（`SyncRelay=false`）：仅按扫描周期/显式 `scanOnce` 投递
- `Close()` 停止扫描器且不与 `wg.Wait()` 死锁（扫描器经 `scanStop` 退出，
  关停前执行一次有界清扫）

## Sampling

`Required`

Sampling 必须：

- 每个窗口中通过初始数量的记录
- 按配置的 thereafter 值采样后续记录
- 窗口过期时重置计数器
- 始终保留 error-level 和 audit-level 记录

**Pass/fail criteria:**
- 窗口中前 `Initial` 条记录必须全部送达
- 超过 `Initial` 的记录以约 `1/Thereafter` 的速率采样
- Error 和 Audit 记录无论采样状态都不被丢弃

## Async Handler

`Required`

Async handler 必须：

- 将记录入队到有界缓冲区
- 缓冲区满时丢弃而非无限阻塞
- `Close` 幂等
- 关闭时刷新队列中的记录
- 关闭后忽略写入，不 panic

`Recommended`

- 提供丢弃计数可见性

**Pass/fail criteria:**
- `Close()` 前写入的记录必须送达 inner handler
- 缓冲区满时，额外写入不阻塞（被丢弃）
- `Close()` 后，`Handle()` 返回 error 且计入 `Dropped()`（不 panic）——0.1.0-26 起统一契约
- `Close()` 后，第二次 `Close()` 返回 nil

## Multi Handler

`Required`

Multi-output handler 必须：

- 将记录扇出到所有启用的子 handler
- 隔离子 handler 失败
- 不以导致数据竞争的方式修改共享记录
- 关闭所有可关闭的子 handler 并聚合错误

**Pass/fail criteria:**
- 每个子 handler 接收相同的记录内容
- 一个子 handler 的 panic 不阻止其他子 handler 接收记录
- 通过 multi-handler 的并发写入不导致数据竞争（race detector 验证）

## Planes

平面按目的地分流日志。顶层选项构建默认链;`UsePlane(name, opts...)`
为命名平面构建独立链;`New`/`Init` 在含至少一个 `UsePlane` 时返回平面
路由器,否则与不含平面时的行为完全一致。

路由规则(优先级从高到低):

1. 记录的 logger 带 `plane` 标记属性(`With(mebsuta.PlaneAttr(name))`,
   `mebsuta.Plane(name)` 即此形态)→ 路由到该平面链;未配置的平面名
   降级到默认链。
2. 级别 ≥ `LevelAudit` 且配置了 `PlaneAudit` 平面 → 路由到审计面链,
   独占:默认链与其它平面链不接收该记录。未配置审计面时回落默认链
   (与无平面行为一致)。
3. 其余记录(含第三方依赖经 `slog.Default` 的记录)→ 默认链。

约束与边界:

- `plane` 标记属性保留在输出 attributes 中(键 `plane`)。
- 未显式标记平面的 logger 视图的预设属性同时应用到默认链与审计链;
   该视图的记录按级别分流后,两条链的输出都携带预设属性。
- 显式标记平面后,该视图不再做级别隐式路由(标记优先)。
- `UsePlane` 校验:空平面名、`PlaneBusiness`(默认链由顶层选项声明)、
  重复平面名、嵌套 `UsePlane` 均以 `*ConfigError` 拒绝。
- 装饰器(`UseAsync`/`UseSampling`/`UseMetrics`/`UseContextExtractor`)
  只作用于所在层的链:顶层装饰默认链,平面内装饰该平面链。
- `CloseAll`/`SetLevel`/`SetFileMaxAge` 与双重缓冲检测穿透全部平面链。
- `Enabled` 按记录的可能目的地判定:显式标记平面的视图由该平面链
  判定;其余视图由默认链判定;配置了审计面时,审计波段的记录由审计链
  判定(0.1.0-40——默认链级别高于 LevelAudit 时审计记录曾在 Enabled
  处被判丢弃)。

## Handler 通用契约

所有内置 handler 与装饰器共同遵守（0.1.0-26 起，`mebsutatest` 提供断言助手）：

1. **丢弃可见**：每条被丢弃的记录计入该 handler 的 `Dropped()`；`mebsuta.Dropped(handler)` 对 handler 图求和。
2. **失败可感知**：每个内部失败携带原因经 ErrorHandler 上报，限频每秒至多一次；不静默。
3. **panic 遏制**：用户回调（ErrorHandler、HandlerMetrics、ContextExtractor、mbta OnResult）与内层 handler 的 panic 不越出库边界。
   0.1.0-40 起包括 ErrorHandler 自身：全部内部错误上报的唯一入口
   （`handlerkit.ReportError`/`ErrorSlot.Report`）统一恢复回调 panic 并
   降级为 stderr 写——后台 goroutine（syslog 重连、database flush、
   queue 异步投递）中的上报不再裸调用用户回调。
4. **Close 有界且幂等**：Close 返回时，此前接受的记录要么送达、要么计入 `Dropped()` 并上报；第二次 Close 返回 nil。
5. **关闭后写入**：`Handle` 返回 error 并计入 `Dropped()`。
6. **配置 fail-fast**：越界配置以 `*ConfigError` 拒绝，不静默钳制
   （0.1.0-40 起为真：database/mbta 的 BatchSize/RetryDelay/MaxRetries/
   MaxRecordBytes 与根包 MaxRecordBytes 的历史钳制全部改为拒绝；
   MaxRecordBytes 另有 128 字节下限——更小的预算无法兑现"行不超
   预算"）。

**Pass/fail criteria:**
- 关闭后 `Handle` 返回非 nil error 且 `Dropped()` 递增
- 第二次 `Close()` 返回 nil
- 越界 `BufferSize` 等以 `*ConfigError` 拒绝
- `mebsuta.Dropped(handler)` 等于图内各 handler `Dropped()` 之和

## Handler Chain Composition

`Required`

当多个 handler 装饰器组合时，它们的顺序决定缓冲、采样和送达保证的正确性。

### Recommended Chain Order

Standard chain (File/Stdout destination):

```
safeMulti → Metrics → Sampling → Async → File|Stdout
```

Syslog/Database destination (no Async wrapping):

```
safeMulti → Metrics → Sampling → Syslog|Database
```

每个装饰器将下一个作为 inner handler 包装。记录通过 `Handle()` 从外到内流动；`Close()` 通过 `CloseAll` 从内到外传播。

### Prohibited Combinations

`Required`

以下装饰器组合被禁止，必须在运行时警告或构建时检查：

1. **Async wrapping Syslog (`Async → Syslog`)**: Syslog handler 维护自己的内部网络缓冲和发送队列。用 Async 包装 Syslog 会创建双重缓冲。`Close()` 时，Async 排干 channel 到 Syslog，但如果 Syslog 自己的缓冲也在刷新，记录可能在 Async channel 排干和 Syslog 网络刷新之间丢失。

2. **Async wrapping Database (`Async → Database`)**: Database handler 维护自己的批量缓冲并在关闭时刷新。用 Async 包装 Database 会创建双重缓冲，有相同的丢失场景。

两种情况共享同一根本原因：inner handler 已提供异步缓冲，外层 Async 增加延迟而不增加可靠性。

### Audit Level Semantics in Chains

`Required`

Audit-level 记录 (`LevelAudit = Error + 4`) 在每个装饰器中受到特殊处理：

| Decorator | Audit Behavior | Mechanism |
|-----------|---------------|-----------|
| Sampling | 始终记录，从不采样 | `r.Level >= slog.LevelError` 绕过计数器检查 |
| Async | 阻塞发送带有界超时（`ErrorTimeout`，默认 1s 可配），超时则丢弃并计数、限频上报 | `ar.Level >= slog.LevelError` 使用阻塞 channel send |
| Metrics | 像其他记录一样记录 | 无级别特殊处理 |
| safeMulti | 扇出到所有子 handler | 无级别特殊处理 |

Audit 记录**不**完全绕过 Async 缓冲 — 它们进入同一个 channel 但使用阻塞发送策略；缓冲持续满载超过 `ErrorTimeout` 时，Audit 记录同样会被丢弃（计数 + 限频报告，不静默）。

### Close() Propagation

`Required`

`CloseAll` 通过 `handlerUnwrapper` 接口递归解包装饰器链，对每层实现 `io.Closer` 的调用 `Close()`，从最外层到最内层：

1. **Async**: `queue.StartClose()` 关闭底层 channel（写锁排除所有在途发送者），等待后台 goroutine 排干剩余记录，最后取消 background context，然后传播到 inner handler（0.1.0-35 迁移至 `handlerkit.Queue` 后的准确表述）。
2. **Sampling**: `Close()` 为 no-op——窗口重置在 `Handle()` 中惰性完成，没有后台 goroutine 需要停止。
3. **Metrics**: 无 `Close()` 实现。对 close 传播透明。
4. **safeMulti**: 对每个子 handler 调用 `CloseAll()`，聚合错误。

`CloseAll` 在递归到 unwrapped inner handler 前访问每个装饰器自己的 `Close()`。这确保外层（Async drain）在内层（File/Database flush）关闭前完成。`*safeMulti` 自身无资源、跳过 Close——其子 handler 由遍历的 fanout 下降直接关闭（0.1.0-24 起单 handler 链也经 safeMulti，行为一致）。

**Pass/fail criteria:**
- `CloseAll()` 前写入的记录必须送达最终目标 handler
- `Async → Syslog` 和 `Async → Database` 组合必须产生警告或被拒绝
- Audit-level 记录无论采样状态都不被 Sampling 丢弃
- 通过 Async 发送的 Audit-level 记录走阻塞发送（`ErrorTimeout` 有界）：送达，或超时丢弃时被计数并上报（不静默丢弃）
- 链上的 `CloseAll()` 返回遇到的第一个错误但不跳过剩余关闭
- 每个装饰器的 `Close()` 必须幂等（第二次调用返回 nil）

## Error Handling

`Required`

- nil 或禁用的 error handler 不能导致 panic

`Recommended`

- 内部 handler 错误应通过可配置的 error handler 报告
- Handler 写入失败可在 API 支持时返回给调用方
- 静默丢弃必须有文档记录并尽可能计数

**Pass/fail criteria:**
- 设置 error handler 为 nil 后续 handler 错误不 panic

## Security

`Required`

- 避免 sanitized config 输出中记录原始数据库密码（含 JSON 路径：
  `database.Config`/`mbta.Config`/`telemetry.Config` 的 MarshalJSON
  脱敏 DSN/Token/Headers，`IntegritySigner` 不序列化——0.1.0-40）
- 验证数据库表标识符
- Unix 平台使用受限日志文件权限 (`0600`)
- 避免异常值产生 invalid JSON；数据库侧属性值净化保证 jsonb 列可
  接受（NUL 与非法 UTF-8 → U+FFFD——0.1.0-40 首修，0.1.0-43 起 NUL
  不再静默剥除而是替换为可见的 U+FFFD：清洗是传输需要的妥协，不是
  证据销毁；一条脏属性曾拖垮整个 INSERT 批次）。OTLP 侧同理：
  proto3 string 强制 UTF-8 校验，消息/字符串/[]byte 属性经同一清洗，
  一条脏记录不再让整批导出失败（0.1.0-44）

`Recommended`

- TLS 证书验证默认启用。任何 skip-verify 选项必须在配置中显式声明

**Pass/fail criteria:**
- `Sanitize()` 或等效 config 输出不能包含原始 DSN 密码
- 表名验证必须拒绝包含 `[a-zA-Z0-9_]` 外字符的字符串
- 日志文件在 Unix 上必须有 `0600` mode
- 包含 NaN, +Inf, -Inf 的 JSON 输出必须产生有效 JSON

## Compatibility

本文档中的行为是兼容性契约。修改需要：

- changelog 条目
- 版本评估
- 测试更新
- 用户可见行为变更时的文档更新
