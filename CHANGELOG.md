# 更新日志

格式基于 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.0.0/)，
版本策略参见 [VERSIONING.md](docs/VERSIONING.md)。

## 版本策略（2026-11-08 起）

库版本自 **v0.1.0-0 重新起算**（世系重置）：此前的 v0.1.0–v0.8.0 及 latest
标签已从仓库（本地与远程）移除，其变更条目保留在本文档末尾仅作历史记录。
新世系版本号恒为 `v0.1.<patch>-<rev>`：只有 patch 与 rev 递增；默认进行
破坏性变更、无兼容要求（详见 [VERSIONING.md](docs/VERSIONING.md)）。目标
版本号已被占用即视为重复：rev 向后延续至下一个未占用值，已发布版本号永不
重用或覆盖。

## [0.1.0-47] - 2027-01-01

### Security

- **go 指令 1.26.11 → 1.27.5**（消费方最低工具链随之升至 1.27.5）。
  升级前以 CI 同款配置复现（govulncheck v1.9.0 + go1.26.11 工具链）：
  5 个 stdlib 漏洞符号级可达，1.27.5 全部修复——GO-2026-7051（IDNA
  处理 CPU 过耗，`spanFanout.ExportSpans` → `http.idnaASCII`）、
  GO-2026-7052（trailer 去重 CPU 过耗）、GO-2026-7049（HTTPS 代理
  HTTP/2 连接按目标 authority 入池）、GO-2026-7039
  （Content-Disposition 头驻留内存）、GO-2026-7037（媒体类型解析
  过量分配）。
- **golang.org/x/net v0.63.0 → v0.64.0**（间接依赖；MVS 连带
  golang.org/x/crypto v0.59.0 → v0.60.0）：GO-2026-7051/7052 同样
  影响 x/net < v0.64.0，对照实验证实仅升 go 指令时 govulncheck 仍报
  x/net 可达（退出码 3），发布门无法转绿。取公告列出的修复版而非
  最新 v0.65.0（后者连带 5 个模块变动）。
- **govulncheck 钉版 v1.9.0 → v1.11.0**（CI/发布门/TESTING.md 同步）。
  注：govulncheck 以 `go env GOVERSION`（实际工具链）而非 go 指令
  判定 stdlib 版本——本地 1.27.5 扫描干净不代表 CI 的 1.26.x 干净，
  本地复现须 `GOTOOLCHAIN=<go 指令版本>`。
- **gosec action v2.30.0 → v2.31.0**：该 action 的发布标签恒落后
  容器镜像一版（标签 v2.30.0 实跑 gosec 2.29.0），故顺带把容器内
  工具从 2.29.0 升至 2.30.0。gosec 容器内置旧版 Go（2.30.0 镜像为
  go1.27.3）且 GOTOOLCHAIN=local，go 指令高于内置版本时 `go list`
  拒载、gosec 静默扫空集并仍以退出码 0 报告成功（以 v2.31.0 标签
  引用的镜像实测复现）——扫描看似绿灯实则什么都没扫。step 注入
  `GOTOOLCHAIN=auto` 修复：容器按 go.mod 自动取工具链后真实扫描。
  gosec v2.31.0 实测无新增发现；既有 4 处（G115/G404/G402/G304）
  均为合理模式，按仓库 `#nosec` 风格补注理由（tls.go 原为
  `//nolint:gosec`——golangci-lint 语法，gosec 不识别，实为无效
  抑制，一并修正）。gosec 归零。

### Fixed

- **openGauss 集成容器自 0.1.0-44 起在 GitHub 上从未转绿**
  （`opengauss/opengauss:5.0.0`）：该镜像的 gsql 在
  `/usr/local/opengauss/bin` 且依赖 `/usr/local/opengauss/lib`，
  不在容器默认 PATH/LD_LIBRARY_PATH——健康检查裸 `gsql` 恒
  command not found（退出码 127），容器被判 unhealthy，integration
  job 每次都死在 "Initialize containers"。DSN（user=gaussdb）实测
  无误，角色与 logs 库均由入口脚本创建。健康检查改用全路径 gsql
  并显式设置 LD_LIBRARY_PATH 与 `-W` 密码（gsql 不读 PGPASSWORD）。

### Changed

- **CI/CD 依赖全量升级**：actions/checkout v5.0.1 → v7.0.1、
  actions/setup-go v7.0.0 → v7.1.0、dorny/paths-filter v4.0.2 →
  v4.0.3、postgres 服务镜像 18-alpine → 19-alpine（CI 与本地
  scripts/docker-compose.yml）。openGauss 镜像保持
  `opengauss/opengauss:5.0.0`——Docker Hub 上该仓库 7.0.0 仅 RC
  构建、无正式标签。staticcheck 2026.2.2、gitleaks-action v3.0.0
  已是最新，未动。
- go1.27.5 下全门复检：govulncheck v1.11.0、staticcheck 2026.2.2、
  gosec 2.30.0（容器实跑版）均无发现；`go test -race` 全绿；集成
  测试以 postgres:19-alpine + opengauss 5.0.0 实跑通过（CI 同款
  DSN）。

## [0.1.0-46] - 2026-12-10

### Security

- **go 指令 1.26.10 → 1.26.11**：修复 GO-2026-6859（stdlib net/http，
  CI 的 govulncheck 实测可达——`io.Copy`/`fmt.Fprint`/`ulid.New` 等
  调用链触达受影响符号）。v0.1.0-45 的发布流水线因该漏洞披露被
  govulncheck 拦下——发布门按设计工作，本 rev 是其修复。
  本地 1.27.5 工具链不受影响（扫描干净），故未在本地复现。

## [0.1.0-45] - 2026-12-10

### Fixed

- **测试竞态（v0.1.0-44 发布流水线实测暴露）**：`TestHandler_BatchRetryExhaustion`
  在 CI 上间歇失败——0.1.0-44 起重试报告与丢失报告均异步派发，
  goroutine 执行顺序无保证，"丢失报告是最后一条"不成立（丢失报告先于
  attempt-3 报告执行时，最后一条不含 records lost）。断言改为存在性
  （报告集合中出现 records lost），对乱序免疫；本地 30 轮压测通过。
  本次发布同时验证了 0.1.0-44 的门禁修复按设计工作：go job 失败 →
  status 失败 → Release 未创建。

## [0.1.0-44] - 2026-12-10

全量审查修复：3 个 P1（async group 回归、OTLP 整批丢失、发布门禁失效）、
10 个 P2 与若干 P3 收口。每项均有复现程序或代码推理证据，14 项新回归
（`regression_044_test.go` × 9 包）钉住。

### Fixed — P1

- **async 视图丢失 group 前缀**（0.1.0-43 回归，实验复现）：
  `WithGroup(g).With(...)` 视图上的**记录属性**全部丢失 `g.` 前缀
  （`g.k` 输出为 `k`）——0.1.0-43 只修了三段链 a→attrs→b，
  `asyncAttrsHandler.Handle` 硬编码空 group 使最简单的两段形态漏网。
- **OTLP 非法 UTF-8 整批静默丢失**（实验复现）：proto3 string 强制
  UTF-8 校验，一条含非法 UTF-8 的记录（消息体/字符串属性/[]byte 属性）
  让整个 `ExportLogsServiceRequest` 编码失败，同批无辜记录一并丢失，
  且 `Handle` 恒返回 nil、无任何观测路径——database 路径同类缺陷已于
  0.1.0-40 修复（U3），本路径是同一缺陷的未修再现。消息体、字符串、
  []byte、error 与 SafeFormat 复合回退五处统一经 `textutil.SanitizeText`
  清洗；空键/内联空组的键形变（`g..a`/`g.`）与组值 LogValuer 的字符串化
  一并对齐 attrutil 语义。
- **发布门禁失效**（release.yml）：tag 格式 guard 失败使 go job 被
  skip，status 对 skipped 只告警不失败，github-release 仅看 status——
  guard 拦下的非法标签（旧世系 `v0.8.0`、任何 `go/v*`）仍会在零测试下
  创建 GitHub Release。status 把 guard 非 success 视为失败，
  github-release 追加 `needs.guard.result == 'success'`。

### Fixed — P2

- **ErrorHandler 重入 Close 死锁**（async/database/mbta，实验复现）：
  后台 worker 同步调用用户回调，回调里重入 `Close`/`CloseAll` 即以
  `wg.Wait` 等待回调所在的 worker 自身——两边互等，永久挂死（syslog 在
  0.1.0-24 为同一场景加了宽限上界，这三处没有）。新增
  `handlerkit.ErrorSlot.ReportAsync`：async 的 process 上报、database 的
  flush 重试/隔离预算/relay 标记/扫描上报、mbta 的 reportErr 全部异步
  派发（与 `Queue.NoteDrop` 同一口径）。
- **filerotate OnError panic 击杀进程**（实验复现，退出码 2）：Write 的
  异步派发 goroutine 与压缩 goroutine 在无恢复的调用栈里执行 OnError，
  回调 panic 直接杀死进程。`reportError` 补 recover + stderr 兜底（与
  `handlerkit.ReportError` 同一纪律）。
- **filerotate 恢复失败永久关闭**（实验复现）：`recoverOpen` 失败曾置
  closed——权限恢复后的每一次写入都静默返回 `os.ErrClosed`，不计
  `FailedWrites()` 也不上报（1000 次写入全败、观测面全绿）。现在冷却窗
  过后由 Write 重试恢复、条件恢复后写入自动续上；失败窗口内的写入计入
  `FailedWrites()` 并限频上报。修复涉及 Write 顶部既有的 `file == nil`
  静默早退分支。
- **丢弃观测遮蔽**（0.1.0-43 扩大，实验复现）：MetricsHandler 只跟踪
  一个 DroppedCounter 且取"最后被遍历到的"——0.1.0-43 让 stdout/file 也
  实现该接口后，多输出拓扑下缓冲型 handler 的丢弃在 Prometheus 上恒为
  0（图 `Dropped()`=7、指标 0）。改为聚合链上全部计数器；
  `errStopWalk` 同步修正为整图终止——此前它只跳过本子树，"找到即停"
  在 fanout 下不成立。
- **JSON 预算被审计字段绕过**（实验复现）：预算兜底循环只砍消息，
  长 actor/event_type 曾让 AUDIT 行无视 MaxRecordBytes（600 字节 actor +
  256 预算产出 733 字节的行），且消息被砍到空也换不回合规。actor →
  event_type 依序收缩（根包 JSON 与 syslog JSON-in-message 同款）。
- **telemetry Shutdown 共享预算**（实验复现）：三个 provider 共享单份
  超时，先关停的耗尽预算后后续 provider 收到过期 ctx——SDK 在每个
  processor 前直接返回、不再冲刷，批处理 goroutine 与缓冲数据永久滞留，
  重试返回假 nil。改为每 provider 独享 `ShutdownTimeout` 预算（父 ctx 经
  `context.WithoutCancel` 剥离调用方 deadline——过期 ctx 到达 provider
  即触发同一滞留；总时长上界 3×ShutdownTimeout）；并发 Shutdown 经
  互斥收敛（此前第二个并发调用拿到 `ErrReaderShutdown` 而非 nil）。
  关停失败照常清除信号位：SDK Shutdown 是 once-only，失败只说明"没能
  全部送达"，保持 `Enabled()==true` 会邀请调用方往已关停的管线里继续写。
- **prombridge 仪器名被拒**（实验复现）：prometheus 允许 `:`（recording
  rule 产物如 `jobs:done:total`）与前导 `_`，OTel 仪器名不允许——这类
  family 每轮创建仪器都失败，永久无法导出且 `Skipped()` 不体现。新增
  `otelInstrumentName` 确定性映射（非法字符 → `_`，首字符非字母前置
  `x_`）；缓存键仍是原始 family 名，查表不受映射影响。
- **database Close 无界排空**：积压 10 批 × 每批最坏
  3×10s + RetryDelay，黑洞数据库曾把 Close 拖住分钟级（RetryDelay 上限
  时约 15 分钟），与 SPEC「Close 有界」相悖。新增 60s 总预算（测试可
  注入），耗尽即取消：在途批次经既有取消分支记账，剩余积压按 NoteDrop
  记账。
- **relay 数字精度**：`jsonAttrs` 的 float64 解码让超出 2^53 的整数静默
  失真（`9007199254740993` → `…992`，round-trip 检查察觉不到）——雪花
  ID、金额分片正是日志属性常见值。改 `json.Number` 解码：int64 范围内
  精确恢复 Int64、超出者以十进制文本保留、真小数保持 Float64（与签名
  路径 canonicalFields 同一手法）。

### Changed — 校验收紧与行为对齐（默认破坏性）

- **telemetry**：裸 `host:port` 端点形态校验（0.1.0-44 后续轮）——
  含空白/多冒号/空端口的畸形值此前穿过 Validate 与 Start，问题推迟到
  首次导出失败（实验复现）；合法形态为纯主机名、`host:port`
  （端口 1-65535）与 IPv6 字面量。**telemetry**：未知 `Signals` 位拒绝（此前零 provider 启动却
  `Enabled()==true`，实验复现）；裸 host:port + TLS 凭据下的认证头放行
  （升级为 TLS 后凭据随加密线路发送——此前被以"随明文线路发送"为由
  拒绝，错误消息与事实矛盾，实验复现）；`MetricExportInterval` 负值
  拒绝（此前被静默跳过回落 SDK 默认，与 `BatchLogInterval` 的负值拒绝
  不一致，实验复现）。
- **database**：`MaxRecordBytes` 增加 128 下限（`[1, 128)` 拒绝）——
  预算容不下截断标记时消息会被截到空；字段注释从"计入 Dropped"对齐为
  实际的 `Truncated()`（0.1.0-40 的遗留漂移）。
- **mbta**：组内内联空组递归展开（与 attrutil/syslog 0.1.0-43 对齐——
  此前 `slog.Group("", ...)` 的子属性整组消失）；零值 Handler 的
  `Handle`/`Dropped` 防护（syslog 的 `Dropped`、database 的 `Dropped`
  同步补齐——同类入口此前已有防护，三处漏网）。
- **mebsutatest**：`CaptureHandler` 按 slog 契约解析 LogValuer（未解析
  值让 `AssertHasAttr` 必然失败）、`WithGroup("")` 返回接收者（直连
  组合曾产出 `.g`/`.k` 带点键）。
- **SafeFormat**：零容量容器不再登记地址——Go 的零容量分配共享
  `runtime.zerobase`，两个空切片/空 map 曾被误判为环（实测
  `{A:[] B:<cycle>}`，syslog SD-PARAM 输出因此出现误导性证据）。
- **examples/syslog**：`panic(syslogH.Close())` 对齐 database 示例的 H6
  形态（原写法丢弃 err，Close 成功时 panic(nil)）。
- **prombridge**：仪器创建失败的数据点计入 `Skipped()`（防御性；
  映射碰撞经实测为 SDK 去重合并，非失败）。
- **telemetry**：启用 `InsecureSkipVerify` 时经错误链告警——兑现
  tls.go 的既有承诺（此前 telemetry 是唯一不告警的网络面）。
- **AsyncHandler.Flush**：与 Close 并发时不再返回假超时——Closing()
  检查与 flushCh 发送之间的窗口由 Close 的排空契约覆盖（两处超时分支
  在 Closing 为真时返回 nil）。
- **发布链路收口（后续轮）**：release.yml 的 go job 补 staticcheck
  （对齐主 CI 钉版 2026.2.2）；CHANGELOG 小节提取加行尾 `]` 精确匹配
  （个位 rev 重推时的前缀误匹配）；ci.yml paths filter 补 `scripts/**`
  （与 dev.yml 对称）；go-checks.yml 集成 job 加 openGauss service
  （database 侧三个 openGauss 集成测试此前在 CI 恒 skip——decision 11
  到此撤销）；scripts/test.sh 的 `set -e` 与 "fmt 失败仍跑 coverage"
  注释矛盾修复。
- **文档**：SPEC 的 NUL 措辞对齐 0.1.0-43 的 U+FFFD 替换并补 OTLP 侧
  清洗声明；SECURITY.md 的扫描频率声明与 workflow 事实对齐（gosec/
  gitleaks 仅每周 security-scan，非每次 CI）；VERSIONING/README 声明
  可安装版本 = git 标签存在的版本（29 个未打标 rev 的定位到此明确，
  不回溯补打历史标签）；TESTING.md 对齐 CI 事实（govulncheck 钉版、
  覆盖率非 CI 面、`dialOrFail` 已删、合并前清单补 staticcheck）；
  STYLE.md 规则 15 与 `regression_<rev>_test.go` 既成约定对齐；
  BENCHMARKS.md 全表按二进制直跑重测刷新（allocs 变化注明来源）。

### Tests

- 18 项新回归（含后续轮的 Flush 竞态、裸端点校验、InsecureSkipVerify
  告警）（`regression_044_test.go`，覆盖根包/filerotate/database/
  mbta/otlp/prombridge/telemetry/mebsutatest/syslog/textutil），含
  `rotateFailCooldown`/`closeDrainBudget` 两个测试注入缝。
- 既有测试对齐：database 的 3 处同步上报断言改轮询（上报异步派发后
  存在观察窗口），filerotate 恢复测试的权限清理。

## [0.1.0-43] - 2026-11-29

### Fixed — P0 进程安全

- **环属性击杀进程**（P0，实验复现：一次 Handle 即 `fatal error: stack
  overflow`，不可 recover；Go 1.26.10/1.27.4 一致）：fmt 的 `%v`/`%+v`
  对自引用的 map/切片/指针结构没有环保护。四处输出端中招——syslog
  SD-PARAM（`attr.Value.String()`）、OTLP 复合回退、mbta 编码失败回退、
  console 格式（stdlib TextHandler，stdlib 自身同样倒下）。新增
  `internal/textutil.SafeFormat`：reflect 有界遍历（环 → `<cycle>`、
  深度/条目/总长封顶，指针/映射按地址记访集合并保活防地址复用），
  标量（含长字符串）不经复合上限直通——三处 `%v` 全部替换；console
  在 `ReplaceAttr` 对编码失败的 KindAny 值做环安全替换（可编码值输出
  零变化）。SD-PARAM 的嵌入结构体/Stringer 渲染与旧 `%+v` 一致。

### Fixed — 数据正确性（契约矩阵实测）

- **编码失败逐属性隔离**（JSON 契约 / syslog JSON-in-message /
  database fields）：此前一条不可编码属性（chan/func/NaN/环）让整组
  属性被替换为标记或 `"{}"`，同记录的 user/id 等现场全部陪葬（实验
  复现）。现在值级探测（json.Marshal 与整体编码同一套判定，对环返回
  错误而非失控递归）后只替换失败值，兄弟属性与 envelope 保留。
- **syslog JSON 预算不再无谓砍消息**：attributes 整体让位后先检查
  是否已放得下再考虑减半——此前多属性记录的 message 曾被不必要地
  清空（2000 属性实验复现 `message:""`）。
- **内联组保留**：`slog.Group("", "a", 1)` 是 slog 合法形态（官方
  handler 输出子键），attrutil 此前被空键早退整体丢弃——JSON/syslog
  JSON/database 三条管线受累（实验复现）。组递归先于空键判断，空组
  名语义为匿名层（子键沿用外层前缀）；syslog SD 侧同步对齐（嵌套空
  键叶子不再产生 `g.` 尾点 PARAM-NAME）；mbta 展平同步（空组名匿名
  化、空键叶子按清洁丢弃计入 droppedAttrs）。
- **Async 派生视图丢外层 group**：`WithGroup(a).WithAttrs(k).
  WithGroup(b)` + 记录属性 x 的 slog 语义是 `a.b.x`，异步视图此前在
  attrs→group 处断裂输出 `b.x`（实验复现）。`asyncAttrsHandler` 补
  记 group 路径。
- **NUL 改为可见替换**（行为变更）：`textutil.SanitizeText` 把 NUL
  从静默剥除改为替换 U+FFFD（非法 UTF-8 既有规则）——清洗是传输
  妥协不是证据销毁，载荷分界处的 NUL 曾被无痕抹掉。mbta 属性值此前
  原样透传脏值，现同规则净化。

### Changed — 可观测性

- **stdout 写失败不再是盲区**（行为变更）：断管后 Handle 返回的错误
  被 slog 丢弃，此前无上报无计数（实验复现 Dropped=0）。StdoutHandler
  新增 ErrorSlot（实现 ErrorHandlerSetter）、限频上报（每秒至多一次）
  与 `Dropped()` 计数（实现 DroppedCounter）。
- **syslog 重连/keep-alive/marshal 上报限频**：对端拒连时每条消息曾
  触发至多 2 次 reconnect 上报（实测 1000 条 → 1999 次回调）；新增
  `reportGate`（每秒至多一次）覆盖队列外连接类与 marshal 上报。
- **database marshal 失败上报限频**：损坏负载 1:1 上报曾实测 1000
  次/千条，改走既有丢弃限频闸。
- **`mebsuta.Flush` 覆盖异步缓冲**：此前只识别 syslog/mbta，50 条
  入队后 Flush 微秒级返回、下游收到 0 条（实验复现）。AsyncHandler
  新增 `Flush(timeout)`（排空"已入队"语义，与 syslog 一致；已进入
  关闭流程时 no-op）。
- **database 拨号上界**（行为变更）：`OpenGorm`（handler/exporters/
  telemetry 共用路径）默认 10s 超时——SYN 黑洞的不可达主机曾让
  `NewHandler` 阻塞 75s 才报错。DSN 自带 `connect_timeout` 时不叠加；
  超时后迟到的会话由收割者关闭，不泄漏连接池。
- **AsyncHandler.Dropped 零值安全**：未经构造的 Handler 此前 panic
  （U5 纪律补齐）。

### Fixed — 关停与竞态

- **filerotate dispatchWg 窄竞态**：Write 路径的 `dispatchWg.Add` 与
  Close 的 `Wait` 此前无全序——极端调度下 Close 可在最后一批错误
  派发注册前返回，报告丢失。Add 移入 `w.mu` 内（回调仍在独立
  goroutine 运行，M4 语义不变）。

### Changed — CI 与发布链路

- **Windows 矩阵可绿**：`database/handler_test.go` 的 `syscall.Dup`
  此前让 windows 上整个测试包编译失败（vet/test 均挂）——captureFD1
  按平台拆分（unix 实现 / windows 替身 Skip）；`TestOpenAppend_
  NarrowsExistingMode` 补 POSIX 权限 skip。windows 逐包测试编译实测
  全通过；darwin-amd64/linux-386 build/vet/测试编译同验通过。
- **Release 说明不再为空**：`release.yml` 的 awk 找 `## [v0.1.0-42`，
  而 CHANGELOG 标题无 `v` 前缀——本地复算取 0 字节，GitHub Release
  曾带空说明。先剥 `v`/`go/v` 前缀取版本号、旧世系前缀兜底、两者皆
  失败则显式报错不发布。
- **文档漂移收口**：README 的 `WithAsync`（已删除）、
  `SetFileMaxAge(logger,…)`（签名过时）、`DefaultErrorHandler` 缺
  `()`、版本钉更新至 v0.1.0-43、SIGPIPE 小节补新上报行为；
  `otlp` godoc 引用已删除的 `mebsuta.StartSpan`、[]byte 形态说明
  改为如实描述（OTel 原始字符串 vs JSON/database base64，有意不同）；
  `docs/TESTING.md` 两处不存在的测试名（`TestWriter_MaxBackups` →
  `TestWriter_LogicalBackupCount`、`TestSyslogHandler_*` →
  `TestFormatMessage_RFC3164/RFC5424Default`）；database 两处"钳制"
  注释对齐拒绝语义。

### Changed — 测试基础设施（syslog 夹具确定性化）

- **"接受即 RST" 夹具退役**（0.1.0-42 引入的竞态，0.1.0-43 复测：
  无负载 1/250、CPU 压力 2/800 失败）：RST 与初始拨号/首条写入竞速
  让 `dialOrFail` 耗尽或错误处理器合理地不被调用。新夹具
  `holdServer`（接受并排空，初始拨号可靠）+ 显式 `disconnect()` 制造
  写失败；三个测试（SetErrorHandler / ReentrantClose /
  ConcurrentClose）重写为确定性编排，删除 `dialOrFail`。
- **并发 Close 测试真正验证"等待排空"**：旧夹具靠"对端不读 + TCP
  缓冲"减速，实测第一个 Close 64µs 返回——断言从未被真正触达。
  新增未导出 `writeGate` 接缝（生产恒 nil，worker 写出前 park；
  mbta `retryAfter` 同款先例），worker park 后第一个 Close 不得在
  排空完成前返回（正反两个方向都断言）。
- **变异存活项补测**（0.1.0-42 轮变异抽检 9 个存活的收口）：
  M06 轮转冷却（上报次数上界）、M08 SQLSTATE 22 前缀分类（pgconn
  逐码）、M10 syslog Error 有界阻塞（饱和编排）、M15 预算含换行
  （恰等/超一字节两边界；同时把实现修正为文档承诺的"含换行"语义）、
  M16 提取器不改调用方记录、M20 表名 63 字符上限、M21 截断标记
  边界（0–7 字节逐点 + 多字节）、M25 NUL 键可见替换、M29 safeMulti
  克隆隔离（污染型兄弟 handler）。
- **新增回归**：环 map/指针环 × JSON/console、OTLP/mbta 环渲染、
  syslog JSON 隔离、database 隔离/表名/NUL、SafeFormat 全性质、
  截断边界、内联组/匿名层/空键、Async group 链、Async Flush、
  stdout 断管、重连上报限频。

### 既有测试对齐

- 3 个 `_marshal_error` 断言迁移到逐属性隔离语义（坏值标记 + 兄弟
  幸存）；NUL 字段断言迁移到 U+FFFD 形态。

## [0.1.0-42] - 2026-11-29

### Changed — 测试基础设施：定时器可注入，回归不再被跳过

纯测试侧改动，生产行为不变（唯一的生产代码改动是 mbta Handler 新增
一个未导出的 `retryAfter` 函数字段，`NewHandler` 不设置它，等待仍走
真实定时器——由 `TestRetryAfter_ProductionDefaultIsRealTimer` 钉住）。

- **mbta 重试休眠可注入**：`sendBatch` 两次重试之间的等待此前是裸
  `time.After`，测试只能用秒级 `RetryDelay` 把 worker 真的卡住，再用
  固定 `sleep` 赌它已到位。新增未导出字段 `Handler.retryAfter`（等待的
  唯一入口）与同包测试助手 `retryGate`：测试确定性地把 worker 停在
  "重试休眠中"并显式放行。
  - `TestSafeSend_ReportsDropOnFullBuffer`：2.18s → 0.08s，且去掉了
    "固定 sleep(100ms) 后硬断言"的时序依赖。
  - `TestCloseTwiceWaitsForDrain`：1.23s → 0.18s，并**真正验证了它
    声称的行为**——原注释自承"第二个 Close 必须阻塞 400ms 依赖 fill
    阶段不上线的时序"，所谓"排空"从未被观察到，断言只覆盖了"两次
    Close 都返回 nil"。现在断言放行前第二个 Close 不返回。
- **mbta 离线夹具**：只测纯记账逻辑（`handleResult`、`trackBatchSize`）
  的用例此前走完整的 QUIC 握手。新增 `newOfflineHandler`（不拨号），
  `TestHandleResult_ReleasedAfterAcceptedCounts` 的测试体从 ~2s 降到
  ~0.1ms。mbta 包整体 5.86s → 1.70s（带 race 约 19s → 3s）；剩余的
  约 1s 是测试二进制的固定启动成本，记在首个测试上，与用例无关。
- **拨号失败不再降级**：mbta 3 处 `t.Skipf("in-process server setup
  failed")` 改为失败即失败。
- **syslog 回归间歇性从未运行**（本轮新发现）：两处 `t.Skipf("NewHandler
  failed during initial dial")`，外加一处更隐蔽的 `t.Logf` + `return`
  ——不带 Skip 的静默提前返回，测试显示 PASS 但什么都没验证。根因是
  夹具自身的竞态：服务端故意"接受即 RST"，而 `close(ready)` 只保证
  goroutine 已启动、挡不住 RST 在初始拨号期间到达。受影响的包括
  `TestSafeSend_ErrorHandlerReentrantClose`（重入 Close 死锁回归）。
  修复：服务端循环接受直到 listener 关闭 + `dialOrFail`（带重试的
  构造，只重试连接类错误，耗尽即失败）。实测 syslog + mbta 各 40 轮：
  0 Skip、0 FAIL。
- 修正上一轮报告：当时称"默认构建 0 个 Skip"是取样不足的结论——跳过
  是间歇性的，十次里只出现一次。

## [0.1.0-41] - 2026-11-29

### Fixed — 回归检查与未覆盖面补查

对 0.1.0-40 做回归：审查期 17 个探针全部重跑，原缺陷均已消失；3 个
原先致命的场景（重入 ErrorHandler 死锁、写失败死锁、用户回调 panic）
进程均存活。回归同时抓出修复自身引入的 3 个缺陷，并补查了上一轮
未覆盖的部分。

- **回归·复合值被连坐裁剪**：值级预裁剪只处理字符串，超限的复合值
  （切片/map）直接落到"attributes 整体替换"的全量兜底——一条大数组
  让 user/id/ok 等无关的小属性全部消失（实验复现，syslog 与根包
  JSON 两处）。新增 `attrutil.BudgetValues` 共享实现：复合值经 JSON
  文本同规则裁剪，邻居保留；两处编码器委托同一实现。
- **回归·Close 不等异步错误派发**：0.1.0-40 把写路径错误改异步派发
  后，Close 不等待在飞的回调——"写失败 → defer CloseAll → 进程退出"
  的常见关停形态下最后一批错误报告存在丢失窗口。新增 `dispatchWg`，
  Close 在锁外等待派发完成（锁外：回调可能重入 Writer）。
- **回归·毒丸隔离无总时长上界**：二分隔离对全批皆毒丸的批次需要约
  2n-1 次插入（默认 100 条 → 199 次），慢速服务端下 Close 可被拖住
  数十分钟，与 SPEC"Close 有界"相悖。新增 30s 隔离预算，耗尽后剩余
  片段整体丢弃并如实上报。
- **回归·预算耗尽的汇总被限频吞掉**：`NoteDrop` 的丢弃限频一视同仁，
  同一次隔离里的逐条毒丸报告先消费闸门额度，"丢了多少条"的批级汇总
  被静默吞掉（race 下实测）。批级汇总改为直接上报。
- **mbta 属性保真**（上一轮标注未验证，本轮端到端确认）：handler 把
  slog 值以裸 `v.Any()` 交给 mbta-go，而后者的编码器只对 string/int/
  int64/float64/bool/[]byte 有原生分支——`time.Duration` 变成 "1.5s"、
  `time.Time` 变成 Go 的时间字符串、map 变成 "map[k:v n:1]"、`[]byte`
  走 bytes 分支，同一属性在 mbta 与其它 sink 上形态各异。转换规则对齐
  otlp handler：时长→int64 纳秒、时间→RFC3339Nano、error→消息、
  `[]byte`→UTF-8 文本、复合值→JSON 文本。
- **prombridge 非有限 counter 值**：Prometheus 允许 counter 被加成
  NaN/Inf，`delta = v - last` 对二者是 NaN 且重置判定对二者为 false
  ——NaN 增量原样进入 OTel 指标流，污染下游的速率计算与告警（端到端
  实测）。非有限样本跳过并限频上报，不更新 `last`。
- **`mebsutatest.AttrValue` 空串歧义**：值为空字符串的属性与"键不存在"
  无法区分（二者都返回 false），测试断言不出空串属性。空串值返回
  `ok=true`；非字符串值返回 false（此前会继续向后找同名字符串键）。
  首次补上该助手的测试。

### 测试与示例

- 可执行 godoc 示例从 1 个增至 2 个：新增 `Example_auditLevel_verified`
  端到端验证审计字段提升与 `AddSource` 默认关闭（此前 19 个示例只有
  1 个被 go test 真正执行）。
- `examples_test.go`：文件示例改用私有临时目录并清理（此前写共享临时
  目录的固定路径且不删除）；4 个设置全局默认 logger 的示例恢复原值；
  `Example_auditLevel` 改用 `mebsuta.LevelAudit`（此前教用户硬编码
  `slog.LevelError+4`）。
- 两个空转测试补实质断言：`TestWriter_ConcurrentWrites` 此前 100 个
  goroutine 写入后完全不看结果，现断言 100 行全部落盘且无交错；
  `TestQueue_WorkerLifecycle` 此前 `close(done)` 无人等待，现断言
  `Wait` 返回时 worker 已排空。
- 新增回归：复合值裁剪（两处编码器）、Close 等待派发、隔离预算有界、
  mbta 值保真、prombridge 非有限值、AttrValue 空串。
- 稳定性实测：`-shuffle=on` 两轮、时序敏感包各重复 25 次，无顺序或
  时序依赖；默认构建 0 个 Skip。

### 破坏性变更

- **mbta 属性形态**：`time.Duration` 从 "1.5s" 文本变为 int64 纳秒；
  `time.Time` 从 Go 时间文本变为 RFC3339Nano；map/切片从 `%v` 文本变为
  JSON 文本；`[]byte` 从 bytes 变为 UTF-8 字符串。按旧形态解析 mbta
  属性的下游需同步。
- **prombridge**：非有限的 counter 样本不再发出（此前发出 NaN）。

## [0.1.0-40] - 2026-11-29

### Fixed — 全量审查修复（P0 崩溃/丢数据三项 + P1/P2 收口）

- **P0-1 重入 ErrorHandler 致命死锁**：`contractJSONHandler` 在持有编码
  互斥锁时调用 `w.Write`，`filerotate.Writer.Write` 的失败路径同步触发
  OnError → FileHandler 桥接 → 用户 ErrorHandler——回调经同一 logger
  记录时再次取锁，fatal deadlock（模拟磁盘满复现，退出码 2）。修复：
  filerotate 的写路径错误改为异步派发（`dispatchRotateErrors`），回调
  运行时上层锁已释放；Close 路径保持同步。
- **P0-2 属性含 NUL 时 database 整批丢失**：encoding/json 把 NUL 编码
  为 `\u0000`，jsonb 列在服务端拒绝（SQLSTATE 22P05）——一条脏属性曾
  让同批全部记录丢失且 3 次重试全部复现（端到端复现）。修复三层：
  attrutil 字符串叶子与键净化（`textutil.SanitizeText`）；`fields`
  marshal 后兜底改写 `\u0000` → `\ufffd`（`textutil.SanitizeJSONBytes`，
  覆盖 KindAny 载荷）；flush 对数据类错误（SQLSTATE 22 类）不再重试，
  改为**毒丸二分隔离**——好记录成批获救、毒丸单条定位丢弃。
  `SpanExporter`/`MetricExporter` 的属性 JSON 与 span/metric 名同规则
  清洗。
- **P0-3 用户 ErrorHandler panic 击杀进程**：`handlerkit.ReportError`
  是全部内部错误上报的唯一入口，后台 goroutine（syslog 重连、database
  flush、mbta result worker、queue 异步投递）没有恢复——回调 panic
  直接致命（复现，退出码 2）。修复：入口统一 recover + stderr 兜底；
  mbta 的用户 OnResult 回调同规则遏制。
- **P1 构造失败静默降级与资源泄漏**：`WithAsync` 双重缓冲失败、
  `UseMetrics(nil)`、`UseContextExtractor(nil)` 此前只写 stderr，
  `New` 返回成功而装饰器静默缺席（SilentErrorHandler 下零信号）——
  `With*` 兼容包装删除，装饰器构造错误经 `New` 传播；选项/中间件/
  平面链中途失败时关闭已构建的 handler（100 次失败构造曾泄漏 200 个
  fd，实验复现）。
- **P1 otlp handler 不解析 LogValuer**：包装脱敏 LogValuer 的原始
  结构体以 `%v` 泄漏给下游（实验复现）。发射前解析（自引用渲染占位）；
  error 渲染消息、`[]byte` 渲染字符串。
- **P1 syslog JSON-in-message 截断丢 envelope**：事后文本切割曾让大
  属性把 level/message/time 挤出输出、或在字符串外切口产出非法 JSON
  （实验复现）。改为结构化预算：值级预裁剪 → attributes 换标记 + 消息
  减半循环，envelope 恒完整、输出恒为合法 JSON（`truncateJSONPayload`
  取代 `truncateJSON`，B17 硬化随宿主退役）。
- **P1 签名密钥经 JSON 泄漏**：`database.Config.MarshalJSON` 只脱敏
  DSN，`IntegritySigner` 的导出字段（密钥）以 base64 进入序列化产物
  （实验复现）。JSON 路径 signer 置 null，与 String/GoString 只打印
  算法名的纪律一致。`mbta.Config`/`telemetry.Config` 新增 MarshalJSON
  （Token/Headers 掩码；函数字段经 `json:"-"` 排除——nil 命名函数类型
  同样被 encoding/json 拒绝，曾让 Config 经 slog.Any 记录时触发整条
  降级）。
- **P1 轮转持续失败无退避**：每次 Write 重付 sync+close+rename+open
  并 1:1 触发 OnError（实测 ~4.3ms/条、文件突破上限后不受控，实验
  复现）。新增 1s 轮转失败冷却窗，窗内跳过重试（回归测试：20 次失败
  写入从 ~86ms 降至 ~53µs）。
- **P2 一批正确性收口**：
  - 审计波段化：`LevelName` 与 JSON 审计字段提升以 `>= LevelAudit`
    判定（LevelAudit+1 此前渲染 "ERROR+5" 且不提升，与 OTel 侧
    SeverityNumber=21 不一致）。
  - audit：空 `EventType` 回退 `EventSystem`（空审计行曾无 event_type）；
    权威 `event_type` 键值对前置（悬空键曾把它挤错配对）；奇数参数
    末尾悬空键透传（!BADKEY），不再静默丢弃。
  - 平面：`Enabled` 感知审计面（默认链级别高于 LevelAudit 时审计记录
    曾在 Enabled 处丢失）；后到平面标记重绑定随迁预设与 group。
  - filerotate：残留压缩跳过守卫改经 `root.Stat`（裸 `os.Stat` 按 CWD
    解析相对名，守卫从不命中，曾重复压缩并覆盖 .gz）；SD-PARAM 转义
    与 MSG 共用同一行终止集合（U+2028/2029/NEL）。
  - JSON 编码失败的第一级降级保留 envelope（attributes 换携带原因的
    截断标记，message/level/审计字段原样），最小回退记录降为最后手段；
    C4 全量兜底首先丢弃 `source` 换出空间。
  - database：超限截断从 `Dropped()` 分列到 `Truncated()`——降级可见
    但不计为丢失。
- **遥测**：`StdoutConfig`/`FileConfig` 新增 `AddSource`（默认关闭——
  source 曾无条件开启且不可关，与 slog 默认相反，每条记录付调用点
  解析代价；开启后按 PC 缓存）。同机基准（写 /dev/null，2026-11-29）：
  JSON 路径 1673→1574 ns/op、512B/13→264B/11 allocs，与
  slog.JSONHandler（约 1020ns、0 allocs）的差距从 ~64% 收窄到 ~54%
  ——残余差距来自契约 map/池化与 NaNSafe 净化，见 docs/BENCHMARKS.md
  的环境说明。

### Changed — 配置校验钳制改为拒绝（fail-fast 统一）

SPEC 契约第 6 条"不静默钳制"此前与实现相矛盾，本次对齐声明与实现：

- `database.Config`：`BatchSize` 超上限、`RetryDelay` 超上限、
  `MaxRecordBytes` 负值/超上限 → `*ConfigError`（此前钳制/静默取默认）。
- `mbta.Config`：`BatchSize` 超上限、`RetryDelay` 超上限、
  `MaxRetries` 超上限 → `*ConfigError`（此前钳制；CHANGELOG 0.1.0-26
  声称 RetryDelay 已改拒绝，代码仍在钳制，本次对齐）。
- 根包 `StdoutConfig`/`FileConfig.MaxRecordBytes`：超上限从钳制改为
  拒绝；新增下限 `minRecordBytes=128`——更小的预算无法兑现"行不超
  预算"的承诺（64 字节预算曾产出 99 字节行，实验复现），小于下限的
  正值拒绝。
- `telemetry`：`SamplingRate` 为 NaN 拒绝（NaN 不满足任何比较，曾穿透
  域检查进入 sampler）；`InsecureSkipVerify` 仅接受显式 https:// 端点
  （裸 host:port 曾静默升级为不校验证书的 TLS）；`Validate` 不再改写
  调用方的 `*DatabaseConfig`（规范化副本返回）。

### 破坏性变更

- **`WithAsync`/`WithSampling`/`WithMetrics`/`WithContextExtractor`
  删除**：静默降级的兼容形态与 fail-fast 契约不相容。装饰器构造错误
  现经 `New` 传播；手工包装用 `NewAsyncHandler`/`NewSamplingHandler`/
  `NewMetricsHandler`/`NewContextExtractorHandler`。godoc 示例与仓库
  内测试已同步迁移。
- **`StdoutConfig`/`FileConfig` 新增 `AddSource`（默认关闭）**：JSON
  输出的 `source` 键默认不再出现（SPEC schema 中 source 为可选键）。
  需要调用点归因的部署显式 `AddSource: true`。
- **钳制改拒绝**：见上节——依赖"超限被静默压到上限"的调用方改为显式
  合规取值；错误均为 `*ConfigError`，可 `errors.As` 做字段级判断。
- **AUDIT 波段化**：`level >= LevelAudit` 的自定义级别渲染 "AUDIT" 且
  参与审计字段提升（此前渲染 "ERROR+5" 且不提升）。按 level 文本消费
  的下游同步；`SeverityNumber` 不受影响。
- **审计行的 event_type 前置**：console/text 输出中 event_type 出现在
  属性首位（原为末尾）；悬空键透传为 `!BADKEY`（原被丢弃）。
- **database 的 `Dropped()` 不再包含超限截断**：改查 `Handler.Truncated()`。
- **syslog JSON-in-message 预算语义**：超限输出保证 envelope 完整且恒
  为合法 JSON（原为字节切割，可能丢 level/message 或产出非法 JSON）。
  依赖旧切割行为的消费方（不应存在）需知悉。
- **JSON 属性值净化**：stdout/file JSON、syslog JSON、database fields
  的字符串值与键中的非法 UTF-8 → U+FFFD、NUL 剥除/转义改写。合法输入
  零差异；携带脏值的输出形态变化（知情记录）。

## [0.1.0-39] - 2026-11-24

### Fixed — 审查 U 条目收尾(U2/U3/U5/U8/U9)

- **U2**：relay 的 `jsonAttrs` 把整数值恢复为 Int64（JSON 解码把一切
  数字落为 float64，OTel 侧曾全部变成浮点；round-trip 相等才恢复，
  真小数与超精度大数保持 float64）。
- **U3**：database 的记录消息清洗为列可安全存储的 UTF-8（新增
  `textutil.SanitizeText`：非法字节序列 → U+FFFD、剔除 NUL）——
  PostgreSQL 的 TEXT 列拒绝 NUL，一条脏消息曾足以让整个 INSERT
  批次被拒。属性值经 encoding/json 天然安全，不受影响。
- **U5**：syslog `Config.Network` 构造期校验（tcp/tcp4/tcp6/udp/
  udp4/udp6/unix，非法值此前放行到拨号期才失败）；三个队列宿主
  （syslog/database/async）的零值 Handler 获得安全面——`Close`
  返回 nil、`Handle` 返回未初始化错误，不再 panic。
- **U8**：prombridge 的 `last`/`skipped` 表修剪本轮消失的 counter
  序列与 family（标签基数churn 不再无界增长；Gather 失败的那一轮
  不修剪）。`counters`/`gauges` 仪器表有意不修剪——instrument 与
  名字绑定，家族回归时复用是正确行为。
- **U9**：`SpanExporter`/`MetricExporter` 的错误槽位接线——导出失败
  现在同时经 mebsuta 错误链上报（Operation "span-export" /
  "metric-export"），此前 `SetErrorHandler` 是没有信号的接线柱；
  database 的 `errCount` 事件计数器删面（生产只写不读——报告与
  `Dropped()` 覆盖其全部可见性职责，未导出字段，无 API 破坏）。

### 破坏性变更

- **AUDIT 行的 `level` 文本**从 slog 的 `"ERROR+4"` 改为规范文本
  `"AUDIT"`（B7 唯一映射的 database 侧补全，与 severity_number=21
  及其余四个 handler 对齐）。按 SPEC schema 消费 `level` 列的下游
  需同步；`severity_number` 列不受影响。
- syslog 拒绝非法 `Network` 值（`*ConfigError`，构造期即失败——
  此前拨号期才失败）。
- database 记录消息入库前清洗（非法 UTF-8/NUL → U+FFFD/剔除）。

## [0.1.0-38] - 2026-11-24

### Fixed — 基准修复与刷新(C2/C4 后的门禁补课)

- **`BenchmarkAsyncHandler_LargeBuffer` 修复**：BufferSize=65536 自
  0.1.0-25 起被 `*ConfigError` 拒绝，`WithAsync` 兼容包装静默回退——
  基准此前量到的是裸 inner handler。改用 `MaxAsyncBufferSize` 并经
  `NewAsyncHandler` 构造让配置错误可见。
- BENCHMARKS.md 全表刷新：async 4→8 allocs（Queue 发送路径代价），
  LargeBuffer/HandlerChain 新行，SafeMulti/Stdout 现值；附二进制
  直跑法（`go test` 把 stderr 的丢弃报告中继进 stdout 扰动读数）。

## [0.1.0-37] - 2026-11-24

### Docs — 阶段 8 残留对齐

- GLOBALS.md：根包「metric 门面不自建缓存」的过期描述改为
  0.1.0-29 的实例级缓存形态（缓存随实例作废，代次轮换安全）。
- MIGRATION.md：标题范围 21…31 → 21…35，补 database/async 关闭后
  写入与丢弃返回 error 的迁移条目。

## [0.1.0-36] - 2026-11-24

### Added — C4:stdout/file 编码层大小预算(阶段 7 第四项)

- **`StdoutConfig`/`FileConfig` 新增 `MaxRecordBytes`**：单条记录
  编码后的大小预算（字节，含换行）。0 = 不限（默认，与既有行为零
  差异）；负值被 `Validate` 拒绝；超过 8 MiB 上限的值钳制（与
  `database.MaxRecordBytesCap` 同值）。
- **JSON 路径**（`contractJSONHandler`）两级预算：值级预裁剪——超过
  预算一半的字符串值 UTF-8 安全截断到一半（其余属性与常见场景的
  "一条巨型属性 + 若干小属性"整体保留），并入 `_truncated` 标记；
  编码后全量兜底——仍超限时 attributes 整体替换为 `_truncated`
  标记、消息减半截断循环（吸收 `\uXXXX` 转义膨胀），与
  `database.applyRecordLimit` 同一语义。
- **Console 路径**：`budgetLineWriter` 按 Write 粒度（= 记录粒度，
  TextHandler 每记录恰好一次 Write）文本截断超限行，追加
  `[truncated]` 标记，保持合法 UTF-8。

### 破坏性变更

- 无（预算默认关闭；启用后的输出裁剪是预算的明示意图）。
- 计划条目「syslog 改为复用，移除事后文本截断」裁决为不执行：
  syslog 的预算是 RFC5424/3164 协议帧上限（传输约束），且 B9/B17
  已把其 JSON 感知切割（SD-PARAM `_truncated`、转义尾回退）硬化
  到协议面——与 C4 的记录内容预算是两个维度，复用会降级协议面。

## [0.1.0-35] - 2026-11-24

### Changed — 架构 C2 第四站:async 迁移(阶段 7 第三项收尾)

- **async 迁移**:`ch` channel/`sendMu`/`closed`/`dropped`/`dropGate`
  五字段与 `enqueueLocked`/`shouldReportDrop` 手写骨架删除，发送
  语义由 `handlerkit.Queue` 内化；`run` 从 `queue.Channel()` 消费，
  `Close` 的 CAS+拆锁改为 `queue.StartClose()` + `wg.Wait()` +
  `cancel()`（先排空再取消的顺序不变）。C2 四站（syslog → mbta →
  database → async）至此完成——同一队列骨架不再有四份漂移的副本。
- `asyncGroupHandler.Handle` 的关闭快路径删除：group 路径与普通
  路径一样由队列统一拒绝、计数。
- `processErrors`/`errGate`（内层 Handle 失败的独立计数与限流）保留
  在 handler 侧——与丢弃限流分闸的设计意图不变。

### 破坏性变更

- **缓冲满的丢弃返回 error**：此前 `Handle` 对非 Error 级的溢出丢弃
  静默返回 nil（仅计数+限频上报）；现在与 database/syslog/mbta 一致
  地返回 error（0.1.0-26 统一契约收口）。Error/Audit 级的超时丢弃
  此前已返回 error，不变。
- 关闭后写入的错误文案从 "async handler is closed, log dropped"
  变为队列统一文案 "queue closed, …"；溢出丢弃文案从
  "buffer full, log dropped" 变为 "buffer full, <LEVEL> record
  dropped"。

## [0.1.0-34] - 2026-11-24

### Changed — 架构 C2 第三站:database 迁移(阶段 7 第三项续)

- **database 迁移**:`entries` channel/`sendMu`/`dropped`/`dropGate`
  四字段与 `sendEntry` 手写的双检+有界阻塞骨架删除，发送语义由
  `handlerkit.Queue` 内化；`run` 从 `queue.Channel()` 消费，`Close`
  的 `sendMu` 拆锁改为 `queue.StartClose()`（排空顺序——scanStop →
  wg.Wait → cancel → flushErr → sqlDB.Close——不变）。
- flush 的两条批次丢失路径（关停取消重试、重试耗尽）与
  `applyRecordLimit` 超限路径改走 `NoteDrop`：丢弃计数归一到
  `Dropped()`（单一事实源 = Queue），报告限频（每秒至多一次）且
  异步投递。签名跳过的限流沿用队列的 gate（`shouldReportDrop`
  委托），行为节奏不变。
- 测试手拼点经 `initQueue(capacity)` 装配（ctx/errorHandler 缺省
  时回退 Background/无收件人槽位）。

### 破坏性变更

- **关闭后写入返回 error**（0.1.0-26 统一契约的补全）：此前
  `Handle` 在 Close 后静默返回 nil，损失不可见；现在计入
  `Dropped()` 并返回 error。积压满的丢弃同样从 nil 变为返回
  error。SPEC 的 Database 契约已同步。
- 丢弃报告文本从 "backlog full: …" 变为队列统一文案
  "buffer full, …"；批次丢失报告的 `HandlerError.Dropped` 由
  NoteDrop 统一填充。

## [0.1.0-33] - 2026-11-24

### Changed — 架构 C2 第二站:mbta 迁移(阶段 7 第三项续)

- **mbta 迁移**:`buffer`/`sendMu`/`dropped`/`dropGate` 四字段与
  `safeSend`/`sendLocked` 手写骨架删除，发送语义由 `handlerkit.Queue`
  内化。全部丢弃路径（validate 门禁、重试耗尽、ctx 取消、终态
  RESULT、缓冲满、关闭后写入、Close 排空超时）统一走
  `NoteDrop` 单一口径——此前 `sendBatch` 的丢弃不带 `Dropped` 幅值
  字段，终态 RESULT 的上报文本与计数分离。
- `TestSafeSend_ReportAfterUnlock` 更名
  `TestSafeSend_ReportsDropOnFullBuffer`：B11 的"上报不持宿主锁"在
  Queue 形态下结构性成立（宿主不再持有发送锁），TryLock 探针断言
  相应移除，保留丢弃上报可达性与账目断言。
- 后续迁移：database → async（逐个独立成版）。

### 破坏性变更

- 无（mbta 内部实现迁移，对外契约不变；丢弃上报的
  `HandlerError.Dropped` 从缺省变为携带幅值，属信息增强）。

## [0.1.0-32] - 2026-11-24

### Changed — 架构 C2 第一站:队列原语落地,syslog 迁移(阶段 7 第三项)

- **`handlerkit.Queue[T]`**（0.1.0-32，C2）：四套网络 handler 共享的
  有界队列骨架——有界 channel、发送/关闭的读写锁互斥、丢弃计数、
  丢弃上报限频、锁外上报纪律、Error 级有界阻塞发送、ctx 取消联动、
  worker 归属与 `NoteDrop`（队列外丢弃的同口径计数+限频上报，上报
  异步投递——worker 内同步上报会让重入 Close 的回调自死锁）。配套
  9 个单元测试（race 下验证）。
- **syslog 迁移**：`buffer`/`sendMu`/`dropped`/`dropGate` 四字段与
  `safeSend`/`sendLocked` 的手写骨架删除，发送语义（关闭拒绝、丢弃
  计数限频上报、Error+ 有界阻塞）由 Queue 内化；`SetErrorHandler`
  与 Queue 共享错误槽位（丢弃上报对用户回调可见）。差异化的重试/
  重连/Flush 留在 handler。
- 后续迁移：mbta → database → async（逐个独立成版，每步全量 race
  与基准）。

### 破坏性变更

- 无（syslog 内部实现迁移，对外契约不变）。

## [0.1.0-31] - 2026-11-24

### Changed — 文档对齐(阶段 8;H3–H11)

- **SPEC**(H3):关闭后 `Handle` 契约更新为「返回 error 且计数」
  (0.1.0-26 统一后 SPEC 残留旧描述)；safeMulti 关闭路径澄清；删除
  实现中不存在的 `Trace` 级别与 `MaxSizeBytes` 引用。
- **TESTING**(H4)：删除手填的覆盖率快照表(停在 2026-05-24,早已
  失真)——覆盖率以 `go test -cover` 实时输出为准。
- **MIGRATION**(H5)：重写为当前世系的破坏性变更迁移说明(v0.1.0-22
  至 -30 逐版本)，删除旧世系(monorepo/`Init` 已移除时代)的过时内容。
- **CONTRIBUTING**(H6)：标签格式统一为 `v0.1.<patch>-<rev>`；提交前
  检查补 staticcheck;脚本示例与 `scripts/test.sh` 实际子命令对齐。
- **README**(H7)：模块表补 `mbta`;遥测门面示例改为 Telemetry 实例
  方法(0.1.0-29);TLS 示例改为 `mebsuta.TLSConfig`;安装节钉版示例
  更新;`SetLevel` 签名更新；删除「待实现」路线图描述。
- **STYLE/GLOBALS**(H8)：example 数量、`sync.Pool` 数量、门面表与
  便捷函数注记与实现同步。
- **AGENTS.md 入库**(H9,决策 2):`.gitignore` 不再忽略——协作者与
  CI 可见;`CLAUDE.md` 改为指向 AGENTS.md,不再维护副本。
- **.gitignore**(H10)：删除历史残留(`/testdata/`、Rust 路径、
  `Cargo.lock`、调试二进制清单、Testcontainers lock)。
- **release.yml**(H11)：标签 guard 改精确正则 `^v0\.1\.<patch>-<rev>$`
  (拒绝旧世系标签——它们会被模块代理当作 @latest 误推荐);Release
  说明取 CHANGELOG 对应小节。
- **README 安装节**(H1)：显式钉版示例更新至当前版本。

### 破坏性变更

- 无(纯文档与 CI 配置)。

## [0.1.0-30] - 2026-11-24

### Changed — 架构:TLS 共享结构收敛(阶段 7 第二项;审查 F5 一并完成)

- 新增 `mebsuta.TLSConfig`(CAFile/CertFile/KeyFile/ServerName/
  InsecureSkipVerify)与 `mebsuta.LoadTLSConfig`(成对校验、私有 CA、
  MinVersion TLS 1.2)。syslog/telemetry/mbta 三种各自漂移的 TLS 形态
  收敛为一个共享结构:
  - **syslog**:`Secure bool`/`TLSSkipVerify bool` 两开关 →
    `TLS *TLSConfig`(nil = 明文)。此前不支持私有 CA 与 mTLS;
    **硬编码套件白名单删除**(F5)——Go 默认集是安全面且随版本演进,
    白名单会让现代套件无法随升级启用。
  - **telemetry**:`TLSCAFile/TLSCertFile/TLSKeyFile/TLSServerName`
    四件套 → `TLS *TLSConfig`,并获得 `InsecureSkipVerify` 能力;
    http://+TLS 冲突与 CertFile/KeyFile 成对规则保留于 Validate
    (fail-fast)。
  - **mbta**:`CAFile/CertFile/KeyFile/ServerName/InsecureSkipVerify`
    五散字段 → `TLS *TLSConfig`。
- InsecureSkipVerify 启用时的告警纪律(syslog/mbta)保留。

### 破坏性变更

- `syslog.Config`:`Secure`/`TLSSkipVerify` 字段删除,迁移为
  `TLS: &mebsuta.TLSConfig{...}`(`Secure: true` → 非 nil TLS)。
- `telemetry.Config`:四个 `TLSCertFile` 系字段删除,迁移为
  `TLS: &mebsuta.TLSConfig{...}`。
- `mbta.Config`:五个 TLS 散字段删除,迁移为 `TLS: &mebsuta.TLSConfig{...}`。

## [0.1.0-29] - 2026-11-24

### Changed — 架构 C1:遥测门面迁出根包,绑定 Telemetry 实例(阶段 7 第一项)

- 根包的 `StartSpan`/`Counter`/`Histogram`/`Gauge` 全局门面(经 otel
  全局转发)删除,改为 `telemetry.Telemetry` 的同名实例方法。instrument
  缓存归实例所有:instrument 与实例 provider 同生命周期(Shutdown 后
  随实例作废),0.1.0-22 的"缓存绑死 provider"问题在实例形态下结构性
  消失。未启动(零值/nil)实例的门面安全静默。
- `TraceContextExtractor`/`SeverityNumber`/`LevelName` 留在根包
  (日志-追踪关联与级别映射是日志库自身面);根包移除 `otel/metric`、
  `otel/trace` 的门面依赖(trace 包仅存 span context 读取)。
- 影响面:仅 README 的遥测门面示例与一个 example(已同步);门面
  仅此一处消费,零存量调用方迁移负担。

### 破坏性变更

- `mebsuta.StartSpan`/`mebsuta.Counter`/`mebsuta.Histogram`/
  `mebsuta.Gauge` 删除。迁移:`tel, _ := telemetry.Start(...)` 后改用
  `tel.StartSpan(...)`/`tel.Counter(...)` 等。

## [0.1.0-28] - 2026-11-24

### Changed — 安全加固(阶段 6;审查报告 F1-F4/F6,F5 随阶段 7 TLS 共享结构)

- **filerotate 路径操作收敛 `os.Root`**(F1):全部文件操作(日志打开、
  轮转改名、备份删除、残留压缩、临时文件)经日志目录的 `*os.Root`——
  任何中间或最终组件为符号链接的访问被内核拒绝。压缩源此前经
  `os.Open` 跟随符号链接,与主文件(O_NOFOLLOW)和临时文件(O_EXCL)
  的防护不对称。手写的 O_NOFOLLOW 平台常量与打开后 inode 比较删除
  (os.Root 连中间组件一起拒绝,覆盖面更宽);`checkNotSymlink` 的
  「拒绝日志路径/父目录为符号链接」配置策略保留。
- **已存在文件权限收敛**(F2):打开时权限宽于配置(如既有的 0644
  日志文件)收敛到配置值——0600 的承诺此前只对新建文件生效。
- **syslog Unicode 行终止清洗**(F3):U+2028/U+2029/NEL(U+0085)/DEL
  映射为空格——依赖它们的接收端会把一条 MSG 拆成多行伪造帧,此前
  仅 C0 控制字符被清洗。
- **telemetry Headers 校验**(F4):头名必须为 RFC 7230 token(非法头名
  此前到导出时才失败);认证头(Authorization/Proxy-Authorization)
  随明文端点(http:// 或裸 host:port)发送以 `*ConfigError` 拒绝——
  凭据不得随明文线路外发。
- **prombridge 错误回调遏制**(F6):轮询 goroutine 里的用户 ErrorHandler
  加 panic 恢复与每秒限频——回调 panic 此后会杀死进程,失败风暴
  1:1 放大为回调调用(与 MetricsHandler.metricsSafe 同款遏制)。

### 破坏性变更

- 无。F1-F4/F6 均为防御性收紧:合法路径行为不变;越界输入
  (符号链接、宽权限、非法头名、明文凭据)从"可能成功"变为显式
  报错或清洗。

## [0.1.0-27] - 2026-11-24

### Changed — metrics 收敛 + Handler 通用契约(阶段 5 收尾)

- **metrics 包收敛**:`metrics.Metrics` 裁剪为 `mebsuta.HandlerMetrics`
  的唯一实现(`ObserveHandle`/`IncError`/`IncDroppedN` 三指标)——包内
  其余 13 个 mutator(批量写入、缓冲区、连接池、goroutine 等)在仓库
  与示例中零调用,属于从未接线的死指标面,导出无人调用的计数器只会
  让 Prometheus 里常年是一排 0。`mebsuta_log_writes_total`、
  `mebsuta_batch_*`、`mebsuta_buffer_*`、`mebsuta_active_*` 指标随
  之移除。
- **Handler 通用契约**(C3):SPEC 新增「Handler 通用契约」一节(丢弃
  可见/失败可感知/panic 遏制/Close 有界幂等/关闭后写入/配置
  fail-fast 六条);`mebsutatest` 新增 `AssertCloseIdempotent`
  (第二次 Close 必须 nil,首次 error 透传)与
  `AssertDroppedContract`(丢弃必须计数)断言助手。

### 破坏性变更

- `metrics.Metrics` 移除 13 个无调用的 mutator
  (`IncLogWrite`/`IncBatchWrite`/`SetBufferUsage` 等)及对应指标。
  仅使用 `NewMetrics` + `mebsuta.UseMetrics` 的调用方不受影响。

## [0.1.0-26] - 2026-11-24

### Changed — 契约统一与并行机制收敛(阶段 5;破坏性最大的一版)

- **错误处理器接口统一**:删除并行的未导出接口 `errorHandlerSetter`
  与 `levelSetter`(两套方法集完全相同),根包 handler
  (safeMulti/MetricsHandler/contextExtractor/Async/File)一律实现导出的
  `SetErrorHandler`/`SetLevel`;`propagateErrorHandler`/`SetLevel` 的
  双 case 分发收编为单接口。
- **默认错误处理器**(D5):可写的导出包变量 `DefaultErrorHandler`
  改为 `DefaultErrorHandler()` 取值 + `SetDefaultErrorHandler(fn)` 热换
  (nil 恢复 stderr 写入,不产生静默丢弃)——库不提供运行期可写的全局。
- **装饰器构造**(决策 5):新增 `NewAsyncHandler`/`NewSamplingHandler`/
  `NewMetricsHandler`/`NewContextExtractorHandler`,以 `*ConfigError`
  快速失败(inner 为 nil、双重缓冲、指标实现缺失、提取器缺失)——
  双重缓冲不再静默降级绕过错误链。`With*` 保留为兼容薄包装:错误经
  默认错误链上报并原样返回 inner。`Use*` 选项内部走 New*,配置错误
  使 `New` 直接失败。
- **运维入口统一**(C3 部分):新增 `mebsuta.Dropped(h slog.Handler)`
  (walk 对图内全部 DroppedCounter 求和)与 `mebsuta.Flush(h, timeout)`
  (聚合 syslog/mbta 的刷写);删除按类型的 `AsyncDropped` 探针。
  `SetLevel`/`SetFileMaxAge` 参数从 `*slog.Logger` 改为 `slog.Handler`,
  与 `CloseAll` 一致。
- **关闭契约统一**:syslog/mbta 关闭后的 `Handle` 返回 error 并计数
  (此前返回 nil,调用方无从感知丢失)。
- **配置越界**(syslog/mbta):`BufferSize`/`RetryDelay` 上限由静默钳制
  改为 `*ConfigError` 拒绝。
- **单调时钟**(E8):`RateGate` 与采样窗口改用 `time.Since` 单调差值
  ——墙钟回拨不再压制上报或拉长窗口。零值 gate 语义保持"首次放行"。
- **死代码清理**(E2-E6):`FileHandler.Close` 的 Flush 分支(内层从不
  实现)、`StdoutHandler` 的 no-op `setErrorHandler`、
  `handlerkit.LoadErrorHandler`、syslog 构造期回退 UTC 分支(Validate
  已拒绝);孤立的 Close doc comment 归位(E6)。
- **采样判定提取**(E9):窗口过渡与稳态的 Initial/Thereafter 判定
  收编为 `admit`,消除逐行重复。

### 破坏性变更

- `DefaultErrorHandler` 从可写变量改为函数:读处加 `()` 调用,
  赋值改 `SetDefaultErrorHandler(fn)`。
- `SetLevel`/`SetFileMaxAge` 首参 `*slog.Logger` → `slog.Handler`
  (传 `logger.Handler()` 即可)。
- `AsyncDropped` 删除,改用 `mebsuta.Dropped`(求和口径覆盖全部
  缓冲 handler,不只是 AsyncHandler)。
- `mebsuta.Info/Debug/Warn/Error` 及 Context 版 8 个 slog 透传删除
  (与 slog 完全等价,调用方直接用 slog)。
- syslog/mbta 关闭后的 `Handle` 返回 error(此前 nil)。
- syslog/mbta 的 `BufferSize`/`RetryDelay` 超限以 `*ConfigError` 拒绝
  (此前静默钳制)。
- 根包 handler 的 `setErrorHandler` 改为导出 `SetErrorHandler`
  (未导出接口取消,方法名跟随)。

## [0.1.0-25] - 2026-11-24

### Fixed — 全面审查第三批:审计语义 + 脱敏(审查报告 B6-B10/B17-B20/B22)

- **审计字段**(B6):JSON 序列化失败的回退记录保留原级别与已提升的
  `event_type`/`actor`/`success`——AUDIT 记录此前被降级为普通 ERROR
  且丢掉审计契约字段,合规消费方会漏掉这次审计事件。
- **AUDIT 文本渲染**(B7):新增 `LevelName` 作为唯一规范映射。console
  (TextHandler)与 OTLP severity text 此前渲染 slog 数值形式
  "ERROR+4";根包 JSON/syslog JSON/mbta 的内联判断统一收编。
- **syslog 默认格式**(B8):`Config.RFC5424 bool` → `RFC3164 bool`,
  默认 RFC5424——RFC3164 没有 structured-data 字段,全部属性与审计
  契约字段被静默丢弃,不该是默认。
- **syslog MSG 防伪造**(B9):RFC5424 下 MSG 以 "[" 开头时前置 BOM——
  否则依 RFC 解析的接收端把消息开头的 `[...]` 当作额外
  STRUCTURED-DATA,调用方可控的消息借此伪造 SD 参数。
- **relay 记录携带 id**(B10):事务双写的 relay 记录新增
  `log.record.id` 属性——"按 id 幂等去重"的承诺此前没有事实载体。
- **syslog JSON 截断**(B17):切口落在转义序列中间(悬空反斜杠、被
  切断的 `\uXXXX`)时回退至安全位置——此前可产出非法 JSON。
- **DSN 脱敏**(B18):单正则改三段式解析(引号 keyword/裸词
  keyword/URL userinfo + 兜底)——带空格的引号密码此前泄露后半段
  (password='S3cr3t Pa55' 曾脱敏为 password=*** Pa55')。
- **配置渲染脱敏**(B19):`database.Config.MarshalJSON` 与
  `telemetry.DatabaseConfig` 的 String/GoString/MarshalJSON——
  json.Marshal 与直接打印 DatabaseConfig 此前原样输出 DSN。
- **otlp 级别热调**(B20):`Config.MinLevel` 改为 `slog.Leveler` 并实现
  `SetLevel`——固定 `slog.Level` 使 `mebsuta.SetLevel` 对本 handler
  静默无效(applied=0 且 skipped 为空)。
- **filerotate**(B22):残留待压缩备份超过并发上限时 `New` 不再阻塞
  ——投递到待压缩通道由固定 worker 消费,取代 New 路径上的槽位等待。
- **集成测试环境门**:PostgreSQL/openGauss 集成测试在本机
  (无对应 DSN 环境变量)得体 skip,不再以连接失败污染本地全量运行;
  CI 的 postgres service 下照常执行。

### 破坏性变更

- `syslog.Config.RFC5424 bool` 更名 `RFC3164 bool` 且语义反转:默认
  格式由 RFC3164 变为 RFC5424。原样传 `RFC5424: true` 的调用方改为
  删除该字段(默认即 RFC5424);显式要 RFC3164 的传 `RFC3164: true`。
- JSON 回退记录的 `level` 为原级别(此前恒为 "ERROR");AUDIT 回退
  携带 `event_type`/`actor`/`success` 顶层字段。
- relay 记录新增 `log.record.id` 属性(消费方属性集多一项)。
- `otlp.Config.MinLevel` 类型 `slog.Level` → `slog.Leveler`
  (现有 `slog.Level` 赋值仍然兼容)。

## [0.1.0-24] - 2026-11-24

### Fixed — 全面审查第二批:错误与丢失可见性 + 生命周期(审查报告 B1-B5/B11-B14/B16/B21/B23)

- **filerotate**(B1):写失败计入 `FailedWrites` 并经错误链上报(收集
  限频每秒一条)——同步链路上 slog 丢弃返回错误,磁盘满/IO 错误此前
  完全不可见;`FileHandler.Dropped` 实现丢弃观测接口。
- **syslog**(B2):`writeWithRetry` 无连接立即按丢弃处理(断连时每条
  记录此前空转约 5 × RetryDelay);最终失败携带底层原因并计入
  `Dropped`;最后一次尝试后不再休眠。worker 路径的上报改异步投递——
  用户 ErrorHandler 重入 Close 时同步调用会以 `wg.Wait` 等待 worker
  退出而自死锁;`Close` 超时分支的排空等待补宽限上界。
- **database**(B3):重试耗尽的整批丢失计入 `Dropped` 并携带幅值。
  (B14):relay 标记与周期扫描的 DB 操作加 10s 上界——锁等待不得把
  Close 拖到 `wg.Wait` 之外。
- **mbta**(B4):服务端 RESULT 只有终态才消费批次大小——ACK_MODE_DURABLE
  下 ACCEPTED 先到、RELEASED 后到,此前中间态把大小取走,释放的批次
  从不计数。(B11):丢弃上报移出 `sendMu` 读锁——回调重入 Close 曾
  死锁在写锁上。
- **telemetry**(B12):Start 失败回滚关闭数据库池(此前泄漏连接池)。
  (B13):Shutdown 清除覆盖告警跟踪基准——"Shutdown 旧引导 → Start
  新引导"的正常代次轮换此前被误报为 global-overwrite。
- **根包**(B5):单 handler 链也经 safeMulti——panic 遏制对默认形态
  生效,会 panic 的第三方 handler 与会 panic 的 error 值不再直达
  调用方。(B23):采样窗口重置先清零计数再推进窗口,过渡期误差方向
  反转为多放行而非误丢。
- **prombridge**(B16):UNTYPED 指标经 `GetUntyped` 读取(此前走
  `GetGauge` 恒读 0);counter 重置从头累计而非导出负增量。
- **filerotate**(B21):`SetMaxAgeDays` 语义与构造期对齐——0 与其他
  负值拒绝,`UnlimitedAge(-1)` 表示不按时间删除;`SetFileMaxAge` 同步。

### 破坏性变更

- `filerotate.Writer.SetMaxAgeDays` / `mebsuta.SetFileMaxAge`:0 与
  其他负值(除 `UnlimitedAge`)改为拒绝——此前 0 表示"关闭按龄清理"。
  需要关闭时传 `filerotate.UnlimitedAge(-1)`。
- syslog 写失败丢弃现在计入 `Dropped` 并携带原因上报(限频每秒一次);
  错误文本变化(内部呈现,非契约)。
- mbta 丢弃上报的错误文本合并(此前上报文本与返回错误不同)。

## [0.1.0-23] - 2026-11-24

### Fixed — CI 护栏:staticcheck 清零 + dev 分支补齐检查 + jsonb 原生类型

- **attrsJSON 原生类型**:span/metric 属性落库改经 `AsInterface()`
  (此前 deprecated 的 `Emit()` 把一切值落成字符串),数值与布尔在
  jsonb 消费方的类型匹配查询里可查;NaN/Inf 转 `"NaN"`/`"+Inf"`
  字符串保留信息,`[]byte` 以 UTF-8 字符串存储。
- **scripts/test.sh** 修复 `;;)` bash 语法错误(任何参数下都无法
  启动);staticcheck 安装版本 `v0.7.0` → `2026.2.2`(旧版无法解析新
  Go 工具链的 export data,恒 internal error)。
- **staticcheck 六项清零**:2 个未使用测试助手删除、3 处 deprecated
  API(`Emit`、`trace.NewNoopTracerProvider` ×2)、1 处循环改 append
  展开。`go-checks.yml`/`ci.yml`/`scripts/test.sh` 三处版本统一钉
  `2026.2.2`。
- **workflow 合并**:新建 `go-checks.yml`(workflow_call),`ci.yml`
  与 `dev.yml` 改为调用者,消除三份近似的 job 复制。dev 分支自此
  也跑 staticcheck 与集成测试(此前只在 main 拦截)。
- **syslog 集成测试纳入 CI**:`-tags=integration` 扩到 `./syslog/...`
  (自带本地 TCP listener,无需外部服务)。顺手修复两个因 facility
  0→DefaultFacility(1) 重映射而失效的断言(`<6>` → `<14>`;这两个
  测试此前从未在 CI 运行过)。

### 破坏性变更

- span/metric 属性的 jsonb 值类型变化:此前全部为字符串,现 int/float/
  bool 为原生 JSON 类型(字符串不变)。依赖全字符串形态的下游查询需
  同步修正。

## [0.1.0-22] - 2026-11-24

### Fixed — 全面审查第一批:5 个 P1(0.1.0-21 收尾 + 审查报告 A1/A2/A4/A5/A6)

- **database**:`EnsureTables` 按模板实际槽位数填充表名(新增
  `renderDDL`)。`MetricsTableDDL` 为 5 个 `%s` 槽位,此前的固定 7 参数
  让 metrics 表渲染出 `%!(EXTRA…)`,在真实 PostgreSQL/openGauss 上必然
  执行失败,`telemetry.Start` 数据库后端(`EnsureSchema` 默认开)启动即
  报错。补 DDL 渲染单元测试与 PG 集成测试(`TestEnsureTables_Postgres`)。
- **mbta**:`tryReconnect` 重拨新 client 并整体替换(`conn` 原子指针,
  成对携带拨号 context 取消函数;新增 `dial`/`retireConn`)。mbta-go 的
  Client 是一次性实例,会话断开后同一实例再 `Connect` 恒报
  "single-use"——旧实现断线后永不恢复,后续记录全部丢弃。`Dial` 补
  `WithDrainTimeout(CloseTimeout)`。
- **指标门面**:`Counter`/`Histogram`/`Gauge` 不再按名缓存 instrument。
  缓存绑死创建时的 provider:代次轮换(新 `Start` 覆盖全局)后旧名字
  继续写进已 Shutdown 的旧 provider,新 provider 收不到数据。instrument
  生命周期归属 `otel.Meter`(SDK 内部按名缓存);GLOBALS.md 同步。
- **MetricsHandler**:丢弃记账跨 `WithAttrs`/`WithGroup` 克隆共享(新增
  `dropTracker`)。此前每个克隆的 `lastDropped` 从 0 起算,首次 `Handle`
  把内层累计丢弃数整体重报一遍(真实丢 5 条、根 + 4 克隆共报 20)。
- **telemetry**:比例采样器包 `ParentBased`。裸 `TraceIDRatioBased`
  无视入站 traceparent 的采样标志,跨服务采样率不一致时产生孤儿子
  span(父未采样、子记录)或断链(父已采样、子丢弃)。

### 破坏性变更

- `SamplingRate >= 1` 收窄为 `ParentBased(AlwaysSample)`:服从父标志
  (父未采样 → 丢弃)。此前无条件记录全部 span;要求"父未采样也记录"的
  全采样部署需评估。
- 指标门面每次调用解析 instrument:热路径高频调用方应显式经
  `otel.Meter` 创建 instrument(单次调用开销略增,见
  `BenchmarkMetricFacade`)。

## [0.1.0-21] - 2026-11-23

### Added — 平面路由(管理面/业务面/审计面)

- `UsePlane(name, opts...)` 声明独立输出平面;`Plane(name)` 返回从
  `slog.Default()` 派生的平面绑定 logger;`PlaneAttr`/`PlaneKey` 路由
  标记。内置平面名 `PlaneBusiness`(默认链,顶层选项声明)/
  `PlaneManagement` / `PlaneAudit`。
- 路由规则:显式 `plane` 标记 > `LevelAudit` 隐式路由审计面(配置
  审计面时独占) > 默认链(untagged,含全部第三方依赖记录)。
  `audit` 包经 `slog.Default` 以 LevelAudit 发射,零改动自动进审计面。
- `planeRouter` 复用 safeMulti 作 fanout:CloseAll/SetLevel/
  SetFileMaxAge/双重缓冲检测经既有 walk 穿透全部平面链。
- 顶层 `WithErrorHandler` 穿透平面路由器:各平面链此前只见平面自己
  的选项,内部错误仍走 `DefaultErrorHandler`(stderr)。
- slogtest 一致性认证 + plane_test 15 个用例(路由/独占回落/显式
  覆盖/预设跨链/校验/派生/错误处理器穿透);`examples/plane` 三平面
  可运行示例。
- 不新增全局单例:`Plane()` 每次从 `slog.Default()` 派生(GLOBALS.md
  原则保持;default 非路由器时标记退化为普通属性)。

### 破坏性变更

- 无。未配置 `UsePlane` 时构建产物与路由行为与既有版本一致;配置
  `PlaneAudit` 后 LevelAudit 记录独占审计面链(默认链不再接收)是该
  配置的文档化语义,存量项目未使用 `UsePlane` 不受影响。

## [0.1.0-20] - 2026-11-22

### Changed — 项目整理第四轮：覆盖回归修复 + 文档/依赖一致性 + 零引用导出裁决

- **补 internal/handlerkit 单元测试**（13 个）：MergeAttrs/RecordWithGroupAttrs（前两轮收敛时自根包删除的专属测试在此重建——覆盖回归修复）、AttrsSub 不改调用方记录/WithGroup("") no-op、GroupSub 前缀语义、SafeLevel/IsNilLeveler 类型化 nil 边界、LevelGate 门限与热调、ErrorSlot 热换与零值 Report 不 panic、RateGate 冷启放行与并发单胜者。
- **文档一致性**：README `WithErrorHandler` 示例修正 `func(he mebsuta.HandlerError)` → `func(he *mebsuta.HandlerError)`（照抄原示例无法编译）；docs/BENCHMARKS.md 全表刷新至当前代码（环境标注 Go 1.24 → 1.27，SafeMulti 表附 0.1.0-17 顺序化注记，补 WithAttrs/AsyncHandler 行）。
- **go.mod 一致性**：`go mod tidy` 把 prometheus/client_model 自 indirect 转正（prombridge/bridge.go 直接引用，此前分类漂移）。
- **零引用导出扫描与裁决**（图 + 全仓文本引用计数，37 个候选）：删除 `metrics.Metrics.ObserveWriteLatency`（已被 HandlerMetrics 接口的 ObserveHandle 取代，全仓零调用）；`mbta.MaxMaxRetries` 更名 `MaxRetriesLimit`（叠词命名）。其余 35 个裁决保留：JSON 契约 tag 字段、OTel/Prometheus 接口实现（Aggregation/Describe 等）、mebsutatest 公共测试辅助、README 记录的默认值常量、鸭子类型接口 LevelVarSetter、对称门面（DebugContext 等）。

### 破坏性变更

- `metrics.Metrics.ObserveWriteLatency` 移除——与 `ObserveHandle`（mebsuta.HandlerMetrics 接口方法）观测同一直方图的旧形式，零调用残留。
- `mbta.MaxMaxRetries` 更名 `mbta.MaxRetriesLimit`。

## [0.1.0-19] - 2026-11-22

### Changed — 结构收敛第三轮（GitNexus 图驱动）：单消费者符号下沉

以代码知识图（跨包同名函数/方法查询 + 消费者分布映射）定位剩余重复：

- **`LogEntry`/`RecordToLogEntry` 下沉 syslog**：消费者映射显示二者自根包导出、再移入 handlerkit 的整个历史中始终只有 syslog 一个消费者——最终归属消费者包，成为未导出的 `logEntry`/`recordToLogEntry`；`internal/handlerkit/entry.go` 删除。handlerkit 回归"多包共享管线"的纯粹定位。
- **`truncateUTF8` 转发包装删除**（database、syslog 各一份）：调用点直调 `textutil.TruncateUTF8`，消除一层无语义的间接。
- **图侦查后裁决不收敛**（差异是本质的，记录备查）：telemetry `spanFanout`/`metricFanout` 与 database `SpanExporter`/`MetricExporter` 同名源于实现同一 OTel 接口（fanout 是方式 A+B 双写机制）；telemetry/config、mbta/config、database/config 三家的 `String`/`GoString`/`Sanitize` 脱敏策略有意不同（整体掩码 vs 子串脱敏，第五轮审计裁决）；syslog `flattenAttr` 携带 mbta 协议特有的 attrStats 契约，与 attrutil 的截断标记语义不同；mbta/syslog/database/async 四处发送队列同构但错误文案是运维契约（测试逐字断言）、附加计数与 ctx 语义各异，泛型化需 8+ 参数反而伤可读性。

### 破坏性变更

- 无公开 API 变化（LogEntry 此前已在 0.1.0-17 移出公共面；本轮进一步移出 handlerkit）。

## [0.1.0-18] - 2026-11-22

### Changed — 结构收敛第二轮：LevelGate 级别门限 + async 快照提取 + 死代码清除

- **`handlerkit.LevelGate`**：`SetLevel` 的"仅 \*slog.LevelVar 生效"判定（stdout/file/syslog/database/mbta 五份逐字拷贝）与 `Enabled` 的 SafeLevel 比较（四份）收敛为单一门限类型；四个 handler 的 `leveler slog.Leveler` 字段改为 `level handlerkit.LevelGate`，`SetLevel`/`Enabled` 各成一行委托。
- **async 快照提取**：`AsyncHandler.Handle` 与 `asyncGroupHandler.Handle` 重复的"取消剥离 + asyncRecord 构建 + 属性快照 + 入队"序列提取为共用 `enqueueSnapshot`；冗余的 `sendRecord` 快路径 closed 检查删除（入口早退 + 锁内权威检查已覆盖），closed 检查 4 → 3 处。
- **死代码清除**：子包未导出的 `setErrorHandler`（database）与 `setErrorhandler`（syslog）在生产代码零调用——是 `ErrorHandlerSetter` 导出接口出现前的遗留（根包从未能跨包触达它们）；删除并让测试改用 `SetErrorHandler`。根包 `isNilLeveler` 纯转发包装删除（直接用 `handlerkit.IsNilLeveler`）。

### 破坏性变更

- 无公开 API 变化（`LevelGate`/`enqueueSnapshot` 均为 internal/未导出；子包删除的是未导出方法）。

## [0.1.0-17] - 2026-11-22

### Changed — 结构收敛重构:统一 handler 图遍历 + internal/handlerkit 实现缝 + ErrorSlot/RateGate + slogtest 认证

- **统一 handler 图遍历**：closeAll / setLevelHandler / setFileMaxAgeHandler / findSelfBuffered / findDroppedCounter 五份重复遍历（三种风格：递归+去重×3、递归无去重、迭代式）收敛为单一 `walkHandlers`（unwrap 链 + safeMulti fanout + 稳定 id 去重 + maxUnwrapDepth 环保护）；CloseAll / SetLevel / SetFileMaxAge 各缩为一段 visit 闭包，新增运维面只需挂 visit；visited 由 `sync.Map` 改为普通 map（单 goroutine 一次性遍历）。跨包装饰器识别经导出的 `UnwrapHandler` 方法双检（未导出接口无法跨包满足）。
- **新增 `internal/handlerkit` 实现缝**（根包与 database/syslog/mbta 共享、非消费面）：`AttrsSub`/`GroupSub`、`LogEntry`/`RecordToLogEntry`、`SafeLevel`、`ReportError`/`LoadErrorHandler`、`MergeAttrs`/`RecordWithGroupAttrs` 自根包移入；`mebsuta.HandlerError`/`mebsuta.ErrorHandler` 改为该包类型的**别名**，公共契约与签名不变。
- **ErrorSlot / RateGate 收敛**：9 处 `atomic.Pointer[ErrorHandler]` + Load/Store + 双份 SetErrorHandler 样板（根包 5 类型 + database/syslog/mbta/exporters）收敛为 `handlerkit.ErrorSlot`（跨克隆共享槽位，`Report` 一体）；5 处"每秒至多一次"CAS 上报限流（AsyncHandler 双闸、syslog、database、mbta）收敛为 `handlerkit.RateGate`。
- **slogtest 一致性认证**：`testing/slogtest.Run` 全量用例认证 SamplingHandler / MetricsHandler / ContextExtractor / safeMulti 四个转发面（标准库 JSONHandler 作契约完美 Sink——装饰器若改记录/丢属性/group 处理错，Sink 输出即偏离期望）。contractJSONHandler（自有输出契约）、AttrsSub/GroupSub（group 扁平前缀语义）、AsyncHandler（异步可见性）不纳入的原因在 `slogtest_conformance_test.go` 顶部注明。
- **safeMulti 顺序分发**：移除 ≥4 handler 的 goroutine-per-record fanout——基准 10.8–28.6µs/op（3 倍波动）/65 allocs → **3.2µs/op（稳定）/52 allocs**；2-handler 路径亦因去掉中间 `enabled` 切片小赚（~2.0µs → ~1.8µs）。慢消费者解耦的正确位置是 `UseAsync`；errors.Join 顺序随之确定。
- 小项：`BoolPtr`/`IntPtr` → 泛型 `Ptr[T]`；defaultErrorHandler/LogErrorHandler 复用 `HandlerError.Error()`（`Fprintln`）消除格式串第二份拷贝；`promoteStringField`/`promoteBoolField` → 泛型 `promoteField[T]`；fallbackEntry 的 `msg[:1024]` 裸字节截断改用 `textutil.TruncateUTF8`（不再切开 UTF-8 rune）。

### 破坏性变更

- **公共 API 移除**（全部移入 `internal/handlerkit`，同模块子包随版本同步修正）：`AttrsSub`、`GroupSub`、`LogEntry`、`RecordToLogEntry`、`SafeLevel`、`ReportError`、`LoadErrorHandler`、`MergeAttrs`、`RecordWithGroupAttrs`。`HandlerError`/`ErrorHandler` 保留（别名，签名不变）。
- `BoolPtr`/`IntPtr` 移除，由泛型 `Ptr[T any](v T) *T` 取代。
- **findSelfBuffered 穿透 fanout**（缺陷面修正）：`WithAsync` 此前检测不到多输出（safeMulti）内部的自缓冲 handler（database/syslog/mbta），会静默构成双重缓冲；现在对这类链拒绝包裹（上报后原样返回 inner）。
- **findDroppedCounter 穿透 fanout**：`UseMetrics` 此前发现不了 fanout 内 AsyncHandler 的丢弃计数（缓冲满洪峰对 Prometheus 不可见）；现在按 handler 图接入首个计数器。
- **CloseAll 去重口径全局化**：同一 handler 实例出现在多个 safeMulti 分支时，此前各分支各关一次（依赖 Close 幂等）；现在整图恰好关闭一次。
- **safeMulti ≥4 handler 不再并行分发**：改为顺序调用（基准依据见上）；错误顺序由 handler 声明序决定（此前 goroutine fanout 顺序不定）。

## [0.1.0-16] - 2026-11-22

### Changed — 测试文件名收紧（规则入 STYLE.md 第 15 条）

- 审计轮次编号出文件名：`security_audit5_test.go` → `hardening_test.go`（database 与 telemetry 两处；轮次背景已在测试顶部注释）
- 来源项目名出文件名：`telemetry/wasat_gaps_test.go` **拆分**为 `tls_test.go`（TLS 凭据面）与 `bridge_test.go`（错误桥 + 批处理节流）——主题归位
- `telemetry/database_backend_test.go` → `backend_test.go`；`database/handler_lifecycle_test.go` → `lifecycle_test.go`
- 拼写统一 `regress`：`mbta/close_regression_test.go` → `close_regress_test.go`；`syslog/handler_audit4_test.go` → `handler_audit_test.go`（编号出文件名）
- 同主题合并：根包 `handler_regress2_test.go` 并入 `handler_regress_test.go`
- `database/numeric_normalization_test.go` → `normalization_test.go`
- **同题分裂合并（第二轮全量核对，59 → 54 个测试文件）**：`precision_test.go` 并入 `integrity_test.go`；根包 `level_audit_test.go` 并入 `level_test.go`、`level_walk_test.go` 并入 `facade_test.go`（三文件同题收敛为二）；`closeall_test.go` 并入 `handler_multi_test.go`；`mbta/handler_audit_test.go` 与 `syslog/handler_audit_test.go` 各自并入 `handler_test.go`
- **漏网冗余**：`syslog/integration_syslog_test.go` → `integration_test.go`（包名前缀，上轮截断核对之漏）；`metrics_regress_test.go` → `handler_metrics_test.go`（名不对题——它就是 handler_metrics 的测试文件）
- **第三轮：database 拆分过细收拢（12 → 7 个测试文件）**——`error_test.go`（839 行，名不副实的 handler 行为主测）+ `lifecycle_test.go` + `gorm_logger_test.go` 并入 `handler_test.go`（43 个测试，handler 行为/生命周期/错误/装配一面）；`normalization_test.go` 并入 `integrity_test.go`（Canonical 数字归一同题）；`integration_{helpers,jsonb,postgres,opengauss}_test.go` 四合一为 `integration_test.go`（同 build-tag 族）。终态 7 文件与生产面 1:1：`config / consistency / exporters / handler / hardening / integrity / integration`
- **第四轮：其余包同种问题收拢（47 → 40 个测试文件，全包 1:1 配对达成）**——telemetry：`hardening_test.go`（审计杂集）拆解（渲染脱敏 → `config_test`，并发/覆盖告警 → `bootstrap_test`）、`bridge_test.go` 并入 `bootstrap_test`（错误桥与批处理的生产面都在 bootstrap），终态 4 文件配对 6 个生产文件的主题面；mbta：`close_regress` + `record_regress` 并入 `handler_test`（终态 1 文件）；syslog：`sd_injection` 并入 `handler_test`；filerotate：`security_regress` 并入 `writer_test`；根包：`handler_regress_test.go` 杂集**分发归位**（json×1 → `handler_json_test`、async×5 → `handler_async_test`、WithErrorHandler → `option_test`、context×2 → `handler_context_test`）
- 粒度校准原则（STYLE.md 第 15 条精神）：**测试文件与生产文件 1:1**（每 handler/exporter 一个），跨切面小主题（装配、生命周期、错误路径）并入主测，build-tag 族合一，不再为单一测试立文件

纯重命名/拆分/合并，零生产代码改动；全仓测试零失败。

## [0.1.0-15] - 2026-11-22

### Changed — 文件名整理（去包名前缀，14 个文件）

子包文件名不再重复包名（目录已承载）——规则入 STYLE.md 第 15 条：

- `database/database_handler*.go` → `handler*.go`；`database_error_test.go` → `error_test.go`；`database_consistency_test.go` → `consistency_test.go`
- `telemetry/telemetry.go` → `bootstrap.go`（Start/Shutdown 核心 + 包 doc）
- `internal/attrutil/attrutil.go` → `flatten.go`；`internal/textutil/textutil.go` → `truncate.go`（单文件包按主题命名）
- `metrics/metrics.go` → `collector.go`；`audit/audit.go` → `api.go`

根包 `mebsuta.go`/`mebsuta_test.go` 为模块主文件惯例保留。纯重命名，
无任何代码改动；全仓测试零失败。

## [0.1.0-14] - 2026-11-22

### Added — 全局单例裁决落地 + 热重载第一批（S1-S3 + L0-L1）

- **L1 `mebsuta.SetLevel(logger, level)`**——walk-based 级别热调（与 SetFileMaxAge 同款 handler 图遍历：unwrap + safeMulti + 去重）：仅构造期传 `*slog.LevelVar` 的 handler 生效，固定值进入 `skipped` 类型名清单（诚实面，不静默假装成功）；配套 `mebsuta.NewLevelVar(level)` 便捷构造与导出接口 `LevelVarSetter`（ErrorHandlerSetter 同款跨包模式）。五个 handler 落地 SetLevel：stdout（级别在 cfg.Level）、file、syslog、database、mbta。
- **S1 `mebsutatest.ResetOTelGlobals()`**——消费方测试的 otel 全局复位舞步收编（noop provider ×3 + propagator；不依赖 telemetry 以免测试环）。
- **S2 telemetry 覆盖告警**——`SetGlobal` 安装时若上一个本包引导的 TracerProvider 未复位，经 ErrorHandler 链上报 `global-overwrite`（成因提示 + 新 endpoint）；`telemetry.ResetGlobalTracking()`（TEST-ONLY）配套。局限：仅跟踪本包安装（GLOBALS.md 记录）。
- **S3 `docs/GLOBALS.md`**——单例面地图：两处生态标准（slog default + otel 全局）为唯二单例、设施 var 清单、"不新增自有单例"原则与反面清单；STYLE.md 挂链。
- **L0 文档化**——README 新增「热重载」章节：级别/保留窗/ErrorHandler 可调面 + 不可调边界（采样率、批量参数）+ telemetry 代次轮换模式。
- 本仓测试的 resetGlobals 舞步换用公共工具（telemetry 内部测试 + facade 测试）。

### 破坏性变更

- 无公开 API 移除。

## [0.1.0-13] - 2026-11-22

### Changed — SamplingRate 扩展 NeverSample 语义（alhena 接入联动）

- **`Config.SamplingRate` 合法域扩为 `{-1} ∪ [0, 1]`**：`-1` 直通 `NeverSample`（接入方三态采样器的 never 档，alhena 迁移联动需求）；`(-1, 0)` 开区间无语义拒绝；`0` 仍为默认全采样。sampler 分派三态化。
- **修复 no-op 模式 signals 时序缺陷**（castor 迁移暴露）：`signals.Store` 移至 no-op 早退之后——禁用后端但显式设置 Signals 时 `Enabled()` 曾误报 true；附回归测试。

## [0.1.0-12] - 2026-11-22

### Changed — 风格统一批（十六维度全仓扫描后执行，不留中间态）

- **A1 `telemetry.Config.Validate` 对齐全仓值形态（破坏性）**——签名改为 `func (c Config) Validate() (Config, error)`，返回规范化副本且不修改调用方（与其余 7 处 Config 一致）；Start 与测试调用点同步。
- **A2 database 错误前缀统一**——子包名前缀规则落地：database 包生产代码 25 处 `"mebsuta:"` → `"database:"`（telemetry:/prombridge: 已合规）。
- **A3 telemetry 校验错误类型化（破坏性）**——required/范围/TLS 交叉规则错误统一 `*mebsuta.ConfigError{Field, Msg}`，消费方可 `errors.As` 字段级判断；错误信息中文化。
- **A4 并发安全声明**——`telemetry.Telemetry` 与 `prombridge.Bridge` doc 补并发安全面说明。
- **A5 测试断言全面 testify 化（不留中间态）**——全仓测试的 `t.Errorf/t.Fatalf/t.Fatal` 统一改 `require.XXX`（快败语义），表格结构保持。
- **A6 注释全面中文化（不留中间态）**——全仓生产与测试代码的英文注释/doc comment 统一翻译为中文（专有名词与标识符保留：no-op/fanout/ULID/OTLP/jsonb/fail-fast 等）；错误字符串与断言匹配文本不动。
- **B 档规则成文**——新增 `docs/STYLE.md`（十六维度规则手册），`docs/CONTRIBUTING.md` 挂链置顶。

### 破坏性变更清单

- `telemetry.Config.Validate` 签名（指针 error → 值形态返回副本）。
- telemetry 校验错误类型（fmt.Errorf → *mebsuta.ConfigError，文本中文化）。
- database 包错误文本前缀（`mebsuta:` → `database:`）。

## [0.1.0-11] - 2026-11-22

### Added — wasat 缺口④转正实施

- **telemetry 日志批处理两钮**——`Config.BatchLogQueueSize`（0 → SDK 缺省 2048）与 `Config.BatchLogInterval`（0 → SDK 缺省刷新间隔），经 `sdklog.WithMaxQueueSize`/`WithExportInterval` 透传；负值 `Validate` 拒绝（fail-fast，合法域在错误信息中）。测试：50ms 短节流下记录不经 Shutdown 即抵达 + 越界拒绝。（原 0.1.0-10 的"登记不做"条目就此转正。）

## [0.1.0-10] - 2026-11-22

### Added — wasat 接入缺口批（1 硬缺口 + 2 软缺口 + 1 登记）

- **① telemetry TLS 凭据面（硬缺口修复）**——`Config` 增 `TLSCAFile`/`TLSCertFile`/`TLSKeyFile`/`TLSServerName` 四件套（镜像 mbta 凭据面形态），三个 OTLP/HTTP exporter 统一经 `WithTLSClientConfig` 透传。私有 CA 的 https collector（wasat 单文件自签形态）可达；裸 `host:port` + TLS 字段升级为 TLS；显式 `http://` + TLS 字段 `Validate` 拒绝；cert/key 必须成对；MinVersion TLS 1.2。测试：自签 CA 链端到端（span 过私有 CA 通道）、mTLS 双向（服务端强制客户端证书：有证书通过 / 无证书被拒）、校验规则。
- **③ OTel SDK 导出错误接 ErrorHandler**——`Config.OTelErrorHandler`（nil → `mebsuta.DefaultErrorHandler`）；`SetGlobal`（默认开）时挂 `otel.SetErrorHandler` 桥，exporter 失败进 mebsuta 错误链而非 stderr；`SetGlobal=false` 不触碰 otel 全局（部署方自理，文档明示）。测试：不可达端点的导出失败经桥送达。
- **② `mebsuta/prombridge` 子包**——Prometheus Registry → OTel 指标桥：counter 按轮询差分、gauge last-write-wins，histogram/summary 跳过（API 无法忠实表达预聚合 bucket 计数，文档化），`Skipped()` 诚实健康面。存量 prometheus-only 服务（mbta-go、wasat-dns 等）零改造接入。grpc-free。测试：两轮差分累计、属性透传、跳过计数。
- **mebsutatest.OTLPReceiver.Handler()**——暴露捕获端点 handler，测试可挂自建 TLS/mTLS 服务端。

### 登记（不做，按裁定）

- **④ 日志批处理参数**：SDK `BatchLogRecordProcessor` 缺省（队列 2048/5s 刷新）对当前量级够用；query 通道极高峰场景再暴露 `BatchLogQueueSize`/`BatchLogInterval` 两钮。

## [0.1.0-9] - 2026-11-22

### Fixed — 第五轮安全专项审计修复批（1 P2 / 3 P3 / 3 P4）

- **P2-1 资源 DoS：relay 扫描器字节预算**——`scanOnce` 原一次载入 `RelayBatch`（500）行含 Fields jsonb，单行上限 `MaxRecordBytesCap` 8MiB → 理论单轮 4GB。改为**小分片（50 行）水合 + 累计 32MiB 字节预算**，预算触顶即止、剩余行保持 pending 由下一轮经 ULID 游标续传（截断可恢复、不丢不跳）。回归测试以缩小预算验证"两轮续传全覆盖"。
- **P3-1 并发：`telemetry.Telemetry.signals` 数据竞争**——`Shutdown` 写 / `Enabled` 读的普通字段改为 `atomic.Uint32`；新增并发 Hammer 测试（4 goroutine × Enabled × 100 次 + 双并发 Shutdown，`-race` ×3 全绿）。
- **P3-2 注入纵深：`AutoMigrateTables` 补表名校验**——与 `EnsureTables`/`NewSpanExporter` 对齐 `tableNameRe` 防线（gorm 标识符引用为外墙，此为内墙），消除兄弟函数校验不一致。
- **P3-3 泄漏：`telemetry.Config` 脱敏渲染**——补 `String`/`GoString`：Headers 保留键名、值一律 `***`（确定性排序保证日志稳定）；`Database.DSN` 整体遮蔽（部分脱敏会漏掉新型 DSN 拼写，整体遮蔽是诚实选择）。回归测试断言 token/密码不出现。
- **P4-1（G115）：直方图 Count uint64→int64 钳制**到 MaxInt64（物理不可达，防静默回绕）；受控转换加 `#nosec` 理由标注（连同 signals 位掩码收窄共 2 处，本仓 nosec 基线 0→2，均有守卫注释）。
- **P4-2（TEST-ONLY）：OTLPReceiver 体积上限**——原始与解压后读取均 `LimitReader` 64MiB 上限，超限 413（gzip 炸弹纵深）。
- **P4-3（advisory）：metric 门面文档纪律**——instrument 按名缓存无淘汰，明示"名字不得派生自请求数据"。

### 审计记录

- 基线：`govulncheck` 零漏洞；`gosec` 修复后清零（2 处受控 nosec）。
- 无 P1；retention.go（未提交工作）复核无发现；SQL 全参数化与 DSN 脱敏覆盖面复核通过。

## [0.1.0-8] - 2026-11-22

### Changed — 引入 internal/（实现缝收编）

- **`mebsuta/attrutil` → `mebsuta/internal/attrutil`（破坏性）**——Attribute 展平工具的使用面实测全部在本模块内（root/database/syslog），外部仓零使用；收编为 internal 后退出公开契约面（SPEC 契约面随之收缩），编译器级阻止消费者依赖 JSON 输出内部展平语义。
- **新增 `mebsuta/internal/textutil`**——UTF-8 截断辅助唯一归宿：`TruncateUTF8`（含 "..." 标记，database/syslog 原有两份逐字节相同的副本删除，改为薄委托）、`CutToRuneBoundary`（硬切无标记，attrutil 原内联版收编）、`RuneBoundary`（syslog JSON 截断器直用）。规范测试集中于 textutil（含全预算扫描的 UTF-8 有效性验证），syslog 内两份被取代的本地测试移除。

### 评估结论（记录）

- **`AttrsSub`/`GroupSub` 保留公开**（原计划收编，实施时撤销）：impact 分析揭示其为跨 3 子包（database/syslog/mbta）构造的组合件，且与根包未导出的 `handlerUnwrapper` unwrap 架构及 `RecordWithGroupAttrs`/`MergeAttrs`（async/multi 核心装饰器共用）共生——迁移需连带重构 unwrap 机制与助手归属，成本超出"隐藏实现缝"的收益。定位修订为**公开组合件（消费面）**：第三方 mebsuta 风格 handler 作者可复用其 WithAttrs/WithGroup 语义。

## [0.1.0-7] - 2026-11-22

### Changed

- **依赖修复：iuboy 世系防倒退守卫**——`go mod tidy` 曾把 `mbta-go`/`pollux-go` 误升回旧世系（v0.7.0/v0.5.2，模块代理缓存的已删除标签，见 0.1.0-1 条目）。已显式压回正确钉版（`mbta-go v0.1.0-0`、`pollux-go v0.1.2-3`）并新增 go.mod `replace` 守卫：tidy/-u 不再回退；replace 仅本仓生效，对消费方不可见。
- **syslog 降级为第二支持（维护模式）**——包文档、SPEC.md、README 三处一致声明：维持可用、维持测试、不再投入新特性。第一支持网络输出为 OTLP/数据库落库/MBTA；本地输出（stdout/file）层级不变。存量部署不受影响。

### 评估结论（记录）

- **mbta 三信号承载评估完成**：mbta-go `proto/signal.proto` 的 `SignalRecord` 已具备三信号字段面（logs：body/severity；traces：name/kind/parent/status/trace_state；metrics：metric_fields/unit/temporality/exp_histogram）。结论：协议就绪，mebsuta 侧的 mbta trace/metric exporter 为后续可选实现项（当前 traces/metrics 走 OTLP/数据库后端）。

## [0.1.0-6] - 2026-11-22

### Added

- **database：span/metric exporter（方式 B 三信号补全）**——`database.NewSpanExporter(db, table)` 实现 `sdktrace.SpanExporter`、`database.NewMetricExporter(db, table)` 实现 `sdkmetric.Exporter`；行结构 `SpanRow`/`MetricRow` OTel 对齐（身份三元组/时序/状态/jsonb 属性与事件；指标 gauge/sum/histogram，指标 Temporality 恒 Cumulative——SQL 游标消费需要每行自含）。参考 DDL：`SpansTableDDL`/`MetricsTableDDL`；建表辅助 `EnsureTables`（PG DDL）与 `AutoMigrateTables`（驱动无关）。测试依赖新增 `sdk/trace/tracetest`。
- **database.OpenGorm**——统一拨号路径（驱动选择/silent gorm 日志/错误脱敏/连接池），log handler 与 exporter 共用；NewHandler 改为经此拨号（行为不变）。
- **telemetry 数据库后端（方式 B 一键引导）**——`telemetry.Config.Database *DatabaseConfig`：Driver/DSN/表名（默认 mebsuta_traces/mebsuta_metrics）/EnsureSchema（默认 true，幂等建表）/连接池。与 Endpoint 并存即 traces/metrics 双写（OTLP + DB，fanout exporter），logs 仍走 OTLP；仅 Database 时 LoggerProvider 保持 no-op（日志的 DB 通道是 slog database handler 的职责）。Shutdown 顺序保证：providers 刷完最后一批行后才关闭自有连接。

### 破坏性变更

- 无公开 API 移除；`telemetry.Config` 新增可选字段（零值行为不变）。

## [0.1.0-5] - 2026-11-22

### Added

- **database 日志表 OTel 对齐 schema（破坏性）**——列集扩展为 `id`（ULID 身份/游标）、`observed_time`、`severity_number`（`mebsuta.SeverityNumber` 映射，LevelAudit→21）、`trace_id`/`span_id`（发射上下文关联，自动提取）、`service_name`（`Config.ServiceName`）、`relayed_at`（事务性双写投递标记）。参考 DDL 固化为 `database.LogsTableDDL`（含 `id` 唯一索引与 pending 部分索引），SPEC.md 立"OTel 对齐 schema 契约"为单一事实源。签名面不变（time/level/msg/fields）；新增列属路由/关联元数据，明确不在签名内。
- **事务一致双写（ConsistencyConfig，默认关）**——DB 为事实源的事务性 outbox：`Config.RelayTo`（OTel logs 管线）+ `Consistency{Enabled, SyncRelay(默认 true), RelayScanInterval(默认 30s，0=外置对账), RelayBatch(默认 500)}`。flush 提交后同步中继 + 后台扫描器对账（`scanStop` 生命周期与 Close 无死锁，关停前一次有界清扫）；中继时从存储的 hex 重建 span 上下文保持追踪关联；**非 2PC 边界在文档与代码注释中明示**；投递 at-least-once，消费方按 ULID `id` 幂等去重。
- `recordToDBEntry` 签名增加 ctx 参数（破坏性，仅包内与测试调用方）。

### 依赖

- `oklog/ulid/v2` v2.1.2 转直接依赖（记录身份生成，crypto/rand 单调熵）。

### 破坏性变更

- 日志表新增 8 列：既有表需 `ALTER TABLE ... ADD COLUMN`（参考 `LogsTableDDL`）；旧列名未改（time/level/msg/fields/record_hash/signature/sign_algo 原样）。
- `Handler.recordToDBEntry(ctx, r)` 签名变更（未导出，测试调用方已同步）。

## [0.1.0-4] - 2026-11-22

### Added

- **`mebsuta/otlp` 子包**——slog → OTel 日志管线桥接 handler：`otlp.NewHandler(lp, Config{LoggerName, MinLevel})`，经 `WithHandler` 与本地输出组合。日志-追踪关联原生（logs SDK 自发射上下文填充 TraceID/SpanID）；preset/group 语义按 slog 展平（dotted key）；uint64 超界降级十进制串、时间戳 RFC3339Nano、时长 int64 纳秒（OTel 语义约定）；nil provider 降级 no-op。**纯 API 桥，编译图 grpc-free**。
- **根包遥测门面**——`mebsuta.StartSpan(ctx, name, attrs...)`（返回完整 `trace.Span`）、`mebsuta.Counter/Histogram/Gauge`（按名缓存 instrument；错误静默——遥测不得打断请求路径）；经 otel 全局工作，未注册自动 no-op。
- **`mebsuta.TraceContextExtractor()`**——为本地输出（stdout/file/database/syslog）注入 `trace_id`/`span_id` 属性的现成 `ContextExtractor`；OTLP 路径无需提取器。

### 破坏性变更

- 无。

## [0.1.0-3] - 2026-11-22

### Added

- **`mebsuta/telemetry` 子包**——OTel 三信号（traces/metrics/logs）OTLP/HTTP 一键引导：`telemetry.Start(ctx, Config)` 装配资源标识（service.name/version、deployment.environment.name）、头采样（`SamplingRate`，0→1 全采样）、批处理、W3C tracecontext+baggage 传播与统一 `Shutdown`（默认 5s 超时刷盘）；`Endpoint` 留空为全 no-op 模式（不触碰 otel 全局）；`SetGlobal`（默认 true）注册 otel 全局以兼容 otelgin/otelhttp 类中间件。OTel 依赖钉版 v1.47.0（logs SDK 首个稳定版；CVE-2026-24051 修复线之上）。
- **`mebsuta.SeverityNumber(level)`**——slog 级别到 OTel SeverityNumber（1..24）的规范映射，从 `mbta` 内部 `severityNumber` 提取为唯一事实源（mbta handler 改为调用根包函数；行为不变，回归测试守护）。
- **`mebsutatest.OTLPReceiver`**——测试专用 OTLP/HTTP 捕获接收器：绑定 spec 默认 `/v1/{traces,metrics,logs}` 路径，解码并留存 protobuf 请求（`Spans()`/`MetricFamilies()`/`LogRecords()` 扁平化访问、`WaitFor*` 轮询等待、gzip 透明解压、`AttrValue` 属性断言辅助）；解码走 slim proto 模块保持 grpc-free。

### 依赖

- 新增 OTel 栈：`otel`/`otel/sdk`/`otel/sdk/trace`/`otel/sdk/metric`/`otel/sdk/log` v1.47.0、`otlp{trace,metric}http` v1.47.0、`otlploghttp` v0.23.0（logs exporter 尚未随 SDK 转 v1.x 世系）、`proto/slim/otlp` v1.11.1。
- **依赖边界（知情记录）**：官方 OTel SDK exporter 经完整版 `proto/otlp` collector 包传递链入 grpc（66+ 包，仅编译产物、运行时不激活）。 containment：根包与 `mebsutatest` 编译图保持 0 grpc（`go list -deps` 门禁）；仅显式 import `mebsuta/telemetry` 的二进制承担该体积。

### 破坏性变更

- 无公开 API 移除。`mbta.severityNumber`（未导出）删除，行为由 `mebsuta.SeverityNumber` 承接；mbta wire 格式与 SeverityNumber 取值不变。

## [0.1.0-2] - 2026-11-19

### Added

- **filerotate：`Writer.SetMaxAgeDays` / `Writer.MaxAgeDays`**——按龄清理窗运行时调整与读取（仅 MaxAgeDays 一项；Path / MaxSizeMB / MaxBackups / 压缩位仍为构造期参数——重建 Writer 涉及文件句柄迁移属重启域）。
- **`mebsuta.SetFileMaxAge(logger, days)`**——Logger 级保留窗热调：遍历 handler 图（unwrap 链 + safeMulti fanout，与 CloseAll 同一访问与去重口径）对每个 FileHandler 应用；stdout-only / nil logger 无害；负值拒绝。消费面：wasat 查询日志保留键热更（log.query_retention_days）。

## [0.1.0-1] - 2026-11-08

### 依赖

- 驱动/观测栈升级：`jackc/pgx/v5 v5.12.0`、`jackc/puddle v2.2.3`、`prometheus/common v0.73.1`、`prometheus/procfs v0.23.0`、`mattn/go-sqlite3 v1.14.53`（测试依赖）
- iuboy 世系显式钉版：`mbta-go v0.1.0-0`、`pollux-go v0.1.2-3`——模块代理仍缓存旧世系 `v0.7.0`/`v0.5.2` 的"更新"标签（已从仓库删除，代理永不过期），`go get -u` 会误升，须显式压回
- go 指令 1.26.10（GO-2026-6809 stdlib 基线，修复批已同步）

## [0.1.0-0] - 2026-11-08

> 本节聚合世系重置前 v0.8.0 之后的全部未发布变更，以及 2026-11-08 第四轮
> 对抗性安全审计（四维度并行：并发生命周期/注入解析/资源 DoS/泄漏配置）的
> 全部修复。

### ⚠️ BREAKING CHANGES

- **metrics**: `HandlerMetrics.IncDropped(name)` → `IncDroppedN(name string, n int64)`——丢弃观测按量级而非次数计数（此前两次观测间丢 500 条只 +1）；自定义实现随签名更新
- **database**: `Config` 新增 `MaxRecordBytes`（默认 256KiB、上限 8MB）——超限记录截断 Fields 为 `_truncated` 占位并计 dropped；`RetryDelay` 钳制 30s 封顶（对齐 syslog/mbta）
- **mbta**: `Config.BatchSize` 钳制 10000；新增 `OnResult` 回调（RESULT 拒绝/释放对调用方可见）
- **async**: `AsyncConfig.BufferSize` 上限 10000（超限构造期 fail-fast，对齐 syslog/database 子包）
- **filerotate**: `RotateInterval` 下限 1s（更小值构造期报错——实测 1ns 致每次写完整轮转 ~1700× 慢化）
- **jwt/审计契约**：AUDIT 级记录的 record 级 `event_type/actor/success` 现提升到顶层 JSON（恢复 SPEC/README 声明的契约；非 AUDIT 维持 preset-only——防伪造裁决保留）

### 修复（安全）

- **[P1] database**：gorm 默认 logger 静音（`logger.Discard`）——DB 降级/慢查询时默认 logger 将整批日志字段值内插渲染到 stdout（内存 ×2 峰值 + 敏感数据绕过全部脱敏）；flush 驱动错误上报前过 `sanitizeDBError`（与 connect 路径对称）
- **[P1] mbta**：record→signal 按 mbta-go wire schema 预过滤（attrs ≤128 / 键 ≤256B / 控制字符替换）+ 发送前 `Validate()` 门 + `OnResult` 使服务端拒绝可见——此前超限批次被服务端整批拒收而客户端无感知（审计日志静默丢失）
- **[P2] 四个缓冲 handler**（async/database/syslog/mbta）：丢弃/错误报告移出 `sendMu` 锁外——用户 ErrorHandler 重入 Close 此前永久死锁（filerotate M4 同类，-race 实证复现）
- **[P2] sampling**：`Enabled` 无条件放行 Error+ 绕过内层级别过滤（审计专用 sink 被污染、动态调级失效）——恢复「Enabled 诚实、Handle 豁免」分层
- **[P2] syslog**：RFC5424 SD-PARAM 路径 Resolve LogValuer 并展开 Group（此前输出 Go 结构体内部表示——经 LogValuer 做脱敏的字段被绕过外泄，SD 与 JSON 同记录不一致）
- **[P2] mbta**：嵌套 group 展平为点分键（此前降级为有损字符串化）；Config 脱敏输出（Token `***`）
- **[P2] database**：记录尺寸上限 + 超限占位标记；深嵌套 sign-skip 计数可见；flush ctx-abort 分支不再静默吞批
- **[P2] async**：process 错误 1/s 限频（此前 inner 恒错时每条记录 1:1 stderr 放大）；`KindAny` []byte 属性快照拷贝
- **[P2] filerotate**：轮转压缩并发上限 4（此前每次轮转无界 spawn）

### 修复（正确性/观测/卫生）

- **关闭语义**：四个缓冲 handler + mbta 的二次 Close 改为等待首次排空完成（幂等）；asyncGroup 关闭丢弃计数；syslog/mbta closing 窗口丢弃计数；mbta 排空超时的 in-flight 丢失计入 dropped
- **mbta Close**：排空后等待最终批 RESULT 终态再发 CLOSE——control/data 流无跨流序，此前 CLOSE 可先于在途 BATCH 被服务端处理致连接提前拆除、末批静默丢失；Connect 串行化（并发 Connect 触发 mbta-go binding 双连收敛、败者清理关闭胜者连接）
- **mbta-go v0.6.0 → v0.1.0-0 升级随动**：`SignalRecord` 时间字段毫秒→纳秒迁移；依赖 pollux-go v0.1.2-3
- **观测**：MetricsHandler 丢弃按 delta 量级上报；attrutil 截断标记 `_truncated` 接线 JSON/database 路径（对齐 syslog 先例）
- **syslog**：SD 预算 escape 后计长（单参数 ~8KB 膨胀封堵）；marshal 错误回显 512B 截断；Error 级 send fast-path + ctx gate
- **配置校验**：表名 digits-first 的 SPEC 漂移、Sampling Close 描述、Async 超时语义多处文档对齐实现
- **CI/供应链**：security-scan 新增 gosec + gitleaks；govulncheck pin v1.1.4 → v1.9.0；全部 actions 改 SHA pin；examples/database 改 postgres（sqlite 仅测试依赖）
- **杂项**：safeMulti errorHandler 原子化；mebsutatest 包 TEST-ONLY 警示；README 补 SIGPIPE 与异步缓冲说明；filerotate 单写者约束文档化

### 修复

- **安全**：go 指令 1.26.9 + x/net v0.60.0——修复 6 个可达漏洞（commit 9f5b66d）
- **安全**：二轮安全审查修复 1 High / 7 Medium / 6 Low，全部附回归测试（commit 2451500）

### 新特性

- 遗留项清零：jsonb 迁移透明化 + metrics 丢弃观测接线 + 周期安全扫描（commit 3a5d591）

### 依赖

- 全部依赖升级至最新版本（commit 5ad54ab）

## [v0.8.0] - 2026-08-22

> 以下 v0.1.0–v0.8.0 条目属旧世系，仅作历史记录保留——对应标签已移除。

全面对抗性安全审查修复（9 High / 15 Medium / 12 Low），全部附回归测试。

### ⚠️ BREAKING CHANGES

- **database**: 移除 MySQL 支持（v0.7.x 后的 `refactor(database)!` 延续），仅保留 PostgreSQL 与 openGauss
- **database**: `VerifyRecord` 现在 fail-closed 校验 `sign_algo` 列 — `StoredRecord` 新增 `SignAlgo` 字段；缺失该列、或与 verifier 算法不符时返回 `ErrUnsignedRecord` / `ErrAlgoMismatch`（新增），不再静默通过。旧调用方需在读回行时填充该字段
- **JSON 输出**: `actor`/`event_type`/`success` 审计字段只从 preset attrs（`WithAttrs`）提升；record 级同名 attr 留在 `attributes` 内（此前可被日志调用点伪造信任锚点字段）
- **Error 级背压**: async/database/mbta 的 Error+ 记录满缓冲阻塞从硬编码 5s 改为可配置（`ErrorTimeout`，默认 1s）

### Security

- **database**: `CanonicalBytes` 数字精度修复 — 此前 canonical 化经 float64（53 位），≥2^53 的整数（金额、ID）可被篡改为 float64 舍入孪生值而签名仍验证通过。现用 `json.Number` 保留精确字面值，并拒绝含重复对象键或尾部多余数据的 fields 列（防 `{"k":orig,"k":forged}` 重写）。**升级后重算哈希即可检测历史行是否被此类手法篡改过**
- **syslog**: RFC5424 SD-PARAM 值过滤控制字符 — 此前 attr 值中的 LF 可在 LF 分帧 TCP 上走私完整伪造 syslog 消息（伪造 facility/HOST/APP-NAME）
- **filerotate**: `openAppend` 加 `O_NOFOLLOW`（Unix）— 封堵轮转 rename 窗口内植入 symlink 导致日志追加写入任意文件；移除不可达的 fstat symlink 假防线
- **filerotate**: `compressResidual` 严格匹配轮转备份命名（`isBackupName`，含 `.gz.tmp` 清理分支）— 此前默认配置下启动即压缩并**删除**同前缀无关文件（如 `app.log.notes`）
- **filerotate**: 压缩临时文件改用 `O_EXCL` — 预植 `<backup>.gz.tmp` symlink 无法再被 O_TRUNC 跟随清空任意文件
- **mbta**: `Close` 先排空再取消 context — 此前关机时最终 flush 拿到已取消的 ctx，**静默丢弃全部缓冲日志**（端到端复现 0/5 送达，现 5/5）
- **mebsuta**: JSON Marshal 失败降级输出 ERROR 兜底记录 — 此前嵌套 NaN/chan/func attr 导致整条记录无声消失（slog 吞掉错误）
- **mebsuta**: `WithErrorHandler` 现可到达子包 handler（database/syslog/mbta 新增导出 `SetErrorHandler`，实现新的 `ErrorHandlerSetter` 接口）— 此前注入接口未导出，自定义错误处理对全部子包静默失效

### Added

- **database**: openGauss 支持（官方 `gorm.io/driver/gaussdb`，sha256 认证）
- **database**: `CanonicalBytes` 导出为审计工具的规范重算入口；`VerifyRecord` 绑定算法列；批量 INSERT 按 1000 行/语句分块（修复 10000 行 × 7 列超 PostgreSQL 65535 绑定参数上限导致整管线失败）
- **syslog**: RFC5424 结构化数据预算（128 参数 / SD-NAME 32 字符 / PARAM-VALUE 4KB / 总量 32KB，超限打 `_truncated` 标记）；RFC5424 时间戳固定 6 位小数（符合 ABNF，严格接收端不再拒收）
- **mbta**: `Reconnect` 配置真正生效（会话非 READY 时在重试间重拨）；`CloseTimeout`（默认 5s）有界关闭 — `client.Close` 内部 drain 恒等 30s，此前无界阻塞关机直至被 SIGKILL
- **mebsuta**: async 后台 goroutine panic 恢复；`AsyncConfig.ErrorTimeout`；丢弃报告限频（每秒至多 1 条含累计数，洪泛不再 1:1 放大 stderr）
- **mbta**: `SeverityNumber` 按 OTel 数值映射（此前恒 0）；attr 预算与 LogValuer 解析；hostname 清洗

### Changed

- **Close 语义统一**: async/mbta 均改为 close → drain → cancel 顺序（与 syslog/database 一致），排空阶段下游 ctx 不再被取消；async 记录以 `context.WithoutCancel` 入队
- **syslog**: `Close` 有界排空（10s，超时报告丢弃数）；`RetryDelay` 封顶 30s（`MaxRetryDelay`）；`Flush(≤0)` 默认 5s
- **database**: 批次彻底失败时 `Close` 透出 flush 错误（不再静默返回 nil）；`dsnHasTLS` 文档修正假阴性方向
- **mebsuta**: `LogErrorHandler` 写入加锁；multi 错误聚合统一 `errors.Join`；unwrap 链递归深度封顶；`contractJSONHandler.WithGroup("")` 不再重置已有分组
- **依赖**: Go 工具链 1.26.5 → **1.26.6**（修复 crypto/tls GO-2026-6090、encoding/xml GO-2026-6088、encoding/asn1 GO-2026-5972 三个可达标准库漏洞，govulncheck 现零告警）

### Fixed

- filerotate `Close` 在锁外报告轮转错误（`OnError` 重入回调不再死锁）；`MaxSizeMB` 溢出校验（1 PiB 上限）
- async `asyncAttrsHandler` 克隆 record（不再变异调用方记录）；Close 后丢弃计数
- mbta `safeSend` recover 分支正确返回错误
- syslog RFC3164 非 JSON 模式丢弃 attrs 的一次性告警；空 SD-NAME 参数跳过

## [v0.7.1] - 2026-08-03

### Added

- **database**: `IntegritySigner` — 可选的每记录哈希+签名防篡改（算法无关接口，`record_hash`/`signature`/`sign_algo` 列）

### Fixed

- CI: staticcheck `@latest` → `@v0.7.0`（Go 1.26 兼容）；actions 版本升级 + paths-filter v4.0.2 修复 main 分支 CI

## [v0.7.0] - 2026-07-29

### Fixed

- **audit**: 全项目代码审查修复与架构优化
- **deps**: 升级多个依赖
- 代码逻辑审查修复（2 Medium + 2 Low）

## [v0.6.1] - 2026-07-16

### Changed

- CI: actions/setup-go v5 → v7.0.0（Node.js 24 runtime）

## [v0.6.0] - 2026-07-16

### Added

- **Timezone 配置**: 日志时间展示时区（`FileConfig`/`StdoutConfig`/syslog `TimeZone`）

### Fixed

- **audit**: 全项目代码审查修复（16 条发现）
- **mebsutatest**: `valueEqual` default 分支改用 `reflect.DeepEqual`
- **deps**: mbta-go v0.3.2 → v0.4.2、pollux-go v0.2.1 → v0.2.8

### Changed

- CI: actions/checkout v4 → v5.0.1、dorny/paths-filter v3.0.2 → v4.0.2（Node.js 24 runtime）

## [v0.5.0] - 2026-06-28

### Added

- `mbta/` 子包：通过 MBTA 二进制协议将日志直送 forwarder 的 `slog.Handler`，内置异步缓冲、批量刷新与重试，`UseMBTA()` 便捷 Option

### Security

- **mbta**: 透传完整 TLS 凭据（`CAFile`/`CertFile`/`KeyFile`/`ServerName`）。此前 `NewHandler` 仅转发 `InsecureSkipVerify`，导致 mTLS 双向认证与自定义 CA 被静默忽略；`InsecureSkipVerify=true` 时现发出 MITM 警告
- **mbta**: `recordToSignal` 用安全的 UUID 生成替代 `uuid.Must`，避免日志热路径在系统 PRNG 不可用时 panic
- **database**: `BatchSize` 加上限（10000），防止无界 channel/批量分配导致的资源耗尽
- **filerotate**: `OpenFile` 后做 inode 一致性校验（`os.SameFile`），防御 symlink 替换攻击（TOCTOU）
- **filerotate**: cleanup 严格匹配轮转备份命名（时间戳/序号/`.gz`），避免误删同目录同前缀文件
- **database**: 增强 DSN 凭据脱敏，覆盖 `sslpassword`/`pwd` 等 key=value 形式

### Changed

- **handler identity 架构重构**：防环改用递归深度上限（`maxUnwrapDepth`），内置 handler 用稳定 id 计数器去重，**全链路移除 `unsafe`**。第三方 handler 不再依赖运行时探测，靠 `Close` 幂等契约（标准 `io.Closer` 契约）
- **go.mod 自包含**：补全 `mbta-go` 依赖；`go.work` 加入 `.gitignore`，发布形态可脱离 workspace 独立构建
- 全链路性能优化，减少热路径内存分配与调度开销

### Fixed

- Go 最佳实践修复（errcheck / staticcheck 清零）
- CI workflow 适配根目录结构与 Go 版本要求

## [v0.4.0] - 2026-05-24

### ⚠️ BREAKING CHANGES

- **Module path 变更**: `github.com/iuboy/mebsuta/go` → `github.com/iuboy/mebsuta`。所有 import 路径需更新。
- **项目结构重组**: Go 代码从 `go/` 子目录提升到项目根目录。`config/` 子包已删除，Config 类型提升到主包。
- **FileConfig 拆分**: 轮转配置（Path、MaxSizeMB、MaxBackups 等）移至 `filerotate.Config`，`FileConfig` 仅保留 `Level` 和 `Format`。`UseFile` 签名变为 `UseFile(rotateCfg filerotate.Config, cfg FileConfig)`。
- **审计功能移至独立模块**: `LevelAudit`、`EventType`、`AuditEvent` 等移至 `mebsuta/audit` 子模块（独立 Go module）。root 包不再导出审计类型。
- **删除接口**: `LevelHandler` struct、自定义 `Handler` interface、`FullHandler`/`Flusher` 接口已移除。
- **Rust 独立**: 项目从双语言 monorepo 拆分为独立 Go 仓库（Rust 版本移至 mebsuta-rust）。

### Added

- `filerotate/` 子包：独立 io.Writer + io.Closer 轮转文件写入器，可脱离 mebsuta 单独使用
- `audit/` 独立 Go module：`LevelAudit`、`EventType`、`AuditEvent`/`AuditContext` 等合规审计功能，仅依赖标准库
- `scripts/release-mod.sh`：发布时移除 replace 指令并设置版本号
- `scripts/update-mod.sh`：批量更新子模块依赖
- API 契约优化：Config exported 字段 + `Validate()` 返回规范化副本
- `New()` 零配置默认 stdout JSON 输出，`Init()` 同步设置 `slog.SetDefault()`
- `UseFile`/`UseStdout`/`UseAsync`/`UseSampling`/`UseMetrics`/`UseContextExtractor` Option
- Handler 存储 `slog.Leveler`（支持 `*slog.LevelVar` 动态级别调整）
- `CloseAll` 使用 visited map 防止共享 handler 双重关闭
- `HandlerError` 结构化错误（Dropped/Retryable/Records/Time 字段）

### Changed

- `FileHandler` 重构为薄包装：轮转逻辑由 `filerotate.Writer` 处理，handler 仅负责 slog 集成和级别过滤
- `contractJSONHandler` 保留审计字段提升（event_type/actor/success），但 LevelAudit 引用改为内联常量
- `syslog` 和 `database` 子模块新增 `mebsuta/audit` 依赖

### Fixed

- 限制文件日志权限为 Unix `0600`，并补充权限测试
- 移除 Syslog handler 中未真正约束重连行为的跨进程文件锁依赖
- 修复 Async Error/Audit blocking send 使用重试循环替代单次超时，失败时返回 error
- 修复 Syslog connect/reconnect 先建新连接后关旧连接，避免 dial 失败时无连接可用
- 增强 Database flush 重试耗尽后的错误报告，明确记录丢失条数
- 加固表名验证添加 64 字符长度限制

## [0.3.3] - 2026-04-16

### 修复

- 修复 `errorHandler` 字段非原子读写导致数据竞争（全部改为 `atomic.Pointer[ErrorHandler]`）
- 修复 `SamplingHandler` WaitGroup 非指针共享导致 `Close()` 无法等待 goroutine 退出
- 修复 `FileHandler.Handle` 始终返回 `nil` 导致调用方无法感知写入失败
- 修复 `syslog_handler` 重连指数退避 `math.Pow` 无上限溢出风险（rc 上限 20）
- 修复 `database_handler` 批量写入 `batch[:0]` 保留底层数组阻止 GC 回收
- 修复 `metrics.Register()` 使用局部 `err` 变量导致首次注册错误被后续调用隐藏
- 修复 `DatabaseHandler.Handle()` 并发 `Close()` 时 send on closed channel panic（添加 recover）
- 修复 `DatabaseHandler.Close()` 可能丢失缓冲区日志条目（调整 close/wait/cancel 顺序）
- 修复 `DatabaseConfig.Validate()` 未约束 `MaxIdleConns <= MaxOpenConns`
- 修复 `SyslogConfig.Validate()` 未填充 `BufferSize` 默认值
- 修复 9 个测试 goroutine 泄漏（SamplingHandler/AsyncHandler 未调用 Close）
- 移除 `concurrentHandler` 测试辅助类型中未使用的 `mu sync.Mutex` 字段

### 改进

- `FileHandler.errorHandler` 移入 `fileState` 共享结构体，消除 `WithAttrs`/`WithGroup` 中的 atomic.Pointer 拷贝（go vet copylocks 警告）
- `math/rand` 升级为 `math/rand/v2`，使用 `rand.Int64N` 替代已弃用的 `rand.Int63n`
- `safeMulti.Handle` 添加 `r.Clone()` 性能注释，说明无 Attr 快速路径
- `SyslogHandler.fileLock.Unlock()` 错误通过 `errorHandler` 上报而非静默忽略
- `SyslogHandler`/`SamplingHandler` 补充 `var _ slog.Handler` 编译期断言
- 移除未使用的 `config.SyslogConfig.Structured` 字段
- 测试文件中 `SyslogHandler` 直接构造适配 `atomic.Pointer[ErrorHandler]` 模式

## [0.3.2] - 2026-04-16

### 修复

- 修复 `safeMultiHandler` 多 handler 并发分发时 `slog.Record` 数据竞争（添加 `r.Clone()`）
- 修复 `config.Validate()` 在验证失败时修改调用者 config 对象的副作用（DatabaseConfig 默认值填充移至验证通过后）
- 修复 RFC5424 SD-ELEMENT PARAM-VALUE 未转义 `"` `\` `]` 字符导致协议违反

### 改进

- 移除 `safeMultiHandler` 中冗余的 `slog.NewMultiHandler` 包装层，直接实现 Enabled/WithAttrs/WithGroup
- 导出 `ReportError` 函数，消除 database 子包中重复的 `reportError` 方法
- 移除 `DatabaseHandler.SetErrorHandler` 导出方法，消除竞态风险（通过 `mebsuta.New()` + `WithErrorHandler` 设置）
- 构造函数统一调用 `cfg.Validate()`，去重 FileHandler/SyslogHandler/DatabaseHandler 中的验证逻辑
- `config.SyslogConfig.Validate()` 空 Tag 填充默认值而非报错，`RetryDelay` 改用 `<= 0` 检查
- `config.DatabaseConfig.Validate()` 空 TableName 填充默认值 `"logs"`，零值检查统一为 `<= 0`

## [0.3.0] - 2026-04-16

### 新增

- `mebsuta.ErrorHandler` 类型 — Handler 内部错误处理函数，可自定义输出目标
- `mebsuta.WithErrorHandler(fn ErrorHandler) HandlerOption` — 注入自定义错误处理
- `mebsuta.DefaultErrorHandler` — 默认错误处理（写入 os.Stderr）
- `errorHandlerSetter` 内部接口 — 自动传播 ErrorHandler 到所有子 handler
- `database/` 子包隔离 — DatabaseHandler 独立子包，消除循环引用
- `database.SetErrorHandler(fn)` — 供用户手动设置 database handler 的错误处理

## [0.3.1] - 2026-04-16

### 修复

- 修复 `reportError` 未统一使用导致 `WithErrorHandler(nil)` 时 panic（5 处）
- 修复 `compressFile` 未 nil 检查 errorHandler 导致异步压缩 panic
- 修复 `syslog_handler.go` RFC5424 格式缺失 MSGID 字段
- 修复 `syslog_handler.go` 指数退避 retryCount 无上限导致 int64 溢出 panic
- 修复 `database_handler.go` flush 重试 context 共享导致重试机制失效
- 修复 `metrics/metrics.go` Register 使用 MustRegister 导致无法捕获重复注册
- 修复 `WithAttrs().WithGroup()` 链式调用时已累积属性被静默丢弃（Syslog/Async/Database）

### 改进

- `safeMultiHandler` panic recovery 在 nil errorHandler 时回退到 DefaultErrorHandler
- `propagateErrorHandler` 递归解包装饰器链，自动注入到所有支持的 handler
- `config/sanitizer.go` 移除死代码 `reflect` 依赖
- `config/types.go` 移除无用的 `validate:"..."` struct tags
- 测试文件 for 循环现代化为 Go 1.26 range 语法

## [0.2.0] - 2026-04-15

### 破坏性变更

- 全面从 `go.uber.org/zap` 迁移到 `log/slog` Handler 插件架构
- `mebsuta.New()` 返回 `*slog.Logger`，不再返回自定义 Logger 类型
- `mebsuta.Init(cfg)` / `mebsuta.InitWithDetails(cfg)` / `mebsuta.CreateLogger(cfg)` / `mebsuta.NewFromConfig(cfg)` 移除
- `mebsuta.GetLogger()` / `mebsuta.SetLogger()` / `mebsuta.IsInitialized()` 全局状态函数移除
- `logger.Zl()` / `logger.Sugar()` / `logger.Sync()` / `logger.With()` / `logger.WithContext()` 移除
- `mebsuta.SetContextExtractor(fn)` 移除，改为 `WithContextExtractor` 装饰器
- `mebsuta.OnError` / `mebsuta.OnInitError` / `mebsuta.Try` / `mebsuta.RetryWithBackoff` / `mebsuta.SetGlobalContext` 移除
- `core/` / `internal/adapter/` / `errors/` / `examples/` / `integration/` 包移除
- `config.LoggerConfig` / `config.InitConfig` / `config.Builder` 移除
- `mebsuta.EncodingType` 从 config 包移到根包，`config.FileConfig.Format` 改为 `string` 类型
- `config.SamplingConfig` / `config.SyslogConfig` / `config.DatabaseConfig` / `config.FileConfig` 保留在 `config` 包
- `mebsuta.AsyncConfig.DropOnFull` 字段移除（始终丢弃）

### 新增

- `mebsuta.New(opts ...HandlerOption) (*slog.Logger, error)` — 基于 functional options 创建 logger
- `mebsuta.WithHandler(h slog.Handler) HandlerOption` — 添加输出 handler
- `mebsuta.CloseAll(handler slog.Handler) error` — 递归关闭所有 io.Closer（支持装饰器链解包）
- `mebsuta.NewStdoutHandler(level slog.Level, format EncodingType) *StdoutHandler` — stdout 输出
- `mebsuta.NewFileHandler(cfg config.FileConfig, level slog.Level) (*FileHandler, error)` — 文件输出，内置轮转
- `mebsuta.NewSyslogHandler(cfg config.SyslogConfig, level slog.Level) (*SyslogHandler, error)` — syslog 输出
- `mebsuta.NewDatabaseHandler(cfg config.DatabaseConfig, level slog.Level) (*DatabaseHandler, error)` — 数据库批量写入
- `mebsuta.WithSampling(inner slog.Handler, cfg config.SamplingConfig) slog.Handler` — 时间窗口采样装饰器
- `mebsuta.WithAsync(inner slog.Handler, cfg AsyncConfig) slog.Handler` — 异步写入装饰器
- `mebsuta.WithMetrics(inner slog.Handler, m HandlerMetrics, name string) slog.Handler` — 指标收集装饰器
- `mebsuta.WithContextExtractor(inner slog.Handler, extract ContextExtractor) slog.Handler` — 上下文字段提取装饰器
- `mebsuta.HandlerMetrics` 接口 — 指标收集抽象
- `mebsuta.AsyncConfig` — 异步写入配置（BufferSize）
- `mebsuta.AsyncDropped(h slog.Handler) int64` — 查询异步丢弃数量
- `mebsuta.LogEntry` / `mebsuta.RecordToLogEntry(r slog.Record) LogEntry` — 通用日志条目
- 文件轮转：时间 + 大小双策略，gzip 压缩，原子 rename，崩溃恢复
- `safeMultiHandler` 包装 `slog.NewMultiHandler`，per-handler panic recovery
- `levelHandler` 嵌入提供通用 Enabled 级别过滤
- `config.DefaultSyslogNetwork` / `config.DefaultSyslogTag` 常量

### 改进

- `safeMultiHandler.WithAttrs` / `WithGroup` 正确传播到所有子 handler
- `safeMultiHandler.Close()` 递归关闭所有子 handler
- `CloseAll` 通过 `handlerUnwrapper` 接口递归解包装饰器链
- `*metrics.Metrics` 实现 `HandlerMetrics` 接口（ObserveHandle/IncError/IncDropped）
- FileHandler.doRotate 在 os.Create 失败后设置 closed 状态，避免静默日志丢失
- safeMultiHandler 单 handler 时串行调用，避免不必要的 goroutine 开销
- config 包作为配置类型的唯一位置，移除根包中的重复定义
- `errors.Join` 替代自定义 `joinErrors`
- 移除未使用的 contextKey 常量和 DropOnFull 死代码

### 移除

- `go.uber.org/zap` / `go.uber.org/zapcore` 依赖
- `github.com/natefinch/lumberjack` 依赖
- `core/` / `internal/adapter/` / `errors/` / `examples/` / `integration/` 包
- `config.LoggerConfig` / `config.InitConfig` / `config.Builder`
- `AsyncConfig.DropOnFull` 字段和 `DropOnFull()` 函数
- `contextKey` 类型和 RequestContextKey/UserContextKey/TraceIDContextKey/CustomIDContextKey 常量

## [0.1.0] - 2024-12-XX

### 新增

- 支持多种输出目标：控制台、文件、SQL 数据库、InfluxDB、Syslog
- 高性能异步批量写入
- 内置 Prometheus 指标监控
- 动态日志采样功能
- 结构化日志支持
- 上下文感知日志
- JSON 和 Console 两种编码格式
- 日志轮转和压缩
- 连接池管理
- 配置验证和默认值

### 文档

- 完整的中文 README
- API 文档和示例代码
- 版本规范说明

---

## 变更类型说明

- **新增**: 新功能
- **改进**: 现有功能的改进
- **修复**: Bug 修复
- **变更**: 重大变更或破坏性变更
- **弃用**: 即将移除的功能
- **移除**: 已移除的功能
- **安全**: 安全相关的修复或改进
