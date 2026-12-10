# 性能基准

**环境**: Apple M5, macOS, Go 1.27 darwin/arm64（不同轮次硬件/编译器版本不同，只做相对比较）

2026-11-24 刷新：0.1.0-32…35（C2 队列收敛）与 0.1.0-36（C4 大小预算）之后的数字。
async 行的 allocs 从 4 升到 8 是 `handlerkit.Queue` 的发送路径代价
（读写锁 + closing 检查 + 统一丢弃记账），换取四套手写骨架的删除与
锁外上报纪律的结构性保证。基准经测试二进制直跑（`go test` 会把
stderr 的丢弃报告中继进 stdout 扰动读数）。

2026-11-29（0.1.0-40）：`AddSource` 默认关闭后 Stdout JSON 行的内存
形态变化——source 曾无条件开启，每条记录付 `runtime.CallersFrames` +
`Sprintf` 的代价。同机对照（写 /dev/null，三轮均值）：JSON 1673 →
约 1570 ns/op、512B/13 → 264B/11 allocs（与 slog.JSONHandler 的差距
从 ~64% 收窄到 ~54%，残余来自契约 map/池化与 NaNSafe 净化）；
`AddSource: true` 时按 PC 缓存，每个调用点只解析一次。下表 Stdout
各行为新默认（无 source）形态。

2026-12-10（0.1.0-44）重测刷新（二进制直跑、三轮均值，Go 1.27.5）：
allocs 列与 11-24 表的差异是真实代码变化——`AddSource` 默认关闭
（0.1.0-40，晚于上表采集）统一减去 source 捕获的 2 allocs（sampling
9→7、metrics 13→11、context 14→12、async 8→7）；console 1→4 来自
0.1.0-43 的 `ReplaceAttr` 环防护探测（每属性一次 `json.Marshal` 探测，
可编码值零输出变化）。ns/op 与 B/op 另有工具链级漂移（页首说明：
仅做相对比较）。

## Handler 开销

| Handler | ns/op | B/op | allocs/op |
|---------|-------|------|-----------|
| StdoutHandler (JSON, 无 source) | ~870 | ~655 | 11 |
| StdoutHandler (JSON, AddSource) | 见上方对照说明 | — | — |
| StdoutHandler (Console) | ~552 | ~234 | 4 |
| StdoutHandler (WithAttrs) | ~966 | ~855 | 14 |
| SamplingHandler (pass) | ~680 | ~515 | 7 |
| SamplingHandler (drop) | ~141 | 0 | 0 |
| MetricsHandler | ~907 | ~664 | 11 |
| ContextExtractor | ~850 | ~700 | 12 |
| AsyncHandler | ~318 | ~390 | 7 |
| AsyncHandler (LargeBuffer, 10000) | ~370 | ~340 | 7 |
| HandlerChain (Sampling→Async→Stdout) | ~335 | ~393 | 7 |

Stdout/File 的 `MaxRecordBytes` 预算（0.1.0-36）默认关闭（0 = 不限），
对上表零影响；启用后 JSON 行多一次长度比较，超限记录才付裁剪成本。

## SafeMultiHandler

顺序分发（0.1.0-17 起 ≥4 handler 不再 goroutine-per-record fanout——
旧路径 10.8–28.6µs/op 且 3 倍波动，见 CHANGELOG；0.1.0-25 起单
handler 链也经 safeMulti，panic 遏制与链长无关）：

| 配置 | ns/op | B/op | allocs/op |
|------|-------|------|-----------|
| 2 handlers | ~1575 | ~1271 | 22 |
| 4 handlers | ~3044 | ~2450 | 44 |
| 2 handlers (parallel) | 567 | 1510 | 26（0.1.0-36 值，未重测） |

## 并行吞吐

| Handler | ns/op | B/op | allocs/op |
|---------|-------|------|-----------|
| StdoutHandler JSON (parallel) | 386 | 849 | 13 |

## 运行基准

```bash
go test -bench=. -benchmem -run='^$' ./...
# async 系基准的丢弃报告写 stderr;要干净读数用二进制直跑:
go test -c -o /tmp/m.test . && /tmp/m.test -test.bench='Async' -test.benchmem -test.run='^$' 2>/dev/null
```

Benchmarks vary by hardware. Use relative comparisons, not absolute values.
