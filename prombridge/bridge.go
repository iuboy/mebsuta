// Package prombridge 把 prometheus client_golang 指标导出到 OTel metric
// 管线（通常是对接 OTLP 端点的 mebsuta/telemetry 引导）。它存在的意义是
// 让组织内仅用 prometheus 的服务（mbta-go、wasat-dns、……）零改动插桩
// 即可接上 OTLP 通路。
//
// 保真度限制（有意为之）：counter 与 gauge 精确映射——counter 按
// 单调累计值的每次轮询增量（delta），gauge 按最后写入胜出记录。指标名
// 经确定性映射进 OTel 仪器名（otelInstrumentName：prometheus 允许的
// ':' 与前导 '_' 是 OTel 不接受的，映射保证这类 family 可导出）。
// histogram 与 summary 被跳过：OTel metric API 无法通过 Add/Record
// 忠实表达预聚合的桶计数，而合成回放的近似会破坏分布。histogram/
// summary 需要原生 OTel 插桩；本桥是 counter/gauge 存量资产的迁移路径。
//
// 用法：
//
//	tel, _ := telemetry.Start(ctx, telemetry.Config{...})
//	bridge, err := prombridge.Start(ctx, tel.MeterProvider(), promReg)
//	if err != nil { ... }
//	defer bridge.Close()
package prombridge

import (
	"context"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iuboy/mebsuta"
	dto "github.com/prometheus/client_model/go"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/iuboy/mebsuta/internal/handlerkit"
)

// DefaultPollInterval 是未设置 WithInterval 时的采集节奏。
const DefaultPollInterval = 30 * time.Second

// Bridge 轮询 prometheus Gatherer，并通过 OTel meter 重新发出其 counter/
// gauge。并发安全：Close 与 pollOnce 可并发调用；Close 停止轮询。
type Bridge struct {
	mp        metric.MeterProvider
	gatherer  promGatherer
	interval  time.Duration
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closed    atomic.Bool
	errorHPtr atomic.Pointer[mebsuta.ErrorHandler]
	// reportGate 限频错误上报:每秒至多一次(F6)。
	reportGate handlerkit.RateGate

	mu       sync.Mutex
	last     map[string]float64 // counter 指纹 → 上次累计值
	counters map[string]metric.Float64Counter
	gauges   map[string]metric.Float64Gauge
	skipped  map[string]int // family 名 → 被跳过的数据点数（histogram/summary）
}

// promGatherer 是 bridge 所需的 prometheus.Registry 的窄接口
// （Registry 实现了它；任何 Gatherer 也实现）。
type promGatherer interface {
	Gather() ([]*dto.MetricFamily, error)
}

// Option 配置一个 Bridge。
type Option func(*Bridge)

// WithInterval 设置采集节奏（默认 DefaultPollInterval）。
func WithInterval(d time.Duration) Option {
	return func(b *Bridge) {
		if d > 0 {
			b.interval = d
		}
	}
}

// WithErrorHandler 路由 bridge 内部失败（Gather 错误、仪器创建错误）。
// nil → mebsuta.DefaultErrorHandler()。
func WithErrorHandler(fn mebsuta.ErrorHandler) Option {
	return func(b *Bridge) {
		if fn != nil {
			b.errorHPtr.Store(&fn)
		}
	}
}

// Start 开始通过 mp 的 meter 轮询 g。返回的 Bridge 在 Close 之前持有一个
// goroutine。
func Start(ctx context.Context, mp metric.MeterProvider, g promGatherer, opts ...Option) (*Bridge, error) {
	if mp == nil {
		return nil, fmt.Errorf("prombridge: nil MeterProvider")
	}
	if g == nil {
		return nil, fmt.Errorf("prombridge: nil Gatherer")
	}
	b := &Bridge{
		mp:       mp,
		gatherer: g,
		interval: DefaultPollInterval,
		counters: make(map[string]metric.Float64Counter),
		gauges:   make(map[string]metric.Float64Gauge),
		last:     make(map[string]float64),
		skipped:  make(map[string]int),
	}
	eh := mebsuta.DefaultErrorHandler()
	b.errorHPtr.Store(&eh)
	for _, opt := range opts {
		opt(b)
	}
	b.ctx, b.cancel = context.WithCancel(ctx)

	b.wg.Add(1)
	go b.run()
	return b, nil
}

// Close 停止轮询并释放 goroutine。幂等。
func (b *Bridge) Close() {
	if b == nil || !b.closed.CompareAndSwap(false, true) {
		return
	}
	b.cancel()
	b.wg.Wait()
}

func (b *Bridge) run() {
	defer b.wg.Done()
	ticker := time.NewTicker(b.interval)
	defer ticker.Stop()
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-ticker.C:
			b.pollOnce(b.ctx)
		}
	}
}

// pollOnce 采集一次快照并重新发出。暴露给包内测试以做确定性验证。
func (b *Bridge) pollOnce(ctx context.Context) {
	families, err := b.gatherer.Gather()
	if err != nil {
		b.report(fmt.Errorf("prombridge: gather: %w", err))
		return
	}
	// U8：本轮出现过的 counter 序列指纹与 family 名。Gather 失败时
	// 不修剪——部分数据不可信，不能当作"消失"的证据。
	seenSeries := make(map[string]struct{})
	seenFamilies := make(map[string]struct{})
	for _, mf := range families {
		seenFamilies[mf.GetName()] = struct{}{}
		switch mf.GetType() {
		case dto.MetricType_COUNTER:
			for _, m := range mf.GetMetric() {
				v := m.GetCounter().GetValue()
				fp := fingerprint(mf.GetName(), m)
				seenSeries[fp] = struct{}{}
				// 非有限的 counter 值跳过（0.1.0-41）:Prometheus 允许 counter
				// 被加成 NaN/Inf,delta = v - last 对二者是 NaN,"v < last" 又
				// 对二者为 false——NaN 增量此前原样进入 OTel 指标流,污染
				// 下游的速率计算与告警(端到端实测)。不更新 last:下一个
				// 有限值仍与上一个有效值做差。
				if math.IsNaN(v) || math.IsInf(v, 0) {
					b.report(fmt.Errorf("prombridge: counter %s has a non-finite value (%v); sample skipped", mf.GetName(), v))
					continue
				}
				b.mu.Lock()
				delta := v - b.last[fp]
				if v < b.last[fp] {
					// counter 重置（进程重启、重注册）：从头累计而非
					// 导出负增量。
					delta = v
				}
				b.last[fp] = v
				ctr, ok := b.counters[mf.GetName()]
				b.mu.Unlock()
				if !ok {
					var err error
					ctr, err = b.meter().Float64Counter(otelInstrumentName(mf.GetName()))
					if err != nil {
						b.report(fmt.Errorf("prombridge: counter %s: %w", mf.GetName(), err))
						// 仪器创建失败的数据点计入 Skipped（0.1.0-44）：
						// 映射之后该路径理论上不可达（防御性），但一旦发生
						// 必须进入健康面而非只有限频上报。
						b.mu.Lock()
						b.skipped[mf.GetName()] += len(mf.GetMetric())
						b.mu.Unlock()
						continue
					}
					b.mu.Lock()
					b.counters[mf.GetName()] = ctr
					b.mu.Unlock()
				}
				ctr.Add(ctx, delta, metric.WithAttributes(labelAttrs(m.GetLabel())...))
			}
		case dto.MetricType_GAUGE, dto.MetricType_UNTYPED:
			for _, m := range mf.GetMetric() {
				// UNTYPED 走 GetUntyped：GetGauge 对 untyped 恒读 0。
				v := m.GetGauge().GetValue()
				if mf.GetType() == dto.MetricType_UNTYPED {
					v = m.GetUntyped().GetValue()
				}
				b.mu.Lock()
				g, ok := b.gauges[mf.GetName()]
				b.mu.Unlock()
				if !ok {
					var err error
					g, err = b.meter().Float64Gauge(otelInstrumentName(mf.GetName()))
					if err != nil {
						b.report(fmt.Errorf("prombridge: gauge %s: %w", mf.GetName(), err))
						// 同 counter：创建失败计入 Skipped（防御性，0.1.0-44）。
						b.mu.Lock()
						b.skipped[mf.GetName()] += len(mf.GetMetric())
						b.mu.Unlock()
						continue
					}
					b.mu.Lock()
					b.gauges[mf.GetName()] = g
					b.mu.Unlock()
				}
				g.Record(ctx, v, metric.WithAttributes(labelAttrs(m.GetLabel())...))
			}
		case dto.MetricType_HISTOGRAM, dto.MetricType_GAUGE_HISTOGRAM, dto.MetricType_SUMMARY:
			// 有意跳过——见包文档。
			b.mu.Lock()
			b.skipped[mf.GetName()] += len(mf.GetMetric())
			b.mu.Unlock()
		}
	}
	// U8：消失的序列/家族从 last/skipped 清除——标签基数churn（按
	// pod IP 打标签的服务滚动一轮）不再让两张表无界增长、陈旧指纹
	// 不再参与重置判定。counters/gauges 仪器表不修剪：OTel instrument
	// 与名字绑定，family 短暂消失后回归时复用同一 instrument 是正确
	// 行为，删除只浪费重建成本。
	b.mu.Lock()
	for fp := range b.last {
		if _, ok := seenSeries[fp]; !ok {
			delete(b.last, fp)
		}
	}
	for name := range b.skipped {
		if _, ok := seenFamilies[name]; !ok {
			delete(b.skipped, name)
		}
	}
	b.mu.Unlock()
}

// meter 把 bridge 的仪器归入同一个 instrumentation 名称之下。
func (b *Bridge) meter() metric.Meter {
	return b.mp.Meter("github.com/iuboy/mebsuta/prombridge")
}

// otelInstrumentName 把 prometheus 指标名映射为 OTel 仪器名（0.1.0-44）。
// OTel 仪器名只接受 [A-Za-z0-9_.-/] 且首字符必须是字母，而 prometheus
// 文法允许 ':'（recording rule 产物如 jobs:done:total 极常见）与前导
// '_'——这类 family 此前让 Float64Counter/Float64Gauge 每轮都失败，
// 永久无法导出且 Skipped() 不体现（实验复现）。映射是确定性的：非法
// 字符替换为 '_'，首字符非字母前置 "x_"；映射后仅剩 ASCII，按字节截断
// 安全。映射碰撞（"jobs:done" 与 "jobs_done"）经 SDK 去重合并为同一
// 仪器（实测返回同一实例、无错误）——两族数据合并投递，属可接受的
// 退化而非失败。last/counters/gauges 的缓存键仍是原始 family 名，
// 查表不受映射影响。
func otelInstrumentName(name string) string {
	out := []rune(name)
	for i, r := range out {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '_', r == '.', r == '-', r == '/':
		default:
			out[i] = '_'
		}
	}
	s := string(out)
	if s == "" || !isInstrumentNameStart(s[0]) {
		s = "x_" + s
	}
	if len(s) > 255 {
		s = s[:255]
	}
	return s
}

// isInstrumentNameStart 报告 c 是否可作为 OTel 仪器名的首字符（必须为
// 字母）。
func isInstrumentNameStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// labelAttrs 把 prometheus 标签对转换为 OTel 属性。
func labelAttrs(labels []*dto.LabelPair) []attribute.KeyValue {
	if len(labels) == 0 {
		return nil
	}
	attrs := make([]attribute.KeyValue, 0, len(labels))
	for _, lp := range labels {
		attrs = append(attrs, attribute.String(lp.GetName(), lp.GetValue()))
	}
	return attrs
}

// fingerprint 标识一个 family 中带标签的单条序列。
func fingerprint(name string, m *dto.Metric) string {
	if len(m.GetLabel()) == 0 {
		return name
	}
	parts := make([]string, 0, len(m.GetLabel()))
	for _, lp := range m.GetLabel() {
		parts = append(parts, lp.GetName()+"="+lp.GetValue())
	}
	sort.Strings(parts)
	return name + "{" + strings.Join(parts, ",") + "}"
}

// Skipped 按 family 名报告有多少数据点未被桥接——histogram/summary
// （有意跳过，见包文档）与仪器创建失败（防御性，0.1.0-44）都进入本
// 健康面。
func (b *Bridge) Skipped() map[string]int {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[string]int, len(b.skipped))
	for k, v := range b.skipped {
		out[k] = v
	}
	return out
}

func (b *Bridge) report(err error) {
	fn := b.errorHPtr.Load()
	if fn == nil {
		return
	}
	// 限频 + panic 恢复(F6):轮询 goroutine 里的用户回调若 panic 会
	// 杀死进程(MetricsHandler.metricsSafe 同款遏制);失败风暴不得
	// 1:1 放大为回调调用。
	if !b.reportGate.Allow() {
		return
	}
	func() {
		defer func() {
			if p := recover(); p != nil {
				fmt.Fprintf(os.Stderr, "prombridge: error handler panic recovered: %v\n", p)
			}
		}()
		(*fn)(&mebsuta.HandlerError{Component: "prombridge", Operation: "poll", Err: err})
	}()
}
