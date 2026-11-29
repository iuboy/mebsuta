package prombridge

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/iuboy/mebsuta/mebsutatest"
	"github.com/iuboy/mebsuta/telemetry"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"
)

// TestBridge_CountersAndGauges 面向捕获接收端驱动两轮轮询：counter 必须
// 桥接为单调累计值的每次轮询增量（而非再次输出原始累计值），gauge 按
// 最后写入胜出，histogram 必须被跳过并计入诚实健康计数。
func TestBridge_CountersAndGauges(t *testing.T) {
	r := mebsutatest.NewOTLPReceiver()
	defer r.Close()
	no := false
	tel, err := telemetry.Start(context.Background(), telemetry.Config{
		ServiceName: "prombridge-test",
		Endpoint:    r.URL(),
		Signals:     telemetry.Metrics,
		SetGlobal:   &no,
	})
	require.NoError(t, err)
	defer tel.Shutdown(context.Background())

	reg := prometheus.NewRegistry()
	reqs := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "svc_requests_total"}, []string{"route"})
	depth := prometheus.NewGauge(prometheus.GaugeOpts{Name: "svc_queue_depth"})
	lat := prometheus.NewHistogram(prometheus.HistogramOpts{Name: "svc_latency"})
	reg.MustRegister(reqs, depth, lat)

	b, err := Start(context.Background(), tel.MeterProvider(), reg, WithInterval(time.Hour))
	require.NoError(t, err)
	defer b.Close()

	// 第一个窗口：/api 加 2，gauge 置 7。
	reqs.WithLabelValues("/api").Add(2)
	depth.Set(7)
	lat.Observe(0.5)
	b.pollOnce(context.Background())

	// 第二个窗口：再加 3（累计 5），gauge 改写为 9。
	reqs.WithLabelValues("/api").Add(3)
	depth.Set(9)
	b.pollOnce(context.Background())

	require.NoError(t, tel.Shutdown(context.Background()))

	var counterDP, gaugeDP float64
	for _, m := range r.MetricFamilies() {
		switch m.Name {
		case "svc_requests_total":
			require.NotNil(t, m.GetSum(), "counter must bridge as a sum")
			dp := m.GetSum().GetDataPoints()
			require.Len(t, dp, 1)
			counterDP = dp[0].GetAsDouble()
			v, ok := mebsutatest.AttrValue(dp[0].Attributes, "route")
			require.True(t, ok, "route 属性必须存在")
			require.Equal(t, "/api", v, "route 属性")
		case "svc_queue_depth":
			require.NotNil(t, m.GetGauge(), "gauge must bridge as a gauge")
			dp := m.GetGauge().GetDataPoints()
			require.Len(t, dp, 1)
			gaugeDP = dp[0].GetAsDouble()
		case "svc_latency":
			require.FailNow(t, "histogram 必须被跳过，却得到 family %s", m.Name)
		}
	}
	require.Equal(t, 5.0, counterDP, "counter must bridge deltas to the full total")
	require.Equal(t, 9.0, gaugeDP, "gauge must be last-write-wins")
	require.Equal(t, map[string]int{"svc_latency": 2}, b.Skipped(), "skipped-health must count histogram observations")
}

// TestBridge_UntypedAndCounterReset:UNTYPED 指标必须经 GetUntyped 读取
// (GetGauge 对 untyped 恒读 0,B16);counter 重置(值变小)必须从头累计
// 而非导出负增量。
func TestBridge_UntypedAndCounterReset(t *testing.T) {
	r := mebsutatest.NewOTLPReceiver()
	defer r.Close()
	no := false
	tel, err := telemetry.Start(context.Background(), telemetry.Config{
		ServiceName: "prombridge-untyped", Endpoint: r.URL(),
		Signals: telemetry.Metrics, SetGlobal: &no,
	})
	require.NoError(t, err)
	defer tel.Shutdown(context.Background())

	reg := prometheus.NewRegistry()
	unt := prometheus.NewUntypedFunc(prometheus.UntypedOpts{Name: "svc_untyped"}, func() float64 { return 42 })
	reqs := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "svc_reset_total"}, nil)
	reg.MustRegister(unt, reqs)

	b, err := Start(context.Background(), tel.MeterProvider(), reg, WithInterval(time.Hour))
	require.NoError(t, err)
	defer b.Close()

	reqs.WithLabelValues().Add(5)
	b.pollOnce(context.Background())

	// counter 重置(CounterVec.Reset 模拟进程重启):从 1 重新累计。
	reqs.Reset()
	reqs.WithLabelValues().Add(1)
	b.pollOnce(context.Background())
	require.NoError(t, tel.Shutdown(context.Background()))

	var untypedVal, counterVal float64
	for _, m := range r.MetricFamilies() {
		switch m.Name {
		case "svc_untyped":
			require.NotNil(t, m.GetGauge(), "untyped must bridge as gauge (last-write)")
			untypedVal = m.GetGauge().GetDataPoints()[0].GetAsDouble()
		case "svc_reset_total":
			counterVal = m.GetSum().GetDataPoints()[0].GetAsDouble()
		}
	}
	require.Equal(t, 42.0, untypedVal, "untyped value read via GetUntyped, not 0")
	// OTel counter 累计两轮增量(5 + 1);若重置误算为负增量,
	// 第二轮会报 -4,总和为 1——6 证明重置后从头累计。
	require.Equal(t, 6.0, counterVal, "counter reset restarts from the new value, not negative delta")
}

// TestBridge_PrunesVanishedSeries:消失的 counter 序列与 histogram
// family 从 last/skipped 清除(U8)——标签基数churn(按 pod IP 打标签
// 的服务滚动一轮)不再让两张表无界增长。Gather 失败不修剪。
func TestBridge_PrunesVanishedSeries(t *testing.T) {
	r := mebsutatest.NewOTLPReceiver()
	defer r.Close()
	no := false
	tel, err := telemetry.Start(context.Background(), telemetry.Config{
		ServiceName: "prombridge-prune",
		Endpoint:    r.URL(),
		Signals:     telemetry.Metrics,
		SetGlobal:   &no,
	})
	require.NoError(t, err)
	defer tel.Shutdown(context.Background())

	reg := prometheus.NewRegistry()
	ca := prometheus.NewCounter(prometheus.CounterOpts{Name: "prune_a_total"})
	cb := prometheus.NewCounter(prometheus.CounterOpts{Name: "prune_b_total"})
	lat := prometheus.NewHistogram(prometheus.HistogramOpts{Name: "prune_latency"})
	reg.MustRegister(ca, cb, lat)

	b, err := Start(context.Background(), tel.MeterProvider(), reg, WithInterval(time.Hour))
	require.NoError(t, err)
	defer b.Close()

	ca.Add(1)
	cb.Add(2)
	lat.Observe(0.5)
	b.pollOnce(context.Background())

	b.mu.Lock()
	require.Len(t, b.last, 2, "both series tracked after the first poll")
	b.mu.Unlock()
	require.Equal(t, map[string]int{"prune_latency": 1}, b.Skipped())

	// prune_b_total 与 histogram family 从注册表消失。
	require.True(t, reg.Unregister(cb))
	require.True(t, reg.Unregister(lat))
	b.pollOnce(context.Background())

	b.mu.Lock()
	require.Len(t, b.last, 1, "vanished series must be pruned")
	_, ok := b.last["prune_a_total"]
	require.True(t, ok, "the surviving series must stay")
	b.mu.Unlock()
	require.Empty(t, b.Skipped(), "vanished histogram family must be pruned")

	// Gather 失败的那一轮不得修剪。
	failing := errorGatherer{err: context.Canceled}
	b2, err := Start(context.Background(), tel.MeterProvider(), failing, WithInterval(time.Hour))
	require.NoError(t, err)
	defer b2.Close()
	b2.mu.Lock()
	b2.last["stale_fp"] = 1
	b2.mu.Unlock()
	b2.pollOnce(context.Background())
	b2.mu.Lock()
	require.Len(t, b2.last, 1, "failed gather must not prune")
	b2.mu.Unlock()
}

// errorGatherer 是恒失败的 Gatherer(验证失败轮不修剪)。
type errorGatherer struct{ err error }

func (g errorGatherer) Gather() ([]*dto.MetricFamily, error) { return nil, g.err }

// TestBridge_NonFiniteCounterValues（0.1.0-41）:Prometheus counter 可以
// 被加成 NaN/Inf。delta = v - last 对 NaN 是 NaN、对 Inf 是 NaN(Inf-Inf),
// "v < last" 对二者都为 false——非有限增量此前原样进入 OTel 指标流。
// 下游按数值处理的消费方(告警、速率计算)会被一个 NaN 污染。非有限的
// 增量必须被跳过而不是发出。
func TestBridge_NonFiniteCounterValues(t *testing.T) {
	r := mebsutatest.NewOTLPReceiver()
	defer r.Close()
	no := false
	tel, err := telemetry.Start(context.Background(), telemetry.Config{
		ServiceName: "prombridge-nan", Endpoint: r.URL(), Signals: telemetry.Metrics, SetGlobal: &no,
	})
	require.NoError(t, err)
	defer tel.Shutdown(context.Background())

	reg := prometheus.NewRegistry()
	reqs := prometheus.NewCounter(prometheus.CounterOpts{Name: "nan_requests_total"})
	reg.MustRegister(reqs)

	b, err := Start(context.Background(), tel.MeterProvider(), reg, WithInterval(time.Hour))
	require.NoError(t, err)
	defer b.Close()

	reqs.Add(2)
	b.pollOnce(context.Background())
	reqs.Add(math.NaN()) // Prometheus 允许:counter 变成 NaN
	b.pollOnce(context.Background())
	reqs.Add(math.Inf(1)) // 再变成 +Inf:Inf - NaN
	b.pollOnce(context.Background())

	require.NoError(t, tel.Shutdown(context.Background()))
	for _, m := range r.MetricFamilies() {
		require.NotNil(t, m.GetSum())
		for _, dp := range m.GetSum().GetDataPoints() {
			require.False(t, math.IsNaN(dp.GetAsDouble()), "NaN must not be emitted to the OTel metric stream")
			require.False(t, math.IsInf(dp.GetAsDouble(), 0), "Inf must not be emitted to the OTel metric stream")
		}
	}
}
