// 0.1.0-44 回归测试：prometheus 文法允许的 ':' 与前导 '_' 指标名必须
// 经确定性映射进 OTel 仪器名——此前这类 family 每轮创建仪器都失败，
// 永久无法导出且 Skipped() 不体现（实验复现）。
package prombridge

import (
	"context"
	"testing"
	"time"

	"github.com/iuboy/mebsuta/mebsutatest"
	"github.com/iuboy/mebsuta/telemetry"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
)

func TestBridge_ColonInstrumentNames(t *testing.T) {
	r := mebsutatest.NewOTLPReceiver()
	defer r.Close()
	no := false
	tel, err := telemetry.Start(context.Background(), telemetry.Config{
		ServiceName: "prombridge-colon",
		Endpoint:    r.URL(),
		Signals:     telemetry.Metrics,
		SetGlobal:   &no,
	})
	require.NoError(t, err)
	defer tel.Shutdown(context.Background())

	reg := prometheus.NewRegistry()
	reqs := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "jobs:done:total"}, []string{"kind"})
	lead := prometheus.NewGauge(prometheus.GaugeOpts{Name: "_leading_underscore"})
	reg.MustRegister(reqs, lead)

	b, err := Start(context.Background(), tel.MeterProvider(), reg, WithInterval(time.Hour))
	require.NoError(t, err)
	defer b.Close()

	reqs.WithLabelValues("a").Add(7)
	lead.Set(3)
	b.pollOnce(context.Background())
	require.NoError(t, tel.Shutdown(context.Background()))

	names := map[string]bool{}
	for _, m := range r.MetricFamilies() {
		names[m.Name] = true
	}
	require.True(t, names["jobs_done_total"],
		"colon family must be exported under a sanitized OTel name, got %v", names)
	require.True(t, names["x__leading_underscore"],
		"leading-underscore family must be exported, got %v", names)
	require.Empty(t, b.Skipped(), "sanitized families are bridged, not skipped")
}
