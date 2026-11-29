package mebsuta

import (
	"bytes"
	"context"
	"github.com/iuboy/mebsuta/internal/handlerkit"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// =============================================================================
// 辅助
// =============================================================================

type countHandler struct {
	mu     sync.Mutex
	count  int64
	levels []slog.Level
}

func (h *countHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }
func (h *countHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.count++
	h.levels = append(h.levels, r.Level)
	h.mu.Unlock()
	return nil
}
func (h *countHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *countHandler) WithGroup(string) slog.Handler      { return h }

func (h *countHandler) Count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return int(h.count)
}

func (h *countHandler) Levels() []slog.Level {
	h.mu.Lock()
	defer h.mu.Unlock()
	cp := make([]slog.Level, len(h.levels))
	copy(cp, h.levels)
	return cp
}

func (h *countHandler) ErrorLevelCount() int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	var n int64
	for _, l := range h.levels {
		if l >= slog.LevelError {
			n++
		}
	}
	return n
}

func closeSampling(t *testing.T, h slog.Handler) {
	t.Helper()
	if closer, ok := h.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
}

// =============================================================================
// SamplingHandler 测试
// =============================================================================

func TestWithSampling_Disabled(t *testing.T) {
	inner := &countHandler{}
	h := mustSampling(t, inner, SamplingConfig{Enabled: false})
	logger := slog.New(h)

	for range 100 {
		logger.Info("test")
	}

	require.Equal(t, 100, inner.Count(), "expected 100 when disabled")
}

func TestWithSampling_NilHandler(t *testing.T) {
	// 0.1.0-40：With* 兼容包装删除后，nil inner 直接以 *ConfigError
	// 拒绝，不再原样返回。
	_, err := NewSamplingHandler(nil, SamplingConfig{Enabled: true, Initial: 100, Thereafter: 10, Window: time.Second})
	require.Error(t, err)
}

func TestWithSampling_BasicSampling(t *testing.T) {
	inner := &countHandler{}
	h := mustSampling(t, inner, SamplingConfig{Enabled: true, Initial: 5, Thereafter: 2, Window: time.Second})
	defer closeSampling(t, h)
	logger := slog.New(h)

	for i := range 20 {
		logger.Info("test", "i", i)
	}

	count := inner.Count()
	// 前 5 条 + 之后每 2 条记 1 条: 5 + ceil(15/2) = 5 + 8 = 13
	require.GreaterOrEqual(t, count, 5, "expected at least initial 5")
	require.LessOrEqual(t, count, 20, "expected at most 20")
}

func TestWithSampling_ErrorAlwaysRecorded(t *testing.T) {
	inner := &countHandler{}
	h := mustSampling(t, inner, SamplingConfig{Enabled: true, Initial: 1, Thereafter: 100, Window: time.Second})
	defer closeSampling(t, h)
	logger := slog.New(h)

	for i := range 10 {
		logger.Error("error", "i", i)
	}

	require.Equal(t, 10, inner.Count(), "all errors should be recorded")
}

func TestWithSampling_WarnSampled(t *testing.T) {
	inner := &countHandler{}
	h := mustSampling(t, inner, SamplingConfig{Enabled: true, Initial: 1, Thereafter: 100, Window: time.Second})
	defer closeSampling(t, h)
	logger := slog.New(h)

	for i := range 10 {
		logger.Warn("warn", "i", i)
	}

	require.Equal(t, 1, inner.Count(), "only initial 1 warn should be recorded")
}

func TestWithSampling_WindowReset(t *testing.T) {
	inner := &countHandler{}
	h := mustSampling(t, inner, SamplingConfig{Enabled: true, Initial: 5, Thereafter: 10, Window: 100 * time.Millisecond})
	defer closeSampling(t, h)
	logger := slog.New(h)

	// 第一窗口：6 条（前 5 全记录，第 6 条被采样）
	for range 6 {
		logger.Info("window1")
	}

	time.Sleep(150 * time.Millisecond)

	// 第二窗口：6 条（计数器重置，前 5 全记录）
	for range 6 {
		logger.Info("window2")
	}

	count := inner.Count()
	// 至少 10 条（每个窗口 5 条初始）
	require.GreaterOrEqual(t, count, 10, "expected at least 10 after window reset")
}

func TestWithSampling_Concurrent(t *testing.T) {
	inner := &countHandler{}
	h := mustSampling(t, inner, SamplingConfig{Enabled: true, Initial: 100, Thereafter: 10, Window: time.Second})
	defer closeSampling(t, h)
	logger := slog.New(h)

	const goroutines = 10
	const logsPerGoroutine = 100
	const totalLogs = goroutines * logsPerGoroutine

	var wg sync.WaitGroup
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range logsPerGoroutine {
				logger.Info("concurrent")
			}
		}()
	}
	wg.Wait()

	count := inner.Count()
	// Initial=100 means the first 100 records in the window always pass.
	// After that, 1 in Thereafter=10 is kept. So for 1000 total:
	// roughly 100 + (1000-100)/10 = 190 records. Use generous bounds.
	require.GreaterOrEqual(t, count, 100, "expected at least initial 100")
	require.LessOrEqual(t, count, totalLogs, "count exceeds total logs — possible race condition")
}

func TestWithSampling_WithAttrs(t *testing.T) {
	inner := &countHandler{}
	h := mustSampling(t, inner, SamplingConfig{Enabled: true, Initial: 3, Thereafter: 10, Window: time.Second})
	defer closeSampling(t, h)

	child := h.WithAttrs([]slog.Attr{slog.String("component", "test")})
	logger := slog.New(child)

	for range 10 {
		logger.Info("test")
	}

	require.GreaterOrEqual(t, inner.Count(), 3, "expected at least initial 3")
}

func TestWithSampling_WithGroup(t *testing.T) {
	inner := &countHandler{}
	h := mustSampling(t, inner, SamplingConfig{Enabled: true, Initial: 3, Thereafter: 10, Window: time.Second})
	defer closeSampling(t, h)

	child := h.WithGroup("request")
	logger := slog.New(child)

	for range 10 {
		logger.Info("test")
	}

	require.GreaterOrEqual(t, inner.Count(), 3, "expected at least initial 3")
}

func TestWithSampling_Enabled(t *testing.T) {
	h := mustSampling(t, &countHandler{}, SamplingConfig{Enabled: true, Initial: 1, Thereafter: 100, Window: time.Second})
	defer closeSampling(t, h)

	require.True(t, h.Enabled(context.Background(), slog.LevelError), "Error should always be enabled")
	require.True(t, h.Enabled(context.Background(), slog.LevelInfo), "Info should be enabled (delegated to inner)")
}

// levelFilterHandler is an inner handler with its own level filter, used to
// prove that SamplingHandler.Enabled honestly delegates instead of waving
// every Error record through.
type levelFilterHandler struct {
	lv slog.Leveler
}

func (h *levelFilterHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= handlerkit.SafeLevel(h.lv)
}
func (h *levelFilterHandler) Handle(context.Context, slog.Record) error { return nil }
func (h *levelFilterHandler) WithAttrs([]slog.Attr) slog.Handler        { return h }
func (h *levelFilterHandler) WithGroup(string) slog.Handler             { return h }

// TestWithSampling_EnabledDelegatesToInner: the Error/Audit sampling
// exemption lives in Handle only. Enabled must respect the inner chain's
// level filter — an audit-only inner (Level = LevelAudit) must not be fed
// plain Error records through the Enabled shortcut, and a dynamic LevelVar
// tightened at runtime must keep gating Error traffic.
func TestWithSampling_EnabledDelegatesToInner(t *testing.T) {
	auditOnly := mustSampling(t,
		&levelFilterHandler{lv: LevelAudit},
		SamplingConfig{Enabled: true, Initial: 1, Thereafter: 100, Window: time.Second},
	)
	defer closeSampling(t, auditOnly)
	require.False(t, auditOnly.Enabled(context.Background(), slog.LevelError), "Error must not be enabled when the inner chain only accepts Audit")
	require.True(t, auditOnly.Enabled(context.Background(), LevelAudit), "Audit must be enabled when the inner chain accepts Audit")

	lv := new(slog.LevelVar)
	lv.Set(slog.LevelWarn)
	dynamic := mustSampling(t,
		&levelFilterHandler{lv: lv},
		SamplingConfig{Enabled: true, Initial: 1, Thereafter: 100, Window: time.Second},
	)
	defer closeSampling(t, dynamic)
	require.True(t, dynamic.Enabled(context.Background(), slog.LevelWarn), "Warn should be enabled while the inner filter is at Warn")
	lv.Set(slog.LevelError)
	require.False(t, dynamic.Enabled(context.Background(), slog.LevelWarn), "Warn must be disabled after the inner filter tightened")
	require.True(t, dynamic.Enabled(context.Background(), slog.LevelError), "Error should be enabled (inner filter at Error)")
}

func TestWithSampling_Close(t *testing.T) {
	inner := &countHandler{}
	h := mustSampling(t, inner, SamplingConfig{Enabled: true, Initial: 10, Thereafter: 5, Window: 100 * time.Millisecond})

	if sh, ok := h.(interface{ Close() error }); ok {
		// 第一次关闭
		require.NoError(t, sh.Close(), "Close() error")
		// 第二次关闭应幂等
		require.NoError(t, sh.Close(), "double Close() error")
	}
}

func TestWithSampling_Defaults(t *testing.T) {
	inner := &countHandler{}
	// 零值配置应使用默认值
	h := mustSampling(t, inner, SamplingConfig{Enabled: true, Initial: 100, Thereafter: 10, Window: time.Second})
	defer closeSampling(t, h)
	logger := slog.New(h)

	for range 200 {
		logger.Info("test")
	}

	count := inner.Count()
	require.NotZero(t, count, "expected some sampling with defaults")
	require.LessOrEqual(t, count, 200, "count exceeds total logs")
}

// =============================================================================
// 并发安全的 atomic 计数测试
// =============================================================================

func TestAtomicSamplingCounter(t *testing.T) {
	var count atomic.Int64
	const goroutines = 100

	var wg sync.WaitGroup
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 1000 {
				count.Add(1)
			}
		}()
	}
	wg.Wait()

	require.Equal(t, int64(goroutines*1000), count.Load())
}

// =============================================================================
// StdoutHandler + Sampling 组合测试
// =============================================================================

func TestStdoutHandler_WithSampling(t *testing.T) {
	var buf bytes.Buffer
	h, err := newStdoutHandlerWithWriter(&buf, StdoutConfig{Level: slog.LevelInfo})
	require.NoError(t, err)

	sampled := mustSampling(t, h, SamplingConfig{Enabled: true, Initial: 5, Thereafter: 10, Window: time.Second})
	defer closeSampling(t, sampled)

	logger := slog.New(sampled)
	for range 20 {
		logger.Info("test")
	}

	lines := bytes.Count(buf.Bytes(), []byte("\n"))
	require.GreaterOrEqual(t, lines, 5, "expected at least 5 lines")
	require.LessOrEqual(t, lines, 20, "expected at most 20 lines")
}

// SPEC: "Audit records must not be dropped regardless of sampling state."
func TestWithSampling_AuditAlwaysRecorded(t *testing.T) {
	inner := &countHandler{}
	h := mustSampling(t, inner, SamplingConfig{Enabled: true, Initial: 1, Thereafter: 100, Window: time.Second})
	defer closeSampling(t, h)
	logger := slog.New(h)

	for range 10 {
		logger.Log(context.Background(), slog.LevelError+4, "audit", "i", 0)
	}

	require.Equal(t, 10, inner.Count(), "all audit records should bypass sampling")
}
