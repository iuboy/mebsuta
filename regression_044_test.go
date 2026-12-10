// 0.1.0-44 回归测试：async group 前缀、ErrorHandler 重入 CloseAll 死锁、
// 丢弃观测聚合、errStopWalk 全局停止语义、JSON 预算的审计字段兜底。
// 每项测试对应审查报告的一个已复现条目。
package mebsuta

import (
	"context"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iuboy/mebsuta/mebsutatest"
	"github.com/stretchr/testify/require"
)

// TestAsyncHandler_GroupThenWithAttrs_RecordAttrsKeepGroup（0.1.0-44 回归）：
// WithGroup(g).With(pre) 视图上的记录属性必须落在 g 内。0.1.0-43 只修了
// 三段链 a→attrs→b；asyncAttrsHandler.Handle 硬编码空 group 使最简单的
// 两段形态丢失前缀——g.k 曾输出为 k（实验复现）。
func TestAsyncHandler_GroupThenWithAttrs_RecordAttrsKeepGroup(t *testing.T) {
	cap := mebsutatest.NewCaptureHandler()
	ah, err := NewAsyncHandler(cap, AsyncConfig{})
	require.NoError(t, err)

	h := ah.WithGroup("g").WithAttrs([]slog.Attr{slog.String("pre", "p")})
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(slog.Int("k", 1), slog.Group("h", slog.Int("x", 1)))
	require.NoError(t, h.Handle(context.Background(), r))
	require.NoError(t, CloseAll(ah))

	recs := cap.Records()
	require.Len(t, recs, 1)
	keys := map[string]bool{}
	for _, a := range recs[0].Attrs {
		keys[a.Key] = true
	}
	require.True(t, keys["g.k"], "record attr must carry the group path, got %v", keys)
	// 组属性以 KindGroup 原样保留（拍平发生在内层 handler），键必须是
	// "g.h"——修复前该键为裸 "h"。
	require.True(t, keys["g.h"], "nested group must keep the group path, got %v", keys)
	require.True(t, keys["g.pre"], "preset attr must keep its prefix, got %v", keys)
	require.False(t, keys["k"], "record attr must not fall back to the root")
	require.False(t, keys["h"], "nested group must not fall back to the root")
}

// TestErrorHandler_ReentrantCloseAllReturns（0.1.0-44 回归）：后台 worker
// 同步调用用户 ErrorHandler、回调里重入 CloseAll 时，Close 的 wg.Wait 在
// 等待回调所在的 worker——两边互等，永久死锁（实验复现）。报告改异步
// 派发后两条 CloseAll 都必须返回。
func TestErrorHandler_ReentrantCloseAllReturns(t *testing.T) {
	inner := &errCountHandler{} // 每条记录都失败 → 触发 process 错误上报
	ah, err := NewAsyncHandler(inner, AsyncConfig{})
	require.NoError(t, err)

	var reported sync.WaitGroup
	reported.Add(1)
	ah.(*AsyncHandler).SetErrorHandler(func(*HandlerError) {
		reported.Done()
		// 重入：以 wg.Wait 等待回调所在的 worker（修复前即死锁点）。
		_ = CloseAll(ah)
	})

	slog.New(ah).Info("trigger")
	waitWaitGroup(t, &reported, 2*time.Second, "error handler must be invoked")

	// 并发的第二个 CloseAll：回调里的那个与测试主 goroutine 的这个。
	// 修复前二者都卡死在 wg.Wait；超时即回归。
	var closed sync.WaitGroup
	closed.Add(1)
	go func() {
		defer closed.Done()
		_ = CloseAll(ah)
	}()
	waitWaitGroup(t, &closed, 5*time.Second, "CloseAll must return (re-entrant deadlock regression)")
}

// waitWaitGroup 在超时内等待 WaitGroup，超时即失败并转储 goroutine 栈
// （死锁类断言的可诊断形态）。
func waitWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, msg string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		buf := make([]byte, 1<<16)
		n := runtime.Stack(buf, true)
		t.Fatalf("%s (timed out after %v)\n%s", msg, timeout, buf[:n])
	}
}

// recMetrics44 记录 IncDroppedN 的累计幅值。
type recMetrics44 struct {
	dropped atomic.Int64
}

func (m *recMetrics44) ObserveHandle(time.Duration) {}
func (m *recMetrics44) IncError(string)             {}
func (m *recMetrics44) IncDroppedN(_ string, n int64) {
	m.dropped.Add(n)
}

// TestMetricsHandler_SumsAllDropCounters（0.1.0-44 回归）：丢弃观测必须
// 聚合链上全部 DroppedCounter——0.1.0-43 起 stdout/file 也实现该接口，
// 只跟踪一个时取哪个取决于选项顺序，缓冲型 handler 的丢弃曾被无关的
// stdout 计数遮蔽（实验复现：图 Dropped()=7 而 Prometheus 上为 0）。
func TestMetricsHandler_SumsAllDropCounters(t *testing.T) {
	g1 := &gatedHandler44{entered: make(chan struct{}), release: make(chan struct{})}
	g2 := &gatedHandler44{entered: make(chan struct{}), release: make(chan struct{})}
	defer func() {
		for _, g := range []*gatedHandler44{g1, g2} {
			select {
			case <-g.release:
			default:
				close(g.release)
			}
		}
	}()
	a1, err := NewAsyncHandler(g1, AsyncConfig{BufferSize: 1})
	require.NoError(t, err)
	a2, err := NewAsyncHandler(g2, AsyncConfig{BufferSize: 1})
	require.NoError(t, err)
	m := &recMetrics44{}
	lg, err := New(
		UseStdout(StdoutConfig{}),
		WithHandler(a1),
		WithHandler(a2),
		UseMetrics(m, "app"),
	)
	require.NoError(t, err)

	// 确定性占住两个 worker：第一条记录进 worker 并卡在 Handle 里。
	lg.Info("occupy")
	for _, g := range []*gatedHandler44{g1, g2} {
		select {
		case <-g.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("async worker never picked up the first record")
		}
	}
	// 此后每条记录在每个 async 里：1 条入缓冲、2 条溢出丢弃。
	for i := 0; i < 3; i++ {
		lg.Info("fill")
	}
	require.Eventually(t, func() bool {
		return m.dropped.Load() == 4
	}, 2*time.Second, 20*time.Millisecond,
		"metrics must see the drops of BOTH async handlers (graph says %d)", Dropped(lg.Handler()))
	require.Equal(t, Dropped(lg.Handler()), m.dropped.Load(),
		"metrics total must match the graph-wide Dropped()")
}

// gatedHandler44 卡住 async worker 以制造确定性丢弃。
type gatedHandler44 struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (h *gatedHandler44) Enabled(context.Context, slog.Level) bool { return true }
func (h *gatedHandler44) Handle(_ context.Context, _ slog.Record) error {
	h.once.Do(func() { close(h.entered) })
	<-h.release
	return nil
}
func (h *gatedHandler44) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *gatedHandler44) WithGroup(string) slog.Handler      { return h }

// TestAsyncHandler_FlushDuringCloseNeverFakeTimeout（0.1.0-44 回归）：
// Flush 与 Close 并发时不得返回假超时——Closing() 检查与 flushCh 发送
// 之间存在窗口，且 run 在 flushCh 与已关闭的 channel 之间随机选中后者
// 退出（done 永不被关闭）。Close 的排空契约覆盖该窗口，两处超时分支
// 在 Closing 为真时必须返回 nil。
func TestAsyncHandler_FlushDuringCloseNeverFakeTimeout(t *testing.T) {
	ctx := context.Background()
	rec := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	for range 10 {
		g := &gatedHandler44{entered: make(chan struct{}), release: make(chan struct{})}
		ah, err := NewAsyncHandler(g, AsyncConfig{BufferSize: 4})
		require.NoError(t, err)
		hs := ah.(*AsyncHandler)

		// 占住 worker：记录进 worker 并阻塞在 Handle，run 因此停在
		// processSnapshot——flushCh 发送挂起。
		require.NoError(t, hs.Handle(ctx, rec))
		<-g.entered

		flushErr := make(chan error, 1)
		go func() { flushErr <- hs.Flush(150 * time.Millisecond) }()
		close(g.release)                 // 释放 worker
		go func() { _ = CloseAll(ah) }() // StartClose 关闭 channel：run 在 flushCh 与 !ok 间随机选择

		select {
		case err := <-flushErr:
			require.NoError(t, err, "Flush during Close must not report a fake timeout")
		case <-time.After(5 * time.Second):
			t.Fatal("Flush did not return")
		}
	}
}

// TestWalkErrStopWalk_StopsSiblings（0.1.0-44 回归）：errStopWalk 必须
// 终止整棵图——fanout 的兄弟分支不再遍历（此前仅跳过本子树，"找到即停"
// 在 fanout 下不成立）。
func TestWalkErrStopWalk_StopsSiblings(t *testing.T) {
	var mu sync.Mutex
	var visited []string
	probe := func(name string) slog.Handler {
		return &namedProbe{name: name}
	}
	multi := safeMultiHandler([]slog.Handler{probe("a"), probe("b")}, SilentErrorHandler())

	_ = walkHandlers(multi, func(h slog.Handler) error {
		if p, ok := h.(*namedProbe); ok {
			mu.Lock()
			visited = append(visited, p.name)
			mu.Unlock()
			if p.name == "a" {
				return errStopWalk
			}
		}
		return nil
	})
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"a"}, visited, "sibling branch must not be visited after errStopWalk")
}

// namedProbe 是带名字的最小 handler（供遍历 visit 按名识别）。
type namedProbe struct {
	name string
}

func (h *namedProbe) Enabled(context.Context, slog.Level) bool  { return true }
func (h *namedProbe) Handle(context.Context, slog.Record) error { return nil }
func (h *namedProbe) WithAttrs([]slog.Attr) slog.Handler        { return h }
func (h *namedProbe) WithGroup(string) slog.Handler             { return h }

// TestJSONBudget_TruncatesAuditFields（0.1.0-44 回归）：预算兜底必须
// 覆盖审计契约字段——长 actor 曾让 AUDIT 行无视 MaxRecordBytes（实验
// 复现：600 字节 actor + 256 预算产出 733 字节的行），且消息被砍到空
// 也换不回合规。
func TestJSONBudget_TruncatesAuditFields(t *testing.T) {
	var buf lockedBuffer44
	h, err := newStdoutHandlerWithWriter(&buf, StdoutConfig{MaxRecordBytes: 256})
	require.NoError(t, err)

	slog.New(h).Log(context.Background(), LevelAudit, "login ok",
		"actor", strings.Repeat("a", 600), "event_type", "login")

	line := buf.String()
	require.NotEmpty(t, line)
	require.LessOrEqual(t, len(line), 256, "AUDIT line must honor MaxRecordBytes, got %d bytes", len(line))
	require.Contains(t, line, `"event_type":"login"`, "event_type must survive (small enough to fit)")
	require.Contains(t, line, `_truncated`, "the truncation marker must be present")
}

// lockedBuffer44 是加锁的缓冲（handler 并发写）。
type lockedBuffer44 struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer44) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer44) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
