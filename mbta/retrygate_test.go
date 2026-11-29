package mbta

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iuboy/mbta-go/core"
	"github.com/iuboy/mebsuta/internal/handlerkit"
	"github.com/stretchr/testify/require"
)

// retryGate 是 sendBatch 重试休眠的可控闸门（0.1.0-42）。
//
// 测试把 handler 的 retryAfter 换成闸门后，可以确定性地把 worker 停在
// "重试休眠中"并观察并发行为，而不是靠秒级 RetryDelay 真的等——后者
// 让三个用例占该包 95% 的耗时，并且只能靠固定 sleep 赌 worker 已到位。
//
// 信号通知不阻塞 worker：进入计数是事实源，notify 只是"有新进入"的
// 单槽信号（满了即丢弃）。带缓冲的阻塞发送会在 worker 多次进入休眠
// 后填满缓冲，把 worker 永久卡在信号发送上。
type retryGate struct {
	enteredN atomic.Int32
	notify   chan struct{}
	release  chan struct{}
	once     sync.Once
}

// newRetryGate 给 h 装上闸门，并在测试清理时放行——夹具的 Close 清理
// 先于本清理注册、后执行，所以被停住的 worker 不会让 Close 白等一个
// CloseTimeout 才退出。
func newRetryGate(t *testing.T, h *Handler) *retryGate {
	t.Helper()
	g := &retryGate{notify: make(chan struct{}, 1), release: make(chan struct{})}
	t.Cleanup(g.sleepNow)
	h.retryAfter = func(time.Duration) <-chan time.Time {
		g.enteredN.Add(1)
		select {
		case g.notify <- struct{}{}:
		default: // 已有未消费的信号：计数已可见，无需重复通知
		}
		ch := make(chan time.Time, 1)
		go func() {
			<-g.release
			ch <- time.Time{}
		}()
		return ch
	}
	return g
}

// waitEntered 阻塞到 worker 累计进入休眠 n 次。
func (g *retryGate) waitEntered(t *testing.T, n int32) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for g.enteredN.Load() < n {
		select {
		case <-g.notify:
		case <-deadline:
			t.Fatalf("worker entered the retry sleep %d time(s), want >= %d", g.enteredN.Load(), n)
		}
	}
}

// sleepNow 放行：所有挂起的休眠立即结束，之后进入的也立即结束。
// 幂等——测试可提前放行，清理再调一次也安全。
func (g *retryGate) sleepNow() { g.once.Do(func() { close(g.release) }) }

// newOfflineHandler 构造一个不拨号的 Handler（0.1.0-42），供只测
// 纯记账逻辑（handleResult、trackBatchSize、属性预过滤……）的用例
// 使用——这些代码路径不碰连接，此前却要走完整的 QUIC 握手
// （newLiveHandler），一个只调两次 handleResult 的用例为此付出约 2s。
//
// 装配范围 = NewHandler 中与连接无关的那部分：队列、上下文、错误槽位。
// 没有 conn：任何需要连接的方法（Handle 之后的发送、Close 的连接
// 清理）对离线 handler 都会走"无连接"分支，调用方不要依赖它们。
func newOfflineHandler(t *testing.T, mutate func(*Config)) *Handler {
	t.Helper()
	cfg := Config{
		Server:       "127.0.0.1:1", // 不会拨号：仅为通过 Validate
		AgentID:      "test-agent",
		FlushPeriod:  60 * time.Second,
		CloseTimeout: time.Second,
		MaxRetries:   2,
		RetryDelay:   100 * time.Millisecond,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	validated, err := cfg.Validate()
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	eh := handlerkit.NewErrorSlot(nil) // nil 槽位：离线用例不上报到 stderr
	h := &Handler{
		level:        handlerkit.NewLevelGate(validated.Level),
		cfg:          validated,
		connectMu:    &sync.Mutex{},
		queue:        handlerkit.NewQueue[*core.SignalRecord](validated.BufferSize, validated.ErrorTimeout, ctx, eh, "mbta"),
		flushCh:      make(chan chan struct{}),
		ctx:          ctx,
		cancel:       cancel,
		errorHandler: eh,
	}
	t.Cleanup(func() {
		cancel()
		_ = h.Close()
	})
	return h
}

// TestRetryAfter_ProductionDefaultIsRealTimer 钉住 retryAfter 的生产
// 语义（0.1.0-42）：NewHandler 构造的 handler 不设置该字段，等待必须
// 走真实定时器并尊重请求的时长——闸门只是同包测试的注入点，不能
// 让生产路径的 RetryDelay 变成 no-op。
func TestRetryAfter_ProductionDefaultIsRealTimer(t *testing.T) {
	h := newOfflineHandler(t, nil) // 经字段零值构造，与 NewHandler 一致
	require.Nil(t, h.retryAfter, "no handler constructor may install a gate")

	const d = 60 * time.Millisecond
	t0 := time.Now()
	select {
	case <-h.after(d):
		elapsed := time.Since(t0)
		require.GreaterOrEqual(t, elapsed, d-5*time.Millisecond, "timer fired early: %v", elapsed)
	case <-time.After(2 * time.Second):
		t.Fatal("default retryAfter never fired")
	}
}

// TestRetryAfter_GateOverridesTimer 钉住注入点确实生效：替换后同一调用
// 不再依赖真实时间（立即放行 → 立即返回）。
func TestRetryAfter_GateOverridesTimer(t *testing.T) {
	h := newOfflineHandler(t, nil)
	gate := newRetryGate(t, h)
	gate.sleepNow() // 先放行：之后进入的休眠立即结束
	t0 := time.Now()
	select {
	case <-h.after(30 * time.Second): // 名义 30s，不应真的等
		require.Less(t, time.Since(t0), time.Second)
	case <-time.After(2 * time.Second):
		t.Fatal("gated retryAfter did not return after release")
	}
}
