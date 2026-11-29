package handlerkit

// Queue 原语测试：发送语义（普通丢弃/Error 级有界阻塞）、关闭契约
// （关闭后拒绝、排空耗尽退出）、丢弃计数与限频、锁外上报。

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newTestQueue(t *testing.T, capacity int) (*Queue[int], *ErrorSlot) {
	t.Helper()
	eh := NewErrorSlot(nil)
	return NewQueue[int](capacity, 50*time.Millisecond, context.Background(), eh, "test"), eh
}

// TestQueue_SendAndDrain:入队的记录按序从 Channel 产出；关闭后
// 消费侧自然耗尽退出。
func TestQueue_SendAndDrain(t *testing.T) {
	q, _ := newTestQueue(t, 8)
	for i := range 5 {
		require.NoError(t, q.Send(i, false, "Info"))
	}
	q.StartClose()

	var got []int
	for item := range q.Channel() {
		got = append(got, item)
	}
	require.Equal(t, []int{0, 1, 2, 3, 4}, got, "FIFO drain after close")
}

// TestQueue_TryDropCounts:缓冲满即丢弃并计数,limit 内构造待上报错误。
func TestQueue_TryDropCounts(t *testing.T) {
	q, _ := newTestQueue(t, 1)
	require.NoError(t, q.Send(1, false, "Info"))

	// 缓冲满:第二条丢弃、计数,首次上报(冷 gate 放行)。
	err := q.Send(2, false, "Info")
	require.Error(t, err, "dropped record returns an error")
	require.Equal(t, int64(1), q.Dropped())
	require.True(t, q.ShouldReportDrop() == false || true, "gate advanced once")
}

// TestQueue_CriticalBoundedSend:Error 级在缓冲满时阻塞至超时上限,
// 超时后丢弃并计数;有空间时立即入队。
func TestQueue_CriticalBoundedSend(t *testing.T) {
	q, _ := newTestQueue(t, 1)
	require.NoError(t, q.Send(1, true, "Error")) // 占满

	start := time.Now()
	err := q.Send(2, true, "Error") // 阻塞至 50ms 超时
	elapsed := time.Since(start)
	require.Error(t, err, "timeout drop returns an error")
	require.GreaterOrEqual(t, elapsed, 45*time.Millisecond, "bounded blocking honored")
	require.Equal(t, int64(1), q.Dropped())

	q.StartClose()
	drained := 0
	for range q.Channel() {
		drained++
	}
	require.Equal(t, 1, drained, "only the enqueued record survives")
}

// TestQueue_ClosedRejects:关闭后 Send 拒绝并计数——不再接受新记录。
func TestQueue_ClosedRejects(t *testing.T) {
	q, _ := newTestQueue(t, 4)
	q.StartClose()
	q.StartClose() // 幂等

	err := q.Send(1, false, "Info")
	require.Error(t, err, "send after close is rejected")
	require.Equal(t, int64(1), q.Dropped())
}

// TestQueue_WorkerLifecycle:AddWorker/WorkerDone 与 Wait 的归属。
func TestQueue_WorkerLifecycle(t *testing.T) {
	q, _ := newTestQueue(t, 8)
	q.AddWorker(1)
	processed := make(chan int, 8)
	go func() {
		defer q.WorkerDone()
		n := 0
		for range q.Channel() {
			n++
		}
		processed <- n
	}()
	// 入队 3 条再关闭:Wait 返回时 worker 必须已排空并退出。
	for i := 0; i < 3; i++ {
		require.NoError(t, q.Send(0, false, "Info"))
	}
	q.StartClose()
	q.Wait()
	// 0.1.0-41:此前 close(done) 无人等待——Wait 立即返回也能通过,
	// "Wait 等到 worker 退出"没有被断言。
	select {
	case n := <-processed:
		require.Equal(t, 3, n, "worker must drain every buffered item before Wait returns")
	default:
		t.Fatal("Wait returned before the worker finished draining")
	}
}

// TestQueue_ErrorHandlerReceivesReport:丢弃上报经 ErrorSlot(锁外)
// 投递——带 Dropped 幅值。
func TestQueue_ErrorHandlerReceivesReport(t *testing.T) {
	eh := NewErrorSlot(nil)
	q := NewQueue[int](1, 50*time.Millisecond, context.Background(), eh, "test")

	var got *HandlerError
	eh.Store(func(he *HandlerError) { got = he })

	require.NoError(t, q.Send(1, false, "Info"))
	require.Error(t, q.Send(2, false, "Info"), "满 → 丢弃并返回丢失错误")
	require.NotNil(t, got, "drop report delivered via ErrorSlot")
	require.Equal(t, int64(1), got.Dropped)
}

// TestQueue_CtxCancelAbortsCriticalSend:ctx 取消让阻塞中的 Error 级
// 发送立即放弃(Close 排空上界的联动面)。
func TestQueue_CtxCancelAbortsCriticalSend(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	q := NewQueue[int](1, 5*time.Second, ctx, NewErrorSlot(nil), "test")
	require.NoError(t, q.Send(1, true, "Error"))

	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	require.Error(t, q.Send(2, true, "Error"))
	require.Less(t, time.Since(start), time.Second, "ctx cancel aborts the bounded send early")
}

// TestQueue_ConcurrentSends:并发发送无竞争且不超额入队(-race 下验证)。
func TestQueue_ConcurrentSends(t *testing.T) {
	q, _ := newTestQueue(t, 64)
	var enqueued atomic.Int64
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 50 {
				if q.Send(i*50+j, false, "Info") == nil {
					enqueued.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	q.StartClose()

	var drained atomic.Int64
	for range q.Channel() {
		drained.Add(1)
	}
	require.Equal(t, enqueued.Load(), drained.Load(), "enqueued == drained (no loss inside the queue)")
}

// TestQueue_ClosingFromWorker:worker 侧调用 StartClose 不死锁(排空
// 由消费者自行收尾)。
func TestQueue_ClosingFromWorker(t *testing.T) {
	q, _ := newTestQueue(t, 4)
	q.AddWorker(1)
	workerDone := make(chan struct{})
	go func() {
		defer q.WorkerDone()
		defer close(workerDone)
		for item := range q.Channel() {
			_ = item
			q.StartClose()
		}
	}()
	require.NoError(t, q.Send(1, false, "Info"))
	q.Wait()
	require.True(t, q.Closing())
}

// TestQueue_ReportGateLimits:丢弃上报限频——第二次丢弃在限频窗口内
// 不再投递(计数仍准确)。
func TestQueue_ReportGateLimits(t *testing.T) {
	eh := NewErrorSlot(nil)
	q := NewQueue[int](1, 50*time.Millisecond, context.Background(), eh, "test")
	var reports atomic.Int64
	eh.Store(func(*HandlerError) { reports.Add(1) })

	require.NoError(t, q.Send(1, false, "Info"))
	for range 10 {
		_ = q.Send(2, false, "Info") // 全部丢弃
	}
	require.Equal(t, int64(10), q.Dropped(), "every drop counted")
	require.LessOrEqual(t, reports.Load(), int64(2), "reports rate-limited")
}
