package handlerkit

// Queue 是各网络 handler（async/syslog/mbta/database）共享的有界队列
// 骨架（0.1.0-32，C2）：有界 channel、发送/关闭的读写锁互斥、丢弃
// 计数、丢弃上报限频、锁外上报纪律、关闭后的有界排空与 worker 归属。
// 此前四套各自实现同一骨架，缺陷（持锁上报死锁、丢弃漏计、排空
// 无上界）落在副本之间。
//
// 差异化逻辑——批处理、发送重试、Error/Audit 之外的级别策略——留在
// 各 handler（消费侧从 Channel() 取件）。

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Queue 是有界队列。T 为入队载荷（async 的记录快照、syslog 的帧、
// mbta 的 SignalRecord、database 的行）。
type Queue[T any] struct {
	ch       chan T
	sendMu   sync.RWMutex // 发送持读锁；CloseChannel 的 close(ch) 期间持写锁
	closing  atomic.Bool
	dropped  atomic.Int64
	dropGate RateGate // 丢弃上报限频：每秒至多一次
	eh       *ErrorSlot
	wg       sync.WaitGroup // worker 归属：AddWorker/Done，CloseDrain 等 Wait
	// errorTimeout 是 Error 级及以上记录在缓冲满时的有界阻塞时长。
	errorTimeout time.Duration
	// ctx 是宿主 handler 的生命周期 context：Send 的阻塞分支在 ctx
	// 取消时提前放弃（Close 的 cancel 让剩余排空立即成为 no-op）。
	ctx context.Context
	// component 是上报 HandlerError 的归属（"syslog"/"mbta"/...）——
	// 消费方可见契约,随宿主。
	component string
}

// NewQueue 创建容量为 capacity 的队列。errorTimeout 为 Error 级阻塞
// 发送的上界（<=0 取 DefaultErrorTimeout 语义的 1 秒）；ctx 为宿主
// 生命周期 context；eh 为错误槽位（nil 时丢弃一切上报）。
func NewQueue[T any](capacity int, errorTimeout time.Duration, ctx context.Context, eh *ErrorSlot, component string) *Queue[T] {
	if errorTimeout <= 0 {
		errorTimeout = time.Second
	}
	if eh == nil {
		eh = NewErrorSlot(nil)
	}
	return &Queue[T]{
		ch:           make(chan T, capacity),
		eh:           eh,
		wg:           sync.WaitGroup{},
		errorTimeout: errorTimeout,
		ctx:          ctx,
		component:    component,
	}
}

// AddWorker 登记 n 个 worker（消费 goroutine 归属；CloseDrain 等待）。
func (q *Queue[T]) AddWorker(n int) { q.wg.Add(n) }

// WorkerDone worker 退出时调用（defer）。
func (q *Queue[T]) WorkerDone() { q.wg.Done() }

// Channel 返回消费侧视图（worker range 用；关闭后自然耗尽退出）。
func (q *Queue[T]) Channel() <-chan T { return q.ch }

// Len 返回当前积压数（诊断面，非强一致）。
func (q *Queue[T]) Len() int { return len(q.ch) }

// Dropped 返回累计丢弃数。
func (q *Queue[T]) Dropped() int64 { return q.dropped.Load() }

// Closing 报告队列是否已进入关闭流程。
func (q *Queue[T]) Closing() bool { return q.closing.Load() }

// ShouldReportDrop 报告本次丢弃是否应上报（每秒至多一次）。
func (q *Queue[T]) ShouldReportDrop() bool { return q.dropGate.Allow() }

// Send 入队一条记录。level >= slog.LevelError 的记录获得以
// errorTimeout 为上界的阻塞发送（先试非阻塞——健康路径不付 timer
// 分配；尊重 ctx 取消）；其余级别非阻塞、满即丢弃。丢弃计数并按
// 限频上报（Send 内部完成计数与锁外上报——重入 Close 的用户回调
// 不会与读锁死锁）。返回 error 时记录已丢失；调用方一般原样透传。
//
// levelDesc 用于错误文本的级别描述（如 "Error"）。
func (q *Queue[T]) Send(item T, isCritical bool, levelDesc string) error {
	q.sendMu.RLock()
	if q.closing.Load() {
		q.sendMu.RUnlock()
		q.dropped.Add(1)
		return fmt.Errorf("queue closed, %s record dropped", levelDesc)
	}

	var he *HandlerError
	var err error
	if isCritical {
		he, err = q.sendBoundedLocked(item, levelDesc)
	} else {
		he, err = q.sendTryLocked(item, levelDesc)
	}
	q.sendMu.RUnlock()

	// 锁外上报：重入 Close 的用户 ErrorHandler 会取写锁，与仍持有的
	// 读锁死锁。
	if he != nil {
		q.eh.Report(he)
	}
	return err
}

// sendTryLocked 非阻塞入队；满即丢弃并构造待上报错误（未投递）。
// 调用方持有 sendMu 读锁。
func (q *Queue[T]) sendTryLocked(item T, levelDesc string) (*HandlerError, error) {
	select {
	case q.ch <- item:
		return nil, nil
	default:
		q.dropped.Add(1)
		err := fmt.Errorf("buffer full, %s record dropped (total dropped: %d)", levelDesc, q.dropped.Load())
		if !q.ShouldReportDrop() {
			return nil, err
		}
		return &HandlerError{
			Component: q.component, Operation: "send",
			Err: err, Dropped: q.dropped.Load(),
		}, err
	}
}

// sendBoundedLocked 以 errorTimeout 为上界阻塞入队。调用方持有
// sendMu 读锁。
func (q *Queue[T]) sendBoundedLocked(item T, levelDesc string) (*HandlerError, error) {
	select {
	case q.ch <- item:
		return nil, nil
	case <-q.ctx.Done():
		q.dropped.Add(1)
		return nil, fmt.Errorf("queue stopped, %s record dropped", levelDesc)
	default:
	}

	timer := time.NewTimer(q.errorTimeout)
	defer timer.Stop()
	select {
	case q.ch <- item:
		return nil, nil
	case <-q.ctx.Done():
		q.dropped.Add(1)
		return nil, fmt.Errorf("queue stopped, %s record dropped", levelDesc)
	case <-timer.C:
		q.dropped.Add(1)
		err := fmt.Errorf("buffer full timeout for %s record after %v, dropped (total dropped: %d)", levelDesc, q.errorTimeout, q.dropped.Load())
		if !q.ShouldReportDrop() {
			return nil, err
		}
		return &HandlerError{
			Component: q.component, Operation: "send",
			Err: err, Dropped: q.dropped.Load(),
		}, err
	}
}

// StartClose 进入关闭流程并关闭底层 channel（幂等；写锁排除在途
// 发送者）。worker 消费完 channel 内剩余记录后退出；调用方以
// Wait()（或带超时的等价形态）等待排空完成。
func (q *Queue[T]) StartClose() {
	if !q.closing.CompareAndSwap(false, true) {
		return
	}
	q.sendMu.Lock()
	close(q.ch)
	q.sendMu.Unlock()
}

// Wait 等待全部 worker（经 AddWorker 登记）退出。
func (q *Queue[T]) Wait() { q.wg.Wait() }

// NoteDrop 记录发生在队列之外的丢弃(如 worker 侧的发送失败),走同一
// 计数与限频上报口径——Dropped() 的单一事实源是 Queue。he 可为 nil
// (仅计数);非 nil 时按限频投递。
func (q *Queue[T]) NoteDrop(n int64, he *HandlerError) {
	q.dropped.Add(n)
	if he == nil || !q.ShouldReportDrop() {
		return
	}
	he.Dropped = q.dropped.Load()
	// 上报异步投递:调用方常在 worker goroutine 内,用户 ErrorHandler
	// 若重入宿主 Close,同步调用会以 wg.Wait 等待本 worker 而自死锁
	// (0.1.0-24 的教训)。限频已保证至多每秒一次,goroutine 开销可忽略;
	// 生命周期 = 回调自身,无泄漏面。
	go q.eh.Report(he)
}
