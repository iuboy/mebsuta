package mebsuta

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iuboy/mebsuta/internal/handlerkit"
)

// SelfBufferedHandler 是自带异步缓冲的 handler 的标记接口。把这类
// handler 包进 AsyncHandler 会造成双重缓冲，在构造时即被拒绝。
type SelfBufferedHandler interface {
	SelfBuffered()
}

// asyncRecord 是 slog.Record 的异步副本。
// slog.Record 的 Attrs 只能迭代一次；必须在 Handle 中同步拷贝。
type asyncRecord struct {
	Time    time.Time
	Level   slog.Level
	Message string
	PC      uintptr
	Attrs   []slog.Attr
	inner   slog.Handler
	ctx     context.Context
}

// AsyncHandler 把日志写入委托给后台 goroutine。
// 不要包裹 syslog.Handler 或 database.Handler——它们自带异步机制。
type AsyncHandler struct {
	handlerCore
	inner   slog.Handler
	queue   *handlerkit.Queue[asyncRecord] // 有界缓冲：发送/关闭互斥、丢弃计数与上报限频都在 Queue 内
	flushCh chan chan struct{}             // Flush 信号：drain 当前缓冲后应答（0.1.0-43 起 mebsuta.Flush 覆盖异步缓冲）
	wg      sync.WaitGroup
	ctx     context.Context
	cancel  context.CancelFunc
	// processErrors 统计内层 handler 的 Handle 失败次数；errGate
	// 把它们的上报限制为每秒一次（见 shouldReportProcessError）。
	processErrors atomic.Int64
	errGate       handlerkit.RateGate // 处理错误上报限流（与 Queue 的丢弃限流独立）
	errorHandler  *handlerkit.ErrorSlot
}

// findSelfBuffered 检查 handler 图中是否含 SelfBufferedHandler,经
// walkHandlers 统一口径(unwrap 链 + fanout 展开 + 去重 + 深度上限)。
// fanout 内的自缓冲 handler(如多输出里混着 database/syslog handler)
// 同样会被发现——把这类链包进 AsyncHandler 正是双重缓冲检测要拦截
// 的形态。
func findSelfBuffered(h slog.Handler) bool {
	found := false
	_ = walkHandlers(h, func(x slog.Handler) error {
		if _, ok := x.(SelfBufferedHandler); ok {
			found = true
			return errStopWalk
		}
		return nil
	})
	return found
}

// NewAsyncHandler 把 inner 包进 AsyncHandler：缓冲记录并由后台
// goroutine 写出。装饰器构造的统一形态（0.1.0-26）：inner 为 nil、
// 双重缓冲（inner 图内含 SelfBufferedHandler）、配置非法时以
// *ConfigError 快速失败——不再有绕过错误链的静默降级。
func NewAsyncHandler(inner slog.Handler, cfg AsyncConfig) (slog.Handler, error) {
	if inner == nil {
		return nil, &ConfigError{Field: "UseAsync", Msg: "inner handler cannot be nil"}
	}
	if findSelfBuffered(inner) {
		return nil, &ConfigError{Field: "UseAsync", Msg: fmt.Sprintf("wrapping %T creates double-buffering", inner)}
	}
	validated, err := cfg.Validate()
	if err != nil {
		return nil, err
	}
	bufferSize := validated.BufferSize
	if bufferSize <= 0 {
		bufferSize = DefaultAsyncBufferSize
	}

	ctx, cancel := context.WithCancel(context.Background())
	eh := handlerkit.NewErrorSlot(DefaultErrorHandler())

	h := &AsyncHandler{
		handlerCore:  newHandlerCore(),
		inner:        inner,
		queue:        handlerkit.NewQueue[asyncRecord](bufferSize, validated.ErrorTimeout, ctx, eh, "async"),
		flushCh:      make(chan chan struct{}),
		ctx:          ctx,
		cancel:       cancel,
		errorHandler: eh,
	}
	h.wg.Add(1)
	go h.run()
	return h, nil
}

// Enabled 实现 slog.Handler。
func (h *AsyncHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

// Handle 实现 slog.Handler。关闭后的写入由队列拒绝：计入 Dropped()
// 并返回 error（0.1.0-26 统一契约）；缓冲满的丢弃同样以返回值可见
// （此前丢弃路径静默返回 nil）。
func (h *AsyncHandler) Handle(ctx context.Context, r slog.Record) error {
	return h.enqueueSnapshot(ctx, r, h.inner)
}

// enqueueSnapshot 剥离取消信号、物化属性快照并入队。AsyncHandler.Handle
// 与 asyncGroupHandler.Handle 共用：前者直接快照原记录，后者先经
// RecordWithGroupAttrs 应用 group 前缀与预设属性再快照。
func (h *AsyncHandler) enqueueSnapshot(ctx context.Context, r slog.Record, inner slog.Handler) error {
	// 剥离取消信号但保留值：记录可能比请求活得久（在 Close 的排空期
	// 间被缓冲），已取消的请求 ctx 会让感知 ctx 的内层 handler 丢弃
	// 最后的刷写。值被保留，因此源自 ctx 的属性仍然有效。永不可取消
	// 的 context（Done() == nil，如 Background）跳过包装——否则只是
	// 每条记录一次无意义的分配。
	if ctx.Done() != nil {
		ctx = context.WithoutCancel(ctx)
	}
	ar := asyncRecord{
		Time:    r.Time,
		Level:   r.Level,
		Message: r.Message,
		PC:      r.PC,
		inner:   inner,
		ctx:     ctx,
	}
	if n := r.NumAttrs(); n > 0 {
		// 预设副本容量：单靠 append 会在切片增长时反复扩容。
		ar.Attrs = make([]slog.Attr, 0, n)
	}
	r.Attrs(func(attr slog.Attr) bool {
		ar.Attrs = append(ar.Attrs, snapshotAsyncAttr(attr))
		return true
	})
	return h.sendRecordInner(ar)
}

// snapshotAsyncAttr 返回 attr，其中调用方拥有的可变内存已被拷贝。
// 持有 []byte 的 slog.Any 值会别名引用调用方的缓冲；记录可能比日志
// 调用活得久（缓冲至 Close 的排空期），复用字节切片的调用方（如池化
// 读缓冲）会在事后破坏已入队的记录。拷贝可堵住该漏洞。其他 KindAny
// 载荷（map、结构体、嵌套切片）仍是别名引用——在热路径上做完整深拷
// 贝超出了范围；持有这类值的调用方应在记录日志前通过 LogValuer 或
// 显式克隆做快照。
func snapshotAsyncAttr(attr slog.Attr) slog.Attr {
	attr.Value = attr.Value.Resolve()
	if attr.Value.Kind() != slog.KindAny {
		return attr
	}
	b, ok := attr.Value.Any().([]byte)
	if !ok {
		return attr
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	attr.Value = slog.AnyValue(cp)
	return attr
}

// shouldReportDrop 已随 0.1.0-35（队列迁移）删除：丢弃计数与限频
// 上报都在 handlerkit.Queue 内部完成。

func (h *AsyncHandler) sendRecordInner(ar asyncRecord) error {
	// 零值 Handler（未经 NewAsyncHandler 构造）的发送安全面：返回错误
	// 而非 panic——日志是基础设施，误用不该带倒进程（U5）。
	if h.queue == nil {
		return fmt.Errorf("async handler not initialized (use NewAsyncHandler)")
	}
	// 发送/关闭互斥（发送持读锁、StartClose 持写锁）、Error/Audit 级
	// 有界阻塞发送、丢弃计数与锁外限频上报都在 Queue 内（0.1.0-35，
	// C2）——锁外上报纪律与 filerotate.Writer（M4）相同：重入 Close
	// 的用户回调不会与读锁死锁。
	return h.queue.Send(ar, ar.Level >= slog.LevelError, ar.Level.String())
}

// WithAttrs 实现 slog.Handler。
func (h *AsyncHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &asyncAttrsHandler{
		AsyncHandler: h,
		attrs:        attrs,
		group:        "",
	}
}

// WithGroup 实现 slog.Handler。
func (h *AsyncHandler) WithGroup(name string) slog.Handler {
	return &asyncGroupHandler{
		AsyncHandler: h,
		group:        name,
		groupInner:   h.inner.WithGroup(name),
	}
}

// Close 实现 io.Closer。
//
// 先排空再取消：queue.StartClose() 让 run() 处理每条已缓冲记录
// （写锁排除所有在途发送者后关闭底层 channel），wg.Wait() 在最终写
// 完成后才返回。早先 cancel() 优先的顺序会让感知 ctx 的内层 handler
// 在排空期间看到已取消的 context 而丢弃最后一批。
//
// 并发落败的 Close（第二次 Close）仍会等待 wg：契约是 Close 只在它
// 之前接受的每条记录都被刷写后才返回。StartClose 幂等、wg.Wait 可
// 重入、cancel 容忍重复调用，两条路径收敛于同一收尾。
// 零值 Handler（未经 NewAsyncHandler 构造）无事可做，判空而非 panic（U5）。
func (h *AsyncHandler) Close() error {
	if h.queue != nil {
		h.queue.StartClose()
	}
	h.wg.Wait()
	if h.cancel != nil {
		h.cancel()
	}
	return nil
}

func (h *AsyncHandler) SetErrorHandler(fn ErrorHandler) {
	h.errorHandler.Store(fn)
}

func (h *AsyncHandler) unwrapHandler() slog.Handler {
	return h.inner
}

// Dropped 返回因缓冲溢出、超时丢弃与关闭后写入而丢失的记录总数
// （单一事实源是内部 Queue）。零值 Handler（未经 NewAsyncHandler
// 构造）返回 0 而非 panic（U5，0.1.0-43 补齐）。
func (h *AsyncHandler) Dropped() int64 {
	if h.queue == nil {
		return 0
	}
	return h.queue.Dropped()
}

// defaultAsyncFlushTimeout 用于 Flush 以 timeout <= 0 调用时（与
// syslog/mbta 的缺省一致）。
const defaultAsyncFlushTimeout = 5 * time.Second

// Flush 阻塞到当前缓冲全部写出（不关闭）。mebsuta.Flush 的图遍历
// 因此覆盖异步缓冲——此前它只识别 syslog/mbta 的 Flush，AsyncHandler
// 里的未刷记录对统一 Flush 不可见（0.1.0-43，实验复现：50 条入队后
// Flush 微秒级返回、下游收到 0 条）。已进入关闭流程时 no-op。
//
// 与 syslog 的 Flush 同语义：排空"已入队"的记录，flush 期间并发
// 入队的记录不保证包含。
//
// 0.1.0-44：与 Close 并发时不再返回假超时——Closing() 检查与 flushCh
// 发送之间存在窗口，Close 可在其间接管；且 run 在 flushCh 与已关闭的
// channel 之间随机选中后者退出，done 永不被关闭。Close 的契约保证
// 此前接受的记录全部刷写（或计入 Dropped）后才返回，两个超时分支在
// Closing() 为真时如实返回 nil。
func (h *AsyncHandler) Flush(timeout time.Duration) error {
	if h.queue == nil || h.queue.Closing() {
		return nil
	}
	if timeout <= 0 {
		timeout = defaultAsyncFlushTimeout
	}
	done := make(chan struct{})
	select {
	case h.flushCh <- done:
	case <-time.After(timeout):
		if h.queue.Closing() {
			return nil // Close 已接管排空：等待其完成契约，而非报假超时
		}
		return fmt.Errorf("mebsuta/async: flush timeout")
	}
	select {
	case <-done:
		return nil
	case <-time.After(timeout):
		if h.queue.Closing() {
			return nil // run 可能在 flushCh 与 !ok 之间选中后者退出
		}
		return fmt.Errorf("mebsuta/async: flush timeout")
	}
}

func (h *AsyncHandler) run() {
	defer h.wg.Done()
	for {
		select {
		case ar, ok := <-h.queue.Channel():
			if !ok {
				return
			}
			h.processSnapshot(ar)
		case done := <-h.flushCh:
			h.drainBufferForFlush(done)
		}
	}
}

// processSnapshot 重建 slog.Record 并分发（run 与 Flush 排空共用）。
func (h *AsyncHandler) processSnapshot(ar asyncRecord) {
	r := slog.NewRecord(ar.Time, ar.Level, ar.Message, ar.PC)
	r.AddAttrs(ar.Attrs...)
	h.processRecord(ar, r)
}

// drainBufferForFlush 排空当前缓冲后应答 Flush。channel 被关闭
// （Close 已接管）时也应答——等待中的 Flush 不因并发 Close 挂死。
func (h *AsyncHandler) drainBufferForFlush(done chan struct{}) {
	for {
		select {
		case ar, ok := <-h.queue.Channel():
			if !ok {
				close(done)
				return
			}
			h.processSnapshot(ar)
		default:
			close(done)
			return
		}
	}
}

// processRecord 带 panic 恢复地分发单条记录。safeMulti 的
// handleWithRecovery 只保护同步路径；当用户把第三方 handler 直接包进
// WithAsync 时，内层 panic 不能杀死后台 goroutine（以及整个进程）。
//
// 内层失败与缓冲丢弃同样限流（每秒一次上报，与 shouldReportDrop 同
// 节奏，但用独立的闸）：损坏的内层（磁盘满、连接断）会让每条缓冲
// 记录都失败，每条记录 1:1 上报会把一次突发放大为带锁 stderr 写入
// 风暴。该 goroutine 不持锁，上报天然在 sendMu 之外。
func (h *AsyncHandler) processRecord(ar asyncRecord, r slog.Record) {
	err := h.handleInner(ar, r)
	if err == nil {
		return
	}
	if total := h.shouldReportProcessError(); total > 0 {
		// 异步派发（0.1.0-44）：回调在独立 goroutine 运行——重入
		// CloseAll 的用户 ErrorHandler 曾以 wg.Wait 等待本 worker 而
		// 自死锁（实验复现；与 Queue.NoteDrop 的 0.1.0-24 教训同一
		// 口径）。限频已保证至多每秒一次，goroutine 开销可忽略。
		h.errorHandler.ReportAsync(&HandlerError{
			Component: "async",
			Operation: "process",
			Err:       fmt.Errorf("%v (total process errors: %d)", err, total),
		})
	}
}

// shouldReportProcessError 把内层写入失败的上报限制为每秒至多一次，
// 携带累计处理错误数。镜像 shouldReportDrop 但用独立闸（errGate 与
// dropGate 分离）：若混用，缓冲满洪峰会压制用户真正需要看到的内层
// 失败上报（或反过来）。
func (h *AsyncHandler) shouldReportProcessError() int64 {
	total := h.processErrors.Add(1)
	if !h.errGate.Allow() {
		return 0
	}
	return total
}

func (h *AsyncHandler) handleInner(ar asyncRecord, r slog.Record) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("inner handler panic recovered: %v", p)
		}
	}()
	return ar.inner.Handle(ar.ctx, r)
}

// asyncAttrsHandler 让预设属性穿越异步边界得以保留。group 记住本
// 视图生效的 group 路径：WithAttrs 在其上继续叠加（新属性带前缀），
// WithGroup 组合出新视图——此前 group 在此处断裂，链上更晚的
// WithGroup 只作用于记录属性，预设与记录属性的前缀错位（0.1.0-43
// 实验复现：WithGroup(a).WithAttrs(k).WithGroup(b) 的记录属性 x 曾
// 输出为 b.x，slog 官方语义是 a.b.x）。
type asyncAttrsHandler struct {
	*AsyncHandler
	attrs []slog.Attr
	group string // 本视图生效的 group 路径（"" = 根）
}

func (h *asyncAttrsHandler) Handle(ctx context.Context, r slog.Record) error {
	// 克隆而非修改调用方的记录（slog 契约）。fanout 路径可能让多个
	// handler 共享同一条记录；对原始记录 AddAttrs 会把预设属性泄漏
	// 给兄弟 handler。
	//
	// 记录属性按本视图的 group 路径加前缀（0.1.0-44）：h.attrs 在构造
	// 时已由 MergeAttrs 按 h.group 加过前缀，这里只需补记录属性——
	// 此前硬编码空 group，WithGroup(g).With(...) 视图上的记录属性
	// 全部丢失 g. 前缀（实验复现：g.k 曾输出为 k；0.1.0-43 只修了
	// 三段链 a→attrs→b，最简单的两段形态反而漏了）。
	grouped := handlerkit.RecordWithGroupAttrs(r, h.group, h.attrs)
	return h.AsyncHandler.Handle(ctx, grouped)
}

func (h *asyncAttrsHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &asyncAttrsHandler{
		AsyncHandler: h.AsyncHandler,
		attrs:        handlerkit.MergeAttrs(h.attrs, attrs, h.group),
		group:        h.group,
	}
}

func (h *asyncAttrsHandler) WithGroup(name string) slog.Handler {
	// slog：WithGroup("") 是 no-op——原样返回当前视图。
	if name == "" {
		return h
	}
	combined := name
	if h.group != "" {
		combined = h.group + "." + name
	}
	return &asyncGroupHandler{
		AsyncHandler: h.AsyncHandler,
		group:        combined,
		attrs:        h.attrs,
		groupInner:   h.inner.WithGroup(combined),
	}
}

// asyncGroupHandler 让预设属性与 group 前缀穿越异步边界得以保留。
type asyncGroupHandler struct {
	*AsyncHandler
	group      string
	attrs      []slog.Attr
	groupInner slog.Handler // 缓存的 WithGroup 结果，避免每次 Handle 分配
}

func (h *asyncGroupHandler) Handle(ctx context.Context, r slog.Record) error {
	// 用 RecordWithGroupAttrs 只给记录属性加 group 前缀，同时把预设
	// 属性（h.attrs）保留在根层级。这符合 slog 契约：在 WithGroup
	// 之前添加的属性不在 group 内。转发给未分组的 inner（h.inner）
	// 而非 h.groupInner，因为 RecordWithGroupAttrs 已手工应用了前缀。
	// 取消剥离与属性快照由共用的 enqueueSnapshot 完成——group 路径
	// 此前转发原始请求 ctx，导致感知 ctx 的内层 handler 丢弃 Close
	// 排空期间入队的记录（正是普通路径修复过的 bug）。关闭后的写入
	// 由队列统一拒绝并计数。
	grouped := handlerkit.RecordWithGroupAttrs(r, h.group, h.attrs)
	return h.AsyncHandler.enqueueSnapshot(ctx, grouped, h.inner)
}

func (h *asyncGroupHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &asyncAttrsHandler{
		AsyncHandler: h.AsyncHandler,
		attrs:        handlerkit.MergeAttrs(h.attrs, attrs, h.group),
		group:        h.group,
	}
}

func (h *asyncGroupHandler) WithGroup(name string) slog.Handler {
	// slog：WithGroup("") 是 no-op——原样返回 h 可避免尾部带点的
	// group（"a" + "" + "." 得到 "a."）。与 AttrsSub/GroupSub 及
	// contractJSONHandler 的先例一致。
	if name == "" {
		return h
	}
	// 拼接到空 group 上不得产生前导带点的 group
	// （"" + "." + name = ".name"）。
	combined := name
	if h.group != "" {
		combined = h.group + "." + name
	}
	return &asyncGroupHandler{
		AsyncHandler: h.AsyncHandler,
		group:        combined,
		attrs:        h.attrs,
		groupInner:   h.inner.WithGroup(combined),
	}
}

// unwrapHandler 返回带 group 前缀的内层 handler，使 CloseAll 能正确
// 穿过 group 层。从 AsyncHandler 继承的 unwrapHandler 返回 h.inner，
// 会跳过 group 包装。
func (h *asyncGroupHandler) unwrapHandler() slog.Handler {
	return h.groupInner
}

var (
	_ slog.Handler     = (*AsyncHandler)(nil)
	_ slog.Handler     = (*asyncAttrsHandler)(nil)
	_ slog.Handler     = (*asyncGroupHandler)(nil)
	_ io.Closer        = (*AsyncHandler)(nil)
	_ handlerUnwrapper = (*AsyncHandler)(nil)
	_ handlerUnwrapper = (*asyncAttrsHandler)(nil)
	_ handlerUnwrapper = (*asyncGroupHandler)(nil)
)
