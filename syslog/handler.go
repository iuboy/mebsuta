package syslog

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iuboy/mebsuta"
	"github.com/iuboy/mebsuta/internal/attrutil"
	"github.com/iuboy/mebsuta/internal/handlerkit"
	"github.com/iuboy/mebsuta/internal/textutil"
)

const (
	maxRetries             = 5
	writeTimeout           = 3 * time.Second
	dialerTimeout          = 5 * time.Second
	reconnectCheckInterval = 5 * time.Second // 独立于 RetryDelay，避免频繁唤醒
	maxHostnameLength      = 255
	defaultBufferSize      = 1000
	maxBufferSize          = 10000
	maxMsgSize             = 4 * 1024
	maxReconnectDelay      = 5 * time.Minute
	maxBackoffExp          = 20

	// RFC5424 structured-data 预算。结构化路径直接从记录属性构建 SD
	//（attrutil 的条数/大小上限只作用于 JSON
	// 路径），没有这些边界，单条攻击者可控属性就可能
	// 产出数 MB 的帧。
	maxSDParams     = 128       // 每个 SD-ELEMENT 的 PARAM 数上限
	maxSDNameLen    = 32        // RFC5424：SD-NAME 为 1*32 PRINTUSASCII
	maxSDValueBytes = 4 * 1024  // 单个 PARAM-VALUE
	maxSDBudget     = 32 * 1024 // SD-ELEMENT 总字节数
	// sdMaxGroupDepth 限制 SD 组展平深度；与 attrutil 的 maxFlattenDepth 一致，
	// 自引用的 LogValuer→组链才不会无限递归。
	sdMaxGroupDepth = 16
	// maxMarshalEchoBytes 限制 marshal 失败错误报告中回显的
	// 原始消息长度。无界回显会让单条超长/
	// 病态记录经 ReportError 淹没 stderr
	//（根包 fallbackEntry 以 1024 采用同一思路）。
	maxMarshalEchoBytes = 512
	// sdTruncationMark 是省略标记专用的保留 PARAM-NAME；
	// 清洗后同名用户参数会被跳过（计入计数）。
	sdTruncationMark = "_truncated"
	// rfc5424TimeLayout 是固定 6 位小数的 RFC3339——RFC5424 的
	// TIME-SECFRAC 至多 6 位，RFC3339Nano 会输出到 9 位，
	// 严格的接收端会拒绝该帧。
	rfc5424TimeLayout = "2006-01-02T15:04:05.000000Z07:00"

	// closeDrainTimeout 限制 Close 等待后台队列
	// 刷出缓冲消息的时长，超时即取消并丢弃剩余部分。
	// 若无上限，黑洞对端（每条消息 3s 写超时 ×
	// 10000 条缓冲）可能拖住 Close 数小时。
	closeDrainTimeout = 10 * time.Second

	// defaultFlushTimeout 用于 Flush 以 timeout <= 0 调用时。
	defaultFlushTimeout = 5 * time.Second
)

var spaceRe = regexp.MustCompile(`\s+`)

// Handler 将日志记录写入 syslog 服务，内置缓冲、TLS 支持与自动重连。
type Handler struct {
	level            handlerkit.LevelGate
	cfg              Config
	reconnectEnabled bool // 构造时从 cfg.Reconnect *bool 解析
	conn             net.Conn
	connMu           sync.RWMutex
	dialer           net.Dialer
	tlsCfg           *tls.Config
	hostname         string
	queue            *handlerkit.Queue[[]byte]
	// drainDone 由赢得 closing CAS 的那个 Close 在其排空与
	// 连接清理完成后关闭；落败的 Close 在其上等待，因此
	// 第二个 Close 也只在 handler 完全落定后返回。
	// 在 NewHandler 发布前写入一次——无并发访问。
	drainDone      chan struct{}
	flushCh        chan chan struct{}
	wg             sync.WaitGroup
	ctx            context.Context
	cancel         context.CancelFunc
	closing        atomic.Bool
	attrDropWarned atomic.Bool // RFC3164 属性丢弃的一次性告警
	// reportGate 限频队列外的连接/marshal 类上报（0.1.0-43）：对端
	// 拒连时每条消息曾触发至多 2 次 reconnect 上报（实测 1000 条
	// → 1999 次回调）；丢弃上报的限频在 Queue 内，本闸覆盖其余
	// 逐条路径。
	reportGate handlerkit.RateGate
	// writeGate 由测试注入（生产恒 nil）：worker 在写出前阻塞，
	// 供饱和/并发关闭类用例做确定性编排。park 发生在取 connMu
	// 之前，不阻塞并发的 reconnect/disconnect；尊重 ctx 取消——
	// Close 排空超时后 cancel 能解开被卡住的 worker。
	writeGate    chan struct{}
	location     *time.Location
	errorHandler *handlerkit.ErrorSlot
}

// NewHandler 创建连接到 cfg 所指定 syslog 服务的 Handler。
func NewHandler(cfg Config) (*Handler, error) {
	cfg, err := cfg.Validate()
	if err != nil {
		return nil, fmt.Errorf("mebsuta/syslog: %w", err)
	}
	bufferSize := cfg.BufferSize
	if bufferSize <= 0 {
		bufferSize = defaultBufferSize
	} else if bufferSize > maxBufferSize {
		bufferSize = maxBufferSize
	}

	hostname, err := generateHostname(cfg.StaticHost)
	if err != nil {
		return nil, fmt.Errorf("mebsuta/syslog: %w", err)
	}

	loc, err := time.LoadLocation(cfg.TimeZone)
	if err != nil {
		handlerkit.ReportError(mebsuta.DefaultErrorHandler(), &mebsuta.HandlerError{Component: "syslog", Operation: "init", Err: fmt.Errorf("invalid timezone %q, using UTC: %w", cfg.TimeZone, err)})
		loc = time.UTC
	}

	ctx, cancel := context.WithCancel(context.Background())

	// errorHandler 先建:queue 与 handler 共享同一错误槽位——
	// SetErrorHandler 对丢弃上报(queue.NoteDrop)同样生效。
	errorHandler := handlerkit.NewErrorSlot(mebsuta.DefaultErrorHandler())
	h := &Handler{
		level:            handlerkit.NewLevelGate(cfg.Level),
		cfg:              cfg,
		reconnectEnabled: cfg.Reconnect != nil && *cfg.Reconnect,
		dialer:           net.Dialer{Timeout: dialerTimeout},
		hostname:         hostname,
		queue:            handlerkit.NewQueue[[]byte](bufferSize, cfg.ErrorTimeout, ctx, errorHandler, "syslog"),
		flushCh:          make(chan chan struct{}),
		drainDone:        make(chan struct{}),
		ctx:              ctx,
		cancel:           cancel,
		location:         loc,
		errorHandler:     errorHandler,
	}

	if cfg.TLS != nil {
		// F5:套件白名单删除(Go 默认集是安全面且随版本演进,硬编码
		// 白名单会让现代套件无法随升级启用);MinVersion TLS 1.2、私有
		// CA 与 mTLS 由 LoadTLSConfig 统一提供。
		tlsCfg, err := mebsuta.LoadTLSConfig(*cfg.TLS)
		if err != nil {
			return nil, fmt.Errorf("mebsuta/syslog: %w", err)
		}
		h.tlsCfg = tlsCfg
		if cfg.TLS.InsecureSkipVerify {
			handlerkit.ReportError(mebsuta.DefaultErrorHandler(), &mebsuta.HandlerError{Component: "syslog", Operation: "init", Err: fmt.Errorf("TLS certificate verification is disabled (InsecureSkipVerify=true) — connection is vulnerable to man-in-the-middle attacks")})
		}
	}

	if cfg.Network == "udp" {
		handlerkit.ReportError(mebsuta.DefaultErrorHandler(), &mebsuta.HandlerError{Component: "syslog", Operation: "init", Err: fmt.Errorf("UDP transport sends logs in plaintext without delivery guarantees — consider using TCP with TLS for production use")})
	}

	if err := h.connect(); err != nil {
		cancel()
		return nil, fmt.Errorf("mebsuta/syslog: initial connection failed: %w", err)
	}

	h.queue.AddWorker(1)
	h.wg.Add(1)
	go h.processQueue()

	return h, nil
}

// Enabled 实现 slog.Handler。
func (h *Handler) Enabled(_ context.Context, level slog.Level) bool {
	return h.level.Enabled(level)
}

// Handle 实现 slog.Handler。
func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	// 零值 Handler（U5）：未经 NewHandler 构造时 location/queue 等
	// 全部缺席，formatMessage 的 nil 时区就会 panic——统一在入口
	// 返回未初始化错误，误用不带倒进程。
	if h.queue == nil {
		return fmt.Errorf("mebsuta/syslog: handler not initialized (use NewHandler)")
	}
	if h.closing.Load() {
		// 关闭后的写入与 async handler 同契约返回 error 并计数
		// (0.1.0-26 统一:此前返回 nil,调用方无从感知丢失)。
		h.queue.NoteDrop(1, nil)
		return fmt.Errorf("mebsuta/syslog: handler closed, log dropped")
	}

	entry := recordToLogEntry(r)
	msg := h.formatMessage(entry)
	data := []byte(msg)
	return h.safeSend(data, r.Level)
}

// SetLevel 运行时热调级别（0.1.0-14）。仅当构造期 Level 传入
// *slog.LevelVar 时生效并返回 true；固定级别返回 false（进入
// mebsuta.SetLevel 的 skipped 诚实面）。
func (h *Handler) SetLevel(level slog.Level) bool {
	return h.level.Set(level)
}

// Close 实现 io.Closer。
//
// 排空缓冲至多 closeDrainTimeout：黑洞对端让每条
// 缓冲消息付出一次 3s 写超时，无界排空可能
// 阻塞 Close（进而阻塞进程退出）数小时。超时时
// 剩余消息被丢弃并上报。
func (h *Handler) Close() error {
	if !h.closing.CompareAndSwap(false, true) {
		// 另一个 Close 正在运行（或已完成）：等待——上界为第一个
		// Close 自身遵守的同一 closeDrainTimeout——而不是在
		// 缓冲可能仍在排空时返回，调用方才能依赖
		// Close 意味着“完全落定”。幂等待：drainDone
		// 恰好由 CAS 胜者关闭一次。零值 Handler
		//（未经 NewHandler 构造）没有 drainDone，也没有可等的
		// 意义，立即返回。
		drainDone := h.drainDone
		if drainDone != nil {
			select {
			case <-drainDone:
			case <-time.After(closeDrainTimeout):
				// 第一个 Close 自持有上界；此分支只是
				// 防止卡死的排空永久阻塞调用方。
			}
		}
		return nil
	}
	if h.drainDone != nil {
		defer close(h.drainDone)
	}

	// 零值 Handler（未经 NewHandler 构造）的关闭安全面（U5）：queue
	// 缺席时无事可做，判空而非 panic。
	if h.queue != nil {
		// Queue.StartClose(写锁排除在途发送者)取代手写 sendMu+close。
		h.queue.StartClose()
	}

	drained := make(chan struct{})
	go func() {
		h.wg.Wait()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(closeDrainTimeout):
		if h.queue != nil {
			remaining := h.queue.Len()
			if h.cancel != nil {
				// writeWithRetry 的 ctx 门控让剩余消息成为 no-op
				h.cancel()
			}
			select {
			case <-drained:
			case <-time.After(closeDrainTimeout):
				// 宽限上界：processQueue 可能卡在用户 ErrorHandler 重入
				// Close 的调用栈里（wg.Wait 等待自身 goroutine），cancel
				// 无法中断它——放弃等待；该调用栈返回后 goroutine 自行
				// 退出，不构成泄漏。此前这里无上界，重入场景会永久挂死
				// 调用方（0.1.0-24 修复）。
			}
			if remaining > 0 {
				h.queue.NoteDrop(int64(remaining), &mebsuta.HandlerError{Component: "syslog", Operation: "close", Err: fmt.Errorf("close drain timed out after %v: %d buffered records dropped", closeDrainTimeout, remaining)})
			}
		}
	}
	if h.cancel != nil {
		h.cancel()
	}

	h.connMu.Lock()
	if h.conn != nil {
		if err := h.conn.Close(); err != nil {
			h.errorHandler.Report(&mebsuta.HandlerError{Component: "syslog", Operation: "connect", Err: fmt.Errorf("close old connection in connect: %w", err)})
		}
		h.conn = nil
	}
	h.connMu.Unlock()

	return nil
}

// Flush 排空全部缓冲消息，不关闭连接。
func (h *Handler) Flush(timeout time.Duration) error {
	if h.closing.Load() {
		return nil
	}
	if timeout <= 0 {
		timeout = defaultFlushTimeout
	}
	done := make(chan struct{})
	select {
	case h.flushCh <- done:
	case <-time.After(timeout):
		return fmt.Errorf("mebsuta/syslog: flush timeout")
	}
	select {
	case <-done:
		return nil
	case <-time.After(timeout):
		return fmt.Errorf("mebsuta/syslog: flush timeout")
	}
}

func (h *Handler) drainBuffer() {
	for {
		select {
		case msg, ok := <-h.queue.Channel():
			if !ok {
				return
			}
			h.writeWithRetry(msg)
		default:
			return
		}
	}
}

// WithAttrs 实现 slog.Handler。
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &handlerkit.AttrsSub{Parent: h, Attrs: attrs}
}

// WithGroup 实现 slog.Handler。
func (h *Handler) WithGroup(name string) slog.Handler {
	return &handlerkit.GroupSub{Parent: h, Group: name}
}

// SetErrorHandler 在运行时更新错误处理器。它实现
// mebsuta.ErrorHandlerSetter，WithErrorHandler 得以传播到本
// handler（仅包内的 setErrorhandler 从其他
// 包无法触达）。
// Dropped 返回因缓冲满（或 Close 有界排空期间）而丢弃的
// 记录总数——供 mebsuta.DroppedCounter 探针使用。零值 Handler
// （未经 NewHandler 构造）返回 0 而非 panic（U5，0.1.0-44 补齐）。
func (h *Handler) Dropped() int64 {
	if h.queue == nil {
		return 0
	}
	return h.queue.Dropped()
}

func (h *Handler) SetErrorHandler(fn mebsuta.ErrorHandler) {
	h.errorHandler.Store(fn)
}

func (h *Handler) dialLocked() (net.Conn, error) {
	var conn net.Conn
	var err error
	if h.tlsCfg != nil {
		conn, err = tls.DialWithDialer(&h.dialer, h.cfg.Network, h.cfg.Address, h.tlsCfg)
	} else {
		conn, err = h.dialer.Dial(h.cfg.Network, h.cfg.Address)
	}
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		if err := tc.SetKeepAlive(true); err != nil {
			if h.reportGate.Allow() {
				h.errorHandler.Report(&mebsuta.HandlerError{Component: "syslog", Operation: "connect", Err: fmt.Errorf("set keep-alive: %w", err)})
			}
		} else if err := tc.SetKeepAlivePeriod(3 * time.Minute); err != nil {
			if h.reportGate.Allow() {
				h.errorHandler.Report(&mebsuta.HandlerError{Component: "syslog", Operation: "connect", Err: fmt.Errorf("set keep-alive period: %w", err)})
			}
		}
	}
	return conn, nil
}

func (h *Handler) connect() error {
	h.connMu.Lock()
	defer h.connMu.Unlock()

	conn, err := h.dialLocked()
	if err != nil {
		return err
	}

	if h.conn != nil {
		if err := h.conn.Close(); err != nil {
			h.errorHandler.Report(&mebsuta.HandlerError{Component: "syslog", Operation: "connect", Err: fmt.Errorf("close old connection in connect: %w", err)})
		}
	}
	h.conn = conn
	return nil
}

func (h *Handler) reconnect() {
	h.connMu.Lock()
	defer h.connMu.Unlock()
	if h.closing.Load() {
		return
	}

	conn, err := h.dialLocked()
	if err != nil {
		// 限频上报（0.1.0-43）：断连期间每条消息都走到这里，1:1
		// 上报曾实测放大为 1999 次回调/千条。
		if h.reportGate.Allow() {
			h.errorHandler.Report(&mebsuta.HandlerError{Component: "syslog", Operation: "reconnect", Err: fmt.Errorf("reconnect failed: %w", err)})
		}
		return
	}

	if h.conn != nil {
		if closeErr := h.conn.Close(); closeErr != nil {
			if h.reportGate.Allow() {
				h.errorHandler.Report(&mebsuta.HandlerError{Component: "syslog", Operation: "reconnect", Err: fmt.Errorf("close old connection in reconnect: %w", closeErr)})
			}
		}
	}
	h.conn = conn
}

func (h *Handler) isConnected() bool {
	h.connMu.RLock()
	defer h.connMu.RUnlock()
	return h.conn != nil
}

func (h *Handler) write(p []byte) error {
	// writeGate（测试接缝，生产恒 nil）在取锁之前：park 时不持有
	// connMu，并发的 reconnect/disconnect 不被阻塞。
	if h.writeGate != nil {
		select {
		case <-h.writeGate:
		case <-h.ctx.Done():
			return h.ctx.Err()
		}
	}
	h.connMu.RLock()
	defer h.connMu.RUnlock()
	if h.conn == nil {
		return net.ErrClosed
	}
	if err := h.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return fmt.Errorf("set write deadline: %w", err)
	}
	_, err := h.conn.Write(p)
	return err
}

// writeWithRetry 带重试写出一条消息。0.1.0-24 起的语义：
//   - 重连失败/关闭（无连接）时立即按丢弃处理——此前剩余重试与
//     RetryDelay 逐条空转，断连时每条记录阻塞约 maxRetries × RetryDelay
//   - 最终失败携带底层原因并计入 Dropped——此前只报尝试次数，网络
//     故障导致的丢失在 Dropped 观测面不可见
//   - 最后一次尝试后不再休眠 RetryDelay
func (h *Handler) writeWithRetry(msg []byte) {
	// context 门控：Close 排空 deadline 触发并取消 ctx 后，
	// 立即跳过剩余消息，而不是每条再付出一次 3s 写
	// 超时——这正是 deadline 之后排空的有界保证。
	if h.ctx.Err() != nil {
		return
	}
	if !h.isConnected() && !h.closing.Load() && h.reconnectEnabled {
		h.reconnect()
	}
	var lastErr error
	for i := range maxRetries {
		lastErr = h.write(msg)
		if lastErr == nil {
			return
		}
		if h.closing.Load() {
			h.queue.NoteDrop(1, nil)
			return
		}
		// 仅在首次失败时断开并重连。后续重试复用同一连接，避免在
		// 瞬时写错误（如未断 TCP 会话的短暂网络抖动）上反复折腾。
		// 重连后仍无连接（Reconnect=false 或重连失败）：继续重试只会
		// 逐条空转 RetryDelay——立即按丢弃处理。
		if i == 0 {
			h.disconnect()
			if h.reconnectEnabled {
				h.reconnect()
			}
			if !h.isConnected() {
				break
			}
		}
		if i == maxRetries-1 {
			break // 最后一次尝试后不再休眠
		}
		// 可中断休眠：Close 排空 deadline 取消 ctx 后，
		// 在途重试不得傻等完整 RetryDelay——否则
		// 10s 的 Close 上界会被 RetryDelay 软化。
		select {
		case <-time.After(h.cfg.RetryDelay):
		case <-h.ctx.Done():
			return
		}
	}
	// 计数与限频上报由 NoteDrop 单次完成(gate 一次消费;上报异步——
	// worker 内同步上报会让重入 Close 的用户 ErrorHandler 以 wg.Wait
	// 等待本 worker 而自死锁,0.1.0-24)。
	h.queue.NoteDrop(1, &mebsuta.HandlerError{Component: "syslog", Operation: "write", Err: fmt.Errorf("write failed after %d attempts: %w (total dropped)", maxRetries, lastErr)})
}

func (h *Handler) disconnect() {
	h.connMu.Lock()
	defer h.connMu.Unlock()
	if h.conn != nil {
		if err := h.conn.Close(); err != nil {
			h.errorHandler.Report(&mebsuta.HandlerError{Component: "syslog", Operation: "connect", Err: fmt.Errorf("close old connection in connect: %w", err)})
		}
		h.conn = nil
	}
}

func backoffDelay(retries int32) time.Duration {
	r := retries
	if r > maxBackoffExp {
		r = maxBackoffExp
	}
	base := time.Second << min(r, 30)
	base = min(base, maxReconnectDelay)
	jitter := time.Duration(rand.Int64N(int64(base) / 2)) // #nosec G404——重连抖动仅需均匀分布，无密钥/安全用途
	return base/2 + jitter
}

func (h *Handler) processQueue() {
	defer h.wg.Done()

	reconnector := time.NewTicker(reconnectCheckInterval)
	defer reconnector.Stop()

	var retryCount atomic.Int32

	for {
		select {
		case msg, ok := <-h.queue.Channel():
			if !ok {
				return
			}
			h.writeWithRetry(msg)

		case done := <-h.flushCh:
			h.drainBuffer()
			close(done)

		case <-reconnector.C:
			if !h.isConnected() && h.reconnectEnabled {
				delay := backoffDelay(retryCount.Load())
				select {
				case <-time.After(delay):
				case <-h.ctx.Done():
					return
				case msg, ok := <-h.queue.Channel():
					if !ok {
						return
					}
					h.writeWithRetry(msg)
					continue
				}
				// 重连前复查连接状态以避免 TOCTOU 竞争：
				// writeWithRetry 可能在退避延迟期间已完成重连。
				if !h.isConnected() {
					h.reconnect()
					retryCount.Add(1)
				} else {
					retryCount.Store(0)
				}
			} else {
				retryCount.Store(0)
			}

		case <-h.ctx.Done():
			return
		}
	}
}

func (h *Handler) safeSend(data []byte, level slog.Level) error {
	// 零值 Handler（未经 NewHandler 构造）的发送安全面：返回错误而非
	// panic——日志是基础设施，误用不该带倒进程（U5）。
	if h.queue == nil {
		return fmt.Errorf("syslog: handler not initialized (use NewHandler)")
	}
	// 发送语义(关闭拒绝/丢弃计数限频上报/Error+ 有界阻塞/锁外上报)
	// 全部由 Queue 内化(0.1.0-32,C2:四套队列骨架收敛的第一站)。
	return h.queue.Send(data, level >= slog.LevelError, level.String())
}

func (h *Handler) formatMessage(entry logEntry) string {
	timestamp := entry.Time.In(h.location)
	severity := h.levelToSeverity(entry.Level)
	priority := h.cfg.Facility*8 + severity
	procid := os.Getpid()
	host := h.getCleanHost()

	if h.cfg.JSONInMessage {
		return h.formatJSONMessage(entry, timestamp, priority, host, procid)
	}
	return h.formatStructuredMessage(entry, timestamp, priority, host, procid)
}

func (h *Handler) formatJSONMessage(entry logEntry, ts time.Time, priority int, host string, procid int) string {
	attributes := make(map[string]any)
	for _, attr := range entry.Attrs {
		attrutil.FlattenAttr(attributes, "", attr, attrutil.NaNSafe)
	}
	// 规范文本映射唯一来源(B7):AUDIT 此前内联判断,现与根包 JSON/
	// console/otlp/mbta 同源。
	level := mebsuta.LevelName(entry.Level)
	// 审计契约字段提升（0.1.0-40）：与根包 JSON 同一信任锚——审计
	// 波段（≥ LevelAudit）的记录把 event_type/actor/success 提升到
	// 顶层。SPEC 的"嵌入 syslog 的 JSON 使用相同契约"此前不成立：
	// 全部属性平铺在 attributes 下，合规消费方按顶层键查询时
	// syslog 输出永远查不到。syslog 的 WithAttrs/记录属性在 handler
	// 入口已合并，无法区分预设与记录级——提升只发生在审计波段，
	// 非审计记录的任何日志站点都不能伪造顶层字段（保守于根包规则）。
	eventType, actor, success := attrutil.PromoteAuditFields(attributes, entry.Level >= mebsuta.LevelAudit)
	logData := map[string]any{
		"time":       ts.Format(time.RFC3339Nano),
		"level":      level,
		"message":    entry.Message,
		"attributes": attributes,
	}
	if eventType != "" {
		logData["event_type"] = eventType
	}
	if actor != "" {
		logData["actor"] = actor
	}
	if success != nil {
		logData["success"] = *success
	}

	jsonBytes, err := json.Marshal(logData)
	if err != nil {
		// 逐属性隔离（0.1.0-43）：只替换编码失败的值，兄弟属性与
		// envelope 保留——此前整帧替换 safeData，attributes 之外的
		// 一切曾陪葬（实验复现：一条 chan 属性让 message 也消失）。
		// 值级探测用 json.Marshal：环/不可编码类型的判定与整体编码
		// 同一套，对环返回错误而非失控递归。
		if m, ok := logData["attributes"].(map[string]any); ok {
			for k, v := range m {
				if _, merr := json.Marshal(v); merr != nil {
					m[k] = "<unserializable: " + merr.Error() + ">"
				}
			}
		}
		jsonBytes, err = json.Marshal(logData)
	}
	if err != nil {
		// 截断回显 + 限频（0.1.0-43）：marshal 失败的记录本身可能
		// 任意大，无界的 %q 回显会把一条坏记录变成数 MB 的 stderr
		// 写；损坏负载常成批出现，逐条 1:1 上报曾把一次突发放大为
		// 上报风暴。
		echo := entry.Message
		if len(echo) > maxMarshalEchoBytes {
			echo = textutil.TruncateUTF8(echo, maxMarshalEchoBytes)
		}
		if h.reportGate.Allow() {
			h.errorHandler.Report(&mebsuta.HandlerError{Component: "syslog", Operation: "marshal", Err: fmt.Errorf("marshal log entry (msg=%q, level=%v): %w", echo, entry.Level, err)})
		}
		safeData := map[string]any{
			"time":       logData["time"],
			"level":      logData["level"],
			"message":    entry.Message,
			"attributes": map[string]any{"_truncated": true, "_error": "field marshaling failed"},
		}
		if eventType != "" {
			safeData["event_type"] = eventType
		}
		if actor != "" {
			safeData["actor"] = actor
		}
		if success != nil {
			safeData["success"] = *success
		}
		jsonBytes, _ = json.Marshal(safeData)
	}
	// 大小预算（0.1.0-40 重做）：此前的 truncateJSON 对序列化后的
	// 文本做字节切割——切口落在字符串外时产出非法 JSON（数值数组
	// 实验），落在 envelope 字段上时 level/message/time 整体丢失。
	// 现在结构化裁剪：值级预裁剪 → 兜底（attributes 替换为标记 +
	// 消息减半循环），envelope 四键始终在，输出恒为合法 JSON。
	if len(jsonBytes) > maxMsgSize {
		jsonBytes = truncateJSONPayload(logData, maxMsgSize)
	}

	if !h.cfg.RFC3164 {
		return fmt.Sprintf(`<%d>1 %s %s %s %d - - %s`,
			priority, ts.Format(rfc5424TimeLayout), host, h.cfg.Tag, procid, jsonBytes) + "\n"
	}
	return fmt.Sprintf(`<%d>%s %s %s[%d]: %s`,
		priority, ts.Format("Jan _2 15:04:05"), host, h.cfg.Tag, procid, jsonBytes) + "\n"
}

// truncateJSONPayload 在 maxBytes 内重编 logData：先值级预裁剪（超过
// 预算一半的字符串值截到一半，UTF-8 安全，标 _truncated，与根包 C4
// 同一形态），仍超限则 attributes 整体替换为 _truncated 标记、消息
// 减半循环（吸收 \uXXXX 转义膨胀）。time/level/message/attributes
// 四个 envelope 键始终保留，返回值恒为合法 JSON。
func truncateJSONPayload(logData map[string]any, maxBytes int) []byte {
	if m, ok := logData["attributes"].(map[string]any); ok {
		// 值级预裁剪委托 attrutil.BudgetValues：字符串与复合值同规则，
		// 超限值裁剪、邻居保留（0.1.0-41 修复连坐丢弃）。
		if attrutil.BudgetValues(m, maxBytes/2) {
			m["_truncated"] = true
		}
	}
	msg, _ := logData["message"].(string)
	for {
		data, err := json.Marshal(logData)
		if err == nil && len(data) <= maxBytes {
			return data
		}
		// attributes 整体让位后先检查是否已放得下，再考虑砍消息——
		// 此前无条件进入减半循环，多属性记录的 message 曾被不必要地
		// 清空（0.1.0-43，2000 属性实验复现 message=""）。
		logData["attributes"] = map[string]any{"_truncated": true}
		if data, err = json.Marshal(logData); err == nil && len(data) <= maxBytes {
			return data
		}
		if msg == "" {
			break
		}
		msg = textutil.TruncateUTF8(msg, len(msg)/2)
		logData["message"] = msg
	}
	// 消息清空后仍超限：审计契约字段同规则收缩（0.1.0-44，与根包
	// JSON 兜底同一修复）——长 actor/event_type 曾让 AUDIT 帧无视
	// maxMsgSize。envelope 四键之外仅剩这两个可选键，收缩到空后
	// 固定开销必然放得下。
	for {
		data, err := json.Marshal(logData)
		if err == nil && len(data) <= maxBytes {
			return data
		}
		if actor, _ := logData["actor"].(string); actor != "" {
			logData["actor"] = textutil.TruncateUTF8(actor, len(actor)/2)
			continue
		}
		if et, _ := logData["event_type"].(string); et != "" {
			logData["event_type"] = textutil.TruncateUTF8(et, len(et)/2)
			continue
		}
		return data // 防御性兜底：仅剩 envelope 固定开销，不可能到达
	}
}

func (h *Handler) formatStructuredMessage(entry logEntry, ts time.Time, priority int, host string, procid int) string {
	msgContent := safeMessageForLog(entry.Message)
	if len(msgContent) > maxMsgSize {
		msgContent = textutil.TruncateUTF8(msgContent, maxMsgSize)
	}

	if !h.cfg.RFC3164 {
		var sd strings.Builder
		written, skipped := 0, 0
		if len(entry.Attrs) == 0 {
			sd.WriteByte('-')
		} else {
			sd.WriteString("[mebsuta")
			// 先解析 LogValuer 值并展平 KindGroup 属性，
			// 与 JSON 路径一致（attrutil.FlattenAttr 把组展开
			// 为点号子键并在渲染前解析）。不做
			// Resolve，包在 LogValuer 中的敏感字段（如用于
			// 脱敏）会经 fmt 序列化为内部结构体
			// 表示而非脱敏值。
			params := make([]sdParam, 0, len(entry.Attrs))
			for _, attr := range entry.Attrs {
				collectSDParams(attr, "", 0, &params, &skipped)
			}
			// RFC5424 §6.3.2 要求 SD-ELEMENT 内的 PARAM-NAME
			// 唯一；清洗可能让不同键碰撞（"a/b" 与
			// "a_b" 都变成 "a_b"），严格的接收端会因重复
			// 拒绝整个帧。清洗后去重，落败者计入
			// 截断标记。
			seen := make(map[string]struct{}, len(params))
			for _, p := range params {
				name := sanitizeSDName(p.name)
				if name == "" || name == sdTruncationMark {
					// 截断标记名是保留名，标记本身
					// 绝不会与用户参数冲突。
					skipped++
					continue
				}
				if _, dup := seen[name]; dup {
					skipped++
					continue
				}
				seen[name] = struct{}{}
				// 强制条数与总大小预算：结构化路径
				// 没有 attrutil 上限，无界属性（如原始
				// 请求体）会产出在 UDP 上分片、在接收端
				// 放大内存的帧。大小检查累加该参数转义
				// 后的长度（先转义后截断，全引号值才不会翻倍
				// 越过上限），而非渲染前检查——对渲染前
				// 长度先查后写仍可能让预算
				// 超出一个完整参数。
				value := truncateSDValue(escapeSDValue(p.value), maxSDValueBytes)
				paramLen := len(name) + len(value) + 3 // ' ' + 两个引号
				if written >= maxSDParams || sd.Len()+paramLen > maxSDBudget {
					skipped++
					continue
				}
				fmt.Fprintf(&sd, " %s=\"%s\"", name, value)
				written++
			}
			if skipped > 0 {
				fmt.Fprintf(&sd, " %s=\"%d params omitted\"", sdTruncationMark, skipped)
			}
			sd.WriteByte(']')
		}
		sdStr := sd.String()

		// RFC5424 §6.4:MSG 以 "[" 开头时,依 RFC 解析的接收端会把它
		// 当作额外的 STRUCTURED-DATA——调用方可控的消息借此伪造 SD
		// 参数(B9)。前置 BOM 使 MSG 明确始于 MSG 部分(RFC 允许 BOM
		// 作为 MSG 前导,符合规范的接收端剥离它)。
		if strings.HasPrefix(msgContent, "[") {
			msgContent = "\uFEFF" + msgContent
		}
		return fmt.Sprintf(`<%d>1 %s %s %s %d - %s %s`,
			priority, ts.Format(rfc5424TimeLayout), host, h.cfg.Tag, procid, sdStr, msgContent) + "\n"
	}

	// RFC3164 没有 structured-data 字段：属性被静默丢弃。
	// 告警一次，让运维察觉，而不是误以为属性已外发。
	if len(entry.Attrs) > 0 && h.attrDropWarned.CompareAndSwap(false, true) {
		h.errorHandler.Report(&mebsuta.HandlerError{Component: "syslog", Operation: "format", Err: fmt.Errorf("RFC3164 non-JSON mode discards attributes (first occurrence; %d attrs on this record) — enable RFC5424 or JSONInMessage to preserve them", len(entry.Attrs))})
	}

	return fmt.Sprintf(`<%d>%s %s %s[%d]: %s`,
		priority, ts.Format("Jan _2 15:04:05"), host, h.cfg.Tag, procid, msgContent) + "\n"
}

func (h *Handler) levelToSeverity(level slog.Level) int {
	switch {
	case level >= mebsuta.LevelAudit:
		return 2
	case level >= slog.LevelError:
		return 3
	case level >= slog.LevelWarn:
		return 4
	case level >= slog.LevelInfo:
		return 6
	default:
		return 7
	}
}

func (h *Handler) getCleanHost() string {
	return h.hostname // 已在 generateHostname 中清洗并校验
}

func generateHostname(static string) (string, error) {
	if static != "" {
		static = strings.TrimSpace(static)
		static = cleanHostname(static)
		if static == "" {
			return "", fmt.Errorf("invalid static hostname")
		}
		if len(static) > maxHostnameLength {
			static = static[:maxHostnameLength]
		}
		return static, nil
	}
	hostname, err := os.Hostname()
	if err != nil {
		handlerkit.ReportError(mebsuta.DefaultErrorHandler(), &mebsuta.HandlerError{Component: "syslog", Operation: "init", Err: fmt.Errorf("get hostname: %w", err)})
		return "unknown", nil
	}
	hostname = cleanHostname(hostname)
	if hostname == "" {
		return "localhost", nil
	}
	if len(hostname) > maxHostnameLength {
		hostname = hostname[:maxHostnameLength]
	}
	return hostname, nil
}

func cleanHostname(hostname string) string {
	var clean strings.Builder
	for _, r := range hostname {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
			clean.WriteRune(r)
		default:
			clean.WriteRune('-')
		}
	}
	if ip := net.ParseIP(clean.String()); ip != nil {
		return ip.String()
	}
	return clean.String()
}

var builderPool = sync.Pool{
	New: func() any { return new(strings.Builder) },
}

// escapeSDValue 按 RFC5424 转义 PARAM-VALUE（"、\、]），并把控制字符
// 与 U+2028/2029/NEL 替换为空格（0.1.0-40 起与 safeMessageForLog 同一
// 行终止集合）。RFC5424 没有针对它们的转义语法，
// SD-PARAM 中的裸 LF/CR 会在 LF 分帧的 TCP 传输上提前终止帧，
// 让攻击者可控的属性值走私整条伪造的 syslog 消息
// （msg smuggling）。
func escapeSDValue(s string) string {
	b := builderPool.Get().(*strings.Builder)
	defer func() {
		b.Reset()
		builderPool.Put(b)
	}()
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == ']':
			b.WriteString(`\]`)
		case sdUnsafeRune(r):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// sdParam 是一个展平后的 SD-PARAM 候选：点号属性路径作 name，
// 已解析的值作字符串。
type sdParam struct {
	name  string
	value string
}

// collectSDParams 解析 attr 的值（LogValuer）并把 KindGroup
// 值展平为点号路径参数，与 JSON 路径的 FlattenAttr 一致
// （组展开为 "grp.child" 条目；值在渲染前解析）。
// 递归有深度上限（sdMaxGroupDepth，同 attrutil 的展平），自引用的
// LogValuer→组链才不会死循环；输出有
// 条数上限（maxSDParams），宽组才不会撑爆切片；
// 溢出与不可解析的值计入 skipped。Resolve 之后仍是
// LogValuer 的值是自引用的（Resolve 只应用一层），跳过而非
// 格式化成内部表示泄漏。
func collectSDParams(attr slog.Attr, prefix string, depth int, out *[]sdParam, skipped *int) {
	if depth >= sdMaxGroupDepth {
		*skipped++
		return
	}
	if len(*out) >= maxSDParams {
		*skipped++
		return
	}
	attr.Value = attr.Value.Resolve()
	if attr.Value.Kind() == slog.KindLogValuer {
		*skipped++
		return
	}
	if attr.Value.Kind() == slog.KindGroup {
		// 组递归先于空键丢弃：顶层内联组 slog.Group("", "a", 1) 的
		// 子键自命名，匿名层透传当前前缀——与 attrutil.FlattenAttr
		// 同一语义（0.1.0-43 对齐）。
		childPrefix := prefix
		if attr.Key != "" {
			childPrefix = attr.Key
			if prefix != "" {
				childPrefix = prefix + "." + attr.Key
			}
		}
		for _, child := range attr.Value.Group() {
			collectSDParams(child, childPrefix, depth+1, out, skipped)
		}
		return
	}
	// 空键叶子按清洁丢弃——嵌套空键此前渲染为带尾点的 "g." 垃圾
	// PARAM-NAME（0.1.0-43 对齐 JSON 路径）。
	if attr.Key == "" {
		*skipped++
		return
	}
	key := attr.Key
	if prefix != "" {
		key = prefix + "." + key
	}
	// SafeFormat 取代 Value.String()：%v/%+v 对自引用的 map/指针
	// 结构没有环保护，一条带父指针的树节点曾让进程 fatal stack
	// overflow（不可 recover，0.1.0-43 实验复现）。SafeFormat 对可
	// 比较形态（map/slice/结构体/Stringer）与 fmt 输出一致，仅环与
	// 超界渲染不同。
	*out = append(*out, sdParam{name: key, value: textutil.SafeFormat(attr.Value.Any())})
}

// truncateSDValue 将已转义的 PARAM-VALUE 限制在 maxBytes 内，并保持 UTF-8
// rune 边界。截断发生在转义之后（先转义后截断，与 2026-11
// 审计前的顺序相反）：转义会让全引号/括号的值翻倍，
// 先截断再转义会让每个参数渲染出约 2×
// maxBytes。切口可能落在 `\\`/`\"`/`\]` 转义的
// 两半之间；悬空的反斜杠会与 "..." 后缀组成非法的
// RFC5424 转义序列，因此被剥离。
func truncateSDValue(s string, maxBytes int) string {
	t := textutil.TruncateUTF8(s, maxBytes)
	if n := len(t) - len(strings.TrimRight(t, `\`)); n%2 == 1 {
		t = t[:len(t)-1]
	}
	return t
}

// sanitizeSDName 将属性键映射为合法 SD-NAME（PRINTUSASCII 子集，
// 上限为 RFC5424 的 32 字符限制）。输入没有可用字符时返回 ""；
// 调用方整体跳过这类参数——空的 SD-NAME
// 会渲染出严格接收端拒绝的非法 ` ="value"` PARAM。
func sanitizeSDName(key string) string {
	b := builderPool.Get().(*strings.Builder)
	defer func() {
		b.Reset()
		builderPool.Put(b)
	}()
	b.Grow(min(len(key), maxSDNameLen))
	for _, r := range key {
		if b.Len() >= maxSDNameLen {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

func safeMessageForLog(msg string) string {
	cleaned := strings.Map(func(r rune) rune {
		// C0 控制字符之外,U+2028/2029(行分隔/段落分隔)、NEL(U+0085)
		// 也是可感知的行终止——依赖它们的接收端会把一条 MSG 拆成
		// 多行,伪造帧(F3);DEL(0x7f)同为不可打印控制面,一并清洗。
		if sdUnsafeRune(r) {
			return ' '
		}
		return r
	}, msg)
	return strings.TrimSpace(spaceRe.ReplaceAllString(cleaned, " "))
}

// sdUnsafeRune 报告 r 是否必须从可读文本中清除：C0/DEL 之外，
// U+2028/2029 与 NEL(U+0085) 也是可感知的行终止——依赖它们的接收端
// 会把一条记录拆成多行，伪造帧（F3）。MSG 路径（safeMessageForLog）
// 与 SD-PARAM 路径（escapeSDValue）共用同一集合（0.1.0-40）。
func sdUnsafeRune(r rune) bool {
	switch {
	case r >= 0 && r <= 31, r == 0x7f, r == 0x85, r == 0x2028, r == 0x2029:
		return true
	}
	return false
}

// logEntry 是 slog.Record 的扁平化表示，供本包序列化：字段与
// slog.Record 相同，但 Attrs 物化为切片而非回调。此前从根包导出、
// 再移入 internal/handlerkit，始终仅 syslog 消费——最终归属消费者包。
type logEntry struct {
	Time    time.Time
	Level   slog.Level
	Message string
	Attrs   []slog.Attr
}

// recordToLogEntry 将 slog.Record 转换为 logEntry，把 attrs 回调物化
// 为具体切片。
func recordToLogEntry(r slog.Record) logEntry {
	e := logEntry{
		Time:    r.Time,
		Level:   r.Level,
		Message: r.Message,
		// 预分配切片，避免 append 过程中的多次扩容。
		Attrs: make([]slog.Attr, 0, r.NumAttrs()),
	}
	r.Attrs(func(attr slog.Attr) bool {
		e.Attrs = append(e.Attrs, attr)
		return true
	})
	return e
}

// SelfBuffered 标记 Handler 内置异步缓冲。
func (*Handler) SelfBuffered() {}

var (
	_ slog.Handler                = (*Handler)(nil)
	_ io.Closer                   = (*Handler)(nil)
	_ mebsuta.SelfBufferedHandler = (*Handler)(nil)
)
