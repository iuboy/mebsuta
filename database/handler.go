package database

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iuboy/mebsuta"
	"github.com/iuboy/mebsuta/internal/attrutil"
	"github.com/iuboy/mebsuta/internal/handlerkit"
	"github.com/iuboy/mebsuta/internal/textutil"
	"github.com/jackc/pgx/v5/pgconn"
	"go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/trace"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	finalFlushTimeout = 10 * time.Second
	finalFlushRetries = 3

	// insertChunkRows 限制一次 flush 批次内单条 INSERT 语句的行数。
	// PostgreSQL 线协议每条语句至多允许 65535 个绑定参数，每行
	// 贡献 15 列，因此不拆分的 maxBatchSize（10000）行批次会超出
	// 上限（150000 个参数）并让每次 flush 都失败。1000 行 → 15000 个
	// 参数——对 PostgreSQL/openGauss 稳妥低于上限，也在 SQLite 默认
	// 32766 变量限制之内。
	insertChunkRows = 1000

	// defaultIsolateBudget 限制一次毒丸隔离的总时长。二分隔离对全批
	// 皆毒丸的批次需要约 2n-1 次插入（默认 100 条 → 199 次），慢速
	// 服务端下每次逼近 finalFlushTimeout 时 Close 可被拖住数十分钟
	// ——与 SPEC "Close 有界"相悖（0.1.0-41）。预算耗尽后尚未判定的
	// 片段整体按丢弃处理并明确上报原因。
	defaultIsolateBudget = 30 * time.Second

	// defaultCloseDrainBudget 是 Close 排空的总预算（0.1.0-44）。积压
	// 至多 BatchSize*10 条、每批最坏 finalFlushRetries×finalFlushTimeout
	// + RetryDelay，黑洞数据库曾把无上界的 wg.Wait 拖住分钟级（RetryDelay
	// 上限时约 15 分钟），与 SPEC「Close 有界」相悖。预算覆盖多批健康
	// 刷盘；超过它视为故障，取消并按丢弃记账——60s 与 syslog 的
	// closeDrainTimeout（10s）/mbta 的 CloseTimeout（5s）同一防御层级，
	// 但 database 的批次刷盘本身就有 30s 量级的最坏耗时，取更宽的值。
	defaultCloseDrainBudget = 60 * time.Second
)

// isolateBudget 是当前生效的隔离预算。var 是为了让安全测试能缩小它；
// 生产恒为 defaultIsolateBudget，不暴露配置面。
var isolateBudget = defaultIsolateBudget

// closeDrainBudget 是当前生效的 Close 排空预算。var 是为了让安全测试
// 能缩小它；生产恒为 defaultCloseDrainBudget，不暴露配置面。
var closeDrainBudget = defaultCloseDrainBudget

// shouldReportDrop 判断当前是否应上报丢弃：每秒至多一次（队列的
// RateGate）。签名跳过等队列外上报沿用同一限流节奏——计数由各自
// 的计数器负责，限流器只管上报。
func (h *Handler) shouldReportDrop() bool {
	return h.queue.ShouldReportDrop()
}

// initQueue 构造期装配有界队列：容量、Error 级阻塞上界与生命周期
// context 取自宿主，错误槽位与 NewHandler 共享。测试手拼的 Handler
// 也经它入队；ctx/errorHandler 缺省时回退（Background / 无收件人）。
func (h *Handler) initQueue(capacity int) {
	ctx := h.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	eh := h.errorHandler
	if eh == nil {
		eh = handlerkit.NewErrorSlot(nil)
	}
	h.queue = handlerkit.NewQueue[dbLogEntry](capacity, h.cfg.ErrorTimeout, ctx, eh, "database")
}

// dbLogEntry 已移至 schema.go（OTel 对齐的 v2 形态）。

// Handler 经 GORM 将日志记录批量写入 PostgreSQL 或 openGauss 数据库。
type Handler struct {
	level  handlerkit.LevelGate
	cfg    Config
	db     *gorm.DB
	table  string
	queue  *handlerkit.Queue[dbLogEntry] // 有界积压：发送/关闭互斥、丢弃计数与上报限频都在 Queue 内
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	closed atomic.Bool
	// 事务双写：relay 目标（一致性关闭时为 nil）与扫描器停止
	// 信号。scanStop 在 Close 中于 wg.Wait 之前关闭，扫描器
	// goroutine 无需等待 cancel() 即可退出（cancel() 只在 wg.Wait
	// 之后触发——在此处关闭信号避免了那个死锁）。
	relayTo   log.LoggerProvider
	relayLog  log.Logger
	relayOnce sync.Once
	scanStop  chan struct{}
	// signSkipped 统计因签名失败（规范编码错误或 IntegritySigner 错误）
	// 而未签名落库的记录。每一计数都对应一行会被 VerifyRecord 以
	// ErrUnsignedRecord 拒绝的数据，审计人员可据此对账未签名行。
	signSkipped atomic.Int64
	// truncated 统计因超过 Config.MaxRecordBytes 而被降级（fields 替换
	// 为截断标记、消息截断）但仍完整落库的记录。与 Dropped() 分列：
	// 降级可见但不计为丢失（0.1.0-40）。
	truncated    atomic.Int64
	flushMu      sync.Mutex
	flushErr     error // 最后一次批次丢失错误，由 Close 呈现
	errorHandler *handlerkit.ErrorSlot
}

// NewHandler 创建连接到 cfg 所指定数据库的 Handler。
func NewHandler(cfg Config) (*Handler, error) {
	cfg, err := cfg.Validate()
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}

	gdb, sqlDB, err := OpenGorm(cfg.Driver, cfg.DSN, PoolConfig{
		MaxIdleConns:    cfg.MaxIdleConns,
		MaxOpenConns:    cfg.MaxOpenConns,
		MaxConnLifetime: cfg.MaxConnLifetime,
	})
	if err != nil {
		return nil, err
	}
	_ = sqlDB

	ctx, cancel := context.WithCancel(context.Background())

	h := &Handler{
		level:   handlerkit.NewLevelGate(cfg.Level),
		cfg:     cfg,
		db:      gdb,
		table:   cfg.Table,
		ctx:     ctx,
		cancel:  cancel,
		relayTo: cfg.RelayTo,
	}
	eh := mebsuta.DefaultErrorHandler()
	h.errorHandler = handlerkit.NewErrorSlot(eh)
	h.initQueue(cfg.BatchSize * 10)

	if cfg.warnNoTLS {
		handlerkit.ReportError(eh, &mebsuta.HandlerError{Component: "database", Operation: "init", Err: fmt.Errorf("database connection has no TLS/SSL configured — log data will be transmitted in plaintext")})
	}

	h.wg.Add(1)
	go h.run(cfg.BatchSize, cfg.BatchInterval, cfg.RetryDelay)

	if cfg.Consistency.Enabled && cfg.Consistency.RelayScanInterval > 0 {
		h.scanStop = make(chan struct{})
		h.wg.Add(1)
		go h.runRelayScanner(cfg.Consistency.RelayScanInterval, cfg.Consistency.RelayBatch)
	}

	return h, nil
}

// newGORMConfig 返回经 NewHandler 打开的每个数据库会话共享的
// gorm 会话配置。
//
// gorm 内置日志被显式静默（logger.Discard）。默认日志器
// 以 Warn 级别、200ms 慢查询阈值记录并写 stdout，用 ExplainSQL
// 插值渲染慢或失败的语句——包含批次中每个绑定值：对 flush 级
// 批次，这在最糟糕的时刻让峰值内存翻倍，并把未脱敏的记录
// 内容（可能敏感）直写 stdout，绕过本 handler 应用的每一层
// 脱敏。真实的数据库错误并不会因此被隐藏：CreateInBatches
// 会返回它们，flush 的重试/上报路径会呈现（经 sanitizeDBError
// 脱敏）。
func newGORMConfig() *gorm.Config {
	return &gorm.Config{Logger: logger.Discard}
}

// Enabled 实现 slog.Handler。
func (h *Handler) Enabled(_ context.Context, level slog.Level) bool {
	return h.level.Enabled(level)
}

// Handle 实现 slog.Handler。
func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	entry := h.recordToDBEntry(ctx, r)
	return h.sendEntry(entry, r.Level)
}

// sendEntry 将条目入队到后台队列。发送/关闭互斥、Error 级有界阻塞、
// 丢弃计数与限频上报都在 handlerkit.Queue 内（0.1.0-34，C2）——此前
// 本文件自持 RWMutex+channel+gate 的四件套与 async/syslog/mbta 各有
// 一份副本，缺陷落在副本之间。
//
// 关闭后的写入由队列拒绝：计入 Dropped() 并返回 error（0.1.0-26 的
// 统一契约——本 handler 此前返回 nil，损失不可见）。
func (h *Handler) sendEntry(entry dbLogEntry, level slog.Level) error {
	// 零值 Handler（未经 NewHandler/initQueue 构造）的发送安全面：
	// 返回错误而非 panic——日志是基础设施，误用不该带倒进程（U5）。
	if h.queue == nil {
		return fmt.Errorf("database: handler not initialized (use NewHandler)")
	}
	return h.queue.Send(entry, level >= slog.LevelError, level.String())
}

// WithAttrs 实现 slog.Handler。
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &handlerkit.AttrsSub{Parent: h, Attrs: attrs}
}

// WithGroup 实现 slog.Handler。
func (h *Handler) WithGroup(name string) slog.Handler {
	return &handlerkit.GroupSub{Parent: h, Group: name}
}

// Close 实现 io.Closer。
//
// 队列的 StartClose 以写锁排除所有在途发送者后关闭底层
// channel（幂等）。channel 关闭通知 run() 以存活的
// context 排空并刷出剩余记录；cancel() 最后调用。若最终
// flush 永久丢失了批次，该错误从 Close 返回而非凭空消失。
//
// 0.1.0-44：排空有总预算（closeDrainBudget）——积压 10 批、每批
// 最坏 3×finalFlushTimeout + RetryDelay，黑洞数据库曾把 Close 拖住
// 分钟级（RetryDelay 上限时约 15 分钟），与 SPEC「Close 有界」相悖。
// 预算耗尽即取消生命周期 context：在途批次经 flushWithRetry 的取消
// 分支按丢弃记账，剩余积压在排空结束后按 NoteDrop 记账——记录要么
// 送达、要么计入 Dropped() 并上报。
func (h *Handler) Close() error {
	if !h.closed.CompareAndSwap(false, true) {
		// 幂等但非即时：等待赢得 CAS 的那个 Close 完成其
		// 排空+刷盘。每个调用方都必须得到相同的完成
		// 契约——“Close 返回时，缓冲记录已持久化”——
		// 而不只是赢得竞争的那一个；第二个 Close 提前返回
		// 会让调用方在最终 flush 落库前就读库。0.1.0-44 起等待
		// 有界（与赢家的同一预算），预算耗尽时记录已按丢弃记账。
		h.waitDrain()
		return nil
	}
	// 零值 Handler（未经 NewHandler 构造）的关闭安全面（U5）：queue/
	// cancel/db 全部缺席时无事可做，各点独立判空而非 panic。
	if h.queue != nil {
		h.queue.StartClose() // 写锁保证没有并发发送
	}
	// 在 wg.Wait 之前通知 relay 扫描器：它若等待
	// cancel()（只在 wg.Wait 之后触发）会让 Close 死锁。
	// 扫描器的停止路径会做一次有界的最终扫描。
	if h.scanStop != nil {
		close(h.scanStop)
	}
	h.waitDrain()
	if h.cancel != nil {
		h.cancel()
	}

	// 预算耗尽被取消后仍未被 worker 取走的记录：按丢弃记账（0.1.0-44）。
	// 正常路径 worker 在退出前已把关闭的 channel 消费干净，Len() 为 0；
	// worker 卡死时 Len() 为近似值（排队中的 NoteDrop 可能低估）。
	if h.queue != nil {
		if remaining := h.queue.Len(); remaining > 0 {
			h.queue.NoteDrop(int64(remaining), &mebsuta.HandlerError{
				Component: "database", Operation: "close",
				Err:     fmt.Errorf("close drain budget (%v) exhausted: %d buffered records dropped", closeDrainBudget, remaining),
				Records: remaining,
			})
		}
	}

	h.flushMu.Lock()
	flushErr := h.flushErr
	h.flushMu.Unlock()

	var errs []error
	if flushErr != nil {
		errs = append(errs, flushErr)
	}
	if h.db != nil {
		sqlDB, err := h.db.DB()
		if err != nil {
			errs = append(errs, fmt.Errorf("database: get database connection for close: %w", err))
			return errors.Join(errs...)
		}
		if err := sqlDB.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// waitDrain 有界等待全部 worker（run + relay 扫描器）退出。预算耗尽时
// 取消生命周期 context：flushWithRetry 的取消分支会把在途批次按丢弃
// 记账并返回，run 随即经队列关闭退出。宽限期兜住已越过取消点的收尾
// （最终 flush 的错误落账）——syslog/mbta 的 Close 同款两段形态。
func (h *Handler) waitDrain() {
	drained := make(chan struct{})
	go func() {
		h.wg.Wait()
		close(drained)
	}()
	select {
	case <-drained:
		return
	case <-time.After(closeDrainBudget):
	}
	if h.cancel != nil {
		h.cancel()
	}
	select {
	case <-drained:
	case <-time.After(finalFlushTimeout):
		// 宽限上界：越过取消点的收尾在此之后自行完成，不再拖住调用方。
	}
}

func (h *Handler) run(batchSize int, batchInterval, retryDelay time.Duration) {
	defer h.wg.Done()

	ticker := time.NewTicker(batchInterval)
	defer ticker.Stop()

	var batch []dbLogEntry

	// run() 只经队列关闭（!ok 路径）退出。它不监听
	// h.ctx.Done()，这样 Close() 才能：(1) StartClose 关闭队列通知
	// run 退出，(2) wg.Wait() 等待排空+刷盘以存活的
	// context 完成，(3) h.cancel() 释放资源。若 run() 经
	// ctx.Done() 退出，最终 flush 会使用已取消的 context 并丢数据。
	for {
		select {
		case entry, ok := <-h.queue.Channel():
			if !ok {
				h.setFlushErr(h.flush(batch, retryDelay))
				return
			}
			batch = append(batch, entry)

			if len(batch) >= batchSize {
				h.setFlushErr(h.flush(batch, retryDelay))
				batch = nil
			}

		case <-ticker.C:
			if len(batch) > 0 {
				h.setFlushErr(h.flush(batch, retryDelay))
				batch = nil
			}
		}
	}
}

func (h *Handler) setFlushErr(err error) {
	if err == nil {
		return
	}
	h.flushMu.Lock()
	h.flushErr = err
	h.flushMu.Unlock()
}

// flush 插入一个批次并重试瞬时失败。只在批次永久
// 丢失时返回错误，Close 才能呈现数据丢失。
//
// 0.1.0-40：数据类错误（SQLSTATE 22 类，如 jsonb 拒收的取值）不会自愈
// ——不再对整批空转重试，改为二分隔离：能成批救援的救援，毒丸定位到
// 单条丢弃。此前一条坏记录曾拖垮整批且 3 次重试全部复现同一失败
// （端到端复现，SQLSTATE 22P05）。
// errFlushExhausted 标记重试耗尽：flush 据此把批次改写为"已丢失"并
// 记账。关停取消等已记账路径的原生错误不经此哨兵、原样透传。
var errFlushExhausted = errors.New("flush retries exhausted")

func (h *Handler) flush(batch []dbLogEntry, retryDelay time.Duration) error {
	if len(batch) == 0 {
		return nil
	}

	err := h.flushWithRetry(batch, retryDelay)
	if err == nil {
		return nil
	}
	if errors.Is(err, errFlushExhausted) {
		// 重试耗尽：整批不可挽回地丢失——经 NoteDrop 计入 Dropped 并在
		// HandlerError 上携带幅值（与关停取消路径的记账对齐），丢弃
		// 指标才能呈现这条最大的丢失路径。
		lost := fmt.Errorf("database: batch of %d records lost after %d failed attempts", len(batch), finalFlushRetries)
		h.queue.NoteDrop(int64(len(batch)), &mebsuta.HandlerError{Component: "database", Operation: "batch", Err: lost, Records: len(batch)})
		return lost
	}
	if isDataException(err) {
		if len(batch) > 1 {
			return h.isolatePoison(batch, err, time.Now().Add(isolateBudget))
		}
		poison := fmt.Errorf("database: poison record dropped (data exception: %s)", sanitizeDBError(err))
		h.queue.NoteDrop(1, &mebsuta.HandlerError{Component: "database", Operation: "batch", Err: poison, Records: 1})
		return poison
	}
	// 关停取消等已在 flushWithRetry 内记账的路径：原样透传，Close 呈现。
	return err
}

// flushWithRetry 以事务执行批次插入并对瞬时失败重试。数据类错误立即
// 返回（内容不被目标列接受，重试必然复现）；nil 表示批次已持久化并
// 完成事务双写的实时 relay。
func (h *Handler) flushWithRetry(batch []dbLogEntry, retryDelay time.Duration) error {
	// 每次尝试都在事务内执行，部分失败才不会
	// 留下孤儿行。没有事务时，若 CreateInBatches 把批次
	// 拆成多条 INSERT 语句且中途某条失败，重试会把
	// 已持久化的行再插一遍，产生重复。
	//
	// 残余重复风险：若事务已在服务端提交但客户端
	// 先超时（结果模糊），重试会重新插入该批次。
	// 表没有天然的幂等键——去重需要唯一约束或
	// 事件 ID 列，这是留给运维的 schema 决策。
	for i := range finalFlushRetries {
		ctx, cancel := context.WithTimeout(h.ctx, finalFlushTimeout)
		dbErr := insertBatchFn(ctx, h, batch)
		cancel()

		if dbErr == nil {
			// 事务双写实时路径：把已提交批次继续
			// relay 出去（除非 Consistency.SyncRelay，否则为 no-op）。此处
			// h.ctx 仍存活——cancel() 只在 run() 退出后执行。
			h.relayBatch(h.ctx, batch)
			return nil
		}
		// 异步派发（0.1.0-44）：本函数运行在 run worker 上，同步回调若
		// 重入 Close 会以 wg.Wait 等待本 worker 自死锁——与 Queue.NoteDrop
		// 的 0.1.0-24 教训同一口径（ReportAsync）。
		h.errorHandler.ReportAsync(&mebsuta.HandlerError{Component: "database", Operation: "batch", Err: batchAttemptError(i+1, dbErr)})
		if isDataException(dbErr) {
			return dbErr
		}
		if i < finalFlushRetries-1 {
			// 关停期间尊重 context 取消，避免用无条件休眠
			// 阻塞 Close()。
			//
			// 防御性：当前生命周期下该分支是死代码——
			// h.ctx 只在 Close 的 wg.Wait() 收割 run 循环之后才被取消，
			// 且 run() 排空时无视 context。它存在的意义是
			// 让未来的生命周期改动无法静默吞掉
			// 批次：被取消的重试计为丢弃，记入
			// flushErr 并返回，Close 呈现丢失而不是
			// 报告成功。
			select {
			case <-time.After(retryDelay):
			case <-h.ctx.Done():
				lost := fmt.Errorf("database: batch of %d records lost: shutdown cancelled flush retry", len(batch))
				h.setFlushErr(lost)
				// 队列外丢弃走 NoteDrop：计数与限频上报同一口径
				// （Dropped() 的单一事实源是 Queue）。
				h.queue.NoteDrop(int64(len(batch)), &mebsuta.HandlerError{Component: "database", Operation: "batch", Err: lost, Records: len(batch)})
				return lost
			}
		}
	}
	return fmt.Errorf("database: batch of %d records failed after %d attempts: %w", len(batch), finalFlushRetries, errFlushExhausted)
}

// isolatePoison 对数据类失败的批次做二分隔离（0.1.0-40）：半批成活即
// 提交并 relay，含毒半批继续下分，定位到单条后按毒丸丢弃（计入
// Dropped 并限频上报）。递归只沿数据类失败分支下探，深度 O(log n)；
// 基础设施类失败不隔离、不重试，整段按丢弃处理——隔离路径绝不放大
// 故障，也绝不在故障期间无限放大插入次数。
func (h *Handler) isolatePoison(batch []dbLogEntry, cause error, deadline time.Time) error {
	if len(batch) == 1 {
		err := fmt.Errorf("database: poison record dropped (data exception: %s)", sanitizeDBError(cause))
		h.queue.NoteDrop(1, &mebsuta.HandlerError{Component: "database", Operation: "batch", Err: err, Records: 1})
		return err
	}
	// 隔离预算耗尽：不再下探，整段按丢弃处理（有界优先于完整隔离）。
	if !time.Now().Before(deadline) {
		return h.dropIsolationRemainder(batch, cause)
	}
	mid := len(batch) / 2
	errA := h.isolateHalf(batch[:mid], cause, deadline)
	errB := h.isolateHalf(batch[mid:], cause, deadline)
	return errors.Join(errA, errB)
}

// dropIsolationRemainder 把隔离预算耗尽后尚未判定的片段整体丢弃并
// 记账——这些记录可能含好记录，错误文本如实说明。
func (h *Handler) dropIsolationRemainder(batch []dbLogEntry, cause error) error {
	err := fmt.Errorf("database: %d records dropped: poison isolation budget (%v) exhausted (data exception: %s)",
		len(batch), isolateBudget, sanitizeDBError(cause))
	// 记账走 NoteDrop,但上报不经丢弃限频:预算耗尽是一次隔离至多一条
	// 的批级汇总事件,而同一次隔离里的逐条毒丸报告会先消费闸门额度——
	// 限频之下这条"丢了多少条好记录"的汇总曾被静默吞掉（race 下
	// 实测）。批级失败直接上报,与 flush 重试失败的上报口径一致；
	// 异步派发（0.1.0-44）——本路径运行在 run worker 上，同步回调
	// 重入 Close 会自死锁。
	h.queue.NoteDrop(int64(len(batch)), nil)
	h.errorHandler.ReportAsync(&mebsuta.HandlerError{Component: "database", Operation: "batch", Err: err, Records: len(batch)})
	return err
}

// isolateHalf 尝试提交半批：成功即 relay 返回 nil；数据类失败继续
// 下分；其余失败整段按丢弃处理。
func (h *Handler) isolateHalf(batch []dbLogEntry, cause error, deadline time.Time) error {
	// 单次插入的超时取 finalFlushTimeout 与剩余隔离预算的较小者：
	// 隔离不会超出预算一个完整的插入超时。
	timeout := time.Until(deadline)
	if timeout > finalFlushTimeout {
		timeout = finalFlushTimeout
	}
	ctx, cancel := context.WithTimeout(h.ctx, timeout)
	dbErr := insertBatchFn(ctx, h, batch)
	cancel()
	if dbErr == nil {
		h.relayBatch(h.ctx, batch)
		return nil
	}
	if isDataException(dbErr) {
		return h.isolatePoison(batch, dbErr, deadline)
	}
	err := fmt.Errorf("database: %d records lost during poison isolation (infra failure: %s)", len(batch), sanitizeDBError(dbErr))
	h.queue.NoteDrop(int64(len(batch)), &mebsuta.HandlerError{Component: "database", Operation: "batch", Err: err, Records: len(batch)})
	return err
}

// isDataException 报告 err 是否为数据类错误（SQLSTATE 22 类）：记录
// 内容本身不被目标列接受（编码、取值范围等），重试必然复现。postgres
// 驱动经 pgconn.PgError 的错误码识别；gaussdb-go 的错误经错误文本
// 兜底匹配（其错误渲染同样携带 "(SQLSTATE 22xxx)"，且 DSN 凭据脱敏
// 不触碰该片段）。
func isDataException(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return strings.HasPrefix(pgErr.Code, "22")
	}
	return strings.Contains(err.Error(), "(SQLSTATE 22")
}

// insertBatchFn 是批次插入的统一入口（单事务）；包内测试替换它注入
// 故障，生产路径恒为事务 + 分块插入。
var insertBatchFn = func(ctx context.Context, h *Handler, batch []dbLogEntry) error {
	return h.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return tx.Table(h.table).CreateInBatches(batch, insertChunkRows).Error
	})
}

// batchAttemptError 为 flush 构建逐次尝试的失败报告。原始
// 数据库错误在离开 handler 前经 sanitizeDBError 处理：
// 驱动错误可能回显 DSN 片段（“user:password@host”、
// “password=...”），NewHandler 的连接路径已经脱敏——
// 重试路径绝不能成为唯一的泄漏点。错误被渲染成字符串
// 而非用 %w 包装，因为脱敏必然替换掉
// 原始错误值。
func batchAttemptError(attempt int, dbErr error) error {
	return fmt.Errorf("batch insert failed (attempt %d/%d): %s", attempt, finalFlushRetries, sanitizeDBError(dbErr))
}

// fieldsMapPool 回收逐记录的属性 map：高流量下每条日志
// 记录一次 map 分配是可测的 GC 压力，且 map 一旦
// 编码进 entry.Fields 就死了。
var fieldsMapPool = sync.Pool{
	New: func() any { return make(map[string]any, 16) },
}

func (h *Handler) recordToDBEntry(ctx context.Context, r slog.Record) dbLogEntry {
	entry := dbLogEntry{
		ID:             newRecordID(),
		Time:           r.Time,
		ObservedTime:   time.Now().UTC(),
		Level:          mebsuta.LevelName(r.Level),
		SeverityNumber: mebsuta.SeverityNumber(r.Level),
		// U3：消息清洗为列可安全存储的 UTF-8——非法字节序列与 NUL
		// 会让 PostgreSQL 拒掉整个 INSERT 批次（属性值经
		// encoding/json 已天然安全）。AUDIT 级文本随 B7 的唯一映射
		// 统一（此前 slog 的 String() 渲染 "ERROR+4"，与
		// severity_number=21 及其余四个 handler 的 "AUDIT" 不一致）。
		Message:     textutil.SanitizeText(r.Message),
		ServiceName: h.cfg.ServiceName,
	}
	// 日志-链路关联：与 OTLP 路径原生获取的提取一致。
	// span 之外两半都保持为空。
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		entry.TraceID = sc.TraceID().String()
		entry.SpanID = sc.SpanID().String()
	}

	fields, _ := fieldsMapPool.Get().(map[string]any)
	if fields == nil {
		fields = make(map[string]any, 16)
	}
	defer func() {
		for k := range fields {
			delete(fields, k)
		}
		fieldsMapPool.Put(fields)
	}()

	r.Attrs(func(attr slog.Attr) bool {
		// FlattenAttrMarked: 任一 attr 触发截断/丢弃上限时给记录补
		// `_truncated` 标记（与 syslog/JSON 路径的标记语义一致）。
		if attrutil.FlattenAttrMarked(fields, "", attr, attrutil.NaNString) {
			fields["_truncated"] = true
		}
		return true
	})
	if len(fields) > 0 {
		data, err := json.Marshal(fields)
		if err != nil {
			// 逐属性隔离（0.1.0-43）：只替换编码失败的值——此前整文档
			// 替换 "{}"，一条 chan 属性曾让同记录的 user/id 全部落库
			// 为空（实验复现）。值级探测与整体编码同一套判定；隔离后
			// 仍失败才落 "{}"。上报走丢弃限频：损坏负载常成批出现，
			// 逐条 1:1 上报曾实测 1000 次/千条。
			for k, v := range fields {
				if _, merr := json.Marshal(v); merr != nil {
					fields[k] = "<unserializable: " + merr.Error() + ">"
				}
			}
			data, err = json.Marshal(fields)
			if err != nil {
				if h.shouldReportDrop() {
					h.errorHandler.Report(&mebsuta.HandlerError{Component: "database", Operation: "marshal", Err: fmt.Errorf("marshal fields: %w", err)})
				}
				data = []byte("{}")
			}
		}
		// 兜底净化（0.1.0-40）：attrutil 只净化字符串叶子与键，KindAny
		// 载荷（嵌套 map、结构体）里的 NUL 经 encoding/json 变成
		// \u0000 转义落在产物里，jsonb 列在服务端拒绝该转义——一条含
		// NUL 的属性曾让同批全部记录被拒（端到端复现，SQLSTATE 22P05）。
		entry.Fields = json.RawMessage(textutil.SanitizeJSONBytes(data))
	}

	// 在签名之前执行单记录大小上界，签名覆盖的
	// 才是实际持久化并被截断后的内容。
	h.applyRecordLimit(&entry)

	// 完整性保护：配置了 signer 时，对记录的规范形
	// 签名。失败并非致命——计数跳过、
	// 限频上报，并以无签名形式持久化记录，
	// 而不是丢弃它。
	if h.cfg.IntegritySigner != nil {
		// 把存储时间戳截到规范精度，签名形才能在
		// 数据库往返后幸存：PostgreSQL 与 openGauss 的
		// timestamptz 只保留微秒，否则亚微秒位会被列
		// 静默丢弃，之后每次对未篡改记录的校验
		// 都会失败。
		entry.Time = entry.Time.Truncate(canonicalPrecision)
		canonical, err := CanonicalBytes(entry.Time, entry.Level, entry.Message, entry.Fields)
		if err != nil {
			h.signSkipped.Add(1)
			if h.shouldReportDrop() {
				h.errorHandler.Report(&mebsuta.HandlerError{
					Component: "database", Operation: "sign",
					Err: fmt.Errorf("integrity sign skipped, record persisted unsigned: %w", err),
				})
			}
		} else {
			recordHash, sig, signErr := h.cfg.IntegritySigner.Sign(canonical)
			if signErr != nil {
				h.signSkipped.Add(1)
				if h.shouldReportDrop() {
					h.errorHandler.Report(&mebsuta.HandlerError{
						Component: "database", Operation: "sign",
						Err: fmt.Errorf("integrity sign failed, record persisted unsigned: %w", signErr),
					})
				}
			} else {
				entry.RecordHash = hex.EncodeToString(recordHash)
				entry.Signature = sig
				entry.SignAlgo = h.cfg.IntegritySigner.Algorithm()
			}
		}
	}

	return entry
}

// truncatedFieldsJSON 是记录超过 Config.MaxRecordBytes 时存储的占位。
// 任意字段文档的 JSON 安全截断通常做不到——切在字符串或容器内部会
// 产生非法 JSON，更糟的是产生合法却悄悄歪曲记录的
// JSON——因此 fields 列被整体替换为标记对象，截断后的
// 消息承载大小证据。运维可直接查询该标记
// （fields->>'mebsuta_truncated'）找到受影响的行。
var truncatedFieldsJSON = json.RawMessage(`{"mebsuta_truncated":true}`)

// applyRecordLimit 对单条记录的编码大小（消息长度 +
// fields JSON 长度）强制 cfg.MaxRecordBytes。超限记录保留
// 消息——UTF-8 安全截断到放得下——但丢失
// fields，替换为 mebsuta_truncated 标记；降级计入
// Truncated 并经限频报告呈现。
//
// 没有该上界，积压（BatchSize*10 条无界大小）可因单条
// 超大属性（如原始请求体）膨胀到数百 GB 常驻内存，
// 并在 flush 时随批切片加 INSERT 缓冲的物化
// 再翻三倍。
//
// cfg.MaxRecordBytes 为零时跳过检查：只可能出现在
// NewHandler 之外构建的 Handler（测试），因为 Validate 拒绝
// [1, MaxRecordBytesCap] 之外的取值（0.1.0-40 起钳制改为 fail-fast）。
func (h *Handler) applyRecordLimit(entry *dbLogEntry) {
	maxBytes := h.cfg.MaxRecordBytes
	if maxBytes <= 0 {
		return
	}
	if len(entry.Message)+len(entry.Fields) <= maxBytes {
		return
	}
	entry.Fields = truncatedFieldsJSON
	entry.Message = textutil.TruncateUTF8(entry.Message, maxBytes-len(entry.Fields))
	// 0.1.0-40：截断是降级不是丢失——改记 Truncated()，不再混入
	// Dropped()。"截断后完整落库"的记录此前让 Dropped 虚高，运维无法
	// 区分"丢了"与"瘦身了"。
	h.truncated.Add(1)
	if h.shouldReportDrop() {
		h.errorHandler.Report(&mebsuta.HandlerError{
			Component: "database", Operation: "write",
			Err: fmt.Errorf("record exceeds MaxRecordBytes (%d bytes): fields replaced with truncation marker, message truncated (total truncated: %d)", maxBytes, h.truncated.Load()),
		})
	}
}

// SetLevel 运行时热调级别（0.1.0-14）。仅当构造期 Level 传入
// *slog.LevelVar 时生效并返回 true；固定级别返回 false（进入
// mebsuta.SetLevel 的 skipped 诚实面）。
func (h *Handler) SetLevel(level slog.Level) bool {
	return h.level.Set(level)
}

// SetErrorHandler 在运行时更新错误处理器。它实现
// mebsuta.ErrorHandlerSetter，WithErrorHandler 得以传播到本 handler。
func (h *Handler) SetErrorHandler(fn mebsuta.ErrorHandler) {
	h.errorHandler.Store(fn)
}

// SelfBuffered 标记 Handler 内置异步缓冲。
func (*Handler) SelfBuffered() {}

// Dropped 返回本 handler 丢失的记录总数：积压满、关闭后写入、flush
// 批次丢失（重试耗尽/关停取消/毒丸隔离）。单一事实源是内部 Queue
// （队列内丢弃 + NoteDrop 的队列外丢弃同一计数），它是
// mebsuta.AsyncDropped 在 database 侧的对应物。
func (h *Handler) Dropped() int64 {
	// 零值 Handler（未经 NewHandler/initQueue 构造）返回 0 而非 panic
	// （U5，0.1.0-44 补齐——与 async 的零值 Dropped 同口径）。
	if h.queue == nil {
		return 0
	}
	return h.queue.Dropped()
}

// Truncated 返回因超过 Config.MaxRecordBytes 而被降级（fields 替换为
// 截断标记、消息截断）但仍完整落库的记录数。与 Dropped() 分列——
// 降级可见但不计为丢失（0.1.0-40）。
func (h *Handler) Truncated() int64 {
	return h.truncated.Load()
}

// SignSkipped 返回因签名失败而未签名落库的记录数——
// 要么 CanonicalBytes 拒绝了记录（如 fields 嵌套超过规范
// 深度上限），要么 IntegritySigner.Sign 返回错误。仅在
// 设置 Config.IntegritySigner 时有意义：每个被跳过的行都会被
// VerifyRecord 以 ErrUnsignedRecord 拒绝，审计人员可据此
// 计数器对账未签名行，而无需逐行
// 排查。
func (h *Handler) SignSkipped() int64 {
	return h.signSkipped.Load()
}

func closeSQLDB(gdb *gorm.DB) {
	if db, err := gdb.DB(); err == nil {
		_ = db.Close()
	}
}

// 三段式 DSN 凭据脱敏(B18:解析式替代单正则——带空格的引号密码此前
// 泄露后半段,password='S3cr3t Pa55' 曾脱敏为 password=*** Pa55'):
//
//  1. 引号 keyword 形式:password='S3cr3t Pa55'——引号内可含空格/@,
//     整段折叠;
//  2. 裸词 keyword 形式:password=Secr3t(值到空白/&/; 为止);
//  3. URL userinfo 形式:postgres://user:pass@host——pass 内的 @ 以
//     percent-encoding 表示,首个 @ 终止 userinfo;
//  4. 兜底:裸 user:pass@host 的密码段(:[^@/\s]*@,允许密码内 ':')。
//
// 顺序保证幂等:已脱敏的 password=*** / :***@ 不会被再次改写。这是
// 面向错误消息的尽力而为脱敏器,不是解析器。
var (
	dsnQuotedCredRe = regexp.MustCompile(`(?i)\b(password|passwd|sslpassword|pwd)\s*=\s*('(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")`)
	dsnBareCredRe   = regexp.MustCompile(`(?i)\b(password|passwd|sslpassword|pwd)\s*=\s*[^\s&;]+`)
	dsnURLCredRe    = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s]*):[^@\s]*@`)
	dsnHostCredRe   = regexp.MustCompile(`:[^@/\s]*@`)
)

// redactCredentials 以对所有调用方（数据库错误与 Config 的
// String/GoString/Sanitize/MarshalJSON 输出中渲染的 DSN）一致的规则，
// 移除 s 中类凭据子串。
func redactCredentials(s string) string {
	s = dsnQuotedCredRe.ReplaceAllString(s, "$1=***")
	s = dsnBareCredRe.ReplaceAllString(s, "$1=***")
	s = dsnURLCredRe.ReplaceAllString(s, "$1:***@")
	return dsnHostCredRe.ReplaceAllString(s, ":***@")
}

// sanitizeDBError 移除数据库错误消息中类凭据的子串。
func sanitizeDBError(err error) string {
	if err == nil {
		return "<nil>"
	}
	return redactCredentials(err.Error())
}

var (
	_ slog.Handler                = (*Handler)(nil)
	_ io.Closer                   = (*Handler)(nil)
	_ mebsuta.SelfBufferedHandler = (*Handler)(nil)
)
