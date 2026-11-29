package mebsuta

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync/atomic"
	"time"

	"github.com/iuboy/mebsuta/internal/handlerkit"
	"github.com/iuboy/mebsuta/internal/textutil"
)

// StdoutHandler 将日志记录写入 stdout。
type StdoutHandler struct {
	handlerCore
	cfg   StdoutConfig
	inner slog.Handler // 底层 contractJSONHandler 或 slog.TextHandler
	// errorHandler/writeFailed/writeGate 支撑写失败的可观测（0.1.0-43）：
	// 断管后 Handle 返回的错误被 slog 丢弃，此前既无上报也无计数——
	// stdout 被关闭或磁盘满对运维完全不可见（实验复现：断管后
	// Dropped=0、无任何上报）。上报限频每秒至多一次（断管时每条
	// 记录都会失败）；克隆共享同一槽位。
	errorHandler *handlerkit.ErrorSlot
	writeFailed  atomic.Int64
	writeGate    handlerkit.RateGate
}

// NewStdoutHandler 创建用 cfg 写 stdout 的 StdoutHandler。
// 内部会调用 cfg.Validate 应用默认值。
func NewStdoutHandler(cfg StdoutConfig) (*StdoutHandler, error) {
	// 委托给 newStdoutHandlerWithWriter，保持单一构造路径。
	return newStdoutHandlerWithWriter(os.Stdout, cfg)
}

func newStdoutHandlerWithWriter(w io.Writer, cfg StdoutConfig) (*StdoutHandler, error) {
	cfg, err := cfg.Validate()
	if err != nil {
		return nil, fmt.Errorf("mebsuta: %w", err)
	}
	h := &StdoutHandler{
		handlerCore:  newHandlerCore(),
		cfg:          cfg,
		errorHandler: handlerkit.NewErrorSlot(DefaultErrorHandler()),
	}
	h.inner = newInnerHandler(w, EncodingType(cfg.Format), replaceAttr(cfg.Timezone), cfg.Timezone, cfg.MaxRecordBytes, cfg.AddSource)
	return h, nil
}

// Enabled 实现 slog.Handler。
func (h *StdoutHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.cfg.level()
}

// Handle 实现 slog.Handler。
func (h *StdoutHandler) Handle(ctx context.Context, r slog.Record) error {
	err := h.inner.Handle(ctx, r)
	if err != nil {
		// 写失败计数 + 限频上报；错误仍原样返回给调用方（slog 会
		// 丢弃它——这条上报路径是 stdout 故障的唯一可见面）。
		total := h.writeFailed.Add(1)
		if h.writeGate.Allow() {
			h.errorHandler.Report(&HandlerError{
				Component: "stdout",
				Operation: "write",
				Err:       fmt.Errorf("stdout write failed (total failed: %d): %w", total, err),
			})
		}
	}
	return err
}

// WithAttrs 实现 slog.Handler。
func (h *StdoutHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &StdoutHandler{
		handlerCore:  h.handlerCore, // 保留身份供 CloseAll 去重
		cfg:          h.cfg,
		inner:        h.inner.WithAttrs(attrs),
		errorHandler: h.errorHandler,
	}
}

// WithGroup 实现 slog.Handler。
func (h *StdoutHandler) WithGroup(name string) slog.Handler {
	return &StdoutHandler{
		handlerCore:  h.handlerCore, // 保留身份供 CloseAll 去重
		cfg:          h.cfg,
		inner:        h.inner.WithGroup(name),
		errorHandler: h.errorHandler,
	}
}

// SetErrorHandler 热换错误槽位。实现 ErrorHandlerSetter：WithErrorHandler
// 得以传播到本 handler（0.1.0-43 起 stdout 写失败不再是盲区）。
func (h *StdoutHandler) SetErrorHandler(fn ErrorHandler) {
	h.errorHandler.Store(fn)
}

// Dropped 返回写失败累计次数。实现 DroppedCounter：stdout 断管/磁盘满
// 对 MetricsHandler 的丢弃观测可见（与 FileHandler 同款，0.1.0-43）。
func (h *StdoutHandler) Dropped() int64 {
	return h.writeFailed.Load()
}

// SetLevel 运行时热调级别（0.1.0-14）。仅当构造期 Level 传入
// *slog.LevelVar 时生效并返回 true；固定级别返回 false（进入
// mebsuta.SetLevel 的 skipped 诚实面）。
func (h *StdoutHandler) SetLevel(level slog.Level) bool {
	return handlerkit.NewLevelGate(h.cfg.Level).Set(level)
}

// Close 是 no-op：stdout 无需关闭。
func (h *StdoutHandler) Close() error {
	return nil
}

// unwrapHandler 实现 handlerUnwrapper，使 CloseAll 能穿过
// StdoutHandler 到达可能需要关闭的内层 handler。
func (h *StdoutHandler) unwrapHandler() slog.Handler {
	return h.inner
}

var (
	_ slog.Handler       = (*StdoutHandler)(nil)
	_ io.Closer          = (*StdoutHandler)(nil)
	_ handlerUnwrapper   = (*StdoutHandler)(nil)
	_ DroppedCounter     = (*StdoutHandler)(nil)
	_ ErrorHandlerSetter = (*StdoutHandler)(nil)
)

// replaceAttr 返回 TextHandler 的 ReplaceAttr:time 属性转到指定时区,
// level 属性映射为规范文本——AUDIT 此前渲染为 slog 数值形式
// "ERROR+4"(B7)。用于 console 输出。loc 为 nil 时用 UTC。
//
// 环防护（0.1.0-43）：TextHandler 对 KindAny 载荷走 fmt %+v，而 fmt
// 对自引用的 map/指针结构没有环保护——一条带父指针的树节点曾让
// 进程 fatal stack overflow（不可 recover，实验复现）。可编码值
// 原样放行（输出零变化）；仅编码失败的复合值替换为环安全的有界
// 文本。注意守卫必须先于 groups 早退：嵌套在组内的值同样会经 fmt。
func replaceAttr(loc *time.Location) func([]string, slog.Attr) slog.Attr {
	if loc == nil {
		loc = time.UTC
	}
	return func(groups []string, a slog.Attr) slog.Attr {
		if a.Value.Kind() == slog.KindAny {
			if _, err := json.Marshal(a.Value.Any()); err != nil {
				return slog.String(a.Key, textutil.SafeFormat(a.Value.Any()))
			}
		}
		if len(groups) != 0 {
			return a
		}
		switch a.Key {
		case slog.TimeKey:
			if t, ok := a.Value.Any().(time.Time); ok {
				return slog.Time(slog.TimeKey, t.In(loc))
			}
		case slog.LevelKey:
			if lv, ok := a.Value.Any().(slog.Level); ok {
				return slog.String(slog.LevelKey, LevelName(lv))
			}
		}
		return a
	}
}

// newInnerHandler 按给定格式创建底层 slog handler。
// JSON 格式用强制契约的 JSON handler；Console 用 slog.TextHandler。
// 级别过滤由外层 handler 完成，因此内层 handler 接受所有级别。
// replaceAttr 转发给 TextHandler（用于 console 时区转换）。
// loc 转发给 contractJSONHandler（用于 JSON 时区转换）。
// maxRecordBytes 是单条记录编码后的大小预算（C4，0 = 不限）：JSON
// 路径在 contractJSONHandler 内以结构化 _truncated 标记完成；console
// 路径经 budgetLineWriter 文本截断。
// source 控制调用点归因（JSON 的 "source" 键 / TextHandler 的
// AddSource）；默认关闭（0.1.0-40）。
func newInnerHandler(w io.Writer, format EncodingType, replaceAttr func([]string, slog.Attr) slog.Attr, loc *time.Location, maxRecordBytes int, source bool) slog.Handler {
	opts := &slog.HandlerOptions{
		Level:       slog.LevelDebug, // 级别过滤由外层 handler 控制
		ReplaceAttr: replaceAttr,
		AddSource:   source,
	}
	switch format {
	case Console:
		return slog.NewTextHandler(newBudgetLineWriter(w, maxRecordBytes), opts)
	default:
		return newContractJSONHandlerBudget(w, loc, maxRecordBytes, source)
	}
}

// budgetLineWriter 对单条 console 文本行做大小预算（C4）。slog 的
// TextHandler 每条记录恰好一次 Write（整行），因此按 Write 粒度预算
// 即按记录粒度。超限行 UTF-8 安全截断并追加 [truncated] 标记——
// 文本行截断后仍是合法文本；JSON 路径的同语义预算在
// contractJSONHandler 内完成（结构化标记，不破坏 JSON）。
type budgetLineWriter struct {
	w   io.Writer
	max int // 0 = 不限
}

func newBudgetLineWriter(w io.Writer, max int) *budgetLineWriter {
	return &budgetLineWriter{w: w, max: max}
}

func (b *budgetLineWriter) Write(p []byte) (int, error) {
	if b.max > 0 && len(p) > b.max {
		const marker = " [truncated]\n"
		line := p
		if line[len(line)-1] == '\n' {
			line = line[:len(line)-1]
		}
		cut := textutil.TruncateUTF8(string(line), b.max-len(marker))
		p = []byte(cut + marker)
	}
	return b.w.Write(p)
}
