package mebsuta

// 0.1.0-43 深度分析修复的回归集：环属性击杀进程（P0）、逐属性隔离、
// Async 嵌套 group、Flush 覆盖异步缓冲、记录不可变性、safeMulti 克隆
// 隔离、stdout 写失败可观测、预算含换行。

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iuboy/mebsuta/mebsutatest"
	"github.com/stretchr/testify/require"
)

// cyclicMap 返回持有自身的 map——fmt %v 的 fatal stack overflow 触发器
// （0.1.0-43 实验复现：一次 Handle 即崩进程，不可 recover）。带父指针
// 的树节点、ORM 反向关联都是现实形态。
func cyclicMap() map[string]any {
	m := map[string]any{"k": 1}
	m["self"] = m
	return m
}

type cycleNode struct {
	Name string
	Next *cycleNode
}

func cyclicNode() *cycleNode {
	n := &cycleNode{Name: "n"}
	n.Next = n
	return n
}

func attrsOf(r slog.Record) []slog.Attr {
	var out []slog.Attr
	r.Attrs(func(a slog.Attr) bool {
		out = append(out, a)
		return true
	})
	return out
}

func sameAttrs(a, b []slog.Attr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}

// TestJSONHandler_CyclicAttrIsolatedPerKey（P0 回归）：环 map 属性
// 曾让 JSON 编码失败——修复后走逐属性隔离，兄弟属性幸存、坏值替换
// 为标记、进程存活。
func TestJSONHandler_CyclicAttrIsolatedPerKey(t *testing.T) {
	var buf bytes.Buffer
	h := newContractJSONHandler(&buf, nil)
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(slog.Int("keep", 1), slog.Any("cyc", cyclicMap()))
	require.NoError(t, h.Handle(context.Background(), r), "cyclic attr must not fail the record")

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &parsed), "output is valid JSON")
	attrs := parsed["attributes"].(map[string]any)
	require.Equal(t, float64(1), attrs["keep"], "sibling attribute survives")
	require.Contains(t, attrs["cyc"], "<unserializable:", "cyclic value replaced by a marker")
	require.Equal(t, true, attrs["_truncated"], "truncation marker set")
}

// TestJSONHandler_CyclicPointerAttrIsolated：指针环（父子互指）同一
// 契约。
func TestJSONHandler_CyclicPointerAttrIsolated(t *testing.T) {
	var buf bytes.Buffer
	h := newContractJSONHandler(&buf, nil)
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(slog.Int("keep", 1), slog.Any("cyc", cyclicNode()))
	require.NoError(t, h.Handle(context.Background(), r), "pointer cycle must not fail the record")

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &parsed))
	attrs := parsed["attributes"].(map[string]any)
	require.Equal(t, float64(1), attrs["keep"], "sibling attribute survives")
	require.Contains(t, attrs["cyc"], "<unserializable:", "cyclic value replaced by a marker")
}

// TestStdoutHandler_ConsoleCyclicAttrSurvives（P0 回归）：console 路径
// 经 slog.TextHandler 的 fmt %+v 渲染 KindAny——环 map 曾让进程
// fatal stack overflow（stdlib 行为，stdlib 自身同样倒下）。ReplaceAttr
// 的环防护必须让记录存活且兄弟属性可见。
func TestStdoutHandler_ConsoleCyclicAttrSurvives(t *testing.T) {
	var buf bytes.Buffer
	h, err := newStdoutHandlerWithWriter(&buf, StdoutConfig{Format: "console", Level: slog.LevelDebug})
	require.NoError(t, err)
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(slog.Int("keep", 1), slog.Any("cyc", cyclicMap()))
	require.NoError(t, h.Handle(context.Background(), r), "console path must survive a cyclic attr")
	require.Contains(t, buf.String(), "keep=1", "sibling attribute rendered")
	require.Contains(t, buf.String(), "<cycle>", "cyclic value rendered as the bounded marker")
}

// TestAsyncHandler_GroupAttrChainNesting（0.1.0-43 回归）：
// WithGroup(a).WithAttrs(k).WithGroup(b) + 记录属性 x 的 slog 语义是
// a.b.x——异步视图此前在 attrs→group 处断裂，x 曾输出为 b.x。
func TestAsyncHandler_GroupAttrChainNesting(t *testing.T) {
	cap := mebsutatest.NewCaptureHandler()
	ah, err := NewAsyncHandler(cap, AsyncConfig{})
	require.NoError(t, err)

	h := ah.WithGroup("a").WithAttrs([]slog.Attr{slog.Int("k", 1)}).WithGroup("b")
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(slog.Int("x", 1))
	require.NoError(t, h.Handle(context.Background(), r))
	require.NoError(t, CloseAll(ah))

	recs := cap.Records()
	require.Len(t, recs, 1)
	keys := map[string]bool{}
	for _, a := range recs[0].Attrs {
		keys[a.Key] = true
	}
	require.True(t, keys["a.b.x"], "record attr must carry the full group path, got %v", keys)
	require.True(t, keys["a.k"], "preset attr must carry its group prefix, got %v", keys)
	require.False(t, keys["b.x"], "the outer group must not be dropped")
}

// gateSink 是可放行的慢 sink：Flush 必须等到缓冲记录真正写出。
type gateSink struct {
	release chan struct{}
	mu      sync.Mutex
	got     int
}

func (g *gateSink) Enabled(context.Context, slog.Level) bool { return true }
func (g *gateSink) Handle(_ context.Context, r slog.Record) error {
	<-g.release
	g.mu.Lock()
	g.got++
	g.mu.Unlock()
	return nil
}
func (g *gateSink) WithAttrs([]slog.Attr) slog.Handler { return g }
func (g *gateSink) WithGroup(string) slog.Handler      { return g }
func (g *gateSink) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.got
}

// TestAsyncHandler_FlushDrainsBuffer（0.1.0-43 回归）：mebsuta.Flush
// 此前不识别 AsyncHandler——50 条入队后 Flush 微秒级返回、下游收到
// 0 条（实验复现）。现在 Flush 阻塞到缓冲真正写出。
func TestAsyncHandler_FlushDrainsBuffer(t *testing.T) {
	gate := &gateSink{release: make(chan struct{})}
	ah, err := NewAsyncHandler(gate, AsyncConfig{})
	require.NoError(t, err)

	for i := 0; i < 5; i++ {
		r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
		require.NoError(t, ah.Handle(context.Background(), r))
	}

	flushDone := make(chan error, 1)
	go func() { flushDone <- Flush(ah, 3*time.Second) }()
	select {
	case err := <-flushDone:
		require.FailNow(t, "Flush returned before the sink processed the buffer", "err=%v got=%d", err, gate.count())
	case <-time.After(150 * time.Millisecond):
	}

	close(gate.release)
	require.NoError(t, <-flushDone, "Flush must complete after the sink is released")
	require.Equal(t, 5, gate.count(), "Flush must have drained the whole buffer")
	require.NoError(t, CloseAll(ah))
}

// TestContextExtractor_DoesNotMutateCallerRecord（变异 M16 回归）：
// 提取属性必须注入克隆——直接改调用方记录违反 slog 契约，fanout 下
// 会把 ctx 属性泄漏给兄弟 handler。
func TestContextExtractor_DoesNotMutateCallerRecord(t *testing.T) {
	inner := mebsutatest.NewCaptureHandler()
	h, err := NewContextExtractorHandler(inner, func(context.Context) []slog.Attr {
		return []slog.Attr{slog.String("from_ctx", "1")}
	})
	require.NoError(t, err)

	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(slog.Int("a", 1), slog.Group("g", slog.String("b", "2")))
	beforeMsg, beforeAttrs := r.Message, attrsOf(r)

	require.NoError(t, h.Handle(context.Background(), r))
	require.Equal(t, beforeMsg, r.Message, "caller record message must be untouched")
	require.True(t, sameAttrs(beforeAttrs, attrsOf(r)), "caller record attrs must be untouched")

	recs := inner.Records()
	require.Len(t, recs, 1)
	require.Len(t, recs[0].Attrs, 3, "record attrs + extracted attr on the clone")
}

// pollutingHandler 违反 slog 契约、对收到的记录 AddAttrs——真实世界
// 的第三方 handler 可能就是这么写的；safeMulti 的逐 handler 克隆必须
// 隔离它（变异 M29 回归：不克隆时污染泄漏给兄弟 handler）。
type pollutingHandler struct{}

func (pollutingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (pollutingHandler) Handle(_ context.Context, r slog.Record) error {
	r.AddAttrs(slog.String("polluted", "1"))
	return nil
}
func (pollutingHandler) WithAttrs([]slog.Attr) slog.Handler { return pollutingHandler{} }
func (pollutingHandler) WithGroup(string) slog.Handler      { return pollutingHandler{} }

func TestSafeMulti_IsolatesPollutingSibling(t *testing.T) {
	cap := mebsutatest.NewCaptureHandler()
	lg, err := New(WithHandler(pollutingHandler{}), WithHandler(cap))
	require.NoError(t, err)

	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(slog.Int("a", 1))
	require.NoError(t, lg.Handler().Handle(context.Background(), r))

	recs := cap.Records()
	require.Len(t, recs, 1)
	require.Len(t, recs[0].Attrs, 1, "the victim sibling must see a clean clone")
	require.Equal(t, "a", recs[0].Attrs[0].Key, "no pollution from the misbehaving sibling")
}

// TestStdoutHandler_WriteFailureReportedAndCounted（0.1.0-43）：断管
// 后 Handle 返回的错误被 slog 丢弃，stdout 故障此前完全不可见
// （实验复现：Dropped=0、无上报）。现在写失败计数并限频上报。
func TestStdoutHandler_WriteFailureReportedAndCounted(t *testing.T) {
	pipeR, pipeW, err := os.Pipe()
	require.NoError(t, err)
	require.NoError(t, pipeR.Close()) // 无读者：写入得到 EPIPE（非 fd 1/2，不触发 SIGPIPE）

	h, err := newStdoutHandlerWithWriter(pipeW, StdoutConfig{})
	require.NoError(t, err)
	var reports atomic.Int64
	h.SetErrorHandler(func(*HandlerError) { reports.Add(1) })

	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	handleErr := h.Handle(context.Background(), r)
	require.Error(t, handleErr, "broken pipe must surface as a Handle error")
	require.Equal(t, int64(1), h.Dropped(), "write failure counted as a drop")
	require.GreaterOrEqual(t, reports.Load(), int64(1), "write failure reported to the ErrorHandler")
	require.NoError(t, pipeW.Close())
}

// TestJSONHandler_BudgetIncludesNewline（变异 M15 回归）：文档承诺
// MaxRecordBytes 是"编码后大小（含换行）"。构造一行恰好等于预算的
// 记录：放行；再加一字节：attributes 让位、整行回到预算内。判定若
// 退化为不含换行（旧实现），恰等于预算的行会多出 1 字节越界。
func TestJSONHandler_BudgetIncludesNewline(t *testing.T) {
	const budget = 256
	exact := -1
	for n := 1; n < budget; n++ {
		var buf bytes.Buffer
		h := newContractJSONHandlerBudget(&buf, nil, budget, false)
		r := slog.NewRecord(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), slog.LevelInfo, strings.Repeat("x", n), 0)
		r.AddAttrs(slog.String("k", "v"))
		require.NoError(t, h.Handle(context.Background(), r))
		if buf.Len() == budget {
			exact = n
			break
		}
	}
	require.Greater(t, exact, 0, "expected to find a message length landing exactly on the budget")

	// 恰等于预算：不截断，属性原样。
	var buf bytes.Buffer
	h := newContractJSONHandlerBudget(&buf, nil, budget, false)
	r := slog.NewRecord(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), slog.LevelInfo, strings.Repeat("x", exact), 0)
	r.AddAttrs(slog.String("k", "v"))
	require.NoError(t, h.Handle(context.Background(), r))
	require.Equal(t, budget, buf.Len(), "a record fitting the budget exactly must stay untouched")
	var parsed map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &parsed))
	require.Equal(t, "v", parsed["attributes"].(map[string]any)["k"], "no truncation at the exact boundary")

	// 超预算一字节：兜底生效，整行（含换行）回到预算内。
	var over bytes.Buffer
	h2 := newContractJSONHandlerBudget(&over, nil, budget, false)
	r2 := slog.NewRecord(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), slog.LevelInfo, strings.Repeat("x", exact+1), 0)
	r2.AddAttrs(slog.String("k", "v"))
	require.NoError(t, h2.Handle(context.Background(), r2))
	require.LessOrEqual(t, over.Len(), budget, "the whole line (newline included) must fit the budget")
	var parsed2 map[string]any
	require.NoError(t, json.Unmarshal(over.Bytes(), &parsed2))
	require.Equal(t, true, parsed2["attributes"].(map[string]any)["_truncated"], "fallback marker present")
}
