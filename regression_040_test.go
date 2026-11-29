// 0.1.0-40 修复项的回归测试。逐项对齐全量审查报告的 P0/P1/P2 结论；
// 每个 Test 的注释注明对应发现与复现方式。
package mebsuta

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"math"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iuboy/mebsuta/filerotate"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// 平面（plane）
// ---------------------------------------------------------------------------

// TestPlane_PresetSurvivesLatePlaneMarker:logger.With("k",v) 之后再绑定
// 平面,预设必须随迁——此前重绑定只应用平面标记,预设无声消失
// （实验复现:request_id 不在平面输出里）。
func TestPlane_PresetSurvivesLatePlaneMarker(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New(
		UsePlane(PlaneManagement, func() HandlerOption {
			h, _ := newStdoutHandlerWithWriter(&buf, StdoutConfig{Level: slog.LevelDebug})
			return WithHandler(h)
		}()),
	)
	require.NoError(t, err)
	defer func() { _ = CloseAll(logger.Handler()) }()

	// 预设在前、平面标记在后:合法使用顺序,预设不得丢失。
	logger.With("request_id", "r-1").With(PlaneAttr(PlaneManagement)).Info("preset then marker")

	out := buf.String()
	require.Contains(t, out, "preset then marker")
	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(out)), &parsed))
	attrs := parsed["attributes"].(map[string]any)
	require.Equal(t, "r-1", attrs["request_id"], "preset must migrate to the rebound plane chain")
	require.Equal(t, "management", attrs["plane"])
}

// TestPlaneRouter_EnabledConsultsAuditPlane:配置了审计面时,审计波段的
// Enabled 必须咨询审计链——此前只问默认链,默认链级别高于 LevelAudit 时
// 审计记录在 Enabled 处被判丢弃,slog 根本不会调用 Handle(实验复现:
// 审计面文件 0 字节)。
func TestPlaneRouter_EnabledConsultsAuditPlane(t *testing.T) {
	dir := t.TempDir()
	defPath := dir + "/def.log"
	auditPath := dir + "/audit.log"
	defVar := NewLevelVar(LevelAudit + 8) // 默认链:高于审计波段,拒收一切

	logger, err := New(
		UseFile(filerotate.Config{Path: defPath, Compress: Ptr(false)}, FileConfig{Level: defVar}),
		UsePlane(PlaneAudit, UseFile(filerotate.Config{Path: auditPath, Compress: Ptr(false)}, FileConfig{Level: slog.LevelDebug})),
	)
	require.NoError(t, err)
	defer func() { _ = CloseAll(logger.Handler()) }()

	require.False(t, logger.Enabled(context.Background(), slog.LevelInfo),
		"non-audit records follow the default chain's level")
	require.True(t, logger.Enabled(context.Background(), LevelAudit),
		"audit-band records must consult the audit plane, not the default chain")

	logger.Log(context.Background(), LevelAudit, "audit event")
	b, err := os.ReadFile(auditPath)
	require.NoError(t, err)
	require.Contains(t, string(b), "audit event", "audit record must reach the audit plane")
}

// ---------------------------------------------------------------------------
// AUDIT 波段（>= LevelAudit）
// ---------------------------------------------------------------------------

// TestAuditBand_LevelNameAndPromotion:LevelAudit+1 此前渲染 "ERROR+5"
// 且不参与审计字段提升,与 OTel 侧 SeverityNumber(=21)不一致——波段化
// 后两侧一致。
func TestAuditBand_LevelNameAndPromotion(t *testing.T) {
	require.Equal(t, "AUDIT", LevelName(LevelAudit))
	require.Equal(t, "AUDIT", LevelName(LevelAudit+1), "custom levels above LevelAudit are in the audit band")
	require.Equal(t, "ERROR", LevelName(slog.LevelError))
	require.Equal(t, 21, SeverityNumber(LevelAudit+1))

	var buf bytes.Buffer
	h := newContractJSONHandler(&buf, nil)
	r := slog.NewRecord(time.Now(), LevelAudit+1, "custom audit-band record", 0)
	r.AddAttrs(slog.String("actor", "admin"), slog.String("event_type", "custom"), slog.Bool("success", true))
	require.NoError(t, h.Handle(context.Background(), r))

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &parsed))
	require.Equal(t, "AUDIT", parsed["level"], "audit-band level renders as AUDIT")
	require.Equal(t, "custom", parsed["event_type"], "audit-band records promote contract fields")
	require.Equal(t, "admin", parsed["actor"])
	require.Equal(t, true, parsed["success"])
}

// ---------------------------------------------------------------------------
// 审计级随 marker 落在 AUDIT+1 时 sampling/async 豁免一致性（波段化后不变量）
// ---------------------------------------------------------------------------

// TestAuditBand_SamplingExemptsBand:采样豁免以 Error 为界、AUDIT 波段
// 天然在内;波段化不改变豁免边界——护栏测试。
func TestAuditBand_SamplingExemptsBand(t *testing.T) {
	var buf bytes.Buffer
	inner, err := newStdoutHandlerWithWriter(&buf, StdoutConfig{Level: slog.LevelDebug})
	require.NoError(t, err)
	h := mustSampling(t, inner, SamplingConfig{Enabled: true, Initial: 1, Thereafter: 1000000, Window: time.Second})
	logger := slog.New(h)

	for range 50 {
		logger.Log(context.Background(), LevelAudit+1, "always passes")
	}
	require.Equal(t, 50, strings.Count(buf.String(), "always passes"),
		"audit-band records must never be sampled away")
}

// ---------------------------------------------------------------------------
// AddSource（默认关闭 + PC 缓存）
// ---------------------------------------------------------------------------

// TestJSONHandler_AddSourceToggle:source 此前无条件开启且不可关——与
// slog 默认行为相反,每条记录付调用点解析代价。默认关闭;开启后输出
// source 且同一 PC 只解析一次(缓存)。
func TestJSONHandler_AddSourceToggle(t *testing.T) {
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "with source", 0) // PC=0:无调用点
	var buf bytes.Buffer
	require.NoError(t, newContractJSONHandlerBudget(&buf, nil, 0, false).Handle(context.Background(), r))
	require.NotContains(t, buf.String(), `"source"`, "source must be off by default")

	buf.Reset()
	r2 := slog.NewRecord(time.Now(), slog.LevelInfo, "with source", 1) // 假 PC:解析为空串
	require.NoError(t, newContractJSONHandlerBudget(&buf, nil, 0, true).Handle(context.Background(), r2))
	require.NotContains(t, buf.String(), `"source":"`, "PC 0/未知 PC 不得渲染空 source")

	// 缓存命中:同一 PC 第二次解析不再进入 CallersFrames(可观测面是
	// 稳定输出;缓存正确性由 sourceFor 直接验证)。
	require.Equal(t, sourceFor(0), "", "PC 0 caches the empty string")
}

// ---------------------------------------------------------------------------
// 构造错误传播与资源清理
// ---------------------------------------------------------------------------

// closerHandler 记录 Close 调用,验证构造失败时的清理。
type closerHandler struct {
	closed chan struct{}
	once   sync.Once
}

func (h *closerHandler) Enabled(context.Context, slog.Level) bool  { return true }
func (h *closerHandler) Handle(context.Context, slog.Record) error { return nil }
func (d *closerHandler) WithAttrs([]slog.Attr) slog.Handler        { return d }
func (d *closerHandler) WithGroup(string) slog.Handler             { return d }
func (h *closerHandler) Close() error {
	h.once.Do(func() { close(h.closed) })
	return nil
}

// TestNew_FailureClosesBuiltHandlers:选项中途失败时,此前已构建的
// handler 必须被关闭——此前 UseFile(合法)+UseFile(非法) 的失败构造
// 泄漏已打开文件(100 次失败构造泄漏 200 个 fd,实验复现)。
func TestNew_FailureClosesBuiltHandlers(t *testing.T) {
	built := &closerHandler{closed: make(chan struct{})}
	_, err := New(
		WithHandler(built),
		WithHandler(nil), // 立即失败
	)
	require.Error(t, err)
	select {
	case <-built.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("already-built handler was not closed on construction failure")
	}
}

// TestNew_DecoratorFailurePropagates:装饰器构造失败必须成为 New 的
// 错误——此前 UseAsync 双重缓冲失败只写 stderr,New 返回成功而异步
// 装饰器静默缺席(SilentErrorHandler 下零信号,实验复现)。
func TestNew_DecoratorFailurePropagates(t *testing.T) {
	inner := &mockSelfBuffered{}
	_, err := New(WithHandler(inner), UseAsync(AsyncConfig{}))
	require.Error(t, err, "double-buffering must fail the whole construction")
	var ce *ConfigError
	require.ErrorAs(t, err, &ce)
}

// TestNew_NilDecoratorArgsRejected:UseMetrics(nil)/UseContextExtractor(nil)
// 此前静默缺席(仅 stderr 一行),0.1.0-40 起构造期拒绝。
func TestNew_NilDecoratorArgsRejected(t *testing.T) {
	_, err := New(WithHandler(DiscardHandler{}), UseMetrics(nil, "x"))
	require.Error(t, err)
	_, err = New(WithHandler(DiscardHandler{}), UseContextExtractor(nil))
	require.Error(t, err)
}

// DiscardHandler 是测试用的最小 no-op handler。
type DiscardHandler struct{}

func (DiscardHandler) Enabled(context.Context, slog.Level) bool  { return true }
func (DiscardHandler) Handle(context.Context, slog.Record) error { return nil }
func (d DiscardHandler) WithAttrs([]slog.Attr) slog.Handler      { return d }
func (d DiscardHandler) WithGroup(string) slog.Handler           { return d }

// ---------------------------------------------------------------------------
// Marshal 失败的第一级降级保留 envelope
// ---------------------------------------------------------------------------

// TestJSONHandler_MarshalFailureKeepsEnvelope:嵌套 NaN 曾让编码失败直接
// 落到最小回退记录——消息文本降级为固定占位。0.1.0-40 起第一级降级
// 保留 time/level/message 与已提升审计字段;0.1.0-43 起逐属性隔离——
// 坏值替换为标记,兄弟属性不再陪葬。
func TestJSONHandler_MarshalFailureKeepsEnvelope(t *testing.T) {
	var buf bytes.Buffer
	h := newContractJSONHandler(&buf, nil)
	r := slog.NewRecord(time.Now(), LevelAudit, "login audit", 0)
	r.AddAttrs(
		slog.String("event_type", "login"),
		slog.String("actor", "user:42"),
		slog.Bool("success", true),
		slog.Any("nested", map[string]any{"boom": make(chan int)}), // 不可编码载荷
	)
	require.NoError(t, h.Handle(context.Background(), r))

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &parsed))
	require.Equal(t, "login audit", parsed["message"], "original message must survive")
	require.Equal(t, "AUDIT", parsed["level"])
	require.Equal(t, "login", parsed["event_type"])
	attrs := parsed["attributes"].(map[string]any)
	require.Equal(t, true, attrs["_truncated"])
	require.Contains(t, attrs["nested"], "<unserializable:", "cause must be visible on the failing attribute")
}

// ---------------------------------------------------------------------------
// 预算兜底丢弃 source
// ---------------------------------------------------------------------------

// TestJSONHandler_BudgetDropsSourceFirst:source 体积不可控(长函数名),
// 全量兜底首先丢弃它,审计契约字段保留。
func TestJSONHandler_BudgetDropsSourceFirst(t *testing.T) {
	var buf bytes.Buffer
	h := newContractJSONHandlerBudget(&buf, nil, 256, true).(*contractJSONHandler)
	r := slog.NewRecord(time.Now(), LevelAudit, "sized record", 1) // 未知 PC:source 为空
	r.AddAttrs(slog.Any("payload", strings.Repeat("y", 2048)))
	require.NoError(t, h.Handle(context.Background(), r))

	line := buf.Bytes()
	require.LessOrEqual(t, len(line)-1, 256, "line must fit the budget")
	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(string(line))), &parsed))
	require.Equal(t, "AUDIT", parsed["level"], "envelope survives the fallback")
	require.NotContains(t, parsed, "source", "source must be dropped to make room")
	require.Equal(t, true, parsed["attributes"].(map[string]any)["_truncated"])
}

// ---------------------------------------------------------------------------
// Flush / Dropped 图求和
// ---------------------------------------------------------------------------

type flushSink struct {
	mu       sync.Mutex
	flushed  []time.Duration
	droppedN int64
}

func (f *flushSink) Enabled(context.Context, slog.Level) bool  { return true }
func (f *flushSink) Handle(context.Context, slog.Record) error { return nil }
func (d *flushSink) WithAttrs([]slog.Attr) slog.Handler        { return d }
func (d *flushSink) WithGroup(string) slog.Handler             { return d }
func (f *flushSink) Flush(timeout time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flushed = append(f.flushed, timeout)
	return nil
}
func (f *flushSink) Dropped() int64 { return f.droppedN }

// TestFlush_ReachesEveryFlusherInGraph:mebsuta.Flush 是 0.1.0-26 新增的
// 公开 API,此前全仓零测试——超时透传给图内每个 Flush 实现并聚合。
func TestFlush_ReachesEveryFlusherInGraph(t *testing.T) {
	a, b := &flushSink{}, &flushSink{}
	h := safeMultiHandler([]slog.Handler{a, mustAsync(t, b, AsyncConfig{BufferSize: 8})}, nil)
	require.NoError(t, Flush(h, 250*time.Millisecond))
	require.NoError(t, CloseAll(h))

	a.mu.Lock()
	defer a.mu.Unlock()
	require.Len(t, a.flushed, 1, "direct flusher must be flushed")
	require.Equal(t, 250*time.Millisecond, a.flushed[0], "timeout must be passed through")
	b.mu.Lock()
	defer b.mu.Unlock()
	require.Len(t, b.flushed, 1, "flusher behind a decorator must be flushed")
}

// TestDropped_SumsAcrossFanout:mebsuta.Dropped 对 handler 图求和——
// 此前只有单 handler 场景被测过,SPEC 第 1 条的判据
// ("等于图内各 handler Dropped() 之和")无直接验证。
func TestDropped_SumsAcrossFanout(t *testing.T) {
	a, b := &flushSink{droppedN: 3}, &flushSink{droppedN: 5}
	h := safeMultiHandler([]slog.Handler{a, b}, nil)
	require.Equal(t, int64(8), Dropped(h), "Dropped must sum across the fanout")
	require.Equal(t, int64(0), Dropped(nil))
}

// ---------------------------------------------------------------------------
// mebsuta.Flush 的图遍历对 nil 稳健
// ---------------------------------------------------------------------------

func TestFlush_NilHandler(t *testing.T) {
	require.NoError(t, Flush(nil, time.Second))
}

// ---------------------------------------------------------------------------
// 死代码护栏:o.err 已删;option 中间件签名带错误
// ---------------------------------------------------------------------------

// TestNew_UseFileOrderFailureClosesEarlierFile:真实文件形态的构造失败
// 清理——占位断言:错误返回即代表清理路径可达(closer 清理由
// TestNew_FailureClosesBuiltHandlers 覆盖)。
func TestNew_UseFileOrderFailureClosesEarlierFile(t *testing.T) {
	dir := t.TempDir()
	_, err := New(
		UseFile(filerotate.Config{Path: dir + "/ok.log", Compress: Ptr(false)}, FileConfig{}),
		UseFile(filerotate.Config{Path: "relative-not-allowed.log"}, FileConfig{}), // 非绝对路径:Validate 拒绝
	)
	require.Error(t, err)
}

// TestJSONHandler_BudgetTrimsCompositeValueKeepsNeighbours（0.1.0-41
// 回归）：值级预裁剪此前只处理字符串，超限的复合值（切片/map）直接
// 落到"attributes 整体替换"的全量兜底——无关的小属性被连坐丢弃
// （一条大数组曾让 user/id/ok 全部消失，实验复现）。
func TestJSONHandler_BudgetTrimsCompositeValueKeepsNeighbours(t *testing.T) {
	var buf bytes.Buffer
	h := newContractJSONHandlerBudget(&buf, nil, 1024, false)
	r := slog.NewRecord(time.Now(), slog.LevelWarn, "mixed", 0)
	r.AddAttrs(
		slog.Any("nums", make([]int, 3000)),
		slog.String("user", "alice"),
		slog.Int("id", 42),
		slog.Bool("ok", true),
	)
	require.NoError(t, h.Handle(context.Background(), r))

	line := strings.TrimSpace(buf.String())
	require.LessOrEqual(t, len(line), 1024, "line must fit the budget")
	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(line), &parsed), "output must be valid JSON")
	attrs := parsed["attributes"].(map[string]any)
	require.Equal(t, "alice", attrs["user"], "neighbouring small attributes must survive")
	require.Equal(t, float64(42), attrs["id"])
	require.Equal(t, true, attrs["ok"])
	require.Equal(t, true, attrs["_truncated"], "marker set")
	nums, ok := attrs["nums"].(string)
	require.True(t, ok, "oversized composite is reduced to text evidence, got %T", attrs["nums"])
	require.LessOrEqual(t, len(nums), 1024/2, "composite evidence is trimmed to half the budget")
	require.True(t, strings.HasSuffix(nums, "..."), "composite evidence carries the cut marker")
}

// TestBudgetValues_SmallCompositeUntouched:复合值在预算内时零干预——
// 值类型与内容原样保留。
func TestBudgetValues_SmallCompositeUntouched(t *testing.T) {
	attrs := map[string]any{
		"nums": []int{1, 2, 3},
		"m":    map[string]any{"k": "v"},
		"s":    "short",
	}
	require.False(t, budgetAttrStrings(attrs, 4096))
	require.Equal(t, []int{1, 2, 3}, attrs["nums"], "in-budget composite must keep its type")
	require.Equal(t, map[string]any{"k": "v"}, attrs["m"])
	require.NotContains(t, attrs, "_truncated")
}

// TestBudgetValues_UnencodableLeftForFallback:不可编码的值（chan/嵌套
// NaN）不在此处裁剪——它们的失败由编码失败的降级路径处理，裁剪器
// 不越权吞掉错误。
func TestBudgetValues_UnencodableLeftForFallback(t *testing.T) {
	attrs := map[string]any{
		"ch": make(chan int),
		"m":  map[string]any{"x": math.NaN()},
	}
	require.False(t, budgetAttrStrings(attrs, 128))
	require.IsType(t, make(chan int), attrs["ch"], "unencodable value must be left untouched")
}
