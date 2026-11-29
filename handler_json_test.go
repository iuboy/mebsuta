package mebsuta

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// newJSONHandler creates a contractJSONHandler writing to a buffer for testing.
func newJSONHandler(t *testing.T) (*contractJSONHandler, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	h := newContractJSONHandler(&buf, nil).(*contractJSONHandler)
	return h, &buf
}

func parseJSONLine(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var result map[string]any
	require.NoError(t, json.Unmarshal(data, &result), "invalid JSON: %s", string(data))
	return result
}

// =============================================================================
// 必选字段
// =============================================================================

func TestContractJSONHandler_RequiredFields(t *testing.T) {
	h, buf := newJSONHandler(t)

	r := slog.NewRecord(time.Date(2026, 5, 24, 12, 0, 0, 0, time.UTC), slog.LevelInfo, "test message", 0)
	_ = h.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())

	for _, key := range []string{"time", "level", "message", "attributes"} {
		require.Contains(t, result, key, "missing required key")
	}
	require.Equal(t, "test message", result["message"], "message")
	require.Equal(t, "INFO", result["level"], "level")
}

// =============================================================================
// Level 字符串
// =============================================================================

func TestContractJSONHandler_LevelStrings(t *testing.T) {
	tests := []struct {
		level slog.Level
		want  string
	}{
		{slog.LevelDebug, "DEBUG"},
		{slog.LevelInfo, "INFO"},
		{slog.LevelWarn, "WARN"},
		{slog.LevelError, "ERROR"},
		{slog.LevelError + 4, "AUDIT"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			h, buf := newJSONHandler(t)
			r := slog.NewRecord(time.Now(), tt.level, "test", 0)
			_ = h.Handle(context.Background(), r)
			result := parseJSONLine(t, buf.Bytes())
			require.Equal(t, tt.want, result["level"], "level")
		})
	}
}

// =============================================================================
// Attributes
// =============================================================================

func TestContractJSONHandler_UserAttributes(t *testing.T) {
	h, buf := newJSONHandler(t)

	r := slog.NewRecord(time.Now(), slog.LevelInfo, "attrs", 0)
	r.AddAttrs(
		slog.String("str", "hello"),
		slog.Int("num", 42),
		slog.Bool("flag", true),
	)
	_ = h.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())
	attrs := result["attributes"].(map[string]any)

	require.Equal(t, "hello", attrs["str"], "attrs.str")
	require.Equal(t, float64(42), attrs["num"], "attrs.num")
	require.Equal(t, true, attrs["flag"], "attrs.flag")
}

// =============================================================================
// Audit 字段提升
// =============================================================================

func TestContractJSONHandler_AuditFieldPromotion(t *testing.T) {
	h, buf := newJSONHandler(t)

	// Trusted values come from preset attrs (WithAttrs at construction).
	derived := h.WithAttrs([]slog.Attr{
		slog.String("event_type", "login"),
		slog.String("actor", "user:42"),
		slog.Bool("success", true),
	})

	r := slog.NewRecord(time.Now(), slog.LevelError+4, "login event", 0)
	// Record attrs carrying the SAME keys must NOT reach the promoted fields —
	// otherwise any log call could forge actor/event_type/success.
	r.AddAttrs(
		slog.String("actor", "attacker"),
		slog.String("event_type", "forged"),
		slog.Bool("success", false),
		slog.String("ip", "127.0.0.1"),
	)
	_ = derived.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())

	// Promoted top-level fields carry the PRESET values.
	require.Equal(t, "login", result["event_type"], "event_type (preset)")
	require.Equal(t, "user:42", result["actor"], "actor (preset)")
	require.Equal(t, true, result["success"], "success (preset)")

	attrs := result["attributes"].(map[string]any)
	require.Equal(t, "127.0.0.1", attrs["ip"], "attributes.ip")

	// The forged record-level values remain inside attributes as forensic
	// evidence — they could not reach the promoted top-level fields.
	require.Equal(t, "attacker", attrs["actor"], "attributes.actor (record value kept for evidence)")
	require.Equal(t, "forged", attrs["event_type"], "attributes.event_type (record value kept for evidence)")
	require.Equal(t, false, attrs["success"], "attributes.success (record value kept for evidence)")
}

// TestContractJSONHandler_RecordAttrNoPromotion verifies that when NO preset
// attr defines the contract fields, record-level actor/event_type/success are
// not promoted at all — they must remain inside attributes.
func TestContractJSONHandler_RecordAttrNoPromotion(t *testing.T) {
	h, buf := newJSONHandler(t)

	r := slog.NewRecord(time.Now(), slog.LevelInfo, "user action", 0)
	r.AddAttrs(
		slog.String("actor", "attacker"),
		slog.String("event_type", "delete"),
		slog.Bool("success", true),
	)
	_ = h.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())
	require.NotContains(t, result, "actor", "record-level actor must not be promoted to top level")
	require.NotContains(t, result, "event_type", "record-level event_type must not be promoted to top level")
	require.NotContains(t, result, "success", "record-level success must not be promoted to top level")
	attrs := result["attributes"].(map[string]any)
	require.Equal(t, "attacker", attrs["actor"], "attributes.actor")
}

// 类型不匹配时不提升：event_type 不是 string、success 不是 bool
func TestContractJSONHandler_AuditFieldNoPromotionOnTypeMismatch(t *testing.T) {
	h, buf := newJSONHandler(t)

	r := slog.NewRecord(time.Now(), slog.LevelInfo, "type mismatch", 0)
	r.AddAttrs(
		slog.Int("event_type", 123),
		slog.Int("success", 1),
	)
	_ = h.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())

	// 不应提升到顶层（类型不匹配）
	require.NotContains(t, result, "event_type", "event_type should not be promoted when not a string")
	require.NotContains(t, result, "success", "success should not be promoted when not a bool")

	attrs := result["attributes"].(map[string]any)
	require.NotNil(t, attrs["event_type"], "event_type should remain in attributes")
}

// =============================================================================
// 非有限浮点值
// =============================================================================

func TestContractJSONHandler_NonFiniteFloats(t *testing.T) {
	h, buf := newJSONHandler(t)

	r := slog.NewRecord(time.Now(), slog.LevelInfo, "floats", 0)
	r.AddAttrs(
		slog.Float64("nan", math.NaN()),
		slog.Float64("pos_inf", math.Inf(1)),
		slog.Float64("neg_inf", math.Inf(-1)),
	)
	_ = h.Handle(context.Background(), r)

	// 必须产生有效 JSON
	result := parseJSONLine(t, buf.Bytes())
	attrs := result["attributes"].(map[string]any)

	// NaNSafe 策略：NaN/Inf → nil
	for _, key := range []string{"nan", "pos_inf", "neg_inf"} {
		require.Contains(t, attrs, key, "missing from attributes")
	}
}

// =============================================================================
// WithGroup 点分隔
// =============================================================================

func TestContractJSONHandler_WithGroup(t *testing.T) {
	h, buf := newJSONHandler(t)

	child := h.WithGroup("request")
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "grouped", 0)
	r.AddAttrs(slog.String("id", "abc"))
	_ = child.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())
	attrs := result["attributes"].(map[string]any)
	require.Equal(t, "abc", attrs["request.id"], "attributes[request.id]")
}

// =============================================================================
// WithGroup + WithAttrs 组合
// =============================================================================

func TestContractJSONHandler_WithGroupWithAttrs(t *testing.T) {
	h, buf := newJSONHandler(t)

	child := h.WithGroup("http").
		WithAttrs([]slog.Attr{slog.String("method", "GET")})

	r := slog.NewRecord(time.Now(), slog.LevelInfo, "combined", 0)
	r.AddAttrs(slog.Int("status", 200))
	_ = child.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())
	attrs := result["attributes"].(map[string]any)

	require.Equal(t, "GET", attrs["http.method"], "attributes[http.method]")
	require.Equal(t, float64(200), attrs["http.status"], "attributes[http.status]")
}

// =============================================================================
// 嵌套 Group
// =============================================================================

func TestContractJSONHandler_NestedGroup(t *testing.T) {
	h, buf := newJSONHandler(t)

	child := h.WithGroup("http").WithGroup("request")
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "nested", 0)
	r.AddAttrs(slog.String("id", "123"))
	_ = child.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())
	attrs := result["attributes"].(map[string]any)
	require.Equal(t, "123", attrs["http.request.id"], "attributes[http.request.id]")
}

// =============================================================================
// source 字段（caller info）
// =============================================================================

func TestContractJSONHandler_SourceField(t *testing.T) {
	h, buf := newJSONHandler(t)

	// 使用 slog.New + handler 会自动设置 PC
	logger := slog.New(h)
	logger.Info("source test")

	result := parseJSONLine(t, buf.Bytes())
	if source, ok := result["source"].(string); ok {
		require.NotEmpty(t, source, "source field should not be empty when PC is set")
		require.Contains(t, source, "json_handler_test.go", "source should contain test file name")
	}
}

// =============================================================================
// Concurrent writes
// =============================================================================

func TestContractJSONHandler_Concurrent(t *testing.T) {
	h, buf := newJSONHandler(t)

	var wg sync.WaitGroup
	for i := range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := slog.NewRecord(time.Now(), slog.LevelInfo, "concurrent", 0)
			r.AddAttrs(slog.Int("i", i))
			_ = h.Handle(context.Background(), r)
		}()
	}
	wg.Wait()

	// All lines must be valid JSON
	lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
	for _, line := range lines {
		if len(line) == 0 {
			continue
		}
		var result map[string]any
		require.NoError(t, json.Unmarshal(line, &result), "invalid JSON line: %s", string(line))
	}
	require.Len(t, lines, 100, "expected 100 lines")
}

// =============================================================================
// 四轮审计批 C：AUDIT 级 record 提升信任锚 + 截断标记
// =============================================================================

// TestContractJSONHandler_AuditRecordLevelPromotion: an AUDIT record without
// preset attrs carries its own trust anchor — record-level event_type/actor/
// success are promoted to top level (the only way audit.AuditEvent output
// can satisfy the top-level contract when the logger has no presets).
func TestContractJSONHandler_AuditRecordLevelPromotion(t *testing.T) {
	h, buf := newJSONHandler(t)

	r := slog.NewRecord(time.Now(), LevelAudit, "user login", 0)
	r.AddAttrs(
		slog.String("event_type", "login"),
		slog.String("actor", "user:42"),
		slog.Bool("success", true),
		slog.String("ip", "127.0.0.1"),
	)
	_ = h.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())
	require.Equal(t, "login", result["event_type"], "event_type promoted from the AUDIT record")
	require.Equal(t, "user:42", result["actor"], "actor promoted from the AUDIT record")
	require.Equal(t, true, result["success"], "success promoted from the AUDIT record")
	attrs := result["attributes"].(map[string]any)
	require.NotContains(t, attrs, "event_type", "promoted event_type must be removed from attributes")
	require.NotContains(t, attrs, "actor", "promoted actor must be removed from attributes")
	require.NotContains(t, attrs, "success", "promoted success must be removed from attributes")
	require.Equal(t, "127.0.0.1", attrs["ip"], "attributes.ip")
}

// TestContractJSONHandler_AuditPresetWinsOverRecord: with BOTH a preset and
// an AUDIT record attr defining the same field, the preset value stays
// authoritative and the record value remains inside attributes as evidence.
func TestContractJSONHandler_AuditPresetWinsOverRecord(t *testing.T) {
	h, buf := newJSONHandler(t)

	derived := h.WithAttrs([]slog.Attr{slog.String("event_type", "login")})
	r := slog.NewRecord(time.Now(), LevelAudit, "forged attempt", 0)
	r.AddAttrs(slog.String("event_type", "delete"))
	_ = derived.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())
	require.Equal(t, "login", result["event_type"], "event_type (preset wins)")
	attrs := result["attributes"].(map[string]any)
	require.Equal(t, "delete", attrs["event_type"], "attributes.event_type (record value kept as evidence)")
}

// TestContractJSONHandler_InfoPresetPromotesRecordStays: on non-AUDIT
// records the preset still promotes, but a record attr with the same key
// stays inside attributes — the trust anchor is the level, not the key.
func TestContractJSONHandler_InfoPresetPromotesRecordStays(t *testing.T) {
	h, buf := newJSONHandler(t)

	derived := h.WithAttrs([]slog.Attr{slog.String("actor", "user:42")})
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "routine", 0)
	r.AddAttrs(slog.String("actor", "impostor"))
	_ = derived.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())
	require.Equal(t, "user:42", result["actor"], "actor (preset promotes on INFO too)")
	attrs := result["attributes"].(map[string]any)
	require.Equal(t, "impostor", attrs["actor"], "attributes.actor (record value never promoted on INFO)")
}

// TestContractJSONHandler_AuditRecordTypeMismatchNoPromotion: a type-
// mismatched AUDIT record attr (event_type not a string) must not promote.
func TestContractJSONHandler_AuditRecordTypeMismatchNoPromotion(t *testing.T) {
	h, buf := newJSONHandler(t)

	r := slog.NewRecord(time.Now(), LevelAudit, "mismatch", 0)
	r.AddAttrs(
		slog.Int("event_type", 123),
		slog.Int("success", 1),
	)
	_ = h.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())
	require.NotContains(t, result, "event_type", "int event_type must not be promoted, even on AUDIT records")
	require.NotContains(t, result, "success", "int success must not be promoted, even on AUDIT records")
	attrs := result["attributes"].(map[string]any)
	require.NotNil(t, attrs["event_type"], "type-mismatched event_type should remain in attributes")
}

// =============================================================================
// 截断标记（attributes._truncated，对齐 syslog 的 _truncated PARAM-NAME）
// =============================================================================

// TestContractJSONHandler_TruncationMarkerOnAttrCount: exceeding the 1024
// attribute cap must drop the surplus AND surface attributes._truncated.
func TestContractJSONHandler_TruncationMarkerOnAttrCount(t *testing.T) {
	h, buf := newJSONHandler(t)

	r := slog.NewRecord(time.Now(), slog.LevelInfo, "flood", 0)
	for i := 0; i < 1100; i++ {
		r.AddAttrs(slog.String(fmt.Sprintf("k%04d", i), "v"))
	}
	_ = h.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())
	attrs := result["attributes"].(map[string]any)
	require.Equal(t, true, attrs["_truncated"], "attributes._truncated must be true when the attr count cap is hit")
	// 1024 capped entries + the marker itself.
	require.Len(t, attrs, 1025, "attributes len (1024 cap + marker)")
}

// TestContractJSONHandler_TruncationMarkerOnKeyLen: a key longer than the
// 256-byte cap must be clipped to valid UTF-8 AND surface the marker.
func TestContractJSONHandler_TruncationMarkerOnKeyLen(t *testing.T) {
	h, buf := newJSONHandler(t)

	longKey := strings.Repeat("k", 300)
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "long key", 0)
	r.AddAttrs(slog.String(longKey, "v"))
	_ = h.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())
	attrs := result["attributes"].(map[string]any)
	require.Equal(t, true, attrs["_truncated"], "attributes._truncated must be true when a key is clipped")
	foundClipped := false
	for k := range attrs {
		if k != "_truncated" && strings.HasPrefix(k, strings.Repeat("k", 200)) && len(k) <= 256 {
			foundClipped = true
		}
	}
	require.True(t, foundClipped, "expected a clipped <=256B key among attributes: %d entries", len(attrs))
}

// TestContractJSONHandler_NoTruncationMarker: intact records must not carry
// the marker, so consumers can trust its absence as a completeness signal.
func TestContractJSONHandler_NoTruncationMarker(t *testing.T) {
	h, buf := newJSONHandler(t)

	r := slog.NewRecord(time.Now(), slog.LevelInfo, "normal", 0)
	r.AddAttrs(slog.String("k", "v"))
	_ = h.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())
	attrs := result["attributes"].(map[string]any)
	require.NotContains(t, attrs, "_truncated", "_truncated must be absent when nothing was dropped or clipped")
}

// TestContractJSONHandler_TruncationMarkerOnDepth: a group nesting deeper
// than the flatten cap drops the subtree and must surface the marker.
func TestContractJSONHandler_TruncationMarkerOnDepth(t *testing.T) {
	h, buf := newJSONHandler(t)

	// 20 levels of nesting exceeds maxFlattenDepth (16).
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "deep", 0)
	deep := slog.String("leaf", "v")
	for i := 0; i < 20; i++ {
		deep = slog.Group("g", deep)
	}
	r.AddAttrs(deep)
	_ = h.Handle(context.Background(), r)

	result := parseJSONLine(t, buf.Bytes())
	attrs := result["attributes"].(map[string]any)
	require.Equal(t, true, attrs["_truncated"], "attributes._truncated must be true when the nesting cap drops a subtree")
}

// TestContractJSONHandler_NestedUnserializableFallback is the regression test
// for the silent record loss: a NaN (or chan/func) nested inside a map attr
// fails json.Marshal, and Handle must not return the error (slog discards
// it — the record would vanish). 0.1.0-40 起第一级降级保留 envelope；
// 0.1.0-43 起改为逐属性隔离：只有编码失败的值被替换为不可序列化
// 标记，兄弟属性保留——此前 attributes 整体清空，一条坏属性曾抹掉
// 同记录的全部现场。
func TestContractJSONHandler_NestedUnserializableFallback(t *testing.T) {
	h, buf := newJSONHandler(t)

	r := slog.NewRecord(time.Now(), slog.LevelInfo, "IMPORTANT audit message", 0)
	r.AddAttrs(
		slog.Any("nested", map[string]any{"ratio": math.NaN()}),
		slog.String("user", "u-42"), // 兄弟属性：必须幸存
	)
	require.NoError(t, h.Handle(context.Background(), r), "Handle returned error instead of degrading")

	out := buf.String()
	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(out)), &parsed), "degraded output is not valid JSON: %s", out)
	require.Equal(t, "INFO", parsed["level"], "degraded record keeps original level")
	require.Equal(t, "IMPORTANT audit message", parsed["message"], "degraded record keeps the original message")
	attrs := parsed["attributes"].(map[string]any)
	require.Equal(t, true, attrs["_truncated"], "attributes marked truncated")
	require.Equal(t, "u-42", attrs["user"], "sibling attribute must survive the isolation")
	require.Contains(t, attrs["nested"], "<unserializable:", "unserializable value replaced by a marker")
}

// TestContractJSONHandler_AuditFallbackKeepsAuditFields:序列化失败的
// 回退记录必须保留 AUDIT 级别与已提升的审计契约字段(B6)——此前
// 回退把级别写死为 ERROR 且丢掉 event_type/actor/success,合规消费方
// 会漏掉这次审计事件。
func TestContractJSONHandler_AuditFallbackKeepsAuditFields(t *testing.T) {
	h, buf := newJSONHandler(t)

	r := slog.NewRecord(time.Now(), LevelAudit, "user login", 0)
	r.AddAttrs(
		slog.String("event_type", "login"),
		slog.String("actor", "user:42"),
		slog.Bool("success", true),
		slog.Any("nested", map[string]any{"x": math.NaN()}), // 触发 marshal 失败
	)
	require.NoError(t, h.Handle(context.Background(), r), "Handle degrades to fallback instead")

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &parsed), "fallback is valid JSON")
	require.Equal(t, "AUDIT", parsed["level"], "fallback keeps AUDIT level (not ERROR)")
	require.Equal(t, "login", parsed["event_type"], "promoted event_type survives the fallback")
	require.Equal(t, "user:42", parsed["actor"], "promoted actor survives the fallback")
	require.Equal(t, true, parsed["success"], "promoted success survives the fallback")
	attrs := parsed["attributes"].(map[string]any)
	require.Contains(t, attrs["nested"], "<unserializable:", "unserializable value replaced by a marker")
}

// =============================================================================
// C4:单条记录大小预算(MaxRecordBytes)
// =============================================================================

// TestJSONHandler_BudgetTrimsOversizedString:单个超预算一半的字符串
// 值被值级预裁剪,其余属性保留,_truncated 标记置位,整行仍在预算内。
func TestJSONHandler_BudgetTrimsOversizedString(t *testing.T) {
	var buf bytes.Buffer
	h := newContractJSONHandlerBudget(&buf, nil, 512, false).(*contractJSONHandler)

	r := slog.NewRecord(time.Now(), slog.LevelInfo, "trim me", 0)
	r.AddAttrs(
		slog.String("body", strings.Repeat("x", 4096)),
		slog.String("keep", "small"),
	)
	require.NoError(t, h.Handle(context.Background(), r))

	line := buf.Bytes()
	require.LessOrEqual(t, len(line)-1, 512, "encoded line must fit the budget")
	result := parseJSONLine(t, line)
	attrs := result["attributes"].(map[string]any)
	require.Equal(t, true, attrs["_truncated"], "value-level trim must set the marker")
	require.Equal(t, "small", attrs["keep"], "other attributes must survive the value-level trim")
	require.LessOrEqual(t, len(attrs["body"].(string)), 512, "oversized value must be trimmed")
}

// TestJSONHandler_BudgetFallsBackToMarker:嵌套 map 载荷不可值级测量
// ——编码后全量兜底:attributes 替换为 _truncated 标记(与
// database.applyRecordLimit 同一语义)。预算放得下标记+原消息时消息
// 保全;预算更紧时消息 UTF-8 安全截断,行始终在预算内。
func TestJSONHandler_BudgetFallsBackToMarker(t *testing.T) {
	msg := strings.Repeat("m", 64)
	record := func() slog.Record {
		r := slog.NewRecord(time.Now(), slog.LevelWarn, msg, 0)
		r.AddAttrs(slog.Any("payload", map[string]any{"pad": strings.Repeat("y", 2048)}))
		return r
	}

	t.Run("marker alone fits, message intact", func(t *testing.T) {
		var buf bytes.Buffer
		h := newContractJSONHandlerBudget(&buf, nil, 256, false).(*contractJSONHandler)
		require.NoError(t, h.Handle(context.Background(), record()))

		line := buf.Bytes()
		require.LessOrEqual(t, len(line)-1, 256, "fallback line must fit the budget")
		result := parseJSONLine(t, line)
		attrs := result["attributes"].(map[string]any)
		require.Equal(t, true, attrs["_truncated"], "wholesale fallback must set the marker")
		require.Equal(t, msg, result["message"], "marker replacement alone must leave the message intact")
	})

	t.Run("tight budget truncates the message", func(t *testing.T) {
		var buf bytes.Buffer
		h := newContractJSONHandlerBudget(&buf, nil, 128, false).(*contractJSONHandler)
		require.NoError(t, h.Handle(context.Background(), record()))

		line := buf.Bytes()
		require.LessOrEqual(t, len(line)-1, 128, "fallback line must fit the budget")
		result := parseJSONLine(t, line)
		require.Less(t, len(result["message"].(string)), len(msg), "message must be truncated to fit")
	})
}

// TestJSONHandler_NoBudgetUnlimited:MaxRecordBytes=0(默认)时行为与
// 既有零差异——超长值原样通过、无标记。
func TestJSONHandler_NoBudgetUnlimited(t *testing.T) {
	h, buf := newJSONHandler(t)

	big := strings.Repeat("x", 4096)
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "no budget", 0)
	r.AddAttrs(slog.String("body", big))
	require.NoError(t, h.Handle(context.Background(), r))

	result := parseJSONLine(t, buf.Bytes())
	attrs := result["attributes"].(map[string]any)
	require.Equal(t, big, attrs["body"], "unlimited budget must not touch values")
	require.NotContains(t, attrs, "_truncated", "no marker without a budget")
}
