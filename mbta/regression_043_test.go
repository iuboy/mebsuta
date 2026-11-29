package mbta

// 0.1.0-43 深度分析修复的回归集：环属性的环安全渲染（P0）、空键
// 叶子清洁丢弃。

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestRecordToSignal_CyclicAttrSurvives（P0 回归）：自引用 map 此前
// 经 attrValue 的 %v 回退渲染——fmt 对环没有保护，一次 Handle 让进程
// fatal stack overflow（不可 recover，实验复现）。SafeFormat 回退必须
// 以 <cycle> 标记终止。
func TestRecordToSignal_CyclicAttrSurvives(t *testing.T) {
	m := map[string]any{"k": 1}
	m["self"] = m
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(slog.Int("keep", 1), slog.Any("cyc", m))

	sig, stats := recordToSignal(r)
	require.Zero(t, stats.droppedAttrs, "the cyclic attr is rendered, not dropped")
	require.Contains(t, sig.Attributes["cyc"], "<cycle>", "cyclic value rendered as the bounded marker")
	require.Equal(t, int64(1), sig.Attributes["keep"], "sibling attribute preserved")

	// 端到端：离线 handler 的 Handle 全链路存活。
	h := newOfflineHandler(t, nil)
	require.NoError(t, h.Handle(context.Background(), r), "Handle must survive a cyclic attr")
}

// TestFlattenAttr_EmptyKeyLeafDropped（0.1.0-43）：空键叶子按清洁
// 丢弃并计入 droppedAttrs——此前落成 "" 键的属性条目。
func TestFlattenAttr_EmptyKeyLeafDropped(t *testing.T) {
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(
		slog.String("keep", "v"),
		slog.Attr{Key: "", Value: slog.StringValue("anon")},
	)
	sig, stats := recordToSignal(r)
	require.Equal(t, 1, stats.droppedAttrs, "empty-key leaf counted as dropped")
	require.NotContains(t, sig.Attributes, "", "no empty key may leak")
	require.Contains(t, sig.Attributes, "keep", "sibling preserved")
}
