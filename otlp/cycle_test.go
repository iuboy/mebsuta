package otlp

// 0.1.0-43 深度分析修复的回归集：复合载荷的环安全渲染（P0）。

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestToOTelValue_CyclicCompositeSafe（P0 回归）：复合值此前的 %v
// 回退对自引用 map/指针结构是 fatal stack overflow（不可 recover，
// 实验复现）。SafeFormat 必须以 <cycle> 标记终止。
func TestToOTelValue_CyclicCompositeSafe(t *testing.T) {
	m := map[string]any{"k": 1}
	m["self"] = m
	out := toOTelValue(slog.AnyValue(m)).AsString()
	require.Contains(t, out, "<cycle>", "cyclic map rendered as the bounded marker")
	require.Contains(t, out, "k:1", "sibling keys preserved")

	type node struct {
		Name string
		Next *node
	}
	n := &node{Name: "n"}
	n.Next = n
	out = toOTelValue(slog.AnyValue(n)).AsString()
	require.Contains(t, out, "<cycle>", "cyclic pointer rendered as the bounded marker")
}
