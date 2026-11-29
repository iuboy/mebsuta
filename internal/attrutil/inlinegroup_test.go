package attrutil

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestFlattenAttr_InlineGroupPreserved（0.1.0-43 回归）：顶层内联组
// slog.Group("", "a", 1) 是 slog 合法形态（官方 handler 输出子键），
// 此前被空键早退整体丢弃（契约矩阵实验复现）。
func TestFlattenAttr_InlineGroupPreserved(t *testing.T) {
	out := make(map[string]any)
	FlattenAttr(out, "", slog.Group("", slog.String("a", "1")), NaNSafe)
	require.Equal(t, "1", out["a"], "inline group children must be keyed by their own names")
	require.NotContains(t, out, "", "no empty key may leak")
}

// TestFlattenAttr_EmptyNestedGroupTransparent：空组名在嵌套位置同样
// 是匿名层——子键沿用外层前缀。
func TestFlattenAttr_EmptyNestedGroupTransparent(t *testing.T) {
	out := make(map[string]any)
	FlattenAttr(out, "", slog.Group("g", slog.Group("", slog.String("c", "1"))), NaNSafe)
	require.Equal(t, "1", out["g.c"], "anonymous nested group must vanish, not produce g..c")
}

// TestFlattenAttr_EmptyNestedKeyLeafDropped：空键叶子仍是清洁丢弃，
// 且不再产生 "g." 尾点键（0.1.0-43 前契约矩阵实测 SD/JSON 两侧均产
// 生 "g." 键）。
func TestFlattenAttr_EmptyNestedKeyLeafDropped(t *testing.T) {
	out := make(map[string]any)
	FlattenAttr(out, "", slog.Group("g",
		slog.Attr{Key: "", Value: slog.StringValue("anon")},
		slog.String("x", "1"),
	), NaNSafe)
	require.Equal(t, "1", out["g.x"])
	require.NotContains(t, out, "g.", "dotted-trailing junk key must not be produced")
	require.Empty(t, FlattenAttrsToMap([]slog.Attr{{Key: "", Value: slog.StringValue("v")}}, NaNSafe)[""],
		"top-level empty-key leaf stays dropped")
}

// TestFlattenAttr_NulKeyVisibleReplacement（变异 M25 回归）：NUL 键
// 替换为 U+FFFD 而非静默剔除——清洗是传输妥协，不是证据销毁。
func TestFlattenAttr_NulKeyVisibleReplacement(t *testing.T) {
	out := make(map[string]any)
	FlattenAttr(out, "", slog.String("a\x00b", "v"), NaNSafe)
	v, ok := out["a\ufffdb"]
	require.True(t, ok, "NUL in key must become a visible U+FFFD, keys=%v", out)
	require.Equal(t, "v", v)

	out2 := make(map[string]any)
	FlattenAttr(out2, "", slog.String("x", "a\x00b"), NaNSafe)
	require.Equal(t, "a\ufffdb", out2["x"], "NUL in value must become a visible U+FFFD")
}
