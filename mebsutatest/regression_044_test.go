// 0.1.0-44 回归测试：CaptureHandler 按 slog 契约解析 LogValuer、
// WithGroup("") 返回接收者。
package mebsutatest

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type resolvingValuer struct{}

func (resolvingValuer) LogValue() slog.Value { return slog.StringValue("resolved-value") }

// TestCapture_ResolvesLogValuer（0.1.0-44 回归）：CaptureHandler 必须按
// slog 契约解析 LogValuer（stdlib 全部 handler 如此）——未解析的
// KindLogValuer 让 AssertHasAttr 的断言必然失败。
func TestCapture_ResolvesLogValuer(t *testing.T) {
	h := NewCaptureHandler()
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(slog.Any("lv", resolvingValuer{}))
	require.NoError(t, h.Handle(context.Background(), r))
	AssertHasAttr(t, h, 0, "lv", "resolved-value")
}

// TestCapture_WithGroupEmptyNameNoop（0.1.0-44 回归）：WithGroup("") 按
// slog 契约返回接收者——无条件创建子 handler 曾让直连 handler 组合
// 产出 ".g"/".k" 前导带点的键。
func TestCapture_WithGroupEmptyNameNoop(t *testing.T) {
	h := NewCaptureHandler()
	require.Same(t, h, h.WithGroup(""), "WithGroup(\"\") must return the receiver")

	// 链式：空名不产生前导带点的 group。
	joined := h.WithGroup("").WithGroup("g")
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(slog.Int("k", 1))
	require.NoError(t, joined.Handle(context.Background(), r))
	AssertHasAttr(t, h, 0, "g.k", 1)
}
