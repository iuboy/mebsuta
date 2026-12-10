// 0.1.0-44 回归测试：组内内联空组的展平、零值 Handler 防护。
package mbta

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestFlattenAttr_InlineEmptyGroupUnderGroup（0.1.0-44 回归）：组内的
// 内联空组（匿名层）必须递归展开——此前组下的空键子项被整体跳过，
// slog.Group("", ...) 的子属性连同自身一起消失（attrutil 与 syslog 的
// 同款修复未覆盖本包）。
func TestFlattenAttr_InlineEmptyGroupUnderGroup(t *testing.T) {
	out := map[string]any{}
	var stats attrStats
	flattenAttr(out, "", slog.Group("g",
		slog.Group("", slog.Int("a", 1), slog.Int("b", 2)),
		slog.Int("c", 3),
	), 0, &stats)
	require.Equal(t, int64(1), out["g.a"], "inline anonymous group children must be hoisted under g")
	require.Equal(t, int64(2), out["g.b"])
	require.Equal(t, int64(3), out["g.c"])
}

// TestHandler_ZeroValueSafety（0.1.0-44 回归）：零值 Handler 的 Handle/
// Dropped 必须返回错误/零值而非 panic（U5 口径，与 syslog/database 对齐
// ——同类入口此前已有防护，本包漏了）。
func TestHandler_ZeroValueSafety(t *testing.T) {
	var h Handler
	require.Equal(t, int64(0), h.Dropped(), "zero-value Dropped must not panic")
	err := h.Handle(context.Background(), slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0))
	require.Error(t, err, "zero-value Handle must return the not-initialized error, not panic")
	require.Contains(t, err.Error(), "not initialized")
}
