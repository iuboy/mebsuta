// 0.1.0-44 回归测试：零值 Handler 的 Handle/Dropped 防护（U5 口径，
// 与 mbta/database 对齐——同类入口此前已有防护，本包的 Dropped 漏了）。
package syslog

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHandler_ZeroValueSafety(t *testing.T) {
	var h Handler
	require.Equal(t, int64(0), h.Dropped(), "zero-value Dropped must not panic")
	err := h.Handle(context.Background(), slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0))
	require.Error(t, err, "zero-value Handle must return the not-initialized error, not panic")
	require.Contains(t, err.Error(), "not initialized")
}
