package mebsuta

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

// TestStdoutHandler_ConsoleAuditLevel:console(TextHandler)输出下
// AUDIT 渲染为规范文本而非 "ERROR+4"(B7)。
func TestStdoutHandler_ConsoleAuditLevel(t *testing.T) {
	var buf bytes.Buffer
	h, err := newStdoutHandlerWithWriter(&buf, StdoutConfig{Format: "console"})
	require.NoError(t, err)

	r := slog.NewRecord(time.Now(), LevelAudit, "config reloaded", 0)
	require.NoError(t, h.Handle(context.Background(), r))
	require.Contains(t, buf.String(), "level=AUDIT", "console renders AUDIT as a named level")
	require.NotContains(t, buf.String(), "ERROR+4", "numeric slog rendering must not leak")
}

// TestStdoutHandler_ConsoleBudget:console(TextHandler)路径的 C4
// 预算——超限行文本截断并追加 [truncated] 标记,行仍在预算内且
// 保持合法 UTF-8。
func TestStdoutHandler_ConsoleBudget(t *testing.T) {
	var buf bytes.Buffer
	h, err := newStdoutHandlerWithWriter(&buf, StdoutConfig{Format: "console", MaxRecordBytes: 256})
	require.NoError(t, err)

	r := slog.NewRecord(time.Now(), slog.LevelInfo, "console budget", 0)
	r.AddAttrs(slog.String("body", strings.Repeat("x", 2048)))
	require.NoError(t, h.Handle(context.Background(), r))

	out := buf.String()
	require.LessOrEqual(t, len(out), 256, "console line must fit the budget")
	require.Contains(t, out, "[truncated]", "oversized line must carry the marker")
	require.True(t, utf8.ValidString(out), "truncation must stay valid UTF-8")
}

// TestStdoutHandler_NoBudgetConsoleUnlimited:默认(0 = 不限)时超长
// 行原样通过。
func TestStdoutHandler_NoBudgetConsoleUnlimited(t *testing.T) {
	var buf bytes.Buffer
	h, err := newStdoutHandlerWithWriter(&buf, StdoutConfig{Format: "console"})
	require.NoError(t, err)

	r := slog.NewRecord(time.Now(), slog.LevelInfo, "no budget", 0)
	r.AddAttrs(slog.String("body", strings.Repeat("x", 2048)))
	require.NoError(t, h.Handle(context.Background(), r))
	require.Greater(t, len(buf.String()), 2048, "unlimited budget must not touch the line")
}

// TestStdoutConfig_MaxRecordBytesValidation:C4 配置校验——负值与超上限
// 拒绝（0.1.0-40 起钳制改为 fail-fast）、过小正值拒绝（envelope 兑现
// 不了承诺）、0 = 不限。
func TestStdoutConfig_MaxRecordBytesValidation(t *testing.T) {
	_, err := StdoutConfig{MaxRecordBytes: -1}.Validate()
	require.Error(t, err, "negative budget must be rejected")

	_, err = StdoutConfig{MaxRecordBytes: 1 << 30}.Validate()
	require.Error(t, err, "oversized budget must be rejected")

	_, err = StdoutConfig{MaxRecordBytes: 64}.Validate()
	require.Error(t, err, "budget below the envelope floor must be rejected")

	cfg, err := StdoutConfig{}.Validate()
	require.NoError(t, err)
	require.Equal(t, 0, cfg.MaxRecordBytes, "default must be unlimited")
}

// TestFileConfig_MaxRecordBytesValidation:FileConfig 的同语义校验。
func TestFileConfig_MaxRecordBytesValidation(t *testing.T) {
	_, err := FileConfig{MaxRecordBytes: -1}.Validate()
	require.Error(t, err, "negative budget must be rejected")

	_, err = FileConfig{MaxRecordBytes: 1 << 30}.Validate()
	require.Error(t, err, "oversized budget must be rejected")
}
