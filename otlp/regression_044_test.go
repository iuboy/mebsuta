// 0.1.0-44 回归测试：OTLP 路径的 UTF-8 清洗（整批丢失）与空键/匿名组
// 键形变。
package otlp

import (
	"context"
	"log/slog"
	"testing"

	"github.com/iuboy/mebsuta/mebsutatest"
	"github.com/iuboy/mebsuta/telemetry"
	"github.com/stretchr/testify/require"
)

// TestToOTelAttrs_EmptyKeysAndInlineGroups（0.1.0-44 回归）：group 下的
// 空键叶子与内联空组曾产出 "g..a"/"g." 畸形键直达导出（实验复现）——
// attrutil 0.1.0-43 的同款修复未覆盖本包。
func TestToOTelAttrs_EmptyKeysAndInlineGroups(t *testing.T) {
	out := toOTelAttrs("g", slog.Group("", slog.Int("a", 1)))
	require.Len(t, out, 1)
	require.Equal(t, "g.a", string(out[0].Key), "inline anonymous group children must inherit the prefix")

	require.Empty(t, toOTelAttrs("g", slog.String("", "v")), "empty-key leaf must be dropped, not \"g.\"")

	// 组值 LogValuer：展平而非字符串化（与 JSON 侧一致）。
	gv := toOTelAttrs("", slog.Any("gv", groupValuer{}))
	require.Len(t, gv, 1)
	require.Equal(t, "gv.inner", string(gv[0].Key))
	require.Equal(t, "iv", gv[0].Value.AsString())
}

type groupValuer struct{}

func (groupValuer) LogValue() slog.Value { return slog.GroupValue(slog.String("inner", "iv")) }

// TestAppendStoredAttrs_PresetPaths：WithAttrs 侧的匿名组展开与空键清洁
// ——预置键此前拼成 "g."（尾点）。
func TestAppendStoredAttrs_PresetPaths(t *testing.T) {
	var stored []slog.Attr
	stored = appendStoredAttrs(stored, "g", slog.Group("", slog.Int("a", 1)))
	require.Len(t, stored, 1)
	require.Equal(t, "g.a", stored[0].Key)

	stored = appendStoredAttrs(stored, "g", slog.String("", "v"))
	require.Len(t, stored, 1, "empty-key preset must be dropped, not \"g.\"")
}

// TestHandler_SanitizesInvalidUTF8（0.1.0-44 回归）：非法 UTF-8 的消息与
// []byte 属性曾让整批 ExportLogsServiceRequest 编码失败——同批无辜记录
// 一并丢失且无任何观测路径（端到端复现）。清洗后同一批次必须全部到达。
func TestHandler_SanitizesInvalidUTF8(t *testing.T) {
	tel, r := startPipeline(t, telemetry.Logs)
	defer r.Close()

	logger := slog.New(NewHandler(tel.LoggerProvider(), Config{}))
	logger.Info("clean sibling") // 无辜兄弟记录
	logger.Info("poison \xff\xfe record", "bin", []byte{0xff, 0xfe, 0x00})

	require.NoError(t, tel.Shutdown(context.Background()))
	records := r.LogRecords()
	require.Len(t, records, 2, "both records must reach the receiver (the batch must not be lost)")

	var clean, poison bool
	for _, rec := range records {
		body := rec.Body.GetStringValue()
		require.NotContains(t, body, "\xff", "message must be sanitized")
		switch {
		case body == "clean sibling":
			clean = true
		case containsReplacement(body):
			poison = true
			v, ok := mebsutatest.AttrValue(rec.Attributes, "bin")
			require.True(t, ok, "sanitized []byte attr must survive")
			require.NotContains(t, v, "\xff", "[]byte attr must be sanitized")
		}
	}
	require.True(t, clean, "the innocent sibling record must arrive")
	require.True(t, poison, "the sanitized poison record must arrive")
}

func containsReplacement(s string) bool {
	for _, r := range s {
		if r == '\uFFFD' {
			return true
		}
	}
	return false
}
