package textutil

import (
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

// TestTruncateUTF8_ByteBoundaries（变异 M21 回归）：标记边界必须
// 钉死——`maxBytes < 4` 若退化为 `< 3`，3 字节预算会从"硬切保内容"
// 变成"整段换成标记"，内容无声丢失。
func TestTruncateUTF8_ByteBoundaries(t *testing.T) {
	const s = "abcdefgh" // 8 字节 ASCII
	require.Equal(t, "", TruncateUTF8(s, 0), "non-positive budget yields empty")
	require.Equal(t, "", TruncateUTF8(s, -1), "negative budget yields empty")
	require.Equal(t, s, TruncateUTF8(s, 8), "fitting input passes through")
	require.Equal(t, "a", TruncateUTF8("ab", 1), "below marker size: hard cut keeps content")
	require.Equal(t, "abc", TruncateUTF8(s, 3), "3-byte budget: hard cut keeps content")
	require.Equal(t, "a...", TruncateUTF8(s, 4), "4-byte budget: 1 content byte + marker")
	require.Equal(t, "abcd...", TruncateUTF8(s, 7), "7-byte budget: 4 content bytes + marker")
}

// TestTruncateUTF8_Multibyte：切口必须落在 rune 边界，产物恒为合法
// UTF-8。
func TestTruncateUTF8_Multibyte(t *testing.T) {
	const s = "你好世界" // 4 rune × 3 字节
	for n := 0; n <= len(s)+4; n++ {
		out := TruncateUTF8(s, n)
		require.True(t, utf8.ValidString(out), "n=%d: output must be valid UTF-8, got %q", n, out)
	}
	require.Equal(t, s, TruncateUTF8(s, len(s)))
	// 5 字节预算：1 个内容 rune（3 字节）放不下第二个，落 "..."。
	require.Equal(t, "你...", TruncateUTF8(s, 6), "cut lands on the rune boundary")
}

// TestCutToRuneBoundary_Multibyte：无标记截断同样遵守 rune 边界
// （ASCII 基线见 truncate_test.go 的同名测试）。
func TestCutToRuneBoundary_Multibyte(t *testing.T) {
	const s = "你好"
	require.Equal(t, "你", CutToRuneBoundary(s, 3))
	require.Equal(t, "你", CutToRuneBoundary(s, 5))
	require.Equal(t, s, CutToRuneBoundary(s, 6))
	require.Equal(t, "", CutToRuneBoundary(s, 2))
}
