package textutil

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type sfNode struct {
	Name string
	Next *sfNode
}

func newCyclicNode() *sfNode {
	n := &sfNode{Name: "n"}
	n.Next = n
	return n
}

func newCyclicMap() map[string]any {
	m := map[string]any{"k": 1}
	m["self"] = m
	return m
}

func newCyclicSlice() []any {
	s := make([]any, 1, 2)
	s[0] = "x"
	s = append(s, s) // 自引用切片
	return s
}

// TestSafeFormat_CyclicContainers：fmt %v 对自引用的 map/切片/指针
// 结构是 fatal stack overflow（不可 recover，0.1.0-43 实验复现）；
// SafeFormat 必须以 <cycle> 标记终止且进程存活。
func TestSafeFormat_CyclicContainers(t *testing.T) {
	out := SafeFormat(newCyclicMap())
	require.Contains(t, out, "<cycle>", "self-referential map must be cut")
	require.Contains(t, out, "k:1", "sibling keys preserved")
	require.LessOrEqual(t, len(out), safeFormatMaxBytes+3, "bounded output")

	out = SafeFormat(newCyclicNode())
	require.Contains(t, out, "<cycle>", "self-referential pointer must be cut")
	require.Contains(t, out, "Name:n", "%+v-style field names")

	out = SafeFormat(newCyclicSlice())
	require.Contains(t, out, "<cycle>", "self-referential slice must be cut")
}

// TestSafeFormat_DeepNestingCapped：20 层嵌套 map 触及深度上限而非
// 失控。
func TestSafeFormat_DeepNestingCapped(t *testing.T) {
	v := any(map[string]any{"leaf": true})
	for i := 0; i < 20; i++ {
		v = map[string]any{"g": v}
	}
	out := SafeFormat(v)
	require.Contains(t, out, "<max-depth>", "deep nesting must be capped")
}

// TestSafeFormat_Deterministic：map 渲染必须可复现（键排序），日志
// 比对依赖它。
func TestSafeFormat_Deterministic(t *testing.T) {
	m := map[string]any{"b": 2, "a": 1, "c": []int{3, 1, 2}}
	first := SafeFormat(m)
	for i := 0; i < 20; i++ {
		require.Equal(t, first, SafeFormat(m), "rendering must be deterministic")
	}
	require.Equal(t, `map[a:1 b:2 c:[3 1 2]]`, first, "fmt-compatible shapes")
}

// TestSafeFormat_ScalarsUncapped：标量（含长字符串）不经 512 字节
// 复合上限直通——SD-PARAM/属性值各有自己的预算，SafeFormat 不得
// 提前截短合法值。
func TestSafeFormat_ScalarsUncapped(t *testing.T) {
	long := strings.Repeat("q", 6000)
	require.Equal(t, long, SafeFormat(long), "long strings pass through uncapped")
	require.Equal(t, "42", SafeFormat(42))
	require.Equal(t, "true", SafeFormat(true))
}

// TestSafeFormat_CompositeCap：复合渲染受总长上限约束。
func TestSafeFormat_CompositeCap(t *testing.T) {
	big := map[string]any{}
	for i := 0; i < 200; i++ {
		big[fmt.Sprintf("key%03d", i)] = strings.Repeat("v", 100)
	}
	out := SafeFormat(big)
	require.LessOrEqual(t, len(out), safeFormatMaxBytes+3, "composite rendering bounded")
	require.True(t, strings.HasSuffix(out, "..."), "bounded rendering carries the cut mark")
}

// TestSafeFormat_LeafBehaviors：Stringer/error 优先、chan/func 交
// fmt（只渲染地址，不递归）。
func TestSafeFormat_LeafBehaviors(t *testing.T) {
	require.Equal(t, "boom", SafeFormat(errors.New("boom")))
	require.Equal(t, "S7", SafeFormat(stringerSF{7}))
	require.Contains(t, SafeFormat(make(chan int)), "0x", "chan renders as its address")
	require.NotEmpty(t, SafeFormat(func() {}), "func renders without recursing")
	require.Equal(t, "<nil>", SafeFormat(nil))
	require.Equal(t, "<nil>", SafeFormat((*sfNode)(nil)))
	require.Equal(t, `map[]`, SafeFormat(map[string]any{}))
}

type stringerSF struct{ N int }

func (s stringerSF) String() string { return fmt.Sprintf("S%d", s.N) }

// TestSafeFormat_UnexportedFields：不可导出字段不崩溃、以占位呈现。
func TestSafeFormat_UnexportedFields(t *testing.T) {
	out := SafeFormat(struct {
		Public  string
		private string
	}{Public: "p", private: "s"})
	require.Contains(t, out, "Public:p")
	require.Contains(t, out, "private:<unexported>")
}
