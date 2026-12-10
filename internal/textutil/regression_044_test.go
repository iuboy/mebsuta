// 0.1.0-44 回归测试：零容量容器共享 runtime.zerobase 地址——同一结构里
// 第二个及之后的空 map/slice 曾被 SafeFormat 误判为环（实验复现
// {A:[] B:<cycle>}，syslog 的 SD-PARAM 输出因此出现误导性证据）。
package textutil

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSafeFormat_EmptyContainersNoCycle(t *testing.T) {
	type two struct {
		A []int
		B []string
		M map[string]int
	}
	// 非 nil 的零容量容器（nil 走既有的 <nil> 渲染分支，与本次修复无关）。
	got := SafeFormat(two{A: []int{}, B: []string{}, M: map[string]int{}})
	require.Equal(t, "{A:[] B:[] M:map[]}", got, "empty containers must render as empty, not <cycle>")

	// 非空容器仍按地址记访：真实的环照旧渲染 <cycle>。
	type node struct {
		Next *node
	}
	n := &node{}
	n.Next = n
	require.Equal(t, "&{Next:<cycle>}", SafeFormat(n), "genuine cycles must still render as <cycle>")
}
