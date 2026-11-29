//go:build unix

package database

import (
	"bytes"
	"io"
	"os"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// captureFD1 在 fn 执行期间把文件描述符 1 重定向到管道，
// 并返回写入其中的全部内容。仅 unix（0.1.0-43）：syscall.Dup 在
// windows 上不存在——此前整个测试包在 windows CI 矩阵上编译失败；
// windows 侧的替身见 handler_test_windows.go。
func captureFD1(t *testing.T, fn func()) string {
	t.Helper()

	pipeR, pipeW, err := os.Pipe()
	require.NoError(t, err)

	saved, err := syscall.Dup(1)
	require.NoError(t, err)

	// 让 fd 1 指向管道写端，再丢弃原始句柄，
	// fd 1 就是写端的唯一引用。
	require.NoError(t, syscall.Close(1))
	if _, err := syscall.Dup(int(pipeW.Fd())); err != nil {
		// 测试失败前尽力恢复。
		_, _ = syscall.Dup(saved)
		_ = syscall.Close(saved)
		_ = pipeR.Close()
		_ = pipeW.Close()
		require.FailNow(t, "dup pipe onto stdout: %v", err)
	}
	_ = pipeW.Close()

	fn()

	// 排空管道前先恢复真正的 stdout：关闭 fd 1 并把
	// saved 复制回去会释放最后一个写端引用，
	// 下方的读取因此遇到 EOF 而不是永久阻塞。
	require.NoError(t, syscall.Close(1))
	_, err = syscall.Dup(saved)
	require.NoError(t, err)
	require.NoError(t, syscall.Close(saved))

	var out bytes.Buffer
	_, err = io.Copy(&out, pipeR)
	require.NoError(t, err)
	require.NoError(t, pipeR.Close())
	return out.String()
}
