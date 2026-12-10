// 0.1.0-44 回归测试：OnError 回调 panic 不得击杀进程；轮转失败恢复
// 不再永久关闭、失败计入 FailedWrites。
package filerotate

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestWriter_OnErrorPanicDoesNotKillProcess（0.1.0-44 回归）：Write 的
// 异步派发 goroutine 与压缩 goroutine 都在无恢复的调用栈里执行 OnError
// ——回调 panic 曾直接击杀进程（实验复现，退出码 2）。恢复后进程存活
// 到测试结束即回归通过。
func TestWriter_OnErrorPanicDoesNotKillProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions required")
	}
	if os.Getuid() == 0 {
		t.Skip("root user bypasses file permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")
	w, err := New(Config{
		Path:       path,
		MaxSizeMB:  1,
		Compress:   boolPtr(false),
		OnError:    func(error) { panic("OnError boom") },
		MaxBackups: UnlimitedBackups,
		MaxAgeDays: UnlimitedAge,
	})
	require.NoError(t, err)

	// 文件与目录都只读：轮转 rename 失败 → 异步派发的 OnError panic。
	require.NoError(t, os.Chmod(path, 0400))
	require.NoError(t, os.Chmod(dir, 0500))
	data := []byte(strings.Repeat("x", 4096))
	for range 300 { // 累计 > 1MiB，触发轮转
		_, _ = w.Write(data)
	}
	// 等待异步派发完成；若 panic 未被恢复，整个测试进程已在此前退出。
	time.Sleep(200 * time.Millisecond)
	require.NoError(t, os.Chmod(dir, 0700))
	require.NoError(t, os.Chmod(path, 0600))
	require.NoError(t, w.Close())
}

// TestWriter_RotationFailureRecoversAfterCooldown（0.1.0-44 回归）：恢复
// 失败不再永久关闭——冷却窗过后由 Write 路径重试恢复，条件恢复后写入
// 自动续上；失败窗口内的每次写入计入 FailedWrites()（此前 1000 次写入
// 全败而 FailedWrites()=0，实验复现）。
func TestWriter_RotationFailureRecoversAfterCooldown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions required")
	}
	if os.Getuid() == 0 {
		t.Skip("root user bypasses file permissions")
	}
	old := rotateFailCooldown
	rotateFailCooldown = 20 * time.Millisecond
	defer func() { rotateFailCooldown = old }()

	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")
	// 断言失败时也要恢复权限，TempDir 清理才不会 unlinkat 失败。
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0700)
		_ = os.Chmod(path, 0600)
	})
	w, err := New(Config{Path: path, MaxSizeMB: 1, Compress: boolPtr(false)})
	require.NoError(t, err)

	data := []byte(strings.Repeat("x", 1024) + "\n")
	for range 600 { // ~615KB，尚不触发轮转
		_, _ = w.Write(data)
	}

	// 文件与目录都只读：轮转 rename 失败，recoverOpen 重开也失败。
	require.NoError(t, os.Chmod(path, 0400))
	require.NoError(t, os.Chmod(dir, 0500))
	var failed int
	for range 800 { // 累计越过 1MiB，触发轮转失败
		if _, err := w.Write(data); err != nil {
			failed++
		}
	}
	require.Positive(t, failed, "writes during the failed-rotation window must report errors")
	require.Positive(t, w.FailedWrites(), "failed writes must be counted (they were invisible before 0.1.0-44)")

	// 条件恢复：目录与文件重新可写。冷却窗过后，写入自动续上。
	require.NoError(t, os.Chmod(dir, 0700))
	require.NoError(t, os.Chmod(path, 0600))
	time.Sleep(rotateFailCooldown + 20*time.Millisecond)
	n, err := w.Write([]byte("after recovery\n"))
	require.NoError(t, err, "write must succeed after permissions are restored (writer must self-heal)")
	require.Equal(t, len("after recovery\n"), n)
	require.NoError(t, w.Close())
}
