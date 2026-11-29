//go:build unix

// P0-1 死锁回归（0.1.0-40）：contractJSONHandler 曾在持有编码互斥锁的
// 情况下调用 w.Write，而 filerotate.Writer.Write 的失败路径会同步触发
// OnError → FileHandler 桥接 → 用户 ErrorHandler。回调若经同一 logger
// 记录错误，会再次尝试取同一把锁——fatal deadlock，进程退出码 2
// （模拟磁盘满已复现）。修复后错误经异步派发，回调运行时上层锁已
// 释放。本测试以 RLIMIT_FSIZE 模拟"写失败"（等效磁盘满，无需真实
// 满盘），断言进程存活、无死锁。
package mebsuta

import (
	"log/slog"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/iuboy/mebsuta/filerotate"
	"github.com/stretchr/testify/require"
)

func TestFileHandler_ReentrantErrorHandlerNoDeadlock(t *testing.T) {
	dir := t.TempDir()
	// 64KiB 文件大小上限:第二条大记录写入即失败(EFBIG),等效磁盘满。
	// 只降软限制:硬限制一旦调低,非特权进程无法调回,会泄漏到同包的
	// 其余文件写入测试(曾被 rotation/plane 测试观察到)。
	var orig syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_FSIZE, &orig))
	limited := orig
	limited.Cur = 64 << 10
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limited))
	t.Cleanup(func() {
		_ = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &orig)
	})

	var logger *slog.Logger
	logger, err := New(
		UseFile(filerotate.Config{Path: dir + "/app.log", Compress: Ptr(false)}, FileConfig{Level: slog.LevelDebug}),
		// 自然写法:日志子系统的内部错误经同一 logger 记录。
		WithErrorHandler(func(he *HandlerError) {
			logger.Error("log subsystem error", "op", he.Operation)
		}),
	)
	require.NoError(t, err)
	defer func() { _ = CloseAll(logger.Handler()) }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		chunk := strings.Repeat("x", 32<<10)
		logger.Info("fits", "chunk", chunk)
		logger.Info("hits the file-size limit", "chunk", chunk) // 写失败:旧代码在此死锁
	}()

	select {
	case <-done:
		// 存活:回调在无锁 goroutine 中运行,重入安全。
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock: re-entrant error handler froze the process (P0-1 regression)")
	}
}
