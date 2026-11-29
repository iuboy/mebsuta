//go:build windows

package database

import "testing"

// captureFD1 的 windows 替身（0.1.0-43）：fd 1 重定向依赖 unix 的
// syscall.Dup，windows 上直接跳过——调用方测试（gorm 静默验证）
// 在 windows 上不执行。在此之前 syscall.Dup 让整个测试包在
// windows CI 矩阵上编译失败。
func captureFD1(t *testing.T, _ func()) string {
	t.Helper()
	t.Skip("fd 1 redirection requires unix syscall.Dup")
	return ""
}
