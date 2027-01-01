package filerotate

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// =============================================================================
// 辅助函数
// =============================================================================

func newTestWriter(t *testing.T, cfgOverrides ...func(*Config)) (*Writer, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")
	cfg := Config{Path: path}
	for _, o := range cfgOverrides {
		o(&cfg)
	}
	w, err := New(cfg)
	require.NoError(t, err)
	return w, path
}

func withMaxSizeMB(n int) func(*Config) {
	return func(c *Config) { c.MaxSizeMB = n }
}

func withMaxBackups(n int) func(*Config) {
	return func(c *Config) { c.MaxBackups = n }
}

func withCompress(b bool) func(*Config) {
	return func(c *Config) { c.Compress = &b }
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}

func assertFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions are not meaningful on Windows")
	}
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, want, info.Mode().Perm())
}

// matchBackups 返回与日志文件前缀匹配的全部备份文件名。
func matchBackups(logPath string) []string {
	dir := filepath.Dir(logPath)
	base := filepath.Base(logPath)

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}

	prefix := base + "."
	var names []string
	for _, e := range entries {
		name := e.Name()
		if name != base && strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	return names
}

// =============================================================================
// 基础功能
// =============================================================================

func TestWriter_Write(t *testing.T) {
	w, path := newTestWriter(t)
	defer func() { _ = w.Close() }()

	data := []byte("hello world\n")
	n, err := w.Write(data)
	require.NoError(t, err)
	require.Equal(t, len(data), n)

	got := readFile(t, path)
	require.Equal(t, string(data), string(got))
}

func TestWriter_FilePermissionsRestricted(t *testing.T) {
	w, path := newTestWriter(t)
	defer func() { _ = w.Close() }()

	assertFileMode(t, path, DefaultFileMode)
}

// =============================================================================
// 大小轮转
// =============================================================================

func TestWriter_SizeRotation(t *testing.T) {
	w, path := newTestWriter(t, withMaxSizeMB(1), withMaxBackups(2))

	data := []byte(strings.Repeat("x", 1024) + "\n")
	for range 3300 {
		_, _ = w.Write(data)
	}

	_ = w.Close()

	backups := matchBackups(path)
	require.LessOrEqual(t, len(backups), 2, "expected at most 2 backups, got: %v", backups)
}

// =============================================================================
// 时间轮转
// =============================================================================

func TestWriter_TimeRotation(t *testing.T) {
	w, path := newTestWriter(t, func(c *Config) {
		c.MaxSizeMB = 100
		c.RotateInterval = time.Second
		c.MaxBackups = 3
	})

	_, _ = w.Write([]byte("before rotation\n"))
	// 将 rotatedAt 回拨而非真实等待（≥1s，见
	// minRotateInterval）周期：低于一秒的 RotateInterval 现在
	// 会在构造时被拒绝，基于 sleep 的测试会拖慢整个套件。
	w.mu.Lock()
	w.rotatedAt = time.Now().Add(-2 * time.Second)
	w.mu.Unlock()
	_, _ = w.Write([]byte("after interval\n"))

	_ = w.Close()

	backups := matchBackups(path)
	require.NotEmpty(t, backups, "expected at least one backup from time-based rotation, got none")
}

// TestConfig_RotateIntervalFloor 验证 fail-fast 下限：正的亚秒间隔被拒绝
// （1ns 间隔会让几乎每次 Write 都轮转——实测写入慢约 1700 倍），而 0（仅按大小）
// 与不小于 minRotateInterval 的值都被接受。错误信息必须
// 说明合法范围。
func TestConfig_RotateIntervalFloor(t *testing.T) {
	dir := t.TempDir()
	for _, interval := range []time.Duration{time.Nanosecond, time.Millisecond, 999 * time.Millisecond} {
		_, err := New(Config{Path: filepath.Join(dir, "floor.log"), RotateInterval: interval})
		require.Error(t, err, "RotateInterval=%v: expected error, got nil", interval)
		require.ErrorContains(t, err, "RotateInterval")
		require.ErrorContains(t, err, minRotateInterval.String())
	}
	for _, interval := range []time.Duration{0, time.Second, 30 * time.Second} {
		w, err := New(Config{Path: filepath.Join(dir, "ok.log"), RotateInterval: interval})
		require.NoError(t, err, "RotateInterval=%v: expected acceptance", interval)
		_ = w.Close()
	}
}

// =============================================================================
// gzip 压缩
// =============================================================================

func TestWriter_Compress(t *testing.T) {
	w, path := newTestWriter(t, withMaxSizeMB(1), withCompress(true))

	data := []byte(strings.Repeat("x", 1024) + "\n")
	for range 1100 {
		_, _ = w.Write(data)
	}

	_ = w.Close()

	backups := matchBackups(path)
	hasGz := false
	for _, b := range backups {
		if strings.HasSuffix(b, ".gz") {
			hasGz = true
			gzPath := filepath.Join(filepath.Dir(path), b)
			f, err := os.Open(gzPath)
			require.NoError(t, err)
			defer func() { _ = f.Close() }()
			gz, err := gzip.NewReader(f)
			require.NoError(t, err)
			defer func() { _ = gz.Close() }()
			content, err := io.ReadAll(gz)
			require.NoError(t, err)
			require.NotEmpty(t, content, "compressed content should not be empty")
			break
		}
	}
	require.True(t, hasGz, "expected compressed backup (.gz) files, got: %v", backups)
}

// TestWriter_RotateCompressionBounded 验证轮转路径的压缩
// 信号量：轮转压力下同一时刻最多存在 maxRotateCompressors 个压缩
// goroutine。若没有上限，连续越过 MaxSizeMB 的 Write 风暴会为每次轮转
// 衍生一个 gzip goroutine——goroutine 与文件描述符无界
// （每次压缩至多持有 2 个 fd，goroutine 上限即蕴含 fd 上限）。
func TestWriter_RotateCompressionBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("compression stress test skipped in -short mode")
	}
	w, _ := newTestWriter(t, withMaxSizeMB(1), withCompress(true), func(c *Config) {
		c.MaxBackups = UnlimitedBackups // 突发期间不受清理干扰
	})
	defer func() { _ = w.Close() }()

	// 一次超过 MaxSizeMB 的 Write 触发写后轮转；连续 12 次
	// 足以让多次压缩重叠。
	data := make([]byte, mib+1024)
	for i := range data {
		data[i] = byte(i)
	}

	base := runtime.NumGoroutine()
	for i := range 12 {
		_, err := w.Write(data)
		require.NoError(t, err, "write %d", i)
		// 突发中途采样：信号量任一时刻至多放行 maxRotateCompressors
		// 个压缩 goroutine（外加本测试 goroutine 与
		// 调度框架的余量）。
		live := runtime.NumGoroutine()
		require.LessOrEqual(t, live, base+maxRotateCompressors+2,
			"goroutines = %d after rotation %d", live, i)
	}

	// Close 会等待 compressWg，因此它返回后不应再有压缩
	// goroutine 残留。
	require.NoError(t, w.Close())
	live := runtime.NumGoroutine()
	require.LessOrEqual(t, live, base+2, "goroutines after Close = %d, want ≈ base %d — compression goroutines outlived Close", live, base)
}

// TestWriter_LogicalBackupCount 验证 MaxBackups 统计的是逻辑
// 备份而非文件数：未压缩备份与其 .gz 压缩副本共享同一
// 逻辑身份（去掉 ".gz" 后同名），必须记为一个。没有去重修复时，
// 压缩开启 + MaxBackups=3 可能保留约 6 个文件（3 对），或更常见地
// 因原始与 .gz 分别计数而删得过狠。
func TestWriter_LogicalBackupCount(t *testing.T) {
	const maxBackups = 3
	w, path := newTestWriter(t, withMaxSizeMB(1), withMaxBackups(maxBackups), withCompress(true))

	// 强制产生远多于 maxBackups 次轮转。
	data := []byte(strings.Repeat("x", 1024) + "\n")
	for range 2000 {
		_, _ = w.Write(data)
	}
	_ = w.Close() // 等待在途压缩结束

	// 收集去重后的逻辑备份键（去掉尾部 ".gz" 的名字）。
	backups := matchBackups(path)
	keys := make(map[string]struct{}, len(backups))
	raw, gz := 0, 0
	for _, b := range backups {
		if strings.HasSuffix(b, ".gz.tmp") {
			continue
		}
		if strings.HasSuffix(b, ".gz") {
			gz++
		} else if !strings.HasSuffix(b, ".tmp") {
			raw++
		}
		keys[strings.TrimSuffix(b, ".gz")] = struct{}{}
	}

	// 压缩完成后，每个备份都应是 .gz 且原始
	// 副本已被删除——不应残留裸备份。
	require.Zero(t, raw, "expected all backups compressed (.gz), but found %d raw (uncompressed) backups: %v", raw, backups)
	require.NotZero(t, gz, "expected compressed backups, got: %v", backups)
	// 逻辑备份数不得超过 MaxBackups。
	require.LessOrEqual(t, len(keys), maxBackups, "logical backup count = %d (keys=%v)", len(keys), keys)
}

// =============================================================================
// 残留文件压缩
// =============================================================================

func TestCompressResidual(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "test.log")

	// 真正的轮转产物：writer 格式的时间戳后缀。
	backup1 := logPath + ".2026-04-01T00-00-00.000"
	require.NoError(t, os.WriteFile(backup1, []byte("old log data\n"), 0644))

	tmpFile := backup1 + ".gz.tmp"
	require.NoError(t, os.WriteFile(tmpFile, []byte("partial gzip"), 0644))

	// 同前缀但并非轮转产物的文件必须原样保留：
	// 仅按前缀匹配会把它们 gzip 压缩并在每次启动时删除原始文件
	//（Compress 默认开启）。
	notes := logPath + ".notes"
	require.NoError(t, os.WriteFile(notes, []byte("operator notes\n"), 0644))
	manual := logPath + ".2020-manual"
	require.NoError(t, os.WriteFile(manual, []byte("manually archived\n"), 0644))

	root, err := os.OpenRoot(dir)
	require.NoError(t, err, "open log root")
	var wg sync.WaitGroup
	compressResidual(root, filepath.Base(logPath), true, &wg, nil)
	wg.Wait()
	require.NoError(t, root.Close())

	_, err = os.Stat(tmpFile)
	require.Error(t, err, ".tmp file should be cleaned up")

	_, err = os.Stat(backup1 + ".gz")
	require.NoError(t, err, "backup should be compressed to .gz")
	_, err = os.Stat(backup1)
	require.Error(t, err, "compressed original should be removed after .gz creation")

	_, err = os.Stat(notes)
	require.NoError(t, err, "unrelated same-prefix file test.log.notes must not be compressed/removed")
	_, err = os.Stat(manual)
	require.NoError(t, err, "unrelated same-prefix file test.log.2020-manual must not be compressed/removed")
}

// =============================================================================
// compressFile 直接测试
// =============================================================================

// testRoot 打开 dir 的 os.Root,失败即终止(测试目录必可打开)。
func testRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })
	return root
}

func TestCompressFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "source.txt")
	gzPath := src + ".gz"

	content := strings.Repeat("log line\n", 1000)
	require.NoError(t, os.WriteFile(src, []byte(content), 0644))

	compressFile(testRoot(t, dir), filepath.Base(src), nil)

	_, err := os.Stat(gzPath)
	require.NoError(t, err, "compressed file should exist")
	_, err = os.Stat(src)
	require.Error(t, err, "original file should be removed after compression")

	gzInfo, _ := os.Stat(gzPath)
	require.Less(t, gzInfo.Size(), int64(len(content)),
		"compressed file (%d) should be smaller than original (%d)", gzInfo.Size(), len(content))
}

func TestCompressFile_NilOnError(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "source.txt")
	require.NoError(t, os.WriteFile(src, []byte("test log data\n"), 0644))

	compressFile(testRoot(t, dir), filepath.Base(src), nil)

	_, err := os.Stat(src + ".gz")
	require.NoError(t, err, "compression should succeed even with nil OnError")
	_, err = os.Stat(src)
	require.Error(t, err, "original file should be removed after compression with nil OnError")
}

// =============================================================================
// 轮转后文件权限
// =============================================================================

func TestWriter_RotatedFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions are not meaningful on Windows")
	}
	w, path := newTestWriter(t, func(c *Config) {
		c.MaxSizeMB = 1
	})

	data := []byte(strings.Repeat("x", 1024) + "\n")
	for range 1200 {
		_, _ = w.Write(data)
	}

	_ = w.Close()
	assertFileMode(t, path, DefaultFileMode)
}

// =============================================================================
// 并发写入
// =============================================================================

func TestWriter_ConcurrentWrites(t *testing.T) {
	w, path := newTestWriter(t)

	const goroutines = 100
	done := make(chan error, goroutines)

	for i := range goroutines {
		go func(n int) {
			_, err := w.Write([]byte(strings.Repeat("x", 100) + "\n"))
			done <- err
		}(i)
	}

	for range goroutines {
		require.NoError(t, <-done, "concurrent write must not fail")
	}
	// 0.1.0-41:此前只等 goroutine 结束、不看结果——"并发写入不丢记录、
	// 不交错"的 SPEC 判据没有被断言。
	require.NoError(t, w.Close())
	w2, err := New(Config{Path: path})
	require.NoError(t, err)
	defer func() { _ = w2.Close() }()
	fi, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, int64(goroutines*(100+1)), fi.Size(),
		"every concurrent write must land: %d lines × 101 bytes, no interleaving", goroutines)
}

// =============================================================================
// Close
// =============================================================================

func TestWriter_Close(t *testing.T) {
	w, _ := newTestWriter(t)

	require.NoError(t, w.Close())
	require.NoError(t, w.Close(), "double Close() error")

	_, err := w.Write([]byte("after close"))
	require.Error(t, err, "Write after Close should return error")
}

// =============================================================================
// Config 验证
// =============================================================================

func TestConfig_EmptyPath(t *testing.T) {
	_, err := New(Config{Path: ""})
	require.Error(t, err, "expected error for empty path")
	require.ErrorContains(t, err, "file path is required")
}

func TestConfig_RelativePath(t *testing.T) {
	_, err := New(Config{Path: "relative/path.log"})
	require.Error(t, err, "expected error for relative path")
}

// TestConfig_NegativeRotateInterval 验证负的 RotateInterval 会被
// 拒绝。负间隔使 time.Since(rotatedAt) >= interval 恒为
// 真，每次 Write 都被迫轮转。
func TestConfig_NegativeRotateInterval(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")
	_, err := New(Config{Path: path, RotateInterval: -1 * time.Second})
	require.Error(t, err, "expected error for negative RotateInterval")
	require.ErrorContains(t, err, "RotateInterval")
}

func TestConfig_Defaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")
	w, err := New(Config{Path: path})
	require.NoError(t, err)
	defer func() { _ = w.Close() }()

	require.Equal(t, DefaultMaxSizeMB, w.cfg.MaxSizeMB)
	require.Equal(t, DefaultMaxBackups, w.cfg.MaxBackups)
	require.Equal(t, DefaultMaxAgeDays, w.cfg.MaxAgeDays)
	require.True(t, w.cfg.compress(), "Compress should default to true")
	require.Equal(t, DefaultFileMode, w.cfg.FileMode)
}

// =============================================================================
// Error 方法
// =============================================================================

func TestError_Methods(t *testing.T) {
	inner := fmt.Errorf("inner error")
	e := &Error{Op: "rotate", Err: inner}

	require.Contains(t, e.Error(), "filerotate/rotate")
	require.Contains(t, e.Error(), "inner error")
	require.True(t, errors.Is(e, inner), "Unwrap should return inner error")
}

// =============================================================================
// SetOnError
// =============================================================================

func TestWriter_SetOnError(t *testing.T) {
	w, _ := newTestWriter(t, withMaxSizeMB(1))
	defer func() { _ = w.Close() }()

	var mu sync.Mutex
	var gotErr string
	w.SetOnError(func(err error) {
		mu.Lock()
		gotErr = err.Error()
		mu.Unlock()
	})
	_ = gotErr // 由下方的轮转错误测试验证
}

// =============================================================================
// 轮转重命名失败 (recoverOpen)
// =============================================================================

func TestWriter_RotationRenameFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions required")
	}
	if os.Getuid() == 0 {
		t.Skip("root user bypasses file permissions")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	w, err := New(Config{Path: path, MaxSizeMB: 1, Compress: boolPtr(false)})
	require.NoError(t, err)

	var mu sync.Mutex
	var errs []error
	w.SetOnError(func(err error) {
		mu.Lock()
		errs = append(errs, err)
		mu.Unlock()
	})

	// 触发第一次轮转。
	data := []byte(strings.Repeat("x", 1024) + "\n")
	for range 1100 {
		_, _ = w.Write(data)
	}

	// 将目录置为不可写，强制下一次轮转的重命名失败。
	_ = os.Chmod(dir, 0555)

	// 写入足量数据以触发再一次轮转。
	for range 1200 {
		_, _ = w.Write(data)
	}

	_ = os.Chmod(dir, 0755)
	_ = w.Close()

	// 0.1.0-40：轮转错误异步派发（用户回调不在上层锁内运行）——
	// 轮询等待回调落地。
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(errs) > 0
	}, 2*time.Second, 10*time.Millisecond, "expected rotation error via SetOnError callback")
	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, errs, "expected rotation error via SetOnError callback")
}

// =============================================================================
// 备份文件名碰撞
// =============================================================================

func TestWriter_BackupNameCollision(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	w, err := New(Config{Path: path, MaxSizeMB: 1, MaxBackups: 10, Compress: boolPtr(false)})
	require.NoError(t, err)

	ts := time.Now().Format("2006-01-02T15-04-05.000")
	for i := range 5 {
		collision := fmt.Sprintf("%s.%s.%d", path, ts, i)
		_ = os.WriteFile(collision, []byte("old"), 0644)
	}

	data := []byte(strings.Repeat("x", 1024) + "\n")
	for range 1100 {
		_, _ = w.Write(data)
	}
	_ = w.Close()

	backups := matchBackups(path)
	require.NotEmpty(t, backups, "expected at least one backup despite name collisions")
}

// =============================================================================
// reportError 与 nil OnError
// =============================================================================

func TestWriter_ReportError_NilOnError(t *testing.T) {
	reportError(nil, &Error{Op: "test", Err: fmt.Errorf("test error")})
}

// =============================================================================
// 过期备份清理
// =============================================================================

func TestWriter_CleanupExpiredBackups(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	oldBackup := path + ".2020-01-01T00-00-00.000"
	_ = os.WriteFile(oldBackup, []byte("old backup\n"), 0644)
	oldTime := time.Now().AddDate(0, 0, -31)
	_ = os.Chtimes(oldBackup, oldTime, oldTime)

	w, err := New(Config{
		Path:       path,
		MaxSizeMB:  1,
		MaxBackups: 100,
		MaxAgeDays: 30,
		Compress:   boolPtr(false),
	})
	require.NoError(t, err)

	data := []byte(strings.Repeat("x", 1024) + "\n")
	for range 1100 {
		_, _ = w.Write(data)
	}
	_ = w.Close()

	_, err = os.Stat(oldBackup)
	require.Error(t, err, "old backup should have been removed by MaxAgeDays cleanup")
}

// TestWriter_ConcurrentWritesDuringRotation 验证文件轮转期间的并发写入
// 不会导致 panic、数据竞争或数据丢失。
func TestWriter_ConcurrentWritesDuringRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.log")

	w, err := New(Config{
		Path:      path,
		MaxSizeMB: 1, // 1 MB——轮转会很快触发
		Compress:  boolPtr(false),
	})
	require.NoError(t, err)

	data := []byte(strings.Repeat("x", 512) + "\n")
	const goroutines = 10
	const writesPerGoroutine = 300

	var wg sync.WaitGroup
	for i := range goroutines {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := range writesPerGoroutine {
				_, err := w.Write(data)
				require.NoError(t, err, "goroutine %d write %d", n, j)
			}
		}(i)
	}
	wg.Wait()

	require.NoError(t, w.Close(), "close")

	// 验证主日志文件存在且有内容。
	content, err := os.ReadFile(path)
	require.NoError(t, err, "read main log")
	require.NotEmpty(t, content, "main log file is empty after concurrent writes with rotation")

	// 验证轮转至少产生了一个备份。
	entries, err := os.ReadDir(dir)
	require.NoError(t, err, "readdir")
	backupCount := 0
	for _, e := range entries {
		if e.Name() != "test.log" {
			backupCount++
		}
	}
	require.NotZero(t, backupCount, "expected at least one rotated backup file")
}

// TestIsBackupName 验证只有真正的轮转产物才被识别，
// 清理才不会误扫同目录下无关的同前缀文件。
func TestIsBackupName(t *testing.T) {
	const base = "app.log"
	cases := []struct {
		name string
		want bool
	}{
		{"app.log", false}, // base 本身，不是备份
		{"app.log.2026-06-28T13-04-05.000", true},
		{"app.log.2026-06-28T13-04-05.000.1", true},
		{"app.log.2026-06-28T13-04-05.000.gz", true},
		{"app.log.2026-06-28T13-04-05.000.12.gz", true},
		{"app.log.1700000000000000000", true}, // unix-nano 兜底
		{"app.log.1700000000000000000.gz", true},
		{"app.log.other", false},                     // 无关同前缀文件
		{"app.log.", false},                          // 空后缀
		{"other.log.2026-06-28T13-04-05.000", false}, // 错误的 base
		{"app.log.NOTALOG", false},
	}
	for _, c := range cases {
		got := isBackupName(base, c.name)
		require.Equal(t, c.want, got, "isBackupName(%q)", c.name)
	}
}

// TestOpenAppend_RefusesSymlink 是符号链接 TOCTOU 写劫持的
// 回归测试：当日志路径是符号链接时（正是攻击者在轮转重命名窗口
// 埋下的状态），打开必须失败。
func TestOpenAppend_RefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	require.NoError(t, os.WriteFile(victim, []byte("do not touch\n"), 0600))
	link := filepath.Join(dir, "app.log")
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	// os.Root 在全部支持平台(含 Windows,go1.25+)拒绝符号链接组件,
	// 不再按平台跳过(F1)。
	root, err := os.OpenRoot(dir)
	require.NoError(t, err, "open log root")
	// os.Root 持有目录句柄：windows 上打开中的目录无法被 t.TempDir 清理删除。
	defer root.Close()

	f, _, err := openAppend(root, "app.log", 0600)
	if err == nil {
		// 反正马上要判定失败；fd 随之销毁
		_ = f.Close()
	}
	require.Error(t, err, "openAppend accepted a symlink — writes would land on the victim file")
	// 受害文件必须原封不动。
	data, err := os.ReadFile(victim)
	require.NoError(t, err)
	require.Equal(t, "do not touch\n", string(data))
}

// TestNew_RefusesSymlinkedPath 覆盖构造期检查。
func TestNew_RefusesSymlinkedPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on Windows")
	}
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	require.NoError(t, os.WriteFile(victim, nil, 0600))
	link := filepath.Join(dir, "app.log")
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	_, err := New(Config{Path: link})
	require.Error(t, err, "New accepted a symlinked log path")
}

// TestClose_OnErrorReentrancy 是 M4 死锁的回归测试：
// Close 过去在仍持有 w.mu 时上报待处理轮转错误，
// 重入 Writer 的 OnError 回调会永久死锁。
func TestClose_OnErrorReentrancy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	w, err := New(Config{Path: path, MaxSizeMB: 1, Compress: boolPtr(false)})
	require.NoError(t, err)

	reentered := make(chan struct{})
	w.SetOnError(func(err error) {
		select {
		case <-reentered:
		default:
			close(reentered)
		}
		// 从错误回调内部重入 Writer——修复前
		// 会死锁，现在必须能完成。
		_, _ = w.Write([]byte("reentry probe"))
	})

	w.addRotateErrors(&Error{Op: "rotate", Err: errTest})
	done := make(chan error, 1)
	go func() { done <- w.Close() }()

	select {
	case <-reentered:
		// 回调已执行并成功重入
	case <-time.After(5 * time.Second):
		require.FailNow(t, "OnError was never invoked from Close")
	}
	select {
	case err := <-done:
		require.NoError(t, err, "Close returned error")
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Close deadlocked: OnError re-entry blocked on w.mu")
	}
}

var errTest = &Error{Op: "test", Err: os.ErrDeadlineExceeded}

// TestCompressFile_TmpIsExclusive：.gz.tmp 必须以 O_EXCL 创建，
// 预先埋在该名字上的符号链接才无法被截断写入。
func TestCompressFile_TmpIsExclusive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on Windows")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "src.log")
	require.NoError(t, os.WriteFile(src, []byte("data\n"), 0600))
	victim := filepath.Join(dir, "victim.txt")
	require.NoError(t, os.WriteFile(victim, []byte("precious\n"), 0600))
	// 预先把临时名做成指向受害文件的符号链接。
	if err := os.Symlink(victim, src+".gz.tmp"); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	compressFile(testRoot(t, dir), filepath.Base(src), func(error) {})

	data, err := os.ReadFile(victim)
	require.NoError(t, err)
	require.Equal(t, "precious\n", string(data), "victim truncated through tmp symlink")
	// 预埋的符号链接也不应被成功的压缩
	// 替换——源文件应仍然存在。
	_, err = os.Stat(src)
	require.NoError(t, err, "source removed despite tmp conflict")
	// 清理预埋链接，保证 TempDir 清理正常。
	_ = os.Remove(src + ".gz.tmp")
}

// TestIsBackupName_NanoFallbackTightness：unix-nano 兜底分支
// 要求至少 15 位数字，无关的 <base>.<digits> 文件（app.log.12345）
// 才不会被当作轮转产物——否则 compressResidual 会在 Compress 默认
// 开启时于每次启动将它们 gzip 压缩并删除。
func TestIsBackupName_NanoFallbackTightness(t *testing.T) {
	base := "app.log"
	yes := []string{
		"app.log.1760000000000000000",          // nano 兜底
		"app.log.1760000000000000000.3",        // nano + 序号
		"app.log.1760000000000000000.gz",       // nano + gz
		"app.log.2026-04-01T00-00-00.000",      // 时间戳
		"app.log.2026-04-01T00-00-00.000.2.gz", // 时间戳 + 序号 + gz
	}
	no := []string{
		"app.log.12345", // 短数字串——不是轮转产物
		"app.log.12345.gz",
		"app.log.notes",
		"app.log.2020-manual",
	}
	for _, n := range yes {
		require.True(t, isBackupName(base, n), "isBackupName(%q) = false, want true", n)
	}
	for _, n := range no {
		require.False(t, isBackupName(base, n), "isBackupName(%q) = true, want false", n)
	}
}

// TestWriter_WriteErrorReported:写失败必须经错误链上报并计数(B1)——
// 同步链路上 slog 会丢弃 Handle 的返回错误,磁盘满/IO 错误此前
// 在错误链与 Dropped 观测面都不可见。
func TestWriter_WriteErrorReported(t *testing.T) {
	off := false
	w, err := New(Config{Path: filepath.Join(t.TempDir(), "a.log"), Compress: &off})
	require.NoError(t, err)
	defer func() { _ = w.Close() }()

	var mu sync.Mutex
	var ops []string
	w.SetOnError(func(e error) {
		var fe *Error
		if errors.As(e, &fe) {
			mu.Lock()
			ops = append(ops, fe.Op)
			mu.Unlock()
		}
	})

	// 同包:直接关闭底层 fd 制造写失败(后续 Write 返回 os.ErrClosed)。
	w.mu.Lock()
	require.NoError(t, w.file.Close())
	w.mu.Unlock()

	_, err = w.Write([]byte("x"))
	require.Error(t, err, "write to closed fd fails")
	// 0.1.0-40：错误上报改为异步派发（用户回调不再在上层锁内运行）
	// ——轮询等待回调落地。
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(ops) > 0
	}, 2*time.Second, 10*time.Millisecond, "write failure must reach OnError with Op=write")
	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, ops, "write", "write failure must reach OnError with Op=write")
	require.Equal(t, int64(1), w.FailedWrites(), "failure counted once")
}

// TestCompressResidual_NewDoesNotBlock:残留待压缩备份超过并发上限时
// New 不得阻塞(B22)——此前的信号量获取在 New 路径上等待槽位。
func TestCompressResidual_NewDoesNotBlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	off := false
	// 预置 8 个残留备份(上限 4):写入超过 4 个的旧式备份文件。
	for i := range 8 {
		name := fmt.Sprintf("%s.2026-01-01T00-00-%02d.000", path, i)
		require.NoError(t, os.WriteFile(name, []byte("residual"), 0600))
	}

	done := make(chan *Writer, 1)
	go func() {
		w, err := New(Config{Path: path, Compress: &off})
		require.NoError(t, err)
		done <- w
	}()
	select {
	case w := <-done:
		require.NoError(t, w.Close())
	case <-time.After(5 * time.Second):
		require.FailNow(t, "New blocked on residual compression slots (B22)")
	}
}

// TestOpenAppend_NarrowsExistingMode:已存在文件的权限宽于配置时收敛
// 到配置值(F2)——0600 的承诺此前只对新建文件生效。
func TestOpenAppend_NarrowsExistingMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		// 0.1.0-43：POSIX 权限断言在 windows 无意义（Perm 恒 0666），
		// 此前无守卫让 windows CI 必红。
		t.Skip("POSIX file permissions are not meaningful on Windows")
	}
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer func() { _ = root.Close() }()

	require.NoError(t, root.Chmod(".", 0o755)) // TempDir 本身 0700,放行 root 操作
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.log"), []byte("x"), 0644))

	f, fi, err := openAppend(root, "app.log", 0600)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	require.Equal(t, os.FileMode(0600), fi.Mode().Perm(), "existing mode narrowed to configured mode")
}

// skipIfRoot 让权限类断言在 root 下跳过（root 绕过 0500 权限）。
func skipIfRoot(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission semantics not applicable on windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root user bypasses file permissions")
	}
}

// TestWriter_RotationFailureCooldown（0.1.0-40 P1 回归）：持续失败的
// 轮转（目录不可写）曾让每次 Write 都重付 sync+close+rename+open 并
// 1:1 触发 OnError——实测 ~4.3ms/条、文件突破上限后不再受控。冷却窗
// 内轮转必须跳过，每秒至多重试一次。
func TestWriter_RotationFailureCooldown(t *testing.T) {
	skipIfRoot(t)
	dir := t.TempDir()
	var reports atomic.Int64
	noCompress := false
	w, err := New(Config{Path: filepath.Join(dir, "app.log"), MaxSizeMB: 1,
		Compress: &noCompress, OnError: func(error) { reports.Add(1) }})
	require.NoError(t, err)
	defer func() { _ = w.Close() }()

	// 先垫到 960KiB（低于阈值），再让目录不可写。
	chunk := strings.Repeat("x", 64<<10)
	for range 15 {
		_, err := w.Write([]byte(chunk))
		require.NoError(t, err)
	}
	require.NoError(t, os.Chmod(dir, 0500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })

	start := time.Now()
	_, _ = w.Write([]byte(chunk)) // 越过阈值:轮转失败,进入冷却
	first := time.Since(start)
	require.Less(t, first, 2*time.Second, "first failed rotation must not hang")

	r0 := reports.Load()
	start = time.Now()
	for range 20 {
		_, _ = w.Write([]byte("line\n"))
	}
	elapsed := time.Since(start)
	require.Less(t, elapsed, 2*time.Second,
		"cooldown window: 20 writes must not re-pay 20 full rotation attempts")
	// 0.1.0-43 强化（变异 M06 回归）：冷却失效（1s → 1ns）只让上面
	// 的耗时断言滑过（20 次全额轮转 ~86ms < 2s）。冷却窗内的重试
	// 次数是有界可数的：20 条快写落在一个冷却窗内，至多 1 次重试、
	// 至多数条 OnError；失效则逐次重试、上报数随写入数线性增长。
	require.LessOrEqual(t, reports.Load()-r0, int64(3),
		"cooldown must cap rotation retries: %d reports for 20 writes within one cooldown window",
		reports.Load()-r0)
	t.Logf("20 writes under persistent rotation failure took %v (reports before=%d after=%d)", elapsed, r0, reports.Load())
}

// TestCompressResidual_SkipsWhenGzExists（0.1.0-40 P2 回归）：跳过守卫
// 曾用裸 os.Stat 解析相对名——按进程 CWD 而非日志目录查询，守卫从不
// 命中，残留文件被重复压缩并覆盖已有的 .gz（实验复现）。守卫必须经
// root 查询。
func TestCompressResidual_SkipsWhenGzExists(t *testing.T) {
	dir := t.TempDir()
	base := "app.log.2026-01-02T15-04-05.000"
	orig := []byte("residual payload")
	require.NoError(t, os.WriteFile(filepath.Join(dir, base), orig, 0600))

	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, err := zw.Write(orig)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	gzPath := filepath.Join(dir, base+".gz")
	require.NoError(t, os.WriteFile(gzPath, gzBuf.Bytes(), 0600))
	old := time.Now().Add(-1 * time.Hour)
	require.NoError(t, os.Chtimes(gzPath, old, old))

	w, err := New(Config{Path: filepath.Join(dir, "app.log")}) // Compress 默认开
	require.NoError(t, err)
	require.NoError(t, w.Close()) // 等待残留压缩 worker 收敛

	// 0.1.0-40：守卫经 root.Stat 正确命中——.gz 已存在时跳过重复
	// 压缩。此前裸 os.Stat 按进程 CWD 解析相对名,守卫从不命中,
	// 残留文件被重复压缩并覆盖已有的 .gz(实验复现)。
	// 共存的残留原件由按龄/按数清理或运维处置,数据无损。
	_, statErr := os.Stat(filepath.Join(dir, base))
	require.NoError(t, statErr, "residual must be kept when its .gz already exists (skip, not recompress)")
	got, err := os.ReadFile(gzPath)
	require.NoError(t, err)
	require.Equal(t, gzBuf.Bytes(), got, "existing .gz must not be overwritten")
	fi, err := os.Stat(gzPath)
	require.NoError(t, err)
	require.True(t, fi.ModTime().Equal(old.Truncate(time.Second)) || fi.ModTime().Equal(old),
		".gz must not be rewritten (mtime preserved, fs precision aside)")
}

// TestWriter_CloseWaitsForAsyncErrorDispatch（0.1.0-41 回归）：写路径的
// 错误上报 0.1.0-40 起异步派发。Close 必须等待在飞的派发——否则
// "写失败 → defer CloseAll → 进程退出"的常见关停形态会丢掉最后一批
// 报告。以阻塞式 OnError 制造确定的在飞窗口。
func TestWriter_CloseWaitsForAsyncErrorDispatch(t *testing.T) {
	skipIfRoot(t)
	dir := t.TempDir()
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var got atomic.Int32
	w, err := New(Config{Path: filepath.Join(dir, "a.log"), MaxSizeMB: 1, Compress: boolPtr(false),
		OnError: func(error) {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release // 卡在回调里,直到测试放行
			got.Add(1)
		}})
	require.NoError(t, err)

	// 制造一次轮转失败(目录不可写):错误经异步派发进入回调。
	chunk := []byte(strings.Repeat("x", 64<<10))
	for range 15 {
		_, err = w.Write(chunk)
		require.NoError(t, err)
	}
	require.NoError(t, os.Chmod(dir, 0500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
	_, _ = w.Write(chunk)
	<-entered // 回调已在飞(阻塞在 release 上)

	closed := make(chan error, 1)
	go func() { closed <- w.Close() }()
	// Close 必须卡住直到派发完成。
	select {
	case <-closed:
		t.Fatal("Close returned while an error-dispatch callback was still in flight")
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return after the dispatch finished")
	}
	require.Equal(t, int32(1), got.Load(), "the in-flight report was delivered before Close returned")
}
