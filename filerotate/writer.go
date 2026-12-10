package filerotate

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iuboy/mebsuta/internal/handlerkit"
)

// Writer 是实现 io.Writer 与 io.Closer 的轮转文件 writer。
// 它负责按大小与按时间轮转、备份管理以及可选的 gzip
// 压缩。
type Writer struct {
	mu         sync.Mutex
	file       *os.File
	size       atomic.Int64
	maxBytes   int64 // 由 cfg.MaxSizeMB * mib 预先算好，避免每次 Write 都做乘法
	rotatedAt  time.Time
	closed     atomic.Bool
	cfg        Config
	onError    atomic.Pointer[errorFunc]
	compressWg sync.WaitGroup
	// compressSem 将轮转路径上的并发压缩限制在
	// maxRotateCompressors（与 compressResidual 相同的上限）：轮转
	// 风暴不得衍生出无界的 gzip fan-out。rotateLocked 在启动压缩前
	// 先获取槽位，超出的压缩会排队（绝不丢弃）；获取动作
	// 发生在 w.mu 之下也是安全的，因为压缩
	// goroutine 释放槽位时从不需要 w.mu。
	compressSem chan struct{}
	// H2：当前正在压缩的路径；cleanupBackupsLocked 会跳过它们。
	// 使用独立锁，压缩 goroutine 标记路径完成时
	// 无需获取 w.mu——Close() 等待 compressWg 期间持有
	// w.mu，goroutine 里再锁 w.mu 会死锁。
	compressMu  sync.Mutex
	compressing map[string]struct{}
	// M4：rotateLocked（在 w.mu 之下）把错误追加到这里；reportRotateErrors
	//（在 w.mu 之外，多个 Write 调用方并发）负责清空。用单独的
	// 锁保护该切片，保证先解锁再上报的模式无数据竞争。
	errMu               sync.Mutex
	pendingRotateErrors []error
	// root 是日志目录的 os.Root(F1):全部路径操作(打开/改名/删除/
	// 读取)经它收敛——任何中间组件或最终组件为符号链接的访问都被
	// 内核拒绝,取代手写的 O_NOFOLLOW 常量与打开后 inode 比较。
	root *os.Root
	// rotateFailAt 是最近一次轮转失败的时刻(w.mu 保护):冷却窗内的
	// Write 跳过轮转重试。持续失败的轮转(目录不可写、磁盘满)曾让每次
	// Write 都重付 sync+close+rename+open 并 1:1 触发 OnError(实测
	// ~4.3ms/条,文件突破 MaxSizeMB 后不再受控);冷却窗是 1s,期间写路径
	// 退化为继续写当前文件——有界降级,窗口过后每次 Write 至多重试一次。
	rotateFailAt time.Time
	// dispatchWg 跟踪 Write 路径在飞的异步错误派发 goroutine。Close 在
	// 锁外等待它们：0.1.0-40 把轮转/写错误改异步派发后，回调不再被
	// Close 等待——"写失败 → defer CloseAll → 进程退出"的常见关停形态
	// 下最后一批错误报告存在丢失窗口（0.1.0-41 补齐）。回调在独立
	// goroutine 运行，Close 等待时不持 w.mu，重入 Write 安全。
	dispatchWg sync.WaitGroup
	// writeFailed 统计写入失败次数（B1）：同步链路上 slog 会丢弃
	// Handle 的返回错误，磁盘满/IO 错误必须在此可见。FileHandler
	// 经 Dropped() 转发，MetricsHandler 的丢弃探针得以覆盖。
	writeFailed atomic.Int64
	// writeGate 把写失败的收集限频为每秒至多一条（handlerkit.RateGate，
	// 与各 handler 的丢弃上报同款闸）：pendingRotateErrors 的每条
	// 错误都会被逐条上报，写洪峰（磁盘满）不得 1:1 放大为 stderr 写。
	writeGate handlerkit.RateGate
}

// errorFunc 包装函数类型，以便配合 atomic.Pointer 使用。
type errorFunc struct {
	fn func(error)
}

// maxRotateCompressors 是轮转备份并发 gzip 压缩的上限——
// 与 compressResidual 的 maxConcurrent=4 保持一致。
const maxRotateCompressors = 4

// rotateFailCooldown 是轮转失败后的重试冷却窗。0.1 秒以下的值没有意义
// (退化为无冷却);上限即本值,不暴露配置面——持续失败的正确处置是
// 运维介入,不是调参。var 是为了让安全测试能缩小它(与 isolateBudget/
// connectTimeout 同一口径);生产恒为 1 秒。
var rotateFailCooldown = time.Second

// New 根据给定配置创建轮转文件 writer。
func New(cfg Config) (*Writer, error) {
	cfg, err := cfg.Validate()
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(cfg.Path), 0700); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}

	if err := checkNotSymlink(cfg.Path); err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(filepath.Dir(cfg.Path))
	if err != nil {
		return nil, fmt.Errorf("open log root %s: %w", filepath.Dir(cfg.Path), err)
	}

	f, fi, err := openAppend(root, filepath.Base(cfg.Path), cfg.FileMode)
	if err != nil {
		_ = root.Close()
		return nil, err
	}

	w := &Writer{
		file:        f,
		root:        root,
		maxBytes:    int64(cfg.MaxSizeMB) * mib,
		rotatedAt:   time.Now(),
		cfg:         cfg,
		compressing: make(map[string]struct{}),
		compressSem: make(chan struct{}, maxRotateCompressors),
	}
	w.size.Store(fi.Size())

	onErrorFn := cfg.OnError
	if onErrorFn == nil {
		onErrorFn = defaultOnError
	}
	w.onError.Store(&errorFunc{fn: onErrorFn})

	// F1:残留压缩经同一 root(相对名),New 不阻塞(B22)。
	compressResidual(root, filepath.Base(cfg.Path), cfg.compress(), &w.compressWg, w.loadOnError())

	return w, nil
}

// Write 将字节写入日志文件，必要时触发轮转。
func (w *Writer) Write(p []byte) (int, error) {
	if w.closed.Load() {
		return 0, os.ErrClosed
	}

	w.mu.Lock()

	// 上次轮转失败后未恢复（file 缺席且未关闭）：冷却窗已过则重试恢复
	// （0.1.0-44：恢复失败不再永久关闭——权限恢复后写入自动续上），
	// 仍无文件则按丢失计数并限频上报。此前该形态的写入在下面的早退
	// 分支静默返回 os.ErrClosed——既不计 writeFailed 也不上报，文件
	// 日志 100% 丢失而观测面全绿（实验复现：1000 次写入全败、
	// FailedWrites()=0）。
	if !w.closed.Load() && w.file == nil {
		if !w.rotateFailAt.IsZero() && time.Since(w.rotateFailAt) >= rotateFailCooldown {
			w.recoverOpen(w.cfg.Path)
		}
		if w.file == nil {
			w.writeFailed.Add(1)
			if w.writeGate.Allow() {
				w.addRotateErrors(&Error{Op: "write", Err: errors.New("log file unavailable (rotation failed; recovery pending or failed)")})
			}
			w.dispatchRotateErrors()
			w.mu.Unlock()
			return 0, os.ErrClosed
		}
	}

	if w.closed.Load() || w.file == nil {
		w.mu.Unlock()
		return 0, os.ErrClosed
	}

	// 写前轮转检查。
	if w.needsRotation() {
		w.rotateLocked()
	}

	// H1：rotateLocked 可能失败（磁盘满、权限、恢复失败），导致
	// w.file == nil。本次轮转刚失败时冷却窗未过、直接按丢失计数；
	// 冷却已过（rotateLocked 因冷却提前返回）则先重试恢复。
	if w.file == nil {
		if !w.rotateFailAt.IsZero() && time.Since(w.rotateFailAt) >= rotateFailCooldown {
			w.recoverOpen(w.cfg.Path)
		}
	}
	if w.file == nil {
		w.writeFailed.Add(1)
		if w.writeGate.Allow() {
			w.addRotateErrors(&Error{Op: "write", Err: errors.New("log file unavailable (rotation failed; recovery pending or failed)")})
		}
		w.dispatchRotateErrors()
		w.mu.Unlock()
		return 0, os.ErrClosed
	}

	n, err := w.file.Write(p)
	if n > 0 {
		w.size.Add(int64(n))
	}
	// B1：写失败计数并经错误链上报（收集限频每秒一条）——同步链路
	// 上 slog 会丢弃返回的错误，磁盘满/IO 错误此前完全不可见。
	if err != nil {
		w.writeFailed.Add(1)
		if w.writeGate.Allow() {
			w.addRotateErrors(&Error{Op: "write", Err: err})
		}
	}

	// 写后轮转检查：若本次写入超过上限，
	// 立即轮转，避免超限文件一直留存到下一次
	// Write 调用（低频日志可能永远等不到那次调用）。
	if err == nil && w.needsRotation() {
		w.rotateLocked()
	}
	// 仍在持有 mu 时快照 closed，避免并发的 Close
	// 让一次成功写入莫名返回 os.ErrClosed。
	isClosed := w.closed.Load()

	// 0.1.0-43：派发注册移入锁内。dispatchWg.Add 与 Close 的
	// dispatchWg.Wait 之间此前存在窄竞态——Close 释放 w.mu 后、并发
	// Write 尚未执行到锁外 Add 时，Wait 可能已经返回，最后一批错误
	// 报告丢失。Add 持 w.mu 后，Close 在 w.mu 之后的 Wait 就有了全序
	// 保证：任何 Write 的 Add 要么先于 Close 取锁完成，要么根本不会
	// 发生（closed=true 已拒之门外）。回调仍在独立 goroutine 运行
	//（M4 语义不变：用户回调永不持有 w.mu——dispatchRotateErrors
	// 内部只触碰 errMu 与 dispatchWg，goroutine 只读 onError）。
	w.dispatchRotateErrors()
	w.mu.Unlock()

	// 若写后轮转失败并关闭了 writer，写入本身
	// 仍算成功——返回写入字节数，让下一次 Write 返回 ErrClosed。
	if isClosed {
		return n, os.ErrClosed
	}

	return n, err
}

// Close 等待异步压缩完成后关闭文件。
//
// M6：Close 会阻塞到所有在途 gzip 压缩结束。没有
// 超时限制——慢速磁盘上的超大备份可能无限拖延关闭。
// 若关闭路径需要上限，请在调用 Close 前另行排空压缩，
// 或跳过 Close，让进程退出时回收这些 goroutine。
func (w *Writer) Close() error {
	if !w.closed.CompareAndSwap(false, true) {
		return nil
	}

	// 在 Wait 之前先取写锁，防止并发 rotate() 在 Wait 返回后
	// 再调用 compressWg.Add(1)。没有这把锁，时序会是：
	// Close 置 closed=true，Wait 看到 0 个 goroutine，加锁+关闭
	// 文件——而一个已通过 closed.Load() 检查的 rotate()
	// 此时启动新的压缩 goroutine，存活时间超过 Close。
	w.mu.Lock()

	w.compressWg.Wait()

	// H2：全部压缩结束后重新执行清理，回收之前因正在压缩
	// 而被跳过的备份。否则高频轮转风暴
	// 可能遗留过期备份。
	var closeErr error
	if w.file != nil {
		w.cleanupBackupsLocked()
		closeErr = w.file.Close()
		w.file = nil
	}
	// root 在全部压缩 goroutine(compressWg.Wait)结束后归还:在途
	// 压缩的打开/改名都依赖它。
	if w.root != nil {
		_ = w.root.Close()
		w.root = nil
	}
	w.mu.Unlock()

	// 等待 Write 路径仍在飞的异步派发（0.1.0-41）：契约是"Close 返回
	// 时，此前的内部错误已送达 OnError"——否则 defer CloseAll 后立即
	// 退出的进程会丢掉最后一批报告。不持 w.mu：回调可能重入 Writer。
	w.dispatchWg.Wait()

	// M4 契约：在 w.mu 之外上报待处理的轮转错误。Write
	// 路径已遵守；在锁内上报会让任何重入 Writer 的 OnError
	// 回调死锁（例如通过同一个 writer
	// 记录该错误）。
	w.reportRotateErrors()

	return closeErr
}

// SetOnError 更新错误回调。可并发调用。
func (w *Writer) SetOnError(fn func(error)) {
	w.onError.Store(&errorFunc{fn: fn})
}

// FailedWrites 返回写入失败的累计次数（B1）。经 FileHandler.Dropped
// 进入 MetricsHandler 的丢弃观测。
func (w *Writer) FailedWrites() int64 {
	return w.writeFailed.Load()
}

func (w *Writer) loadOnError() func(error) {
	v := w.onError.Load()
	if v == nil {
		return defaultOnError
	}
	return v.fn
}

// needsRotation 检查是否需要轮转。调用方必须持有 w.mu。
func (w *Writer) needsRotation() bool {
	if w.maxBytes > 0 && w.size.Load() >= w.maxBytes {
		return true
	}
	if w.cfg.RotateInterval > 0 && time.Since(w.rotatedAt) >= w.cfg.RotateInterval {
		return true
	}
	return false
}

// rotateLocked 执行轮转。重新检查条件以避免惊群。
// 调用方必须持有 w.mu。
//
// M4：错误先收集，待锁释放后（由调用方 Write/rotateAndReport）经
// reportRotateErrors 上报，这样触碰 Writer 的用户自定义
// onError 回调不会在不可重入的
// w.mu 上死锁。
func (w *Writer) rotateLocked() {
	if w.closed.Load() || w.file == nil {
		return
	}
	if !w.needsRotation() {
		return
	}
	// 轮转失败冷却：冷却窗内的轮转请求直接跳过（写路径继续用当前
	// 文件），窗口过后每次 Write 至多重试一次。没有冷却时，持续失败的
	// 轮转（目录不可写、磁盘满、句柄被外部占用）让每次 Write 都重付
	// sync+close+rename+open 的全额代价并触发两轮 OnError（0.1.0-40，
	// 实测 ~4.3ms/条，且文件突破 MaxSizeMB 后不再受控）。
	if !w.rotateFailAt.IsZero() && time.Since(w.rotateFailAt) < rotateFailCooldown {
		return
	}

	// M5：关闭前尽力 fsync，让页缓存数据在轮转后
	// 紧接着的崩溃中也能幸存。Sync 错误并非致命（可能是管道或
	// 不支持 fsync 的文件系统）；收集后继续关闭。
	var errs []error
	if err := w.file.Sync(); err != nil {
		errs = append(errs, &Error{Op: "rotate", Err: fmt.Errorf("sync for rotation: %w", err)})
	}
	if err := w.file.Close(); err != nil {
		errs = append(errs, &Error{Op: "rotate", Err: fmt.Errorf("close for rotation: %w", err)})
	}
	w.file = nil

	backup := w.backupNameLocked()
	if err := w.root.Rename(filepath.Base(w.cfg.Path), backup); err != nil {
		errs = append(errs, &Error{Op: "rotate", Err: fmt.Errorf("rename for rotation: %w", err)})
		w.addRotateErrors(errs...)
		w.rotateFailAt = time.Now()
		w.recoverOpen(w.cfg.Path)
		return
	}

	f, _, err := openAppend(w.root, filepath.Base(w.cfg.Path), w.cfg.FileMode)
	if err != nil {
		errs = append(errs, &Error{Op: "rotate", Err: fmt.Errorf("create new log file: %w", err)})
		if renameBackErr := w.root.Rename(backup, filepath.Base(w.cfg.Path)); renameBackErr != nil {
			errs = append(errs, &Error{Op: "rotate", Err: fmt.Errorf("rename backup back failed: %w", renameBackErr)})
		}
		w.addRotateErrors(errs...)
		w.rotateFailAt = time.Now()
		w.recoverOpen(w.cfg.Path)
		return
	}

	w.file = f
	w.size.Store(0)
	w.rotatedAt = time.Now()

	if w.cfg.compress() {
		// H2：跟踪在途压缩路径，让 cleanupBackupsLocked
		// 跳过它，避免删除仍在压缩中的备份。
		// 用 compressMu（而非 w.mu）保护 compressing，因为 Close() 等待
		// compressWg 时持有 w.mu——这里再锁 w.mu 会死锁。
		w.compressMu.Lock()
		w.compressing[backup] = struct{}{}
		w.compressMu.Unlock()
		// 将并发压缩限制在 maxRotateCompressors，与
		// compressResidual 对齐：轮转风暴（大量连续越过
		// MaxSizeMB 的 Write 调用）不得衍生出无界的 gzip fan-out
		//（goroutine 与文件描述符）。在启动压缩前先获取槽位
		// 意味着超出的压缩在此排队（绝不丢弃）；在
		// w.mu 下阻塞也不会死锁，因为压缩 goroutine 释放槽位
		//（以及结束）都不需要 w.mu。M7 顺序：先向
		// WaitGroup 注册再获取槽位，保证每个在途槽位也被
		// Wait 跟踪（Close 在 w.mu 下等待）。
		w.compressWg.Add(1)
		w.compressSem <- struct{}{}
		go func() {
			defer w.compressWg.Done()
			defer func() { <-w.compressSem }()
			compressFile(w.root, backup, w.loadOnError())
			w.compressMu.Lock()
			delete(w.compressing, backup)
			w.compressMu.Unlock()
		}()
	}

	w.cleanupBackupsLocked()
	w.addRotateErrors(errs...)
}

// reportRotateErrors 清空待处理的轮转错误并同步经 onError 上报。
// 调用方不得持有 w.mu——这正是 M4 死锁修复。仅 Close 使用同步形态
// （调用 Close 的 goroutine 不持有上层 handler 锁）；Write 路径一律走
// dispatchRotateErrors（0.1.0-40）。待处理切片由 errMu 保护，多个并发
// Write 调用方都能安全清空。
func (w *Writer) reportRotateErrors() {
	errs := w.takeRotateErrors()
	onError := w.loadOnError()
	for _, e := range errs {
		reportError(onError, e)
	}
}

// dispatchRotateErrors 在独立 goroutine 中上报待处理的轮转错误。
// Write 路径专用：回调在独立 goroutine 运行，用户回调经同一 logger
// 重入不会自锁（0.1.0-40，P0 死锁修复）。
// 0.1.0-43 起 Add 在 w.mu 之内执行（调用方 Write 持锁），与 Close
// 在 w.mu 之外的 dispatchWg.Wait 形成全序——此前的锁外 Add 与
// Wait 存在窄竞态，最后一批报告可能丢失。goroutine 归属：Write
// 启动，生命周期 = 本批回调返回；投递频率受 writeGate（写失败每秒
// 一条）与轮转失败冷却（每秒一批）约束。
func (w *Writer) dispatchRotateErrors() {
	errs := w.takeRotateErrors()
	if len(errs) == 0 {
		return
	}
	w.dispatchWg.Add(1)
	go func() {
		defer w.dispatchWg.Done()
		onError := w.loadOnError()
		for _, e := range errs {
			reportError(onError, e)
		}
	}()
}

// takeRotateErrors 原子取走并清空待处理切片。
func (w *Writer) takeRotateErrors() []error {
	w.errMu.Lock()
	errs := w.pendingRotateErrors
	w.pendingRotateErrors = nil
	w.errMu.Unlock()
	return errs
}

// addRotateErrors 在 errMu 之下向待处理切片追加错误。持有
// w.mu 时调用也安全——加锁顺序为 w.mu → errMu（与
// 不带 w.mu 直接取 errMu 的 reportRotateErrors 一致）。
func (w *Writer) addRotateErrors(errs ...error) {
	if len(errs) == 0 {
		return
	}
	w.errMu.Lock()
	w.pendingRotateErrors = append(w.pendingRotateErrors, errs...)
	w.errMu.Unlock()
}

// recoverOpen 在轮转失败后尝试重新打开日志文件。
// M3：用重新打开的文件更新 w.size 与 w.rotatedAt，让下一次
// needsRotation() 检查符合实际，而不是立刻触发
// 重复轮转循环。错误收集进 pendingRotateErrors，由
// reportRotateErrors() 在锁外清空（M4）。
//
// 0.1.0-44：重开失败不再置 closed——writer 进入冷却窗，由 Write 路径
// 在冷却窗过后重试恢复。此前的永久关闭让权限恢复后的每一次写入都
// 静默返回 os.ErrClosed，丢失对 Dropped() 完全不可见。
func (w *Writer) recoverOpen(path string) {
	f, fi, err := openAppend(w.root, filepath.Base(path), w.cfg.FileMode)
	if err != nil {
		w.addRotateErrors(&Error{Op: "rotate", Err: fmt.Errorf("recover open failed: %w", err)})
		w.rotateFailAt = time.Now()
		return
	}
	// 重开成功也是一次失败的轮转：进入冷却窗，下一次 Write 才重试。
	w.rotateFailAt = time.Now()
	w.file = f
	w.size.Store(fi.Size())
	w.rotatedAt = time.Now()
}

// backupNameLocked 生成唯一的备份文件名。调用方必须持有 w.mu 写锁。
// 用一次 ReadDir 调用 + 内存集合，避免最多 maxRotationSuffixSeq 次 Stat 系统调用。
func (w *Writer) backupNameLocked() string {
	ts := time.Now().Format("2006-01-02T15-04-05.000")
	// 相对名(F1):root 内操作一律相对目录,绝对路径会以
	// "path escapes from parent" 被拒绝。
	name := filepath.Base(w.cfg.Path) + "." + ts

	// 仅一次 ReadDir 获取日志目录下全部现存文件(经 root)。
	entries, err := rootReadDir(w.root)
	if err != nil {
		// 兜底：读不了目录，直接使用该名称。
		return name
	}

	// 构建现存文件名集合，O(1) 查找。
	existing := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		existing[e.Name()] = struct{}{}
	}

	base := filepath.Base(name)
	if _, found := existing[base]; !found {
		return name
	}
	for i := 1; i < maxRotationSuffixSeq; i++ {
		candidate := fmt.Sprintf("%s.%d", base, i)
		if _, found := existing[candidate]; !found {
			return candidate
		}
	}
	return base + "." + fmt.Sprintf("%d", time.Now().UnixNano())
}

// cleanupBackupsLocked 删除超出 MaxBackups 或 MaxAgeDays 的旧备份文件。
// 调用方必须持有 w.mu 写锁。
func (w *Writer) cleanupBackupsLocked() {
	cfg := w.cfg
	if cfg.MaxBackups == 0 && cfg.MaxAgeDays == 0 {
		return
	}

	base := filepath.Base(cfg.Path)

	entries, err := rootReadDir(w.root)
	if err != nil {
		w.addRotateErrors(&Error{Op: "cleanup", Err: fmt.Errorf("readdir log root: %w", err)})
		return
	}

	type backupInfo struct {
		name    string
		modTime time.Time
	}
	var backups []backupInfo
	prefix := base + "."
	for _, e := range entries {
		name := e.Name()
		if name == base || !strings.HasPrefix(name, prefix) {
			continue
		}
		// 只考虑后缀是真正轮转产物
		//（时间戳、可选序号、可选 .gz）的文件。若仅按前缀
		// 匹配，可能误扫恰好同处日志目录的
		// 无关同名前缀文件。
		if !isBackupName(base, name) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		backups = append(backups, backupInfo{name: name, modTime: info.ModTime()})
	}

	sort.Slice(backups, func(i, j int) bool {
		return backups[i].modTime.After(backups[j].modTime)
	})

	keep := backups
	// MaxBackups 为负表示不限（保留全部备份）。
	if cfg.MaxBackups > 0 && len(keep) > cfg.MaxBackups {
		keep = keep[:cfg.MaxBackups]
	}

	cutoff := time.Time{}
	// MaxAgeDays 为负表示不限（不按时间删除）。
	if cfg.MaxAgeDays > 0 {
		cutoff = time.Now().AddDate(0, 0, -cfg.MaxAgeDays)
	}

	// H2：在 compressMu 之下快照在途压缩集合，让清理
	// 跳过仍在压缩中的备份。compressMu 独立于
	// w.mu，以避免 Close→Wait 与 goroutine→Lock 的死锁。
	w.compressMu.Lock()
	inFlight := make(map[string]struct{}, len(w.compressing))
	for k := range w.compressing {
		inFlight[k] = struct{}{}
	}
	w.compressMu.Unlock()

	var cleanupErrs []error
	// H2：收集错误但经 pendingRotateErrors 上报（由
	// reportRotateErrors 在锁外清空），以遵守 w.mu 上的 M4
	// 不可重入契约。
	for _, b := range backups[len(keep):] {
		// H2：跳过仍在压缩中的备份；压缩 goroutine
		// 完成后会移除跟踪条目，之后的清理
		// 会将其回收。
		if _, busy := inFlight[b.name]; busy {
			continue
		}
		if err := w.root.Remove(b.name); err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("remove old backup %s: %w", b.name, err))
		}
	}
	if !cutoff.IsZero() {
		for _, b := range keep {
			if b.modTime.Before(cutoff) {
				if _, busy := inFlight[b.name]; busy {
					continue
				}
				if err := w.root.Remove(b.name); err != nil {
					cleanupErrs = append(cleanupErrs, fmt.Errorf("remove expired backup %s: %w", b.name, err))
				}
			}
		}
	}
	if len(cleanupErrs) > 0 {
		w.addRotateErrors(&Error{Op: "cleanup", Err: fmt.Errorf("cleanup backups: %v", errors.Join(cleanupErrs...))})
	}
}

// reportError 在 onError 非 nil 时调用它，否则回退到 stderr。回调 panic
// 一律恢复（0.1.0-44）：Write 的异步派发 goroutine 与压缩 goroutine 都在
// 没有恢复的调用栈里执行本函数——用户的 OnError 若 panic 曾直接击杀
// 进程（实验复现，退出码 2）。与 handlerkit.ReportError 同一纪律：上报
// 失败转为尽力 stderr 写，不静默也不带倒宿主。
func reportError(onError func(error), err error) {
	if onError == nil {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			fmt.Fprintf(os.Stderr, "filerotate: OnError panic recovered: %v (original error: %v)\n", p, err)
		}
	}()
	onError(err)
}

// defaultOnError 将错误详情写入 os.Stderr。
func defaultOnError(err error) {
	fmt.Fprintf(os.Stderr, "filerotate: %v\n", err)
}

// backupSuffixRe 匹配轮转备份文件名追加的后缀：
// 毫秒时间戳（可带序号）或 unix-nano 兜底，二者
// 都可后跟 ".gz" 表示压缩副本。
// nano 兜底要求至少 15 位数字：纳秒时间戳如今是 19 位，
// 近至 2001 年还有 18 位；而裸 \d+ 会误扫
// app.log.12345 这类无关同名前缀文件——compressResidual
// （Compress 默认开启）会在每次启动时将其 gzip 压缩并删除。
var backupSuffixRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}\.\d{3}|\d{15,})(\.\d+)?(\.gz)?$`)

// isBackupName 判断 name 是否为 base 的轮转产物
// （即 base + "." + 符合 backupSuffixRe 的后缀）。
func isBackupName(base, name string) bool {
	suffix, ok := strings.CutPrefix(name, base+".")
	if !ok {
		return false
	}
	return backupSuffixRe.MatchString(suffix)
}

// 编译期断言。
var (
	_ io.Writer = (*Writer)(nil)
	_ io.Closer = (*Writer)(nil)
)

// checkNotSymlink 校验日志文件路径不是符号链接。若文件尚不
// 存在，则检查父目录。中间系统目录（如
// macOS 的 /var → /private/var）有意不逐一检查——它们是合法的
// 符号链接，最终组件的 TOCTOU 防护由
// openAppend 的 O_NOFOLLOW 与打开后的 inode 比较承担。
func checkNotSymlink(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("stat log file: %w", err)
		}
		// 文件尚不存在——检查父目录。
		dir := filepath.Dir(path)
		di, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("stat log directory: %w", err)
		}
		if di.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("log directory %s is a symlink, refusing to write", dir)
		}
		return nil
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("log file %s is a symlink, refusing to write", path)
	}
	return nil
}

// openAppend 以创建+追加模式打开 root 内的 name（相对名）。
// os.Root 语义自带两道防护（F1，取代手写的 O_NOFOLLOW 常量与
// 打开后 inode 比较——二者只护最终组件，os.Root 连中间组件一起
// 拒绝）：最终或中间组件为符号链接的打开直接报错，覆盖轮转期间
// os.Rename 让路径短暂不存在、预埋符号链接本会被 O_CREATE 跟随的
// 窗口。
//
// F2：已存在文件的权限宽于 mode 时收敛到 mode——0600 的承诺此前
// 只对新建文件生效。
func openAppend(root *os.Root, name string, mode os.FileMode) (*os.File, os.FileInfo, error) {
	if lstat, err := root.Lstat(name); err == nil {
		if lstat.Mode().Perm()&^mode != 0 {
			if err := root.Chmod(name, mode); err != nil {
				return nil, nil, fmt.Errorf("narrow existing log file mode to %o: %w", mode, err)
			}
		}
	}
	f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND, mode)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// rootReadDir 经 os.Root 列目录(os.Root 无 ReadDir 方法,经其 fs.FS
// 视图;F1:中间组件不可逃逸 root)。
func rootReadDir(root *os.Root) ([]fs.DirEntry, error) {
	return fs.ReadDir(root.FS(), ".")
}
