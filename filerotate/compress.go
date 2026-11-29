package filerotate

import (
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// cleanupTemp 关闭 dst（若非 nil）并删除 tmpPath，任何失败都会上报。
// 它集中处理 compressFile 的错误路径清理，避免清理错误
// 被（errcheck）静默丢弃，同时不影响上报原始失败。
func cleanupTemp(root *os.Root, dst io.Closer, tmpPath string, onError func(error)) {
	if dst != nil {
		if err := dst.Close(); err != nil {
			reportError(onError, &Error{Op: "compress", Err: fmt.Errorf("close temp on cleanup: %w", err)})
		}
	}
	if err := root.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
		reportError(onError, &Error{Op: "compress", Err: fmt.Errorf("remove temp %s on cleanup: %w", tmpPath, err)})
	}
}

// compressFile 通过临时文件 + 原子重命名将文件压缩为 .gz。全部路径
// 操作经 root(F1):压缩源不再跟随符号链接——此前 os.Open 会跟随,
// 与主文件(O_NOFOLLOW)与临时文件(O_EXCL)的防护不对称。
func compressFile(root *os.Root, path string, onError func(error)) {
	gzPath := path + ".gz"
	tmpPath := gzPath + ".tmp"

	src, err := root.Open(path)
	if err != nil {
		reportError(onError, &Error{Op: "compress", Err: fmt.Errorf("open %s: %w", path, err)})
		return
	}
	defer func() {
		if err := src.Close(); err != nil {
			reportError(onError, &Error{Op: "compress", Err: fmt.Errorf("close source %s: %w", path, err)})
		}
	}()

	// O_EXCL：绝不跟随 tmpPath 上预先埋好的符号链接。若用普通
	// O_TRUNC，监听轮转时机的攻击者可以事先放置指向受害文件的
	// <backup>.gz.tmp 符号链接，使其先被截断、后被 gzip
	// 字节覆盖。
	dst, err := root.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		reportError(onError, &Error{Op: "compress", Err: fmt.Errorf("create temp: %w", err)})
		return
	}
	// 确保 dst 始终被关闭——gzip.Writer.Close() 并不会关闭
	// 底层 writer（与常见认知相反）。若不如此，每次压缩都会
	// 泄漏一个临时文件描述符，长期运行的进程最终会触发
	// EMFILE（"too many open files"）。
	dstClosed := false
	defer func() {
		if !dstClosed {
			// 尽力而为的双重关闭防护：此处返回错误只发生在
			// 下方已上报过更早的失败之后，
			// 因此丢弃它可让最初的错误作为对外呈现的那个。
			_ = dst.Close()
		}
	}()

	gw := gzip.NewWriter(dst)
	_, err = io.Copy(gw, src)
	if err != nil {
		// 对注定失败的 writer 尽力刷新：下方的拷贝失败才是
		// 真正原因且已上报——此处再报刷新错误只会
		// 在同一失败路径上制造噪音。
		_ = gw.Close()
		cleanupTemp(root, dst, tmpPath, onError)
		dstClosed = true
		reportError(onError, &Error{Op: "compress", Err: fmt.Errorf("compress data: %w", err)})
		return
	}

	// gw.Close() 刷新 gzip 尾部；它不会关闭 dst。
	if err := gw.Close(); err != nil {
		cleanupTemp(root, dst, tmpPath, onError)
		dstClosed = true
		reportError(onError, &Error{Op: "compress", Err: fmt.Errorf("flush: %w", err)})
		return
	}

	// 重命名前先关闭 dst——在 Windows 上重命名打开中的文件会失败。
	if err := dst.Close(); err != nil {
		cleanupTemp(root, nil, tmpPath, onError) // dst 已关闭
		dstClosed = true
		reportError(onError, &Error{Op: "compress", Err: fmt.Errorf("close temp: %w", err)})
		return
	}
	dstClosed = true

	if err := root.Rename(tmpPath, gzPath); err != nil {
		cleanupTemp(root, nil, tmpPath, onError)
		reportError(onError, &Error{Op: "compress", Err: fmt.Errorf("rename: %w", err)})
		return
	}

	// 压缩成功后删除原始未压缩文件。
	// 若删除失败，.gz 与原文件会并存——应删除 .gz
	//（而不是改回去），以免用 gzip 字节破坏原始日志。
	if err := root.Remove(path); err != nil {
		reportError(onError, &Error{Op: "compress", Err: fmt.Errorf("remove original %s: %w", path, err)})
		// 尽力而为：删除 .gz，让 compressResidual 在下次
		// 启动时重试。绝不将 .gz 改名回 path（那会用 gzip
		// 二进制数据覆盖原始未压缩日志）。
		if rerr := root.Remove(gzPath); rerr != nil {
			reportError(onError, &Error{Op: "compress", Err: fmt.Errorf("cleanup orphaned .gz %s: %w", gzPath, rerr)})
		}
	}
}

// compressResidual 检测并压缩上次崩溃遗留的未压缩轮转文件。全部
// 路径操作经 root(F1)。任务投递到有界通道由固定 worker 消费——
// New 不得因残留备份超过并发上限而阻塞(B22)。
func compressResidual(root *os.Root, logPath string, compress bool, wg *sync.WaitGroup, onError func(error)) {
	base := filepath.Base(logPath)

	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		reportError(onError, &Error{Op: "compress", Err: fmt.Errorf("readdir log root: %w", err)})
		return
	}

	prefix := base + "."
	var toCompress []string
	for _, e := range entries {
		name := e.Name()
		if name == base || !strings.HasPrefix(name, prefix) {
			continue
		}
		if strings.HasSuffix(name, ".gz.tmp") {
			// 只清理我们自己的过期临时文件（备份名 + ".gz.tmp"）。
			// 仅按前缀匹配会误删只是恰好共享
			// 日志名前缀的无关文件。
			if !isBackupName(base, strings.TrimSuffix(name, ".tmp")) {
				continue
			}
			if err := root.Remove(name); err != nil && !os.IsNotExist(err) {
				reportError(onError, &Error{Op: "compress", Err: fmt.Errorf("remove stale temp %s: %w", name, err)})
			}
			continue
		}
		// 只有轮转产物（备份时间戳/纳秒后缀，可选
		// .gz）才是候选。没有这道与 cleanupBackupsLocked 相同的
		// 门禁，任何同名前缀文件（app.log.notes、
		// app.log.2020-manual）都会在每次启动时被 gzip 压缩且原文件被删，
		// 而 Compress 默认开启。
		if !isBackupName(base, name) {
			continue
		}
		if strings.HasSuffix(name, ".gz") || strings.HasSuffix(name, ".tmp") {
			continue
		}

		if compress {
			fullPath := name
			// 若 .gz 已存在则跳过——避免重复 New 调用
			//（如崩溃重启后）造成重复压缩。必须经 root 查询：裸
			// os.Stat 按进程当前目录解析相对名，守卫从不命中，
			// 残留文件曾被重复压缩并覆盖已有的 .gz（0.1.0-40）。
			if _, err := root.Stat(fullPath + ".gz"); err == nil {
				continue
			}
			toCompress = append(toCompress, fullPath)
		}
	}

	if len(toCompress) == 0 {
		return
	}

	// B22:待压缩任务先投递到有界通道,再启动 maxConcurrent 个 worker
	// 消费——New() 不得因残留备份超过并发上限而阻塞(此前的
	// `sem <-` 在 New 路径上等待槽位,4 个以上残留备份曾卡住构造)。
	// wg 注册先于 worker 启动,Close 的 Wait 跟踪全部 worker(M7 语义
	// 保留:每个在途任务都被 Wait 覆盖)。
	const maxConcurrent = 4
	jobs := make(chan string, len(toCompress))
	for _, path := range toCompress {
		jobs <- path
	}
	close(jobs)
	wg.Add(maxConcurrent)
	for range maxConcurrent {
		go func() {
			defer wg.Done()
			// goroutine 归属:New() 启动,生命周期 = jobs 耗尽;
			// Close() 经 wg.Wait 等待全部 worker 退出。
			for path := range jobs {
				compressFile(root, path, onError)
			}
		}()
	}
}
