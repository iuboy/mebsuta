package mebsuta_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/iuboy/mebsuta"
	"github.com/iuboy/mebsuta/audit"
	"github.com/iuboy/mebsuta/filerotate"
)

// ExampleNewStdoutHandler demonstrates basic stdout JSON logging.
func ExampleNewStdoutHandler() {
	handler, _ := mebsuta.NewStdoutHandler(mebsuta.StdoutConfig{Level: slog.LevelInfo})
	logger := slog.New(handler)
	logger.Info("hello", "key", "value")
}

// ExampleNewStdoutHandler_text demonstrates text format logging.
func ExampleNewStdoutHandler_text() {
	handler, _ := mebsuta.NewStdoutHandler(mebsuta.StdoutConfig{Level: slog.LevelInfo, Format: "console"})
	logger := slog.New(handler)
	logger.Info("hello", "key", "value")
}

// ExampleNewAsyncHandler demonstrates asynchronous logging with buffering.
func ExampleNewAsyncHandler() {
	stdout, _ := mebsuta.NewStdoutHandler(mebsuta.StdoutConfig{Level: slog.LevelInfo})
	async, err := mebsuta.NewAsyncHandler(stdout, mebsuta.AsyncConfig{
		BufferSize: 100,
	})
	if err != nil {
		return
	}

	logger := slog.New(async)
	logger.Info("async message")
	defer func() { _ = mebsuta.CloseAll(async) }()
}

// ExampleNewSamplingHandler demonstrates log sampling to reduce volume.
func ExampleNewSamplingHandler() {
	stdout, _ := mebsuta.NewStdoutHandler(mebsuta.StdoutConfig{Level: slog.LevelInfo})
	cfg := mebsuta.SamplingConfig{Enabled: true, Initial: 5, Thereafter: 2, Window: time.Second}
	sampled, err := mebsuta.NewSamplingHandler(stdout, cfg)
	if err != nil {
		return
	}

	logger := slog.New(sampled)
	for i := 0; i < 7; i++ {
		logger.Info("message", "i", i)
	}
	// First 5 pass through, then 1 in 2 is sampled
}

// Example_auditLevel demonstrates audit-level logging.
func Example_auditLevel() {
	handler, _ := mebsuta.NewStdoutHandler(mebsuta.StdoutConfig{Level: slog.LevelInfo})
	logger := slog.New(handler)
	prev := slog.Default()
	slog.SetDefault(logger)
	defer func() { _ = handler.Close(); slog.SetDefault(prev) }()

	// 审计级别是导出常量 mebsuta.LevelAudit(= slog.LevelError+4)——不要
	// 在调用点硬编码偏移:常量是 JSON/OTel/syslog/database 两侧级别名与
	// 严重级映射的唯一来源。常规审计请用 audit 包(audit.AuditEvent),
	// 直接 slog.Log 仅在需要自定义审计字段布局时使用。
	logger.Log(context.Background(), mebsuta.LevelAudit, "user login",
		"event_type", "login",
		"actor", "user:42",
		"success", true,
		"ip", "127.0.0.1",
	)
}

// ExampleNew demonstrates creating a logger with a handler.
func ExampleNew() {
	stdout, _ := mebsuta.NewStdoutHandler(mebsuta.StdoutConfig{Level: slog.LevelInfo})
	logger, err := mebsuta.New(mebsuta.WithHandler(stdout))
	if err != nil {
		panic(err)
	}

	logger.Info("application started")
}

// ExampleNew_fileHandler demonstrates file-based logging with rotation.
func ExampleNew_fileHandler() {
	// 私有临时目录 + 清理:此前写共享临时目录的固定路径且不删除,
	// 并行运行或重复执行会互相覆盖。
	dir, err := os.MkdirTemp("", "mebsuta-example-file")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	compress := true
	rotateCfg := filerotate.Config{
		Path:       dir + "/app.log",
		MaxSizeMB:  1,
		MaxBackups: 3,
		Compress:   &compress,
	}

	fileH, err := mebsuta.NewFileHandler(rotateCfg, mebsuta.FileConfig{})
	if err != nil {
		panic(err)
	}
	logger, err := mebsuta.New(mebsuta.WithHandler(fileH))
	if err != nil {
		panic(err)
	}

	logger.Info("written to file")
	_ = mebsuta.CloseAll(fileH)
}

// ExampleNewMetricsHandler demonstrates metrics collection for logging.
func ExampleNewMetricsHandler() {
	stdout, _ := mebsuta.NewStdoutHandler(mebsuta.StdoutConfig{Level: slog.LevelInfo})
	m := &testMetrics{}

	withMetrics, err := mebsuta.NewMetricsHandler(stdout, m, "myapp")
	if err != nil {
		return
	}
	logger := slog.New(withMetrics)

	logger.Info("message")
}

// testMetrics is a minimal implementation for the example.
type testMetrics struct{}

func (m *testMetrics) ObserveHandle(duration time.Duration)    {}
func (m *testMetrics) IncError(handlerName string)             {}
func (m *testMetrics) IncDroppedN(handlerName string, n int64) {}

// ExampleCloseAll demonstrates proper handler cleanup.
func ExampleCloseAll() {
	stdout, _ := mebsuta.NewStdoutHandler(mebsuta.StdoutConfig{Level: slog.LevelInfo})
	async, err := mebsuta.NewAsyncHandler(stdout, mebsuta.AsyncConfig{
		BufferSize: 100,
	})
	if err != nil {
		return
	}

	logger := slog.New(async)
	logger.Info("before close")

	// CloseAll flushes buffers and releases resources. Writes after
	// Close return an error and are counted as dropped (统一契约).
	_ = mebsuta.CloseAll(async)
	logger.Info("after close")
}

// Example_withHandlerChain demonstrates a complete production handler chain.
func Example_withHandlerChain() {
	// Build chain: Sampling → Async → Stdout（或直接用顶层选项
	// mebsuta.New(UseStdout(...), UseSampling(...), UseAsync(...))）
	stdout, _ := mebsuta.NewStdoutHandler(mebsuta.StdoutConfig{Level: slog.LevelInfo})
	samplingCfg := mebsuta.SamplingConfig{Enabled: true, Initial: 100, Thereafter: 10, Window: time.Second}
	sampled, err := mebsuta.NewSamplingHandler(stdout, samplingCfg)
	if err != nil {
		return
	}
	async, err := mebsuta.NewAsyncHandler(sampled, mebsuta.AsyncConfig{
		BufferSize: 1000,
	})
	if err != nil {
		return
	}

	logger := slog.New(async)
	defer func() { _ = mebsuta.CloseAll(async) }()

	logger.Info("production message")
}

// ExampleDropped demonstrates checking for dropped log records.
func ExampleDropped() {
	stdout, _ := mebsuta.NewStdoutHandler(mebsuta.StdoutConfig{Level: slog.LevelInfo})
	async, err := mebsuta.NewAsyncHandler(stdout, mebsuta.AsyncConfig{
		BufferSize: 5, // small buffer
	})
	if err != nil {
		return
	}

	logger := slog.New(async)
	for i := 0; i < 100; i++ {
		logger.Info("message", "i", i)
	}

	dropped := mebsuta.Dropped(async)
	_ = dropped // number of dropped records
	_ = mebsuta.CloseAll(async)
}

// Example_loginAudit demonstrates login audit logging.
func Example_loginAudit() {
	handler, _ := mebsuta.NewStdoutHandler(mebsuta.StdoutConfig{Level: slog.LevelInfo})
	logger := slog.New(handler)
	slog.SetDefault(logger)

	// Use audit package: audit.AuditEvent(audit.EventLogin, ...)
	logger.Log(context.Background(), slog.LevelError+4, "user logged in",
		"event_type", "login",
		"actor", "user:123",
		"success", true,
	)
}

// ExampleUseContextExtractor demonstrates extracting fields from context.Context.
func ExampleUseContextExtractor() {
	type ctxKey string
	const reqID ctxKey = "request_id"

	logger, _ := mebsuta.New(
		mebsuta.UseContextExtractor(func(ctx context.Context) []slog.Attr {
			if id, ok := ctx.Value(reqID).(string); ok {
				return []slog.Attr{slog.String("request_id", id)}
			}
			return nil
		}),
	)
	// godoc 示例一旦带 // Output: 就会被 go test 执行:设置全局默认
	// logger 的示例必须恢复原值,否则泄漏到同进程的其余测试。
	prev := slog.Default()
	slog.SetDefault(logger)
	defer func() {
		slog.SetDefault(prev)
		_ = mebsuta.CloseAll(logger.Handler())
	}()

	ctx := context.WithValue(context.Background(), reqID, "req-789")
	slog.InfoContext(ctx, "request received", "path", "/api")
}

// ExampleWithErrorHandler demonstrates custom error handling for internal handler errors.
func ExampleWithErrorHandler() {
	dir, _ := os.MkdirTemp("", "mebsuta-example-err")
	defer func() { _ = os.RemoveAll(dir) }()

	logger, err := mebsuta.New(
		mebsuta.UseFile(filerotate.Config{
			Path:       filepath.Join(dir, "app.log"),
			MaxSizeMB:  1,
			MaxBackups: 3,
		}, mebsuta.FileConfig{}),
		mebsuta.WithErrorHandler(func(he *mebsuta.HandlerError) {
			fmt.Fprintf(os.Stderr, "component=%s op=%s err=%v\n",
				he.Component, he.Operation, he.Err)
		}),
	)
	if err != nil {
		panic(err)
	}
	prev := slog.Default()
	slog.SetDefault(logger)
	defer func() { _ = mebsuta.CloseAll(logger.Handler()); slog.SetDefault(prev) }()

	slog.Info("normal log", "status", "ok")
}

// ExampleSilentErrorHandler demonstrates suppressing all internal error reports.
func ExampleSilentErrorHandler() {
	logger, _ := mebsuta.New(
		mebsuta.WithErrorHandler(mebsuta.SilentErrorHandler()),
	)
	defer func() { _ = mebsuta.CloseAll(logger.Handler()) }()

	logger.Info("errors from handlers are silently discarded")
}

// ExampleInit demonstrates the one-line Init shortcut.
func ExampleInit() {
	logger, err := mebsuta.Init()
	if err != nil {
		panic(err)
	}
	defer func() { _ = mebsuta.CloseAll(logger.Handler()) }()

	// Init sets the global default automatically.
	slog.Info("using Init")

	slog.Info("convenience function")
	slog.Warn("convenience function")
}

// Example_auditEventTypes demonstrates audit event type constants.
func Example_auditEventTypes() {
	handler, _ := mebsuta.NewStdoutHandler(mebsuta.StdoutConfig{Level: slog.LevelInfo})
	logger := slog.New(handler)
	prev := slog.Default()
	slog.SetDefault(logger)
	defer func() { _ = handler.Close(); slog.SetDefault(prev) }()

	audit.AuditEvent(audit.EventLogin, "user login",
		"actor", "user:42", "success", true)

	audit.AuditEvent(audit.EventDelete, "record deleted",
		"actor", "admin:1", "resource", "doc:99", "success", true)

	audit.AuditEvent(audit.EventConfigChange, "config updated",
		"actor", "admin:1", "key", "timeout", "new_value", "30s")
}

// ExampleHandlerError demonstrates the HandlerError structure.
func ExampleHandlerError() {
	he := mebsuta.HandlerError{
		Component: "file",
		Operation: "rotate",
		Err:       fmt.Errorf("permission denied"),
		Dropped:   0,
	}
	fmt.Printf("component=%s op=%s err=%v dropped=%d\n",
		he.Component, he.Operation, he.Err, he.Dropped)
	// Output: component=file op=rotate err=permission denied dropped=0
}

// Example_filerotateAdvancedConfig demonstrates advanced file rotation settings.
func Example_filerotateAdvancedConfig() {
	dir, _ := os.MkdirTemp("", "mebsuta-example-rotate")
	defer func() { _ = os.RemoveAll(dir) }()

	logger, err := mebsuta.New(
		mebsuta.UseFile(filerotate.Config{
			Path:           filepath.Join(dir, "app.log"),
			MaxSizeMB:      1,
			MaxBackups:     5,
			MaxAgeDays:     30,
			Compress:       mebsuta.Ptr(true),
			RotateInterval: 24 * time.Hour,
			FileMode:       0644,
		}, mebsuta.FileConfig{
			Level:  slog.LevelDebug,
			Format: "json",
		}),
	)
	if err != nil {
		panic(err)
	}
	defer func() { _ = mebsuta.CloseAll(logger.Handler()) }()

	slog.Debug("debug message written to file")
}

// Example_auditLevel_verified 是 Example_auditLevel 的可执行形态:带
// // Output: 的 godoc 示例才会被 go test 运行并比对输出——此前 19 个
// 示例只有 1 个真正执行,其余只编译。审计契约字段的顶层提升、
// AUDIT 级别名与 AddSource 默认关闭在此得到端到端验证。只用公开 API:
// NewStdoutHandler 写 os.Stdout,这里临时把它重定向到管道。
func Example_auditLevel_verified() {
	// 保存真正的标准输出:godoc 比对的是 fmt.Println 写到它的内容。
	real := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	h, err := mebsuta.NewStdoutHandler(mebsuta.StdoutConfig{Level: slog.LevelInfo})
	if err != nil {
		panic(err)
	}
	os.Stdout = real

	logger := slog.New(h)
	logger.Log(context.Background(), mebsuta.LevelAudit, "user login",
		"event_type", "login",
		"actor", "user:42",
		"success", true,
		"ip", "127.0.0.1",
	)
	_ = h.Close()
	_ = w.Close()
	out, _ := io.ReadAll(r)

	// 时间戳随运行变化:只输出契约字段的稳定性子集。
	var v map[string]any
	if err := json.Unmarshal(out, &v); err != nil {
		panic(err)
	}
	fmt.Println("level:", v["level"])
	fmt.Println("event_type:", v["event_type"], "actor:", v["actor"], "success:", v["success"])
	fmt.Println("ip stays nested:", v["attributes"].(map[string]any)["ip"])
	_, hasSource := v["source"]
	fmt.Println("source present by default:", hasSource)
	// Output:
	// level: AUDIT
	// event_type: login actor: user:42 success: true
	// ip stays nested: 127.0.0.1
	// source present by default: false
}
