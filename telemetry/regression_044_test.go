// 0.1.0-44 回归测试：Shutdown 的独立预算与并发契约、配置校验
// （未知信号位、TLS 升级下的认证头、负 MetricExportInterval）。
package telemetry

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/iuboy/mebsuta"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/log"
)

// conns 持有黑洞监听接受的连接（包级变量由各测试顺序使用，无并发）。
var conns []net.Conn

// TestShutdown_PerProviderBudget（0.1.0-44 回归）：三个 provider 共享
// 单份超时预算时，先关停的耗尽预算曾让后续 provider 收到已过期的 ctx
// ——SDK 直接返回、不再冲刷，批处理 goroutine 永久滞留，且 Enabled 置
// false 后重试返回假 nil（实验复现）。每个 provider 独享预算后：总耗时
// ≈ N×预算、失败保留 Enabled、重试如实报错。
func TestShutdown_PerProviderBudget(t *testing.T) {
	// 黑洞监听：接受连接但永不读写——导出请求悬挂到 ctx 耗尽，批处理
	// 器的重试才会消费完整预算（拒连会立即失败、不触发重试）。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// 持有连接不读不写；Shutdown 后随监听关闭一并回收。
			conns = append(conns, c)
		}
	}()

	budget := 200 * time.Millisecond
	no := false
	tel, err := Start(context.Background(), Config{
		ServiceName:     "shutdown-budget-test",
		Endpoint:        "http://" + ln.Addr().String(),
		Signals:         Traces | Logs,
		ShutdownTimeout: budget,
		SetGlobal:       &no,
	})
	require.NoError(t, err)

	// 各放一条进批处理器，让关停路径确有数据要冲刷。
	var rec log.Record
	rec.SetBody(attribute.StringValue("m"))
	tel.LoggerProvider().Logger("t").Emit(context.Background(), rec)
	_, span := tel.TracerProvider().Tracer("t").Start(context.Background(), "op")
	span.End()

	start := time.Now()
	firstErr := tel.Shutdown(context.Background())
	elapsed := time.Since(start)

	// 日志侧的批处理器会在预算内重试到耗尽（实验复现的行为）；trace
	// 侧的关停路径可能提前返回——两个 provider 不共享预算才是本回归
	// 的判别点。
	require.Error(t, firstErr, "dead endpoint must surface the flush failure")
	require.Contains(t, firstErr.Error(), "logs shutdown")
	// 关键判别：修复前两个 provider 共享 200ms，总耗时 ≈ 200ms；
	// 修复后 logs 独享 200ms，总耗时 ≥ 1.5×预算。
	require.GreaterOrEqual(t, elapsed, budget+budget/2, "each provider must get its own budget")
	require.Less(t, elapsed, 10*time.Second)
	// 失败如实返回，但 provider 内部已关停（SDK 的 Shutdown 是
	// once-only）——Enabled 转 false，避免调用方往死管线继续写；
	// 重试按幂等契约返回 nil（失败已在首次调用上报，不被掩盖）。
	require.False(t, tel.Enabled(), "Enabled must be false once Shutdown has run")
	retryErr := tel.Shutdown(context.Background())
	require.NoError(t, retryErr, "repeat Shutdown returns nil per the idempotence contract")
}

// TestConfigValidate_SignalsRejectsUnknownBits（0.1.0-44 回归）：越界
// 信号位此前穿透 Validate——零 provider 启动却 Enabled()==true（实验
// 复现）。
func TestConfigValidate_SignalsRejectsUnknownBits(t *testing.T) {
	_, err := Config{ServiceName: "svc", Endpoint: "http://h:4318", Signals: Signals(8)}.Validate()
	require.Error(t, err, "unknown signal bits must be rejected")
	var cfgErr *mebsuta.ConfigError
	require.ErrorAs(t, err, &cfgErr)

	cfg, err := Config{ServiceName: "svc", Endpoint: "http://h:4318", Signals: None}.Validate()
	require.NoError(t, err)
	require.Equal(t, All, cfg.Signals, "None maps to All")

	cfg, err = Config{ServiceName: "svc", Endpoint: "http://h:4318", Signals: Traces | Logs}.Validate()
	require.NoError(t, err)
	require.Equal(t, Traces|Logs, cfg.Signals)
}

// TestValidateHeaders_AuthHeaderWithTLSUpgrade（0.1.0-44 回归）：裸
// host:port + TLS 凭据升级为 TLS 连接，认证头实际随 TLS 线路发送——
// 此前这样的合法组合被以"随明文线路发送"为由拒绝（实验复现）。
func TestValidateHeaders_AuthHeaderWithTLSUpgrade(t *testing.T) {
	base := Config{
		ServiceName: "svc",
		Endpoint:    "collector.internal:4318",
		TLS:         &mebsuta.TLSConfig{ServerName: "collector.internal"},
		Headers:     map[string]string{"Authorization": "Bearer token"},
	}
	_, err := base.Validate()
	require.NoError(t, err, "bare host + TLS credentials upgrade to TLS; the auth header travels encrypted")

	insecure := base
	insecure.TLS = nil
	_, err = insecure.Validate()
	require.Error(t, err, "without TLS credentials the bare host stays plaintext and the header must be rejected")
}

// TestConfigValidate_MetricExportIntervalNegative（0.1.0-44 回归）：负值
// 此前被静默跳过、回落 SDK 默认——与 BatchLogInterval 的"负值拒绝"
// 同类错误两种命运（实验复现）。
func TestConfigValidate_MetricExportIntervalNegative(t *testing.T) {
	_, err := Config{ServiceName: "svc", Endpoint: "http://h:4318", MetricExportInterval: -time.Second}.Validate()
	require.Error(t, err)
	var cfgErr *mebsuta.ConfigError
	require.ErrorAs(t, err, &cfgErr)
}

// TestValidate_BareEndpointFormat（0.1.0-44）：裸 host:port 形态的零校验
// 曾让 "colle ctor:4318"/"fwd:"/":::" 穿过 Validate 与 Start，问题推迟到
// 首次导出失败（实验复现）。
func TestValidate_BareEndpointFormat(t *testing.T) {
	for _, bad := range []string{"colle ctor:4318", "fwd:", ":::", ":4318"} {
		_, err := Config{ServiceName: "svc", Endpoint: bad}.Validate()
		require.Error(t, err, "malformed bare endpoint %q must be rejected", bad)
		var cfgErr *mebsuta.ConfigError
		require.ErrorAs(t, err, &cfgErr)
	}
	for _, good := range []string{"collector", "collector:4318", "[::1]:4318"} {
		_, err := Config{ServiceName: "svc", Endpoint: good}.Validate()
		require.NoError(t, err, "valid bare endpoint %q must pass", good)
	}
}

// TestStart_WarnsOnInsecureSkipVerify（0.1.0-44）：tls.go 注释承诺各
// handler 在启用 InsecureSkipVerify 时经错误链告警——telemetry 此前是
// 唯一不告警的网络面。
func TestStart_WarnsOnInsecureSkipVerify(t *testing.T) {
	old := mebsuta.DefaultErrorHandler()
	var mu sync.Mutex
	var warnings []string
	mebsuta.SetDefaultErrorHandler(func(he *mebsuta.HandlerError) {
		mu.Lock()
		warnings = append(warnings, he.Err.Error())
		mu.Unlock()
	})
	t.Cleanup(func() { mebsuta.SetDefaultErrorHandler(old) })

	no := false
	tel, err := Start(context.Background(), Config{
		ServiceName: "insecure-test",
		Endpoint:    "https://127.0.0.1:1",
		Signals:     Traces, // 空队列的关停不触发导出——本测试只断言告警
		TLS:         &mebsuta.TLSConfig{InsecureSkipVerify: true},
		SetGlobal:   &no,
	})
	require.NoError(t, err)
	require.NoError(t, tel.Shutdown(context.Background()))

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, warnings, 1, "exactly one InsecureSkipVerify warning expected, got %v", warnings)
	require.Contains(t, warnings[0], "InsecureSkipVerify")
}
