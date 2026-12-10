// Package telemetry 提供一步到位的 OpenTelemetry 引导，覆盖三个信号
// （traces、metrics、logs），走 OTLP/HTTP。
//
// 它存在的意义是让每个服务以完全一致的方式接入 OpenTelemetry：资源
// 属性、头部采样、批处理、W3C 传播与优雅关停。各项目用本包替换自己
// 手搓的 internal/telemetry 包。
//
// 用法：
//
//	tel, err := telemetry.Start(ctx, telemetry.Config{
//		ServiceName: "castor",
//		Endpoint:    "http://mebsuta-forwarder:4318",
//	})
//	if err != nil {
//		return err
//	}
//	defer tel.Shutdown(context.Background())
//
// Endpoint 语义：
//
//   - ""（零值）：no-op 模式。Start 永不报错，Shutdown 是 no-op，
//     provider 访问器返回 no-op 实现。本地开发与测试零开销，
//     全局状态保持原样。
//   - 完整 URL（"http://host:4318" 或 "https://host"）：由 scheme 决定
//     是否 TLS。URL 的 path 被忽略——每个 exporter 使用其规范默认的
//     /v1/traces|metrics|logs 路径。
//   - 裸 "host:port"：按明文 HTTP 处理，即典型的局域网
//     mebsuta-forwarder 部署形态。
//
// 只使用 OTLP/HTTP exporter——故意不让 gRPC 进入编译期依赖图（对齐
// mebsuta-forwarder 的 no-grpc 立场：forwarder 的 OTLP 来源只在 :4318
// 上监听 HTTP）。
package telemetry

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/iuboy/mebsuta"
)

// Signals 是选择启动哪些 OTel 信号的位掩码。
type Signals uint8

const (
	// Traces 选择 trace 信号（TracerProvider + 批量 span 处理器）。
	Traces Signals = 1 << iota
	// Metrics 选择 metric 信号（MeterProvider + 周期读取器）。
	Metrics
	// Logs 选择 log 信号（LoggerProvider + 批量记录处理器）。
	Logs

	// None 不启动任何信号。与零值等价；见 Config.Signals。
	None Signals = 0
	// All 是全部信号的并集。
	All = Traces | Metrics | Logs
)

// String 将信号集合渲染为 "traces|metrics|logs"，用于诊断输出。
func (s Signals) String() string {
	if s == None {
		return "none"
	}
	var parts []string
	if s&Traces != 0 {
		parts = append(parts, "traces")
	}
	if s&Metrics != 0 {
		parts = append(parts, "metrics")
	}
	if s&Logs != 0 {
		parts = append(parts, "logs")
	}
	return strings.Join(parts, "|")
}

// 默认配置值。
const (
	// DefaultShutdownTimeout 在 Config.ShutdownTimeout 未设置时约束
	// Shutdown 的冲刷窗口。
	DefaultShutdownTimeout = 5 * time.Second
)

// Config 承载 telemetry 引导配置。
type Config struct {
	// ServiceName 设置资源 service.name 属性。设置了 Endpoint 时必填：
	// 无名资源在下游无法查询，因此 Start 选择 fail-fast，而不是输出
	// 无人能归因的记录。no-op 模式下忽略。
	ServiceName string
	// ServiceVersion 设置资源 service.version 属性。可选。
	ServiceVersion string
	// Environment 设置资源 deployment.environment 属性
	// （如 "production"、"staging"）。可选。
	Environment string
	// Endpoint 是 OTLP/HTTP 目标。"" → no-op 模式（除非设置了 Database）；
	// 可接受的形态见包文档。
	Endpoint string
	// Database 为 traces 与 metrics 选择数据库后端（部署模式 B）。
	// 与 Endpoint 同时设置即双写。nil → 仅 OTLP。见 DatabaseConfig。
	Database *DatabaseConfig
	// TLS 启用 TLS(nil = 端点 scheme 决定;字段见 mebsuta.TLSConfig)。
	// 四件套(TLSCAFile/TLSCertFile/TLSKeyFile/TLSServerName)0.1.0-30 起
	// 收敛为共享形态,InsecureSkipVerify 为新增能力。
	TLS *mebsuta.TLSConfig
	// Signals 选择启动哪些 provider。0 → All（零值 Config 打开全部
	// 信号；要完全 no-op 请将 Endpoint 置为等价于 None 的 ""）。
	Signals Signals
	// SamplingRate 是 trace 头部采样比例。0 → 1.0（全采样——零值
	// Config 保留每条 trace，符合本地开发预期）；-1 → NeverSample
	//（完全关闭采样，供接入方表达三态采样器的 never 档）；其余取值
	// 须落在 [-1, 1]。
	SamplingRate float64
	// Headers 附加到每个 OTLP 导出请求（例如给接收方 forwarder 的
	// 认证令牌）。可选。
	Headers map[string]string
	// Attributes 是额外资源属性，在服务属性之后合并。可选。
	Attributes map[string]string
	// OTelErrorHandler 接收 SDK 内部的导出失败（batcher 重试耗尽、
	// exporter 错误），否则这些会落到 otel 的全局默认处理（stderr）。
	// nil → mebsuta.DefaultErrorHandler()。仅在启用 SetGlobal 时接线——
	// otel.SetErrorHandler 是全局的，SetGlobal=false 的部署自行管理
	// 其 otel 全局状态。
	//
	// json:"-"：函数字段不可 JSON 编码——nil 命名函数类型同样被
	// encoding/json 拒绝（UnsupportedTypeError），缺省时曾让
	// json.Marshal(Config) 整体报错，Config 经 slog.Any 记录时连带
	// 触发"单属性失败、整条记录降级"的回退路径（0.1.0-40）。
	OTelErrorHandler mebsuta.ErrorHandler `json:"-"`
	// SetGlobal 把已启动的 provider 与 W3C propagator 注册到 otel
	// 全局，使 otel.Tracer/Meter/Logger 及读取全局的插桩（otelgin、
	// otelhttp、……）能拿到它们。nil → true。无论此设置如何，
	// no-op 模式从不触碰全局。
	SetGlobal *bool
	// ShutdownTimeout 约束 Shutdown 的冲刷窗口。0 → 5s。
	ShutdownTimeout time.Duration
	// MetricExportInterval 是周期性 metric 读取器的间隔。
	// 0 → SDK 默认（60s）。
	MetricExportInterval time.Duration
	// BatchLogQueueSize 限制 log batcher 在丢记录前的内存队列长度
	// （wasat 缺口 ④；0 → SDK 默认 2048）。
	BatchLogQueueSize int
	// BatchLogInterval 是 log batcher 的冲刷节奏（wasat 缺口 ④；
	// 0 → SDK 默认）。
	BatchLogInterval time.Duration
}

// Validate 填充默认值并拒绝会静默劣化的取值，返回规范化副本（不修改
// 调用方）——对齐全仓 Config 校验约定：fail-fast、错误信息含合法域。
// no-op 模式（Endpoint 与 Database 均空）跳过信号校验。
// 校验错误统一为 *mebsuta.ConfigError，消费方可 errors.As 做字段级判断。
func (c Config) Validate() (Config, error) {
	if c.Endpoint == "" && c.Database == nil {
		return c, nil
	}
	if c.ServiceName == "" {
		return Config{}, &mebsuta.ConfigError{Field: "ServiceName", Msg: "配置了后端时必填（无名资源下游不可查询）"}
	}
	if c.Database != nil {
		// 0.1.0-40：validate 改为值接收者返回规范化副本——此前指针
		// 接收者直接改写调用方的 *DatabaseConfig（补默认表名），与
		// 本函数"返回规范化副本（不修改调用方）"的注释相矛盾。
		db, err := c.Database.validate()
		if err != nil {
			return Config{}, err
		}
		c.Database = &db
	}
	if _, _, err := canonicalEndpoint(c.Endpoint); err != nil {
		return Config{}, &mebsuta.ConfigError{Field: "Endpoint", Msg: err.Error()}
	}
	if err := c.validateTLS(); err != nil {
		return Config{}, err
	}
	if err := c.validateHeaders(); err != nil {
		return Config{}, err
	}
	// 仅 -1 表示 NeverSample；(0, 1] 为比例；(-1, 0) 开区间无语义，拒绝。
	// NaN 不满足任何比较（NaN < -1 为 false 等），此前的域检查拦不住
	// 它——NaN 采样率会穿透 Validate 进入 SDK sampler（0.1.0-40）。
	if math.IsNaN(c.SamplingRate) {
		return Config{}, &mebsuta.ConfigError{Field: "SamplingRate", Msg: "must not be NaN"}
	}
	if (c.SamplingRate < -1) || (c.SamplingRate > 1) || (c.SamplingRate < 0 && c.SamplingRate > -1) {
		return Config{}, &mebsuta.ConfigError{Field: "SamplingRate", Msg: fmt.Sprintf("%v 超出合法域 {-1} ∪ [0, 1]（-1 = NeverSample）", c.SamplingRate)}
	}
	if c.SamplingRate == 0 {
		c.SamplingRate = 1
	}
	// 未知信号位拒绝（0.1.0-44）：Signals=8 这类越界位此前穿透
	// Validate——三个信号块都不命中，零 provider 启动却 Enabled()==true，
	// 以 Enabled 做门控的接入方得到 no-op 信号却被判定为已启用
	//（实验复现）。Signals 是三位位掩码，合法值集即 None/Traces/
	// Metrics/Logs 的任意组合。
	if c.Signals&^All != 0 {
		return Config{}, &mebsuta.ConfigError{Field: "Signals", Msg: fmt.Sprintf("未知信号位：%d（合法值集为 Traces(%d)|Metrics(%d)|Logs(%d) 的组合，当前值 %d=%s）", c.Signals, Traces, Metrics, Logs, c.Signals, c.Signals)}
	}
	if c.Signals == None {
		c.Signals = All
	}
	if c.BatchLogQueueSize < 0 {
		return Config{}, &mebsuta.ConfigError{Field: "BatchLogQueueSize", Msg: fmt.Sprintf("%d 超出合法域 (>= 0，0 = SDK 缺省)", c.BatchLogQueueSize)}
	}
	if c.BatchLogInterval < 0 {
		return Config{}, &mebsuta.ConfigError{Field: "BatchLogInterval", Msg: fmt.Sprintf("%v 超出合法域 (>= 0，0 = SDK 缺省)", c.BatchLogInterval)}
	}
	// 负值拒绝（0.1.0-44）：MetricExportInterval 此前被 bootstrap 的
	// `> 0` 守卫静默跳过、回落 SDK 默认 60s——同一类"负 duration"在
	// BatchLogInterval 处报错、在这里静默取默认，两种命运违反 Validate
	// 自述的"拒绝会静默劣化的取值"原则（实验复现）。
	if c.MetricExportInterval < 0 {
		return Config{}, &mebsuta.ConfigError{Field: "MetricExportInterval", Msg: fmt.Sprintf("%v 超出合法域 (>= 0，0 = SDK 缺省)", c.MetricExportInterval)}
	}
	return c, nil
}

// tlsActive 报告是否设置了任意 TLS 凭据字段。
func (c Config) tlsActive() bool {
	return c.TLS != nil && c.TLS.Active()
}

// validateHeaders 校验 Headers(F4):非法头名到导出时才失败,违反
// fail-fast——键必须为合法 RFC 7230 token;携带认证头(Authorization/
// Proxy-Authorization)且端点为明文时拒绝——凭据随明文线路发送。
//
// 0.1.0-44：明文判定计入 TLS 凭据升级——裸 host:port + 任一 TLS 字段
// 在 bootstrap 里升级为 TLS 连接（docs/TLS.md），认证头实际随 TLS 线路
// 发送；此前这样的组合被以"随明文线路发送"为由拒绝，错误消息与事实
// 矛盾且合法配置无法通过（实验复现）。http:// + TLS 凭据的矛盾组合
// 已在 validateTLS 拒绝，不会走到这里。
func (c Config) validateHeaders() error {
	plaintext := false
	if c.Endpoint != "" {
		lower := strings.ToLower(c.Endpoint)
		switch {
		case strings.HasPrefix(lower, "https://"):
			// TLS 由 scheme 决定。
		case c.tlsActive():
			// 裸 host:port + TLS 凭据 → 升级为 TLS（bootstrap 的
			// insecure=false 路径）；认证头随 TLS 线路发送。
		case strings.HasPrefix(lower, "http://"):
			plaintext = true
		default:
			plaintext = true // 裸 host:port:LAN 明文默认
		}
	}
	for k, v := range c.Headers {
		if !validHeaderFieldName(k) {
			return &mebsuta.ConfigError{Field: "Headers", Msg: fmt.Sprintf("非法头名 %q（必须为 RFC 7230 token）", k)}
		}
		lower := strings.ToLower(k)
		if plaintext && (lower == "authorization" || lower == "proxy-authorization") {
			return &mebsuta.ConfigError{Field: "Headers", Msg: fmt.Sprintf("认证头 %q 随明文端点 %q 发送——改用 https:// 或去掉该头", k, c.Endpoint)}
		}
		if v == "" {
			return &mebsuta.ConfigError{Field: "Headers", Msg: fmt.Sprintf("头 %q 的值为空(空值头无意义,疑似漏配)", k)}
		}
	}
	return nil
}

// validHeaderFieldName 报告 s 是否为合法 RFC 7230 token 头名。
func validHeaderFieldName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", r):
		default:
			return false
		}
	}
	return true
}

// validateTLS 校验 TLS 字段交叉规则：显式 http:// 端点与 TLS 凭据自相
// 矛盾；客户端身份必须证书/私钥成对；InsecureSkipVerify 只接受显式
// https:// 端点（0.1.0-40）——裸 host:port + InsecureSkipVerify 会以
// "升级为 TLS"的路径得到一条不校验证书的连接（LAN 明文默认被覆盖），
// 中间人风险在配置期就该暴露，而不是留给运行时告警。
func (c Config) validateTLS() error {
	if !c.tlsActive() {
		return nil
	}
	lower := strings.ToLower(c.Endpoint)
	if strings.HasPrefix(lower, "http://") {
		return &mebsuta.ConfigError{Field: "Endpoint", Msg: fmt.Sprintf("%q 显式 http:// 但配置了 TLS 凭据（去掉 TLS 字段或改用 https://）", c.Endpoint)}
	}
	// 成对校验前置到 Validate(LoadTLSConfig 亦有同规则,供独立使用方
	// 防御)——fail-fast 约定:半配置在构造期暴露,不等到导出期。
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		return &mebsuta.ConfigError{Field: "TLS", Msg: "CertFile 与 KeyFile 必须成对设置"}
	}
	if c.TLS.InsecureSkipVerify && !strings.HasPrefix(lower, "https://") {
		return &mebsuta.ConfigError{Field: "TLS", Msg: "InsecureSkipVerify 仅接受显式 https:// 端点（裸 host:port 会静默升级为不校验证书的 TLS；自签环境请配置 CAFile 而非跳过校验）"}
	}

	return nil
}

// buildTLS 把凭据文件加载为供 OTLP exporter 使用的 *tls.Config。
// 未设置任何 TLS 字段时返回 nil。MinVersion 钉在 TLS 1.2，
// 与 syslog handler 的下限一致。
func (c Config) buildTLS() (*tls.Config, error) {
	if !c.tlsActive() {
		return nil, nil
	}
	cfg, err := mebsuta.LoadTLSConfig(*c.TLS)
	if err != nil {
		return nil, fmt.Errorf("telemetry: %w", err)
	}
	return cfg, nil
}

// MarshalJSON 渲染脱敏副本（0.1.0-40）：默认反射序列化有两条泄漏/失败
// 面——Headers 的值（OTLP 认证令牌）原样进入任何结构化输出；OTelErrorHandler
// 是函数字段，会让 json.Marshal 整体报错（Config 经 slog.Any 记录时曾
// 连带触发"单属性失败、整条记录降级"的回退路径）。DSN 由
// DatabaseConfig 自身的 MarshalJSON 脱敏。
func (c Config) MarshalJSON() ([]byte, error) {
	// 类型转换剥掉 MarshalJSON 方法，避免递归；OTelErrorHandler 由
	// 字段标签 json:"-" 排除（nil 命名函数类型同样被 encoding/json 拒绝）。
	type plain Config
	p := plain(c)
	if p.Headers != nil {
		h := make(map[string]string, len(p.Headers))
		for k := range p.Headers {
			h[k] = "***"
		}
		p.Headers = h
	}
	return json.Marshal(p)
}

// canonicalEndpoint 把 Config.Endpoint 规范化为 OTLP/HTTP exporter 所期望
// 的 (host, insecure) 二元组：
//
//   - 裸 "host:port" 按明文 HTTP 处理（文档所述的局域网默认），
//     原样返回且 insecure=true；形态经 validateBareEndpoint 校验
//     （0.1.0-44：畸形值此前穿透 Validate，导出期才失败）；
//   - 显式 scheme 必须是 http 或 https，且 host 必须存在；
//   - path、query 与 fragment 被丢弃——exporter 总是 POST 到其规范默认的
//     /v1/<signal> 路径。
func canonicalEndpoint(raw string) (host string, insecure bool, err error) {
	if !strings.Contains(raw, "://") {
		if err := validateBareEndpoint(raw); err != nil {
			return "", false, err
		}
		return raw, true, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false, fmt.Errorf("telemetry: parse Endpoint %q: %w", raw, err)
	}
	if u.Host == "" {
		return "", false, fmt.Errorf("telemetry: Endpoint %q: missing host", raw)
	}
	switch u.Scheme {
	case "http":
		return u.Host, true, nil
	case "https":
		return u.Host, false, nil
	default:
		return "", false, fmt.Errorf("telemetry: Endpoint %q: unsupported scheme %q (want http or https)", raw, u.Scheme)
	}
}

// validateBareEndpoint 校验不含 scheme 的端点形态（0.1.0-44）：合法值
// 为纯主机名（exporter 回落 OTLP 默认端口）、"host:port"（端口 1-65535）
// 与 IPv6 字面量 "[::1]:4318"。畸形值（含空白、多冒号、空端口）此前
// 穿过 Validate 与 Start，问题推迟到首次导出失败（实验复现）。
func validateBareEndpoint(raw string) error {
	if raw == "" {
		// Database-only 配置（Endpoint 为空 + Database 非空）是合法形态，
		// canonicalEndpoint 会以空串到达这里。
		return nil
	}
	if strings.ContainsAny(raw, " \t") {
		return fmt.Errorf("telemetry: bare Endpoint %q: whitespace is not allowed", raw)
	}
	if !strings.Contains(raw, ":") {
		return nil // 纯主机名
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return fmt.Errorf("telemetry: parse bare Endpoint %q: %w", raw, err)
	}
	if host == "" {
		return fmt.Errorf("telemetry: bare Endpoint %q: missing host", raw)
	}
	if p, perr := strconv.Atoi(port); perr != nil || p < 1 || p > 65535 {
		return fmt.Errorf("telemetry: bare Endpoint %q: invalid port %q", raw, port)
	}
	return nil
}
