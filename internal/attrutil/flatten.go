// Package attrutil 提供共享的 slog 属性转换工具。
// 供子包（syslog、database）跨模块使用而导出。
package attrutil

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/iuboy/mebsuta/internal/textutil"
)

// NaNBehavior 控制 NaN 与 Inf 浮点值的表示方式。
type NaNBehavior int

// NaN 处理行为。
const (
	NaNSafe NaNBehavior = iota
	NaNString
	NaNRaw
)

// SlogValueAny 把 slog.Value 转换为 Go 的 any 值。
//
// NaN/Inf 处理：当 nan 为 NaNSafe 且值是 NaN 或 ±Inf 时，本函数返回
// nil。调用方必须处理 nil 值（例如在类型断言为 float64 之前先检查）。
//
// group 嵌套超过 maxFlattenDepth 时返回 nil 而不是继续递归：这个导出
// 函数没有其他深度防护，若不如此，自引用的 LogValuer→group 链会
// 溢出栈（不可恢复的 fatal）。
func SlogValueAny(v slog.Value, nan NaNBehavior) any {
	return slogValueAny(v, nan, 0)
}

// depthLimitValue 标记被递归上限丢弃的值。它必须能与 NaNSafe 为非有限
// 浮点产生的 null 区分开——否则审计者看到 null 无法分辨"值是 NaN /
// 缺失"与"嵌套超过上限"。
const depthLimitValue = "<max-depth>"

func slogValueAny(v slog.Value, nan NaNBehavior, depth int) any {
	if depth >= maxFlattenDepth {
		return depthLimitValue
	}
	switch v.Kind() {
	case slog.KindGroup:
		groupAttrs := v.Group()
		m := make(map[string]any, len(groupAttrs))
		for _, a := range groupAttrs {
			m[a.Key] = slogValueAny(a.Value, nan, depth+1)
		}
		return m
	case slog.KindLogValuer:
		v = v.Resolve()
	}
	switch v.Kind() {
	case slog.KindString:
		// U3 后续（0.1.0-40）：字符串叶子清洗为列可安全存储的 UTF-8。
		// PostgreSQL 的 TEXT/jsonb 拒绝 NUL 与非法编码——一条含脏值的
		// 属性曾让整个 INSERT 批次被拒（jsonb 侧端到端复现）。
		// 合法输入零代价直通（SanitizeText 快速路径）。
		return textutil.SanitizeText(v.String())
	case slog.KindInt64:
		return v.Int64()
	case slog.KindUint64:
		return v.Uint64()
	case slog.KindFloat64:
		f := v.Float64()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			switch nan {
			case NaNSafe:
				return nil
			case NaNString:
				return fmt.Sprintf("%g", f)
			default:
				return f
			}
		}
		return f
	case slog.KindBool:
		return v.Bool()
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindTime:
		return v.Time()
	default:
		// error 类型的值必须呈现其消息，而非其（私有的）底层结构——
		// 否则 json.Marshal 会把它们渲染成 "{}"。
		if anyVal := v.Any(); anyVal != nil {
			if err, ok := anyVal.(error); ok {
				return textutil.SanitizeText(err.Error())
			}
		}
		return v.Any()
	}
}

const (
	maxFlattenDepth = 16
	maxKeyLen       = 256
	maxAttrCount    = 1024
)

// FlattenAttr 把 slog.Attr 扁平化进 out 映射，可带键前缀。
//
// 重要：本函数在无任何同步的情况下写入调用方提供的映射。若多个
// goroutine 共享同一映射，调用方必须串行化访问（例如用互斥锁）。
func FlattenAttr(out map[string]any, prefix string, attr slog.Attr, nan NaNBehavior) {
	flattenAttr(out, prefix, attr, nan, 0)
}

func flattenAttr(out map[string]any, prefix string, attr slog.Attr, nan NaNBehavior, depth int) {
	flattenAttrTracked(out, prefix, attr, nan, depth, nil)
}

// FlattenAttrMarked 把 slog.Attr 扁平化进 out，可带键前缀，并报告是否
// 触碰了任何上限：超长键被截断到 maxKeyLen、属性数量上限丢弃了该属性、
// 或嵌套上限跳过了某个子树。调用方跨属性累积该标志以呈现截断标记
// （JSON 契约路径发出 attributes["_truncated"]，对应 syslog handler 的
// _truncated PARAM-NAME）。
//
// 重要：本函数在无任何同步的情况下写入调用方提供的映射。若多个
// goroutine 共享同一映射，调用方必须串行化访问（例如用互斥锁）。
func FlattenAttrMarked(out map[string]any, prefix string, attr slog.Attr, nan NaNBehavior) bool {
	truncated := false
	flattenAttrTracked(out, prefix, attr, nan, 0, &truncated)
	return truncated
}

func markTruncated(truncated *bool) {
	if truncated != nil {
		*truncated = true
	}
}

func flattenAttrTracked(out map[string]any, prefix string, attr slog.Attr, nan NaNBehavior, depth int, truncated *bool) {
	if depth >= maxFlattenDepth {
		markTruncated(truncated)
		return
	}
	if len(out) >= maxAttrCount {
		markTruncated(truncated)
		return
	}
	attr.Value = attr.Value.Resolve()
	// 组递归先于空键丢弃：顶层内联组 slog.Group("", "a", 1) 是合法
	// 形态（slog 官方 handler 输出其子键），此前被 key=="" 早退整体
	// 丢弃（0.1.0-43，实验复现）。空组名的语义是"匿名层"：子键沿用
	// 当前前缀。
	if attr.Value.Kind() == slog.KindGroup {
		childPrefix := prefix
		if attr.Key != "" {
			childPrefix = attr.Key
			if prefix != "" {
				childPrefix = prefix + "." + attr.Key
			}
		}
		for _, child := range attr.Value.Group() {
			flattenAttrTracked(out, childPrefix, child, nan, depth+1, truncated)
		}
		return
	}
	key := attr.Key
	// 尽早拒绝空键叶子——在拼接前缀之前——使非空前缀与空键的组合
	// 不会产生 "prefix." 这类带尾点的键。这是输入清洁，不是截断
	// 事件：不通过 truncated 标志报告。
	if key == "" {
		return
	}
	if prefix != "" {
		key = prefix + "." + key
	}
	if len(key) > maxKeyLen {
		// 在合法的 UTF-8 rune 边界处截断，避免切开多字节字符——那会
		// 产生非法 UTF-8 并可能破坏下游渲染。
		key = truncateToValidUTF8(key, maxKeyLen)
		markTruncated(truncated)
	}
	// 键与值同规则清洗（0.1.0-40）：NUL 键经 encoding/json 编码为
	// \u0000 后同样被 jsonb 列拒收。
	key = textutil.SanitizeText(key)
	out[key] = SlogValueAny(attr.Value, nan)
}

// FlattenAttrsToMap 把 slog.Attr 切片转换为扁平的 map[string]any。
//
// 返回的映射是新分配的、由调用方独占；后续访问无需同步。初始容量按
// 2 倍缩放，以减少属性含 Group 值（会展开为多个条目）时的重分配。
func FlattenAttrsToMap(attrs []slog.Attr, nan NaNBehavior) map[string]any {
	// 按 2 倍超配：Group 属性会在同一扁平映射中展开为多个条目，
	// 因此 len(attrs) 只是下界，不是实际数量。
	out := make(map[string]any, len(attrs)*2)
	for _, attr := range attrs {
		FlattenAttr(out, "", attr, nan)
	}
	return out
}

// FormatTime 返回 UTC 时区、RFC3339Nano 格式的时间。
func FormatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

// PromoteAuditFields 从展平属性 map 中提升审计契约字段
// （event_type/actor/success），返回值从 map 移除。类型不匹配的键保留在
// map 内（留作证据）。auditBand 为 false 时不提升任何字段——调用方以
// 记录级别是否处于审计波段（level >= mebsuta.LevelAudit）作信任锚：普通
// 日志站点不能借键冲突伪造审计字段（与根包 JSON 契约同一规则；0.1.0-40
// 抽出共享实现，syslog 的 JSON-in-message 路径因此获得相同的顶层提升）。
func PromoteAuditFields(m map[string]any, auditBand bool) (eventType, actor string, success *bool) {
	if !auditBand {
		return "", "", nil
	}
	if v, ok := m["event_type"].(string); ok {
		eventType = v
		delete(m, "event_type")
	}
	if v, ok := m["actor"].(string); ok {
		actor = v
		delete(m, "actor")
	}
	if v, ok := m["success"].(bool); ok {
		success = &v
		delete(m, "success")
	}
	return eventType, actor, success
}

// truncateToValidUTF8 委托给 internal/textutil（硬切风格、无标记）——
// 这是 rune 边界回退逻辑曾经的第三份副本。
func truncateToValidUTF8(s string, maxLen int) string {
	return textutil.CutToRuneBoundary(s, maxLen)
}

// BudgetValues 是编码层大小预算（C4）的值级预裁剪：把编码后超过
// limit 字节的属性值裁到 limit 内，其余属性原样保留。
//
// 字符串按 UTF-8 安全截断（带 "..." 标记）。复合值（切片、map、结构体）
// 先序列化为 JSON 文本再同规则截断——此前只裁字符串，超限的复合值
// 直接落到"attributes 整体替换"的全量兜底，无关的小属性被连坐丢弃
// （0.1.0-41：一条大数组曾让 user/id/ok 等邻居全部消失，实验复现）。
// 复合值截断后的文本不再是合法 JSON 值——它是字符串形态的证据片段，
// 消费方不应解析它，只应据此判断该属性被裁剪。
//
// 不可编码的值（chan/func/循环引用/嵌套 NaN）原样保留——它们的失败
// 由调用方的编码失败降级处理，这里不越权。
//
// 返回是否有值被裁剪，调用方把它并入 _truncated 标记。
func BudgetValues(attributes map[string]any, limit int) bool {
	if limit <= 0 {
		return false
	}
	trimmed := false
	for k, v := range attributes {
		if s, ok := v.(string); ok {
			if len(s) > limit {
				attributes[k] = textutil.TruncateUTF8(s, limit)
				trimmed = true
			}
			continue
		}
		b, err := json.Marshal(v)
		if err != nil || len(b) <= limit {
			continue
		}
		attributes[k] = textutil.TruncateUTF8(string(b), limit)
		trimmed = true
	}
	return trimmed
}
