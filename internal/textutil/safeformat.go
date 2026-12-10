package textutil

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// SafeFormat 把任意值渲染为有界、环安全的文本形态。
//
// 三处输出端（syslog 的 SD-PARAM、OTLP 的复合回退、mbta 的编码失败
// 回退）此前对 KindAny 载荷直接 %v/%+v——fmt 对自引用的 map/切片/
// 指针结构没有环保护，一条带父指针的树节点或 ORM 反向关联就能把
// 进程打进 fatal error: stack overflow（不可 recover，0.1.0-43 实验
// 复现：map 持有自身一次 Handle 即崩溃，slog 自带 TextHandler 同样
// 倒下）。本函数用 reflect 做有界遍历：容器按地址记入 visited，
// 重入即渲染 <cycle>；深度、条目数与总长各自封顶。chan/func 等
// 叶子仍交 fmt——它们只渲染地址，不递归。
//
// 形态与 fmt 对齐，可编码值经此渲染与原 %v/%+v 输出一致：
// map → "map[k:v]"、切片 → "[a b]"、结构体 → "&{Field:v}"（%+v
// 风格，与 slog Value.String 一致）、Stringer/error 优先。
const (
	safeFormatMaxDepth = 8
	safeFormatMaxKeys  = 32
	safeFormatMaxItems = 64
	safeFormatMaxBytes = 512
)

// SafeFormat 渲染 v。见类型级文档。
//
// 标量（含字符串）不经封顶直通——调用方各有自己的值级预算（syslog
// 的 maxSDValueBytes、mbta 的服务端预算），512 字节的复合渲染上限
// 不应截短合法的长字符串值。
func SafeFormat(v any) string {
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Invalid, reflect.Bool, reflect.String,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128:
		// 标量直通：与 fmt 的叶子渲染一致，不付有界遍历的代价。
		if rv.IsValid() && rv.CanInterface() {
			return fmt.Sprint(rv.Interface())
		}
		return "<nil>"
	}
	sf := safeFormatter{seen: make(map[uintptr]struct{}), kept: make([]any, 0, 8)}
	var sb strings.Builder
	sf.value(&sb, rv, 0)
	s := sb.String()
	if len(s) > safeFormatMaxBytes {
		s = CutToRuneBoundary(s, safeFormatMaxBytes-3) + "..."
	}
	return s
}

// safeFormatter 是 SafeFormat 的递归实现。kept 持有已访问容器的
// 引用：map/slice 的地址在 GC 回收复用后可能撞上无关对象，保活让
// visited 集合在整个渲染期间不出现地址复用误报。
type safeFormatter struct {
	seen map[uintptr]struct{}
	kept []any
}

func (sf *safeFormatter) value(sb *strings.Builder, v reflect.Value, depth int) {
	if depth >= safeFormatMaxDepth {
		sb.WriteString("<max-depth>")
		return
	}
	if !v.IsValid() {
		sb.WriteString("<nil>")
		return
	}
	switch v.Kind() {
	case reflect.Interface:
		sf.value(sb, v.Elem(), depth)
		return
	case reflect.Chan, reflect.Func, reflect.UnsafePointer:
		// 叶子形态：fmt 只渲染地址/函数签名，不深入内部——安全。
		if v.CanInterface() {
			fmt.Fprint(sb, v.Interface())
		}
		return
	case reflect.Ptr, reflect.Map, reflect.Slice:
		if v.IsNil() {
			sb.WriteString("<nil>")
			return
		}
		// 零长 map/slice 不登记地址（0.1.0-44）：Go 的零容量分配共享
		// runtime.zerobase，同一结构里第二个及之后的空容器会拿到同一
		// 地址而被误判为环——实测 {A:[] B:<cycle>}。空容器本无可递归，
		// 直接渲染空形态后返回。
		if (v.Kind() == reflect.Map || v.Kind() == reflect.Slice) && v.Len() == 0 {
			if v.Kind() == reflect.Map {
				sb.WriteString("map[]")
			} else {
				sb.WriteString("[]")
			}
			return
		}
		addr := v.Pointer()
		if _, cyc := sf.seen[addr]; cyc {
			sb.WriteString("<cycle>")
			return
		}
		sf.seen[addr] = struct{}{}
		if v.CanInterface() {
			sf.kept = append(sf.kept, v.Interface())
		}
		if v.Kind() == reflect.Ptr {
			// Stringer/error 接口在指针接收者上实现（errors.New 的
			// *errorString 即如此）——必须在解引用之前解析，否则
			// 落到字段展开、非导出载荷被占位化（0.1.0-43 实测）。
			if s, ok := stringerOf(v); ok {
				sb.WriteString(s)
				return
			}
			if v.Elem().Kind() == reflect.Struct {
				sb.WriteByte('&') // fmt 的 *struct 形态：&{...}
			}
			sf.value(sb, v.Elem(), depth+1)
			return
		}
	}

	switch v.Kind() {
	case reflect.Map:
		keys := v.MapKeys()
		// 排序保证确定性：map 遍历顺序随机，日志渲染必须可复现。
		sort.Slice(keys, func(i, j int) bool {
			return safeFormatKeyString(keys[i]) < safeFormatKeyString(keys[j])
		})
		sb.WriteString("map[")
		for i, k := range keys {
			if i >= safeFormatMaxKeys {
				fmt.Fprintf(sb, "<…%d more>", len(keys)-i)
				break
			}
			if i > 0 {
				sb.WriteByte(' ')
			}
			sf.value(sb, k, depth+1)
			sb.WriteByte(':')
			sf.value(sb, v.MapIndex(k), depth+1)
		}
		sb.WriteByte(']')
	case reflect.Slice, reflect.Array:
		sb.WriteByte('[')
		n := v.Len()
		for i := 0; i < n; i++ {
			if i >= safeFormatMaxItems {
				fmt.Fprintf(sb, " <…%d more>", n-i)
				break
			}
			if i > 0 {
				sb.WriteByte(' ')
			}
			sf.value(sb, v.Index(i), depth+1)
		}
		sb.WriteByte(']')
	case reflect.Struct:
		if s, ok := stringerOf(v); ok {
			sb.WriteString(s)
			return
		}
		sb.WriteByte('{')
		for i := 0; i < v.NumField(); i++ {
			if i > 0 {
				sb.WriteByte(' ')
			}
			sb.WriteString(v.Type().Field(i).Name)
			sb.WriteByte(':')
			fv := v.Field(i)
			if !fv.CanInterface() {
				sb.WriteString("<unexported>")
				continue
			}
			sf.value(sb, fv, depth+1)
		}
		sb.WriteByte('}')
	default:
		if v.CanInterface() {
			fmt.Fprint(sb, v.Interface())
		} else {
			sb.WriteString("<unexported>")
		}
	}
}

// stringerOf 返回 fmt 对该值会使用的文本（Stringer 优先于 error，
// 与 fmt 的方法解析顺序一致）。
func stringerOf(v reflect.Value) (string, bool) {
	if !v.CanInterface() {
		return "", false
	}
	switch x := v.Interface().(type) {
	case fmt.Stringer:
		return x.String(), true
	case error:
		return x.Error(), true
	}
	return "", false
}

// safeFormatKeyString 渲染映射键用于排序。键通常为标量；独立的
// 深度上限兜住病态的容器键。排序只影响顺序，环误报不进入产物。
func safeFormatKeyString(v reflect.Value) string {
	sub := safeFormatter{seen: make(map[uintptr]struct{})}
	var sb strings.Builder
	sub.value(&sb, v, 0)
	s := sb.String()
	if len(s) > 64 {
		s = CutToRuneBoundary(s, 61) + "..."
	}
	return s
}
