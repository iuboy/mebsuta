package mbta

import (
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestRecordToSignal_ValueFidelity（0.1.0-41 回归）：mbta-go 的
// anyToProtoValue 只对 string/int/int64/float64/bool/[]byte 有原生分支，
// 其余类型一律 fmt.Sprintf("%v")。此前的裸 v.Any() 让 time.Duration 变成
// "1.5s"、time.Time 变成 Go 的时间字符串、map 变成 "map[k:v n:1]"，
// []byte 走 bytes 分支——同一属性在 mbta 与其它 sink 上形态各异
// （端到端实测）。转换后各类型必须是 mbta-go 能原生编码、且与 otlp
// handler 对齐的形态。
func TestRecordToSignal_ValueFidelity(t *testing.T) {
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(
		slog.String("str", "v"),
		slog.Duration("dur", 1500*time.Millisecond),
		slog.Time("tm", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)),
		slog.Any("bytes", []byte("hi")),
		slog.Uint64("u64", 7),
		slog.Any("i32", int32(9)),
		slog.Any("m", map[string]any{"k": "v", "n": 1}),
		slog.Any("ids", []string{"a", "b"}),
		slog.Any("err", errString("boom")),
		slog.Float64("pi", 3.14),
		slog.Any("nil", nil),
	)
	sig, _ := recordToSignal(r)
	a := sig.Attributes

	require.Equal(t, "v", a["str"])
	// 时长与时间:与 otlp handler 同一约定(纳秒 int64 / RFC3339Nano)。
	require.Equal(t, int64(1_500_000_000), a["dur"], "duration must be int64 nanoseconds, not %v text")
	require.Equal(t, "2026-01-02T03:04:05Z", a["tm"], "time must be RFC3339Nano text")
	// []byte:UTF-8 文本,与 JSON/database 路径一致(此前走 bytes 分支)。
	require.Equal(t, "hi", a["bytes"])
	// mbta-go 有原生分支的标量原样透传。
	require.Equal(t, uint64(7), a["u64"])
	require.Equal(t, int64(9), a["i32"])
	require.Equal(t, 3.14, a["pi"])
	// error:消息文本,不是结构体形态。
	require.Equal(t, "boom", a["err"])
	// 复合值:可被下游解析的 JSON 文本,而非 Go 内部表示。
	require.Equal(t, `{"k":"v","n":1}`, a["m"], "map must be JSON text, not %v output")
	require.Equal(t, `["a","b"]`, a["ids"], "slice must be JSON text, not %v output")
	// nil 保持 nil(mbta-go 对 nil 返回空值,不字符串化为 "<nil>")。
	require.Nil(t, a["nil"])
}

// TestRecordToSignal_UnencodableCompositeFallsBack:不可 JSON 编码的复合值
// 回退到 %v 文本——不丢键、不 panic,且仍是 mbta-go 能编码的 string。
func TestRecordToSignal_UnencodableCompositeFallsBack(t *testing.T) {
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(slog.Any("ch", map[string]any{"c": make(chan int)}))
	sig, _ := recordToSignal(r)
	v, ok := sig.Attributes["ch"]
	require.True(t, ok, "unencodable value must not drop its key")
	require.IsType(t, "", v, "fallback must be text so mbta-go can still encode it")
	require.Contains(t, v.(string), "map[", "fallback carries the %v representation")
}

type errString string

func (e errString) Error() string { return string(e) }
