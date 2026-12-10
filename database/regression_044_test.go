// 0.1.0-44 回归测试：relay 属性的大整数保真、Close 有界排空、
// MaxRecordBytes 下限、零值 Dropped。
package database

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/iuboy/mebsuta"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
)

// TestJSONAttrs_PreservesLargeIntegers（0.1.0-44 回归）：fields 的 relay
// 解码曾把一切数字落为 float64——超出 2^53 的整数静默失真
// （9007199254740993 → 9007199254740992），round-trip 相等检查察觉不到。
// json.Number 解码后：int64 范围内精确、超出者以十进制文本保留。
func TestJSONAttrs_PreservesLargeIntegers(t *testing.T) {
	fields := json.RawMessage(`{"big": 9007199254740993, "huge": 12345678901234567890, "frac": 1.5, "neg": -42, "zero": 0}`)
	attrs := jsonAttrs(fields)
	get := func(k string) *attribute.Value {
		for _, kv := range attrs {
			if string(kv.Key) == k {
				v := kv.Value
				return &v
			}
		}
		return nil
	}

	big := get("big")
	require.NotNil(t, big)
	require.Equal(t, int64(9007199254740993), big.AsInt64(), "2^53+1 must survive exactly (float64 was lossy)")

	huge := get("huge")
	require.NotNil(t, huge)
	require.Equal(t, "12345678901234567890", huge.AsString(), "beyond-int64 integers keep the exact literal")

	frac := get("frac")
	require.NotNil(t, frac)
	require.Equal(t, 1.5, frac.AsFloat64(), "genuine decimals stay float64")

	neg := get("neg")
	require.NotNil(t, neg)
	require.Equal(t, int64(-42), neg.AsInt64())

	zero := get("zero")
	require.NotNil(t, zero)
	require.Equal(t, int64(0), zero.AsInt64())
}

// TestClose_BoundedDrainBudget（0.1.0-44 回归）：Close 的排空此前是无
// 上界的 wg.Wait——黑洞数据库（每批 3×10s 超时 + RetryDelay）曾把 Close
// 拖住分钟级，与 SPEC「Close 有界」相悖。预算耗尽必须取消、按丢弃记账
// 并返回。
func TestClose_BoundedDrainBudget(t *testing.T) {
	oldBudget := closeDrainBudget
	closeDrainBudget = 100 * time.Millisecond
	defer func() { closeDrainBudget = oldBudget }()

	origInsert := insertBatchFn
	insertBatchFn = func(ctx context.Context, _ *Handler, _ []dbLogEntry) error {
		<-ctx.Done() // 模拟黑洞数据库：flush 卡到 ctx 取消
		return ctx.Err()
	}
	defer func() { insertBatchFn = origInsert }()

	h, _ := newSQLiteHandler(t) // run(5, 50ms, 5ms)

	// 入队少于 batchSize 的记录：Close 的 StartClose 触发最终 flush，
	// 卡在 insertBatchFn 直到排空预算（100ms）取消 ctx。
	for range 3 {
		r := slog.NewRecord(time.Now(), slog.LevelInfo, "msg", 0)
		require.NoError(t, h.Handle(context.Background(), r))
	}

	start := time.Now()
	_ = h.Close() // 最终 flush 以取消失败——丢失已记账，错误从 Close 呈现
	elapsed := time.Since(start)

	require.Less(t, elapsed, 5*time.Second,
		"Close must be bounded by the drain budget (unbounded wg.Wait blocked for minutes)")
	require.Positive(t, h.Dropped(), "cancelled records must be accounted as dropped")
}

// TestConfigValidate_MaxRecordBytesLowerBound（0.1.0-44 回归）：预算容不
// 下截断标记时消息会被截到空——[1, 128) 一并拒绝（与根包同一下限）。
func TestConfigValidate_MaxRecordBytesLowerBound(t *testing.T) {
	_, err := Config{Driver: "postgres", DSN: "host=x", Table: "logs", MaxRecordBytes: 1}.Validate()
	require.Error(t, err, "MaxRecordBytes below the lower bound must be rejected")
	var cfgErr *mebsuta.ConfigError
	require.ErrorAs(t, err, &cfgErr)

	cfg, err := Config{Driver: "postgres", DSN: "host=x", Table: "logs", MaxRecordBytes: minRecordBytes}.Validate()
	require.NoError(t, err)
	require.Equal(t, minRecordBytes, cfg.MaxRecordBytes)
}

// TestHandler_ZeroValueDropped：零值 Handler 的 Dropped 返回 0 而非
// panic（U5，与 async 的零值 Dropped 同口径）。
func TestHandler_ZeroValueDropped(t *testing.T) {
	var h Handler
	require.Equal(t, int64(0), h.Dropped(), "zero-value Handler must not panic")
}
