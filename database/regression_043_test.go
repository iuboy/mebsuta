package database

// 0.1.0-43 深度分析修复的回归集：数据类错误分类、表名长度上限、
// NUL 键可见替换、编码失败逐属性隔离。

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/iuboy/mebsuta"
	"github.com/iuboy/mebsuta/internal/handlerkit"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

// TestIsDataException_Classification（变异 M08 回归）：SQLSTATE 22 类
// 才是数据类错误——重试必然复现、走毒丸隔离；23 类（完整性约束）
// 属于基础设施类。前缀误判会让隔离/重试分支整体错位，此前只有真实
// PG 集成测试保护这条分类。
func TestIsDataException_Classification(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"pg data exception 22P05", &pgconn.PgError{Code: "22P05"}, true},
		{"pg data exception 22021", &pgconn.PgError{Code: "22021"}, true},
		{"pg integrity violation 23505", &pgconn.PgError{Code: "23505"}, false},
		{"pg integrity violation 23514", &pgconn.PgError{Code: "23514"}, false},
		{"pg connection 08006", &pgconn.PgError{Code: "08006"}, false},
		{"wrapped data exception", fmt.Errorf("insert: %w", &pgconn.PgError{Code: "22P05"}), true},
		{"gaussdb text fallback", errors.New("invalid byte sequence (SQLSTATE 22P05)"), true},
		{"text fallback non-data", errors.New("duplicate key (SQLSTATE 23505)"), false},
		{"generic", errors.New("connection refused"), false},
	}
	for _, tc := range tests {
		require.Equal(t, tc.want, isDataException(tc.err), "case %s", tc.name)
	}
}

// TestConfig_TableNameLengthRejected（变异 M20 回归）：NAMEDATALEN-1
// 的 63 字符上限必须强制——超长表名此前在 INSERT 期才被数据库截断
// /拒绝，配置现场不可见。
func TestConfig_TableNameLengthRejected(t *testing.T) {
	base := Config{Driver: "postgres", DSN: "host=127.0.0.1 port=1 dbname=logs", Table: "logs"}
	long := strings.Repeat("t", 64)
	_, err := base.Validate()
	require.NoError(t, err, "baseline config must validate")

	_, err = Config{Driver: "postgres", DSN: base.DSN, Table: long}.Validate()
	require.Error(t, err, "64-char table name must be rejected")
	var ce *mebsuta.ConfigError
	require.ErrorAs(t, err, &ce, "rejection is a ConfigError")
	require.Equal(t, "Table", ce.Field)
}

func newIsolationTestHandler(t *testing.T) *Handler {
	t.Helper()
	h := &Handler{cfg: Config{ServiceName: "svc"}, errorHandler: handlerkit.NewErrorSlot(nil)}
	h.initQueue(16)
	return h
}

// TestRecordToDBEntry_NulKeyVisibleReplacement（变异 M25 回归）：NUL
// 键清洗为 U+FFFD 而非静默剔除，fields 产物不含 \u0000 转义。
func TestRecordToDBEntry_NulKeyVisibleReplacement(t *testing.T) {
	h := newIsolationTestHandler(t)
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(slog.String("a\x00b", "v"))
	entry := h.recordToDBEntry(context.Background(), r)
	require.NotContains(t, string(entry.Fields), `\u0000`, "no NUL escape may reach the jsonb column")
	require.Contains(t, string(entry.Fields), "a\ufffdb", "NUL in key becomes a visible U+FFFD")
}

// TestRecordToDBEntry_UnserializableSiblingSurvives（0.1.0-43）：一个
// 不可编码属性被隔离为标记，兄弟属性幸存——此前整文档替换 "{}"，
// user/id 等现场曾全部陪葬（实验复现）。
func TestRecordToDBEntry_UnserializableSiblingSurvives(t *testing.T) {
	h := newIsolationTestHandler(t)
	r := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	r.AddAttrs(
		slog.Any("chan", make(chan int)), // 不可编码
		slog.String("user", "u-42"),
	)
	entry := h.recordToDBEntry(context.Background(), r)
	require.Contains(t, string(entry.Fields), `"user":"u-42"`, "sibling attribute must be persisted")
	// 注意：json.Marshal 对 < > 做 \u003c/\u003e HTML 转义，断言取
	// 未被转义的子串。
	require.Contains(t, string(entry.Fields), "unserializable:", "unserializable value replaced by a marker")
	require.NotEqual(t, "{}", string(entry.Fields), "fields must not collapse to an empty document")
}
