package audit

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLevelAudit_Value(t *testing.T) {
	require.GreaterOrEqual(t, LevelAudit, slog.LevelError)
	require.Equal(t, slog.LevelError+4, LevelAudit)
}

func TestEventType_Values(t *testing.T) {
	events := map[EventType]string{
		EventLogin:            "login",
		EventLogout:           "logout",
		EventQuery:            "query",
		EventCreate:           "create",
		EventUpdate:           "update",
		EventDelete:           "delete",
		EventPermissionChange: "permission_change",
		EventConfigChange:     "config_change",
		EventKeyOperation:     "key_operation",
		EventCryptoOperation:  "crypto_operation",
		EventSystem:           "system",
	}
	for ev, want := range events {
		require.Equal(t, want, string(ev))
	}
}

func TestAudit_DefaultEventType(t *testing.T) {
	var buf bytes.Buffer
	h := slog.New(slog.NewJSONHandler(&buf, nil))
	prev := slog.Default()
	slog.SetDefault(h)
	defer slog.SetDefault(prev)

	Audit("system audit")

	var result map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &result), "invalid JSON")
	require.Equal(t, "system", result["event_type"])
}

func TestAuditEvent_ExplicitType(t *testing.T) {
	var buf bytes.Buffer
	h := slog.New(slog.NewJSONHandler(&buf, nil))
	prev := slog.Default()
	slog.SetDefault(h)
	defer slog.SetDefault(prev)

	AuditEvent(EventLogin, "user login", "actor", "user:42", "success", true, "ip", "127.0.0.1")

	var result map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &result), "invalid JSON")
	require.Equal(t, "login", result["event_type"])
	require.Equal(t, "user:42", result["actor"])
}

// TestAudit_EmptyEventTypeDefaultsToSystem（0.1.0-40）：空 EventType
// 曾产出无 event_type 顶层键的 AUDIT 行（空字符串经 omitempty 编码后
// 消失），违反"Audit helpers 必须设置 event_type"的判据。回退
// EventSystem 保证键恒在。
func TestAudit_EmptyEventTypeDefaultsToSystem(t *testing.T) {
	var buf bytes.Buffer
	h := slog.New(slog.NewJSONHandler(&buf, nil))
	prev := slog.Default()
	slog.SetDefault(h)
	defer slog.SetDefault(prev)

	AuditEvent("", "empty event type")

	var result map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &result), "invalid JSON")
	require.Equal(t, "system", result["event_type"], "empty event type must fall back to system")
}

// TestAudit_DanglingKeyPassesThrough（0.1.0-40）：奇数参数末尾的悬空键
// 此前被静默丢弃——现场证据无声消失。透传后由 slog 渲染 !BADKEY。
func TestAudit_DanglingKeyPassesThrough(t *testing.T) {
	var buf bytes.Buffer
	h := slog.New(slog.NewJSONHandler(&buf, nil))
	prev := slog.Default()
	slog.SetDefault(h)
	defer slog.SetDefault(prev)

	AuditEvent(EventLogin, "dangling key", "actor") // 奇数个 args

	var result map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &result), "invalid JSON")
	require.Equal(t, "login", result["event_type"], "authority event_type must survive")
	require.Contains(t, buf.String(), "!BADKEY", "dangling key must pass through (slog renders !BADKEY), not vanish")
}
