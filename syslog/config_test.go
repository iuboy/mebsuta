package syslog

// U5 的 Network 校验回归测试。

import (
	"testing"

	"github.com/iuboy/mebsuta"
	"github.com/stretchr/testify/require"
)

// TestConfig_InvalidNetwork:Network 提前校验(U5)——非法值此前一路
// 放行到拨号期才失败,错误远离配置现场。
func TestConfig_InvalidNetwork(t *testing.T) {
	for _, bad := range []string{"foo", "TCP", "http"} {
		_, err := Config{Address: "localhost:514", Network: bad}.Validate()
		require.Error(t, err, "network %q must be rejected", bad)
		var cfgErr *mebsuta.ConfigError
		require.ErrorAs(t, err, &cfgErr)
		require.Equal(t, "Network", cfgErr.Field)
	}
	for _, good := range []string{"", "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6", "unix"} {
		cfg, err := Config{Address: "localhost:514", Network: good}.Validate()
		require.NoError(t, err, "network %q must be accepted", good)
		if good == "" {
			require.Equal(t, "tcp", cfg.Network, "empty network defaults to tcp")
		}
	}
}
