// syslog: 将日志发送到远程 syslog 服务器
package main

import (
	"log/slog"

	"github.com/iuboy/mebsuta"
	"github.com/iuboy/mebsuta/syslog"
)

func main() {
	syslogH, err := syslog.NewHandler(syslog.Config{
		Network:  "tcp",
		Address:  "localhost:514",
		Tag:      "myapp",
		Facility: 1,
	})
	if err != nil {
		panic(err)
	}

	logger, err := mebsuta.New(
		mebsuta.UseStdout(mebsuta.StdoutConfig{}),
		mebsuta.WithHandler(syslogH),
	)
	if err != nil {
		// H6：关闭 handler 做清理，但用真正的 err panic——
		// 原来的 `panic(syslogH.Close())` 丢弃了 err，Close 成功时甚至
		// 会 panic(nil)。
		_ = syslogH.Close()
		panic(err)
	}
	slog.SetDefault(logger)
	defer func() { _ = mebsuta.CloseAll(logger.Handler()) }()

	slog.Info("application started")
	slog.Error("simulated error", "code", 500)
}
