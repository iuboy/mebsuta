package database

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"gorm.io/driver/gaussdb"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// PoolConfig 是 OpenGorm 调用方共享的连接池形态。
// 零值字段保持 database/sql 默认（生命周期不限、驱动
// 默认值），与日志 handler 对自身池字段的
// 语义文档保持一致。
type PoolConfig struct {
	MaxIdleConns    int
	MaxOpenConns    int
	MaxConnLifetime time.Duration
}

// defaultConnectTimeout 是 OpenGorm 的拨号上界（0.1.0-43）：DSN 未
// 显式携带 connect_timeout 时生效。没有上界时，SYN 黑洞的不可达
// 主机曾让 NewHandler 阻塞 75 秒才报错（OS 级 TCP 超时），logger
// 的构造阶段被拖入分钟级。自带 connect_timeout 的 DSN 由用户接管
// 拨号时限，OpenGorm 不再叠加。
const defaultConnectTimeout = 10 * time.Second

// connectTimeout 是当前生效的拨号上界。var 是为了让安全测试缩小它；
// 生产恒为 defaultConnectTimeout。
var connectTimeout = defaultConnectTimeout

// hasExplicitConnectTimeout 报告 DSN 是否自带 connect_timeout——
// keyword 形式（"connect_timeout=5"）与 URL 查询参数
// （"?connect_timeout=5"）都按子串识别。这是面向配置现场的判断，
// 不做 DSN 解析。
func hasExplicitConnectTimeout(dsn string) bool {
	return strings.Contains(strings.ToLower(dsn), "connect_timeout")
}

// OpenGorm 为受支持的驱动打开带连接池的 gorm 会话。它是
// 日志 handler、span/metric exporter 与 telemetry database 后端
// 共享的唯一拨号路径，驱动选择、静默 gorm 日志、拨号上界与错误
// 脱敏因此在所有调用点行为一致。返回的会话归调用方所有：
// 用完后经返回的 *sql.DB 关闭。
func OpenGorm(driver, dsn string, pool PoolConfig) (*gorm.DB, *sql.DB, error) {
	// openGauss 使用 GaussDB GORM 驱动（gorm.io/driver/gaussdb）；
	// 它说的是 PostgreSQL 兼容协议，但 openGauss 特有的认证
	//（sha256）与错误码需要专属驱动。
	var dialector gorm.Dialector
	switch driver {
	case "opengauss":
		dialector = gaussdb.Open(dsn)
	case "postgres":
		dialector = postgres.Open(dsn)
	default:
		return nil, nil, fmt.Errorf("database: unsupported driver %q (supported: postgres, opengauss)", driver)
	}

	// 拨号上界（0.1.0-43）：gorm.Open 在 goroutine 中执行，超时即
	// 返回错误。迟到的会话由收割者关闭——gorm.Open 内部会建立测试
	// 连接，不回收的话，超时后才成功的拨号会泄漏一个连接池与
	// opener goroutine。收割者等待结果送达后关闭池，存活时长以
	// 底层拨号自然结束为上界。
	type openResult struct {
		gdb *gorm.DB
		err error
	}
	ch := make(chan openResult, 1)
	go func() {
		// gorm 自身的日志刻意静默——为什么这里绝不能留着
		// 默认 logger，见 newGORMConfig。
		gdb, err := gorm.Open(dialector, newGORMConfig())
		ch <- openResult{gdb, err}
	}()

	var gdb *gorm.DB
	var openErr error
	if hasExplicitConnectTimeout(dsn) {
		r := <-ch
		gdb, openErr = r.gdb, r.err
	} else {
		select {
		case r := <-ch:
			gdb, openErr = r.gdb, r.err
		case <-time.After(connectTimeout):
			go func() {
				if r := <-ch; r.gdb != nil {
					if sqlDB, e := r.gdb.DB(); e == nil {
						_ = sqlDB.Close()
					}
				}
			}()
			return nil, nil, fmt.Errorf("database: connect %s database: no response within %v (host unreachable? set connect_timeout in the DSN to override)", driver, connectTimeout)
		}
	}
	if openErr != nil {
		return nil, nil, fmt.Errorf("database: connect %s database: %s", driver, sanitizeDBError(openErr))
	}

	sqlDB, err := gdb.DB()
	if err != nil {
		// gorm.Open 成功但 DB() 失败——关闭底层
		// 连接。
		closeSQLDB(gdb)
		return nil, nil, fmt.Errorf("database: get database connection: %w", err)
	}

	if pool.MaxIdleConns > 0 {
		sqlDB.SetMaxIdleConns(pool.MaxIdleConns)
	}
	if pool.MaxOpenConns > 0 {
		sqlDB.SetMaxOpenConns(pool.MaxOpenConns)
	}
	if pool.MaxConnLifetime > 0 {
		sqlDB.SetConnMaxLifetime(pool.MaxConnLifetime)
	}
	return gdb, sqlDB, nil
}
