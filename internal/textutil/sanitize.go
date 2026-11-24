package textutil

import (
	"strings"
	"unicode/utf8"
)

// SanitizeText 把 s 清洗为数据库文本列可安全存储的 UTF-8：非法字节
// 序列替换为 U+FFFD，剔除 NUL。PostgreSQL 的 TEXT 列拒绝 NUL 字节，
// 且非 UTF-8 编码会触发编码错误——一条脏消息足以让整个 INSERT 批次
// 被拒（审查 U3）。合法输入零代价直通。
func SanitizeText(s string) string {
	if utf8.ValidString(s) && !strings.ContainsRune(s, '\x00') {
		return s
	}
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "")
}
