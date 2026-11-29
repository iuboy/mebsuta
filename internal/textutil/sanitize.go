package textutil

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// SanitizeText 把 s 清洗为数据库文本列可安全存储的 UTF-8：非法字节
// 序列与 NUL 都替换为 U+FFFD。PostgreSQL 的 TEXT 列拒绝 NUL 字节，
// 且非 UTF-8 编码会触发编码错误——一条脏消息足以让整个 INSERT 批次
// 被拒（审查 U3）。合法输入零代价直通。
//
// 0.1.0-43 起 NUL 不再静默剔除而是替换为 U+FFFD：清洗是传输需要的
// 妥协，不是证据销毁——攻击载荷里恰好落在字段分隔位置的 NUL 曾被
// 无痕抹掉，落库内容与原始输入的比对因此失真。U+FFFD 在所有下游
// （TEXT/jsonb/syslog SD/OTel）都合法，且肉眼可见。
func SanitizeText(s string) string {
	if utf8.ValidString(s) && !strings.ContainsRune(s, '\x00') {
		return s
	}
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
}

// nulEscape 是 encoding/json 对 NUL 字节的转义形态。jsonb 列在服务端
// 拒绝 \u0000（SQLSTATE 22P05），而 json 列与多数 JSON 解析器接受——
// 该转义只会让 PostgreSQL 侧批量失败。
var nulEscape = []byte(`\u0000`)

// fffdEscape 是 U+FFFD 的 JSON 转义形态，作为 \u0000 的替身。
var fffdEscape = []byte(`\ufffd`)

// SanitizeJSONBytes 把已编码 JSON 文本中的 \u0000 转义改写为 \ufffd。
// 这是属性净化的兜底一道：attrutil 只净化字符串叶子与键，而 KindAny
// 载荷（嵌套 map、结构体）的字符串由 encoding/json 直接编码，绕过
// 叶子净化——它们的 NUL 以 \u0000 转义出现在产物里（0.1.0-40，端到端
// 实验证实一条含 NUL 属性曾让同批全部记录被数据库拒收）。替换作用于
// 转义文本而非原始字节：JSON 字符串里裸 NUL 不存在（encoding/json
// 必转义），其他 \uXXXX 转义不受影响。
func SanitizeJSONBytes(b []byte) []byte {
	if !bytes.Contains(b, nulEscape) {
		return b
	}
	return bytes.ReplaceAll(b, nulEscape, fffdEscape)
}
