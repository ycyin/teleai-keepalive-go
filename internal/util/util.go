// Package util 提供跨包复用的小工具：JSON 容错读取、字符串截断、
// 时长格式化、随机标识与 JWT 过期时间解析。
package util

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// UserAgent 是所有平台请求统一使用的 User-Agent。
const UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) TeleAgentDashboard/1.0"

// FlexStr 兼容平台响应中数字/字符串两种形态的字段（如 code 可能返回 200 或 "200"）。
type FlexStr string

func (f *FlexStr) UnmarshalJSON(b []byte) error {
	b = []byte(strings.TrimSpace(string(b)))
	if len(b) == 0 || string(b) == "null" {
		*f = ""
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = FlexStr(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err == nil {
		*f = FlexStr(n.String())
		return nil
	}
	*f = FlexStr(string(b))
	return nil
}

func (f FlexStr) String() string { return string(f) }

// FindKey 在任意嵌套的 JSON 结构里递归找第一个指定键（响应包裹层级未知时的兜底）。
func FindKey(v interface{}, key string) (interface{}, bool) {
	switch t := v.(type) {
	case map[string]interface{}:
		if val, ok := t[key]; ok {
			return val, true
		}
		for _, val := range t {
			if r, ok := FindKey(val, key); ok {
				return r, ok
			}
		}
	case []interface{}:
		for _, val := range t {
			if r, ok := FindKey(val, key); ok {
				return r, ok
			}
		}
	}
	return nil, false
}

// ParseJSON 解析 JSON；失败时返回 nil，由调用方按“非 JSON”处理。
func ParseJSON(b []byte) interface{} {
	var v interface{}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil
	}
	return v
}

// Num 判断 JSON 数字值。
func Num(v interface{}) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

// JSONString 把接口值安全地转成字符串。
func JSONString(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case bool:
		return strconv.FormatBool(t)
	}
	return ""
}

// JSONFloat 把接口值安全地转成 float64。
func JSONFloat(v interface{}) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case json.Number:
		f, _ := t.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(t, 64)
		return f
	}
	return 0
}

// Truncate 按字节截断并追加省略号。
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// Snippet 返回响应体的短片段，便于日志排查。
func Snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

// SnippetLong 返回较长的响应片段（调试日志用）。
func SnippetLong(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 4000 {
		s = s[:4000] + "…"
	}
	return s
}

// HumanDur 把时长格式化为“N 分钟”或“N 秒”。
func HumanDur(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d >= time.Minute {
		return Itoa(int(d/time.Minute)) + " 分钟"
	}
	return Itoa(int(d/time.Second)) + " 秒"
}

// Itoa 是无依赖的整数转字符串实现。
func Itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// RandomDeviceCode 生成桌面客户端设备码（web_ + 32 位字母数字）。
func RandomDeviceCode() string {
	const alnum = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alnum[int(b[i])%len(alnum)]
	}
	return "web_" + string(b)
}

// RandomUUID 生成随机 UUID v4 字符串。
func RandomUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// JWTExp 解析 JWT 的 exp（秒）；失败返回 0。
func JWTExp(token string) int64 {
	if i := strings.LastIndex(token, ":"); i >= 0 {
		token = token[i+1:]
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 0
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0
	}
	var c struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(b, &c) != nil {
		return 0
	}
	return c.Exp
}
