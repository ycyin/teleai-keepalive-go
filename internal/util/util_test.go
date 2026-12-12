package util

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"testing"
	"time"
)

func TestFindKey(t *testing.T) {
	var v interface{}
	_ = json.Unmarshal([]byte(`{"code":0,"data":{"list":[{"id":9,"status":4}],"current_points_balance":1250}}`), &v)
	if bal, ok := FindKey(v, "current_points_balance"); !ok || bal.(float64) != 1250 {
		t.Fatalf("FindKey balance got %v %v", bal, ok)
	}
	if _, ok := FindKey(v, "not_exist"); ok {
		t.Fatal("FindKey should miss")
	}
}

func TestJWTExp(t *testing.T) {
	mk := func(exp int64) string {
		h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
		p, _ := json.Marshal(map[string]int64{"exp": exp})
		return h + "." + base64.RawURLEncoding.EncodeToString(p) + ".sig"
	}
	if got := JWTExp(mk(1893456000)); got != 1893456000 {
		t.Fatalf("JWTExp=%d", got)
	}
	if JWTExp("not-a-jwt") != 0 {
		t.Fatal("非法 JWT 应返回 0")
	}
	// 带操作符前缀的令牌（operationToken 常见格式）
	if got := JWTExp("prefix:" + mk(1893456001)); got != 1893456001 {
		t.Fatalf("带前缀 JWTExp=%d", got)
	}
}

func TestHumanDurAndItoa(t *testing.T) {
	if Itoa(0) != "0" || Itoa(-42) != "-42" || Itoa(1234) != "1234" {
		t.Fatalf("Itoa 不符: %q %q %q", Itoa(0), Itoa(-42), Itoa(1234))
	}
	if HumanDur(0) != "0 秒" || HumanDur(90*time.Second) != "1 分钟" || HumanDur(362*time.Minute) != "362 分钟" {
		t.Fatalf("HumanDur 不符: %q %q %q", HumanDur(0), HumanDur(90*time.Second), HumanDur(362*time.Minute))
	}
}

func TestTruncateSnippet(t *testing.T) {
	if got := Truncate("abcdef", 3); got != "abc…" {
		t.Fatalf("Truncate=%q", got)
	}
	if got := Truncate("abc", 10); got != "abc" {
		t.Fatalf("Truncate 短串=%q", got)
	}
	long := make([]byte, 300)
	for i := range long {
		long[i] = 'x'
	}
	if got := Snippet(long); len(got) != 203 {
		t.Fatalf("Snippet 长度=%d", len(got))
	}
}

func TestRandomIDs(t *testing.T) {
	code := RandomDeviceCode()
	if len(code) != 36 || code[:4] != "web_" {
		t.Fatalf("设备码格式不符: %q", code)
	}
	uuidRe := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !uuidRe.MatchString(RandomUUID()) {
		t.Fatalf("UUID 格式不符: %q", RandomUUID())
	}
}

func TestFlexStr(t *testing.T) {
	var v struct {
		A FlexStr `json:"a"`
		B FlexStr `json:"b"`
		C FlexStr `json:"c"`
	}
	if err := json.Unmarshal([]byte(`{"a":200,"b":"200","c":null}`), &v); err != nil {
		t.Fatal(err)
	}
	if v.A.String() != "200" || v.B.String() != "200" || v.C.String() != "" {
		t.Fatalf("FlexStr 解析不符: %q %q %q", v.A, v.B, v.C)
	}
}
