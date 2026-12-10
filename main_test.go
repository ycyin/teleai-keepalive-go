package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func testCfg(base string) *Config {
	c := defaultConfig()
	c.BaseURL = base
	c.StaggerSec = 0
	c.Accounts = []Account{{Alias: "测试账号", Enabled: true, Token: "test-token-123"}}
	return c
}

func jsonReply(w http.ResponseWriter, code int, v interface{}) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func TestValidHHMM(t *testing.T) {
	cases := map[string]bool{
		"08:05": true, "00:00": true, "23:59": true,
		"24:00": false, "8:05": false, "08:60": false, "abcde": false, "": false,
	}
	for s, want := range cases {
		if got := validHHMM(s); got != want {
			t.Errorf("validHHMM(%q)=%v, want %v", s, got, want)
		}
	}
}

func TestFindKey(t *testing.T) {
	var v interface{}
	_ = json.Unmarshal([]byte(`{"code":0,"data":{"list":[{"id":9,"status":4}],"current_points_balance":1250}}`), &v)
	if bal, ok := findKey(v, "current_points_balance"); !ok || bal.(float64) != 1250 {
		t.Fatalf("findKey balance got %v %v", bal, ok)
	}
	if _, ok := findKey(v, "not_exist"); ok {
		t.Fatal("findKey should miss")
	}
}

// 模拟平台服务：校验 operationToken / x-token，按路径返回对应结构
func mockPlatform(t *testing.T, completed bool, claimCode int, restartCalls *int64) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := r.URL.Query().Get("operationToken")
		if tok == "" {
			tok = r.Header.Get("x-token")
		}
		if tok != "test-token-123" {
			jsonReply(w, 401, map[string]interface{}{"code": 401, "msg": "unauthorized"})
			return
		}
		switch {
		case strings.Contains(r.URL.Path, "checkDayTask"):
			jsonReply(w, 200, map[string]interface{}{"code": 0, "data": map[string]interface{}{"completed": completed}})
		case strings.Contains(r.URL.Path, "checkTask"):
			jsonReply(w, 200, map[string]interface{}{"code": claimCode, "data": map[string]interface{}{"points": 50}})
		case strings.Contains(r.URL.Path, "userCenter"):
			jsonReply(w, 200, map[string]interface{}{"code": 0, "data": map[string]interface{}{"current_points_balance": 1250, "plan_display_name": "免费版"}})
		case strings.Contains(r.URL.Path, "instance/list"):
			jsonReply(w, 200, map[string]interface{}{"code": 0, "data": map[string]interface{}{"list": []interface{}{
				map[string]interface{}{"id": 9001, "status": 4},
				map[string]interface{}{"id": 9002, "status": 2},
			}}})
		case strings.Contains(r.URL.Path, "instance/restart"):
			body, _ := io.ReadAll(r.Body)
			var m map[string]interface{}
			_ = json.Unmarshal(body, &m)
			if m["id"] == nil {
				jsonReply(w, 400, map[string]interface{}{"code": 400})
				return
			}
			atomic.AddInt64(restartCalls, 1)
			jsonReply(w, 200, map[string]interface{}{"code": 0, "msg": "ok"})
		default:
			jsonReply(w, 404, map[string]interface{}{"code": 404})
		}
	}))
}

func TestClaimAlreadyDone(t *testing.T) {
	var restarts int64
	srv := mockPlatform(t, true, 0, &restarts)
	defer srv.Close()
	cfg := testCfg(srv.URL)
	if !claimOne(cfg, cfg.Accounts[0]) {
		t.Fatal("已领取应视为正常")
	}
}

func TestClaimSuccess(t *testing.T) {
	var restarts int64
	srv := mockPlatform(t, false, 0, &restarts)
	defer srv.Close()
	cfg := testCfg(srv.URL)
	if !claimOne(cfg, cfg.Accounts[0]) {
		t.Fatal("领取应成功")
	}
}

func TestClaimUnauthorized(t *testing.T) {
	var restarts int64
	srv := mockPlatform(t, false, 0, &restarts)
	defer srv.Close()
	cfg := testCfg(srv.URL)
	acc := cfg.Accounts[0]
	acc.Token = "wrong-token"
	if claimOne(cfg, acc) {
		t.Fatal("401 应判失败")
	}
}

func TestClaimCode2(t *testing.T) {
	var restarts int64
	srv := mockPlatform(t, false, 2, &restarts)
	defer srv.Close()
	cfg := testCfg(srv.URL)
	if claimOne(cfg, cfg.Accounts[0]) {
		t.Fatal("code=2 应判失败")
	}
}

func TestClaimRoundMultiAccount(t *testing.T) {
	var restarts int64
	srv := mockPlatform(t, false, 0, &restarts)
	defer srv.Close()
	cfg := testCfg(srv.URL)
	cfg.Accounts = append(cfg.Accounts, Account{Alias: "账号2", Enabled: true, Token: "test-token-123"})
	cfg.Accounts = append(cfg.Accounts, Account{Alias: "停用", Enabled: false, Token: "x"})
	if !claimRound(cfg) {
		t.Fatal("多账号轮次应全部成功")
	}
}

func TestKeepalivePatrolNoRestart(t *testing.T) {
	var restarts int64
	srv := mockPlatform(t, false, 0, &restarts)
	defer srv.Close()
	cfg := testCfg(srv.URL)
	cfg.AutoRestart = true
	keepaliveOne(cfg, cfg.Accounts[0])
	if n := atomic.LoadInt64(&restarts); n != 0 {
		t.Fatalf("开关机由 CLINK worker 负责，轮询不应下发重启，实际 %d", n)
	}
}

func TestKeepaliveNoRestartByDefault(t *testing.T) {
	var restarts int64
	srv := mockPlatform(t, false, 0, &restarts)
	defer srv.Close()
	cfg := testCfg(srv.URL)
	keepaliveOne(cfg, cfg.Accounts[0])
	if n := atomic.LoadInt64(&restarts); n != 0 {
		t.Fatalf("默认不应自动重启，实际 %d", n)
	}
}

func TestLoadConfigDefault(t *testing.T) {
	dir := t.TempDir()
	path := dir + "\\config.json"
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClaimTime != "08:05" || cfg.KeepaliveIntervalMin != 15 {
		t.Fatal("默认值不符")
	}
	if cfg.KeepaliveMouseX != 1180 || cfg.KeepaliveMouseY != 680 || cfg.KeepaliveSyncSec != 60 {
		t.Fatalf("保活默认参数不符: %d %d %d", cfg.KeepaliveMouseX, cfg.KeepaliveMouseY, cfg.KeepaliveSyncSec)
	}
	// 二次读取应成功
	if _, err := loadConfig(path); err != nil {
		t.Fatal(err)
	}
}

// 记事本另存为 UTF-8 会带 BOM，配置必须仍能解析。
func TestLoadConfigWithBOM(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	content := "\xEF\xBB\xBF" + `{"claim_time":"07:30","keepalive_enabled":true,"accounts":[]}`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("带 BOM 的配置应能解析: %v", err)
	}
	if cfg.ClaimTime != "07:30" {
		t.Fatalf("claim_time=%s", cfg.ClaimTime)
	}
}
