package agent

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ycyin/teleai-keepalive-go/internal/config"
)

func testCfg(base string) *config.Config {
	c := config.Default()
	c.BaseURL = base
	c.StaggerSec = 0
	c.Accounts = []config.Account{{Alias: "测试账号", Enabled: true, Token: "test-token-123"}}
	return c
}

func jsonReply(w http.ResponseWriter, code int, v interface{}) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(b)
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
	if !ClaimOne(cfg, cfg.Accounts[0]) {
		t.Fatal("已领取应视为正常")
	}
}

func TestClaimSuccess(t *testing.T) {
	var restarts int64
	srv := mockPlatform(t, false, 0, &restarts)
	defer srv.Close()
	cfg := testCfg(srv.URL)
	if !ClaimOne(cfg, cfg.Accounts[0]) {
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
	if ClaimOne(cfg, acc) {
		t.Fatal("401 应判失败")
	}
}

func TestClaimCode2(t *testing.T) {
	var restarts int64
	srv := mockPlatform(t, false, 2, &restarts)
	defer srv.Close()
	cfg := testCfg(srv.URL)
	if ClaimOne(cfg, cfg.Accounts[0]) {
		t.Fatal("code=2 应判失败")
	}
}

func TestClaimRoundMultiAccount(t *testing.T) {
	var restarts int64
	srv := mockPlatform(t, false, 0, &restarts)
	defer srv.Close()
	cfg := testCfg(srv.URL)
	cfg.Accounts = append(cfg.Accounts, config.Account{Alias: "账号2", Enabled: true, Token: "test-token-123"})
	cfg.Accounts = append(cfg.Accounts, config.Account{Alias: "停用", Enabled: false, Token: "x"})
	if !ClaimRound(cfg) {
		t.Fatal("多账号轮次应全部成功")
	}
}

func TestPatrolNoRestart(t *testing.T) {
	var restarts int64
	srv := mockPlatform(t, false, 0, &restarts)
	defer srv.Close()
	cfg := testCfg(srv.URL)
	cfg.AutoRestart = true
	PatrolOne(cfg, cfg.Accounts[0])
	if n := atomic.LoadInt64(&restarts); n != 0 {
		t.Fatalf("开关机由 CLINK worker 负责，轮询不应下发重启，实际 %d", n)
	}
}

func TestPatrolNoRestartByDefault(t *testing.T) {
	var restarts int64
	srv := mockPlatform(t, false, 0, &restarts)
	defer srv.Close()
	cfg := testCfg(srv.URL)
	PatrolOne(cfg, cfg.Accounts[0])
	if n := atomic.LoadInt64(&restarts); n != 0 {
		t.Fatalf("默认不应自动重启，实际 %d", n)
	}
}

func TestSapiTokenPrefersSSO(t *testing.T) {
	if got := SapiToken(config.Account{Token: "console", SSOToken: " sso "}); got != "sso" {
		t.Fatalf("应优先使用 sso_token，实际 %q", got)
	}
	if got := SapiToken(config.Account{Token: " console "}); got != "console" {
		t.Fatalf("无 sso_token 时应回退 token，实际 %q", got)
	}
}
