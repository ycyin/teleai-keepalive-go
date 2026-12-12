package manager

import (
	"errors"
	"testing"
	"time"

	"github.com/ycyin/teleai-keepalive-go/internal/config"
)

func TestManagerIntervalBounds(t *testing.T) {
	cases := []struct {
		sec  int
		want time.Duration
	}{
		{0, time.Minute},
		{29, time.Minute},
		{60, time.Minute},
		{120, 2 * time.Minute},
		{3600, time.Hour},
		{9999, time.Hour},
	}
	for _, c := range cases {
		if got := managerInterval(&config.Config{ManagerIntervalSec: c.sec}); got != c.want {
			t.Errorf("managerInterval(%d)=%v, want %v", c.sec, got, c.want)
		}
	}
}

func TestManagerTokenPrefersSSO(t *testing.T) {
	if got := managerToken(config.Account{Token: "console", SSOToken: " sso "}); got != "sso" {
		t.Fatalf("应优先使用 sso_token，实际 %q", got)
	}
	if got := managerToken(config.Account{Token: " console "}); got != "console" {
		t.Fatalf("无 sso_token 时应回退 token，实际 %q", got)
	}
}

// 相同错误在节流窗口内只记录一次，窗口外重新记录。
func TestLogErrorThrottle(t *testing.T) {
	w := &Worker{states: map[string]*state{}}
	st := w.state("a")
	err := errors.New("network down")
	w.logError(st, "[a]", "查询实例状态失败", err)
	first := st.lastErrLog
	if first.IsZero() {
		t.Fatal("首次错误应被记录")
	}
	// 立即重复：时间戳保持不变（被节流）
	w.logError(st, "[a]", "查询实例状态失败", err)
	if !st.lastErrLog.Equal(first) {
		t.Fatal("重复错误应被节流")
	}
	// 超过窗口后重新记录
	st.lastErrLog = time.Now().Add(-errLogEvery - time.Second)
	before := st.lastErrLog
	w.logError(st, "[a]", "查询实例状态失败", err)
	if !st.lastErrLog.After(before) {
		t.Fatal("节流窗口过后应重新记录")
	}
}
