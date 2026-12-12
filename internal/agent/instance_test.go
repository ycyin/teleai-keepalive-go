package agent

import "testing"

func TestExtractConnectToken(t *testing.T) {
	cases := map[string]string{
		"https://pc.ctyun.cn/#/fullview?token=abc123": "abc123",
		"https://pc.ctyun.cn/?token=xyz":              "xyz",
		"https://pc.ctyun.cn/#/x?token=1&foo=2":       "1",
		"token=rawvalue&x=1":                          "rawvalue",
		"":                                            "",
	}
	for in, want := range cases {
		if got := ExtractConnectToken(in); got != want {
			t.Errorf("ExtractConnectToken(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestNormalizeCookie(t *testing.T) {
	const tok = "Em9xR4:eyJhbGciOiJIUzI1NiJ9.abc.def"
	cases := map[string]string{
		tok:                                    "operationToken=" + tok,
		"operationToken=" + tok:                "operationToken=" + tok,
		"a=1; operationToken=" + tok + "; b=2": "operationToken=" + tok,
	}
	for in, want := range cases {
		if got := normalizeCookie(in); got != want {
			t.Errorf("normalizeCookie(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestInstanceStatusPlan(t *testing.T) {
	cases := []struct {
		status       int
		needsStart   bool
		transitional bool
	}{
		{3, true, false},    // 已关机/已回收 → 开机
		{2, false, true},    // 过渡中 → 等待
		{1, false, true},    // 创建中 → 等待
		{4, false, true},    // 启动中 → 等待
		{5, false, true},    // 开机中 → 等待
		{6, false, true},    // 重启中 → 等待
		{7, false, true},    // 重置中 → 等待
		{100, false, false}, // 运行中 → 直接连接
		{9, true, false},    // 未收录状态 → 尝试开机
	}
	for _, c := range cases {
		if got := InstanceNeedsStart(c.status); got != c.needsStart {
			t.Errorf("InstanceNeedsStart(%d)=%v, want %v", c.status, got, c.needsStart)
		}
		if got := instanceTransitional(c.status); got != c.transitional {
			t.Errorf("instanceTransitional(%d)=%v, want %v", c.status, got, c.transitional)
		}
	}
	if InstanceStatusName(100) != "运行中" || InstanceStatusName(3) != "已关机/已回收" {
		t.Fatalf("状态名称不符: %s / %s", InstanceStatusName(100), InstanceStatusName(3))
	}
	if InstanceStatusName(42) != "未知状态(42)" {
		t.Fatalf("未收录状态名称不符: %s", InstanceStatusName(42))
	}
}

func TestStatusReasonSuffix(t *testing.T) {
	if got := StatusReasonSuffix(map[string]interface{}{"statusReason": float64(10)}); got == "" {
		t.Fatal("statusReason=10 应返回原因后缀")
	}
	if got := StatusReasonSuffix(map[string]interface{}{"statusReason": 0}); got != "" {
		t.Fatalf("statusReason=0 应为空，实际 %q", got)
	}
	if got := StatusReasonSuffix(map[string]interface{}{}); got != "" {
		t.Fatalf("无 statusReason 应为空，实际 %q", got)
	}
}
