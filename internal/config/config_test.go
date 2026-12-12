package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidHHMM(t *testing.T) {
	cases := map[string]bool{
		"08:05": true, "00:00": true, "23:59": true,
		"24:00": false, "8:05": false, "08:60": false, "abcde": false, "": false,
	}
	for s, want := range cases {
		if got := ValidHHMM(s); got != want {
			t.Errorf("ValidHHMM(%q)=%v, want %v", s, got, want)
		}
	}
}

func TestLoadDefault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ClaimTime != "08:05" || cfg.KeepaliveIntervalMin != 15 {
		t.Fatal("默认值不符")
	}
	if cfg.KeepaliveMouseX != 1180 || cfg.KeepaliveMouseY != 680 || cfg.KeepaliveSyncSec != 60 {
		t.Fatalf("保活默认参数不符: %d %d %d", cfg.KeepaliveMouseX, cfg.KeepaliveMouseY, cfg.KeepaliveSyncSec)
	}
	if cfg.ManagerKeepalive != true || cfg.ManagerIntervalSec != 60 {
		t.Fatalf("管理端默认参数不符: %v %d", cfg.ManagerKeepalive, cfg.ManagerIntervalSec)
	}
	if cfg.HostGuard != true || cfg.HostGuardIntervalSec != 600 || cfg.ShutdownEventLog != true {
		t.Fatalf("本机守护默认参数不符: %v %d %v", cfg.HostGuard, cfg.HostGuardIntervalSec, cfg.ShutdownEventLog)
	}
	// 二次读取应成功
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}

// 记事本另存为 UTF-8 会带 BOM，配置必须仍能解析。
func TestLoadWithBOM(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	content := "\xEF\xBB\xBF" + `{"claim_time":"07:30","keepalive_enabled":true,"accounts":[]}`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("带 BOM 的配置应能解析: %v", err)
	}
	if cfg.ClaimTime != "07:30" {
		t.Fatalf("claim_time=%s", cfg.ClaimTime)
	}
}

// 越界字段应回落到安全默认值，且不影响未越界字段。
func TestNormalizeBounds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	content := `{
		"base_url": "http://127.0.0.1:1234/",
		"auth_header": "",
		"claim_time": "25:00",
		"stagger_sec": -3,
		"keepalive_interval_min": 0,
		"keepalive_move_sec": 1,
		"keepalive_mouse_x": 10,
		"keepalive_mouse_y": 30000,
		"keepalive_sync_sec": 5000,
		"manager_interval_sec": 5,
		"host_guard_interval_sec": 9999,
		"accounts": []
	}`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BaseURL != "http://127.0.0.1:1234" || cfg.AuthHeader != "x-token" || cfg.ClaimTime != "08:05" {
		t.Fatalf("基础字段归一化不符: %q %q %q", cfg.BaseURL, cfg.AuthHeader, cfg.ClaimTime)
	}
	if cfg.StaggerSec != 0 || cfg.KeepaliveIntervalMin != 15 || cfg.KeepaliveMoveSec != 30 {
		t.Fatalf("节奏字段归一化不符: %d %d %d", cfg.StaggerSec, cfg.KeepaliveIntervalMin, cfg.KeepaliveMoveSec)
	}
	if cfg.KeepaliveMouseX != 1180 || cfg.KeepaliveMouseY != 680 || cfg.KeepaliveSyncSec != 3600 {
		t.Fatalf("保活字段归一化不符: %d %d %d", cfg.KeepaliveMouseX, cfg.KeepaliveMouseY, cfg.KeepaliveSyncSec)
	}
	if cfg.ManagerIntervalSec != 60 || cfg.HostGuardIntervalSec != 3600 {
		t.Fatalf("守护字段归一化不符: %d %d", cfg.ManagerIntervalSec, cfg.HostGuardIntervalSec)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	cfg := Default()
	cfg.Accounts = []Account{{Alias: "a", Enabled: true, Token: "t", SSOToken: "s"}}
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	back, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Accounts) != 1 || back.Accounts[0].SSOToken != "s" || !back.Accounts[0].Enabled {
		t.Fatalf("账号往返不一致: %+v", back.Accounts)
	}
}
