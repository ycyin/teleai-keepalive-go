// Package config 负责配置文件的结构、默认值、加载与持久化。
//
// 配置字段与历史版本保持完全兼容：新增字段全部带 omitempty，
// 旧配置可直接读取；缺失字段使用默认值补齐。
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
)

// Account 是单个云电脑账号的登录凭证。
type Account struct {
	Alias        string `json:"alias"`
	Enabled      bool   `json:"enabled"`
	Token        string `json:"token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	SSOToken     string `json:"sso_token,omitempty"`
}

// Config 是程序全部可配置项。
type Config struct {
	BaseURL              string `json:"base_url"`
	AuthHeader           string `json:"auth_header"`
	ClaimTime            string `json:"claim_time"`
	CatchupOnStart       bool   `json:"catchup_on_start"`
	StaggerSec           int    `json:"stagger_sec"`
	KeepaliveEnabled     bool   `json:"keepalive_enabled"`
	KeepaliveIntervalMin int    `json:"keepalive_interval_min"`
	KeepaliveMoveSec     int    `json:"keepalive_move_sec,omitempty"`
	KeepaliveMouseX      int    `json:"keepalive_mouse_x,omitempty"`
	KeepaliveMouseY      int    `json:"keepalive_mouse_y,omitempty"`
	KeepaliveSyncSec     int    `json:"keepalive_sync_sec,omitempty"`
	KickWaitMin          int    `json:"kick_wait_min,omitempty"`
	AutoRestart          bool   `json:"auto_restart"`
	// 管理端活跃保活：平台约 60 分钟未检测到活跃会关机，接口心跳可刷新计时。
	ManagerKeepalive   bool `json:"manager_keepalive"`
	ManagerIntervalSec int  `json:"manager_interval_sec,omitempty"`
	// 本机守护：保证 clipa 服务运行、电源按钮动作正确、记录关机事件。
	HostGuard            bool      `json:"host_guard"`
	HostGuardIntervalSec int       `json:"host_guard_interval_sec,omitempty"`
	ShutdownEventLog     bool      `json:"shutdown_event_log"`
	Accounts             []Account `json:"accounts"`
}

// Default 返回内置默认配置。
func Default() *Config {
	return &Config{
		BaseURL:              "https://agent.teleai.com.cn",
		AuthHeader:           "x-token",
		ClaimTime:            "08:05",
		CatchupOnStart:       true,
		StaggerSec:           8,
		KeepaliveEnabled:     true,
		KeepaliveIntervalMin: 15,
		KeepaliveMoveSec:     30,
		KeepaliveMouseX:      1180,
		KeepaliveMouseY:      680,
		KeepaliveSyncSec:     60,
		KickWaitMin:          30,
		AutoRestart:          false,
		ManagerKeepalive:     true,
		ManagerIntervalSec:   60,
		HostGuard:            true,
		HostGuardIntervalSec: 600,
		ShutdownEventLog:     true,
		Accounts:             []Account{{Alias: "账号1", Enabled: false, Token: ""}},
	}
}

// Load 读取并规范化配置；文件不存在时生成默认配置。
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		cfg := Default()
		if werr := Save(path, cfg); werr != nil {
			return nil, fmt.Errorf("生成默认配置失败: %w", werr)
		}
		log.Printf("已生成默认配置 %s，请填入账号 token 后重启", path)
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}
	// 记事本等编辑器可能写入 UTF-8 BOM，json.Unmarshal 会因此报错
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	cfg := Default()
	if err := json.Unmarshal(b, cfg); err != nil {
		return nil, fmt.Errorf("解析配置失败: %w", err)
	}
	normalize(cfg)
	return cfg, nil
}

// Save 以与历史版本一致的格式写回配置（两空格缩进、0600 权限）。
func Save(path string, cfg *Config) error {
	buf, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, buf, 0600)
}

// normalize 把越界或缺失的字段修正为安全默认值。
func normalize(cfg *Config) {
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.AuthHeader == "" {
		cfg.AuthHeader = "x-token"
	}
	if !ValidHHMM(cfg.ClaimTime) {
		log.Printf("claim_time 不是 HH:MM，回退为 08:05")
		cfg.ClaimTime = "08:05"
	}
	if cfg.KeepaliveIntervalMin < 1 {
		cfg.KeepaliveIntervalMin = 15
	}
	if cfg.KeepaliveMoveSec < 2 {
		cfg.KeepaliveMoveSec = 30
	}
	if cfg.KeepaliveMouseX < 50 || cfg.KeepaliveMouseX > 20000 {
		cfg.KeepaliveMouseX = 1180
	}
	if cfg.KeepaliveMouseY < 50 || cfg.KeepaliveMouseY > 20000 {
		cfg.KeepaliveMouseY = 680
	}
	if cfg.KeepaliveSyncSec < 30 {
		cfg.KeepaliveSyncSec = 60
	}
	if cfg.KeepaliveSyncSec > 3600 {
		cfg.KeepaliveSyncSec = 3600
	}
	if cfg.StaggerSec < 0 {
		cfg.StaggerSec = 0
	}
	if cfg.ManagerIntervalSec < 30 {
		cfg.ManagerIntervalSec = 60
	}
	if cfg.ManagerIntervalSec > 3600 {
		cfg.ManagerIntervalSec = 3600
	}
	if cfg.HostGuardIntervalSec < 60 {
		cfg.HostGuardIntervalSec = 600
	}
	if cfg.HostGuardIntervalSec > 3600 {
		cfg.HostGuardIntervalSec = 3600
	}
}

// ValidHHMM 判断字符串是否为合法的 24 小时制 HH:MM。
func ValidHHMM(s string) bool {
	if len(s) != 5 || s[2] != ':' {
		return false
	}
	var h, m int
	_, err := fmt.Sscanf(s, "%2d:%2d", &h, &m)
	return err == nil && h >= 0 && h < 24 && m >= 0 && m < 60
}
