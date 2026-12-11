// 天翼云电脑 自动签到 + 保活（Go 版，无授权校验，纯标准库）
//
// 接口依据：对 TeleAgent 保活工具的静态分析（见《保活程序原理分析报告.md》）。
// 已证实接口：
//   - GET {base}/superCowork/sapi/user/portal/companyStore/v3/checkDayTask?theme=light  查每日任务
//   - GET {base}/superCowork/sapi/user/portal/companyStore/checkTask?type=daily_login   领取每日积分
//   - GET {base}/superCowork/sapi/user/portal/companyStore/userCenter                   查积分余额
//   - GET {base}/teleagent-manager/v1/instance/list                                     实例列表（保活巡检）
//   - POST {base}/teleagent-manager/v1/instance/restart  {"id": 实例id}                 重启实例
//
// 未证实、可配置的部分（详见 README）：
//   - 管理接口与 sapi 统一使用 x-token 请求头鉴权（已实测两种接口均 200）
//   - 令牌来自独立 OAuth 客户端（superCowork）的 operationToken，有效期约 30 天
//   - 保活为协议级 CLINK 长连接（MAIN/DISPLAY/INPUTS 三通道 + 心跳 + 假鼠标）
//
// 登录：TeleAgentGo.exe -login cowork（自动打开登录窗口读取 operationToken，
// 或带 -user/-pass 直接密码登录）。控制台令牌（-login browser）不再用于签到/保活。
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) TeleAgentDashboard/1.0"

// ---------- 配置 ----------

type Account struct {
	Alias        string `json:"alias"`
	Enabled      bool   `json:"enabled"`
	Token        string `json:"token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	SSOToken     string `json:"sso_token,omitempty"`
}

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

func defaultConfig() *Config {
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

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		cfg := defaultConfig()
		buf, _ := json.MarshalIndent(cfg, "", "  ")
		if werr := os.WriteFile(path, buf, 0600); werr != nil {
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
	cfg := defaultConfig()
	if err := json.Unmarshal(b, cfg); err != nil {
		return nil, fmt.Errorf("解析配置失败: %w", err)
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.AuthHeader == "" {
		cfg.AuthHeader = "x-token"
	}
	if !validHHMM(cfg.ClaimTime) {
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
	return cfg, nil
}

func validHHMM(s string) bool {
	if len(s) != 5 || s[2] != ':' {
		return false
	}
	var h, m int
	_, err := fmt.Sscanf(s, "%2d:%2d", &h, &m)
	return err == nil && h >= 0 && h < 24 && m >= 0 && m < 60
}

// ---------- HTTP ----------

var httpClient = &http.Client{Timeout: 30 * time.Second}

// doRequest 发起请求。sapi 接口凭证走 operationToken 查询参数（由调用方拼好），
// 管理接口凭证走 cfg.AuthHeader 请求头。两处都带上 token 以最大化兼容。
func doRequest(cfg *Config, method, rawURL, token string, body []byte) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = strings.NewReader(string(body))
	}
	req, err := http.NewRequest(method, rawURL, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	if token != "" {
		req.Header.Set(cfg.AuthHeader, token)
		// 平台前端标准鉴权头（逆向自公开前端）：Authorization: Bearer <access_token>
		if cfg.AuthHeader != "Authorization" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, b, err
}

func sapiURL(cfg *Config, path, query, token string) string {
	if query != "" {
		query += "&"
	}
	return cfg.BaseURL + "/superCowork/sapi" + path + "?" + query + "operationToken=" + url.QueryEscape(token)
}

// findKey 在任意嵌套的 JSON 结构里递归找第一个指定键（响应包裹层级未知时的兜底）。
func findKey(v interface{}, key string) (interface{}, bool) {
	switch t := v.(type) {
	case map[string]interface{}:
		if val, ok := t[key]; ok {
			return val, true
		}
		for _, val := range t {
			if r, ok := findKey(val, key); ok {
				return r, ok
			}
		}
	case []interface{}:
		for _, val := range t {
			if r, ok := findKey(val, key); ok {
				return r, ok
			}
		}
	}
	return nil, false
}

func parseJSON(b []byte) interface{} {
	var v interface{}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil
	}
	return v
}

func num(v interface{}) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

// sapiToken 签到/保活接口优先使用超级协作令牌（operationToken），
// 没有时退回控制台令牌（兼容旧配置）。
func sapiToken(acc Account) string {
	if s := strings.TrimSpace(acc.SSOToken); s != "" {
		return s
	}
	return strings.TrimSpace(acc.Token)
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

// ---------- 每日签到 ----------

// claimOne 单账号领取。返回 true=本轮正常（含已领过）。
func claimOne(cfg *Config, acc Account) bool {
	tag := "[" + acc.Alias + "]"
	token := sapiToken(acc)
	// 空 token 也发起只读查询，便于探测接口连通性与鉴权响应（预期 401）

	// 1. 查任务状态（失败不阻塞，直接尝试领取——领取接口平台侧幂等）
	st, b, err := doRequest(cfg, "GET", sapiURL(cfg, "/user/portal/companyStore/v3/checkDayTask", "theme=light", token), token, nil)
	if err != nil {
		log.Printf("%s 查任务状态失败（%v），直接尝试领取", tag, err)
	} else if st == 401 {
		log.Printf("%s 凭证失效(401)，请运行 TeleAgentGo.exe -login cowork 重新登录", tag)
		return false
	} else if v := parseJSON(b); v != nil {
		if c, ok := findKey(v, "completed"); ok && c == true {
			log.Printf("%s 今日积分已领取%s", tag, balanceSuffix(cfg, acc, token))
			return true
		}
	}

	// 2. 领取
	st, b, err = doRequest(cfg, "GET", sapiURL(cfg, "/user/portal/companyStore/checkTask", "type=daily_login", token), token, nil)
	if err != nil {
		log.Printf("%s 领取接口失败：%v", tag, err)
		return false
	}
	if st == 401 {
		log.Printf("%s 凭证失效(401)，请运行 TeleAgentGo.exe -login cowork 重新登录", tag)
		return false
	}
	if st != 200 {
		log.Printf("%s 领取失败：HTTP %d %s", tag, st, snippet(b))
		return false
	}
	v := parseJSON(b)
	if v == nil {
		log.Printf("%s 领取失败：返回不是 JSON：%s", tag, snippet(b))
		return false
	}
	if c, ok := findKey(v, "code"); ok {
		if f, isNum := num(c); isNum && f == 2 {
			log.Printf("%s 凭证已失效(code=2)，请运行 TeleAgentGo.exe -login cowork 重新登录", tag)
			return false
		}
	}

	// 3. 查余额确认
	suffix := balanceSuffix(cfg, acc, token)
	if suffix != "" {
		log.Printf("%s 每日积分领取成功%s", tag, suffix)
		return true
	}
	// 余额没查到但领取接口正常返回：按响应 code 判定
	if c, ok := findKey(v, "code"); ok {
		if f, isNum := num(c); isNum && (f == 0 || f == 200) {
			log.Printf("%s 每日积分领取成功（余额未读到）", tag)
			return true
		}
	}
	log.Printf("%s 领取未成功：%s", tag, snippet(b))
	return false
}

func balanceSuffix(cfg *Config, acc Account, token string) string {
	st, b, err := doRequest(cfg, "GET", sapiURL(cfg, "/user/portal/companyStore/userCenter", "", token), token, nil)
	if err != nil || st != 200 {
		return ""
	}
	v := parseJSON(b)
	if v == nil {
		return ""
	}
	if bal, ok := findKey(v, "current_points_balance"); ok {
		return fmt.Sprintf("，余额 %v", bal)
	}
	return ""
}

// claimRound 为所有启用账号领一轮。返回 true=全部正常。
func claimRound(cfg *Config) bool {
	var active []Account
	for _, a := range cfg.Accounts {
		if a.Enabled {
			active = append(active, a)
		}
	}
	if len(active) == 0 {
		log.Printf("没有已启用的账号，跳过本轮")
		return true
	}
	log.Printf("开始领取每日积分，共 %d 个账号", len(active))
	allOK := true
	for i, a := range active {
		if i > 0 && cfg.StaggerSec > 0 {
			time.Sleep(time.Duration(cfg.StaggerSec) * time.Second)
		}
		if !claimOne(cfg, a) {
			allOK = false
		}
	}
	if allOK {
		log.Printf("本轮结束：%d 个账号，全部正常", len(active))
	} else {
		log.Printf("本轮结束：%d 个账号，有失败", len(active))
	}
	return allOK
}

// ---------- 实例保活 ----------

func keepaliveOne(cfg *Config, acc Account) {
	tag := "[" + acc.Alias + "]"
	token := sapiToken(acc)
	if token == "" {
		token = strings.TrimSpace(acc.Token)
	}
	st, b, err := doRequest(cfg, "GET", cfg.BaseURL+"/teleagent-manager/v1/instance/list", token, nil)
	if err == nil && st == 401 {
		if alt := strings.TrimSpace(acc.Token); alt != "" && alt != token {
			log.Printf("%s 实例列表鉴权失败，尝试使用控制台令牌重试", tag)
			token = alt
			st, b, err = doRequest(cfg, "GET", cfg.BaseURL+"/teleagent-manager/v1/instance/list", token, nil)
		}
	}
	if err != nil {
		log.Printf("%s 保活失败：%v", tag, err)
		return
	}
	if st == 401 {
		log.Printf("%s 保活失败：凭证失效(401)，请运行 TeleAgentGo.exe -login cowork 重新登录", tag)
		return
	}
	v := parseJSON(b)
	if v == nil {
		log.Printf("%s 保活失败：HTTP %d 返回不是 JSON：%s", tag, st, snippet(b))
		return
	}
	if c, ok := findKey(v, "code"); ok {
		if f, isNum := num(c); isNum && f == 2 {
			log.Printf("%s 保活失败：code=2（token 可能已失效）", tag)
			return
		}
	}
	// 实例数组可能包在 data / data.list / data.instances 等层级下，逐一尝试
	var items []interface{}
	if arr, ok := v.([]interface{}); ok {
		items = arr
	} else {
		for _, key := range []string{"list", "instances", "records"} {
			if lv, ok := findKey(v, key); ok {
				if arr, ok := lv.([]interface{}); ok {
					items = arr
					break
				}
			}
		}
		if items == nil {
			if dv, ok := findKey(v, "data"); ok {
				if arr, ok := dv.([]interface{}); ok {
					items = arr
				}
			}
		}
	}
	if len(items) == 0 {
		log.Printf("%s 名下没有云电脑实例（或响应结构未识别：%s）", tag, snippet(b))
		return
	}
	for _, it := range items {
		idv, _ := findKey(it, "id")
		if idv == nil {
			idv, _ = findKey(it, "instanceId")
		}
		sv, _ := findKey(it, "status")
		sf, _ := num(sv)
		status := int(sf)
		log.Printf("%s 实例 %v：%s", tag, idv, instanceStatusName(status))
		// 实例开关机与协议级会话由 CLINK worker 负责；这里只做状态巡检。
	}
}

func keepaliveRound(cfg *Config) {
	for _, a := range cfg.Accounts {
		if a.Enabled && sapiToken(a) != "" {
			keepaliveOne(cfg, a)
		}
	}
}

// ---------- 主循环 ----------

func main() {
	configPath := flag.String("config", "config.json", "配置文件路径")
	once := flag.Bool("once", false, "立即领一轮积分后退出（不常驻）")
	loginMode := flag.String("login", "", "登录获取令牌：cowork=超级协作(签到保活，浏览器自动读取) browser=控制台(旧) password=账号密码")
	alias := flag.String("alias", "账号1", "登录/导入令牌对应的账号别名")
	loginName := flag.String("user", "", "密码登录的账号名（手机号/邮箱/账号名）")
	password := flag.String("pass", "", "密码登录的密码")
	importAccess := flag.String("import-token", "", "手动导入 access_token（从浏览器复制）")
	importRefresh := flag.String("import-refresh", "", "手动导入 refresh_token（可选）")
	refreshNow := flag.Bool("refresh", false, "立即对所有账号执行一次令牌续期后退出")
	flag.Parse()

	exeDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	if !filepath.IsAbs(*configPath) {
		*configPath = filepath.Join(exeDir, *configPath)
	}

	logDir := filepath.Join(exeDir, "logs")
	_ = os.MkdirAll(logDir, 0755)
	logFile, err := os.OpenFile(filepath.Join(logDir, "teleagent-go.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err == nil {
		defer logFile.Close()
		log.SetOutput(io.MultiWriter(os.Stdout, logFile))
	}
	log.SetFlags(0)
	log.SetPrefix("")
	// 统一带时间戳
	stdLog := log.Writer()
	log.SetOutput(&tsWriter{w: stdLog})

	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("读取配置失败：%v", err)
	}

	switch {
	case *importAccess != "":
		if err := importToken(*configPath, *alias, *importAccess, *importRefresh); err != nil {
			log.Fatalf("导入失败：%v", err)
		}
		return
	case *loginMode == "browser":
		if err := loginBrowser(cfg, *configPath, *alias, ssoBase); err != nil {
			log.Fatalf("登录失败：%v", err)
		}
		return
	case *loginMode == "cowork":
		if err := loginCowork(cfg, *configPath, *alias, *loginName, *password); err != nil {
			log.Fatalf("登录失败：%v", err)
		}
		return
	case *loginMode == "password":
		if *loginName == "" || *password == "" {
			log.Fatalf("密码登录需要 -user 和 -pass 参数")
		}
		if err := loginPassword(cfg, *configPath, *alias, *loginName, *password); err != nil {
			log.Fatalf("登录失败：%v", err)
		}
		return
	case *loginMode != "":
		log.Fatalf("未知登录模式：%s（可选 browser / password）", *loginMode)
	case *refreshNow:
		refreshAll(cfg, *configPath)
		return
	}

	if *once {
		claimRound(cfg)
		return
	}

	log.Printf("天翼云签到保活 Go 版已启动：签到 %s，保活间隔 %d 分钟（开关=%v，配置同步 %d 秒，假鼠标 %d,%d），账号 %d 个",
		cfg.ClaimTime, cfg.KeepaliveIntervalMin, cfg.KeepaliveEnabled, cfg.KeepaliveSyncSec,
		cfg.KeepaliveMouseX, cfg.KeepaliveMouseY, len(cfg.Accounts))
	log.Printf("管理端活跃保活=%v（每 %d 秒 heartbeat + refresh，关机自动开机），本机守护=%v（每 %d 秒）",
		cfg.ManagerKeepalive, cfg.ManagerIntervalSec, cfg.HostGuard, cfg.HostGuardIntervalSec)

	if cfg.CatchupOnStart {
		log.Printf("启动补跑一次（已领过会自动跳过）")
		if claimRound(cfg) {
			// 补跑成功则今天不再重复触发定时领取
			lastClaimDate = time.Now().Format("2006-01-02")
		}
	} else if time.Now().Format("15:04") >= cfg.ClaimTime {
		// 明确关闭启动补跑：当天已过签到时间也不补，等明天
		lastClaimDate = time.Now().Format("2006-01-02")
	}
	if cfg.KeepaliveEnabled {
		startKeepaliveWorkers(cfg, *configPath)
		keepaliveRound(cfg)
		kaNext = time.Now().Add(time.Duration(cfg.KeepaliveIntervalMin) * time.Minute)
	}
	kaSyncNext = time.Now().Add(time.Duration(cfg.KeepaliveSyncSec) * time.Second)
	refreshAll(cfg, *configPath)
	refreshNext = time.Now().Add(6 * time.Hour)

	var manager *managerWorker
	if cfg.ManagerKeepalive {
		manager = startManagerKeepalive(*configPath)
	}
	if cfg.HostGuard {
		startHostGuard(time.Duration(cfg.HostGuardIntervalSec)*time.Second, cfg.ShutdownEventLog)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()

	for {
		select {
		case <-sig:
			log.Printf("收到退出信号，再见")
			if manager != nil {
				manager.Stop()
			}
			stopKeepaliveWorkers()
			return
		case now := <-tick.C:
			today := now.Format("2006-01-02")
			due := now.Format("15:04") >= cfg.ClaimTime
			if lastClaimDate != today && due && (failCount == 0 || now.After(nextRetry)) {
				if claimRound(cfg) {
					lastClaimDate = today
					failCount = 0
				} else {
					failCount++
					if failCount >= 5 {
						log.Printf("今日重试已达 5 次，放弃，明天再试")
						lastClaimDate = today
					} else {
						nextRetry = now.Add(10 * time.Minute)
						log.Printf("本轮有失败，10 分钟后重试（%d/5）", failCount)
					}
				}
			}
			if cfg.KeepaliveEnabled && !now.Before(kaNext) {
				keepaliveRound(cfg)
				kaNext = now.Add(time.Duration(cfg.KeepaliveIntervalMin) * time.Minute)
			}
			// 配置热同步：账号启用/停用、令牌补齐、鼠标参数改动无需重启
			if !now.Before(kaSyncNext) {
				cfg = syncKeepaliveWorkers(cfg, *configPath)
				kaSyncNext = now.Add(time.Duration(cfg.KeepaliveSyncSec) * time.Second)
			}
			// 令牌续期：每 6 小时检查一次，距过期不足 3 天的账号自动续期
			if !now.Before(refreshNext) {
				refreshAll(cfg, *configPath)
				refreshNext = now.Add(6 * time.Hour)
			}
		}
	}
}

var (
	lastClaimDate string
	failCount     int
	nextRetry     time.Time
	kaNext        time.Time
	kaSyncNext    time.Time
	refreshNext   time.Time
)

// tsWriter 给每条日志加时间戳
type tsWriter struct{ w io.Writer }

func (t *tsWriter) Write(p []byte) (int, error) {
	if _, err := fmt.Fprintf(t.w, "%s %s", time.Now().In(time.Local).Format("2006-01-02 15:04:05"), string(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}
