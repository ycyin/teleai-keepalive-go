package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ycyin/teleai-keepalive-go/internal/config"
	"github.com/ycyin/teleai-keepalive-go/internal/httpx"
	"github.com/ycyin/teleai-keepalive-go/internal/util"
)

// ---------- 管理端 HTTP 头与实例接口 ----------

func normalizeCookie(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "operationToken=") {
		i := strings.Index(s, "operationToken=")
		v := s[i+len("operationToken="):]
		if j := strings.IndexAny(v, "; \r\n\t"); j >= 0 {
			v = v[:j]
		}
		return "operationToken=" + v
	}
	if strings.HasPrefix(s, "operationToken=") {
		return s
	}
	if strings.Contains(s, ";") {
		return s
	}
	return "operationToken=" + s
}

func agentHeaders(token string) http.Header {
	h := http.Header{}
	h.Set("Accept", "application/json, text/plain, */*")
	h.Set("Content-Type", "application/json")
	h.Set("x-client-platform", "web")
	h.Set("Referer", "https://agent.teleai.com.cn/teleagent")
	h.Set("User-Agent", util.UserAgent)
	if ck := normalizeCookie(token); ck != "" {
		h.Set("Cookie", ck)
	}
	if strings.TrimSpace(token) != "" {
		h.Set("x-token", strings.TrimSpace(token))
	}
	return h
}

type instanceListResp struct {
	Error struct {
		Code    util.FlexStr `json:"code"`
		Message string       `json:"message"`
	} `json:"error"`
	Data []map[string]interface{} `json:"data"`
}

// ListInstance 返回账号下第一个云电脑实例。
func ListInstance(base, token string) (map[string]interface{}, error) {
	req, err := http.NewRequest("GET", strings.TrimRight(base, "/")+"/teleagent-manager/v1/instance/list", nil)
	if err != nil {
		return nil, err
	}
	req.Header = agentHeaders(token)
	resp, err := httpx.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 401 {
		return nil, fmt.Errorf("%w: HTTP 401 %s", ErrAuthExpired, util.Truncate(string(b), 160))
	}
	var r instanceListResp
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("instance/list 响应异常: HTTP %d %s", resp.StatusCode, util.Truncate(string(b), 200))
	}
	if r.Error.Code.String() != "" && r.Error.Code.String() != "0" {
		msg := r.Error.Message
		if msg == "" {
			msg = util.Truncate(string(b), 160)
		}
		if r.Error.Code.String() == "4001" {
			return nil, fmt.Errorf("%w: %s", ErrAuthExpired, msg)
		}
		return nil, fmt.Errorf("instance/list 失败: code=%s %s", r.Error.Code, msg)
	}
	if len(r.Data) == 0 {
		return nil, errors.New("账号下没有云电脑实例")
	}
	return r.Data[0], nil
}

// InstanceAction 对实例执行 heartbeat / refresh / start 等操作。
func InstanceAction(base, token, action, id string) error {
	body, _ := json.Marshal(map[string]string{"id": id})
	req, err := http.NewRequest("POST", strings.TrimRight(base, "/")+"/teleagent-manager/v1/instance/"+action, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header = agentHeaders(token)
	resp, err := httpx.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == 401 {
		return fmt.Errorf("%w: HTTP 401 %s", ErrAuthExpired, util.Truncate(string(b), 160))
	}
	var r struct {
		Error struct {
			Code    util.FlexStr `json:"code"`
			Message string       `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(b, &r)
	if r.Error.Code.String() != "" && r.Error.Code.String() != "0" {
		if r.Error.Code.String() == "4001" {
			return fmt.Errorf("%w: %s", ErrAuthExpired, r.Error.Message)
		}
		return fmt.Errorf("instance/%s 失败: code=%s %s", action, r.Error.Code, r.Error.Message)
	}
	return nil
}

// InstanceConnectURL 申请桌面连接地址（内含一次性 token）。
func InstanceConnectURL(base, token, id string) (string, error) {
	body, _ := json.Marshal(map[string]string{"id": id})
	req, err := http.NewRequest("POST", strings.TrimRight(base, "/")+"/teleagent-manager/v1/instance/connect", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header = agentHeaders(token)
	resp, err := httpx.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == 401 {
		return "", fmt.Errorf("%w: HTTP 401 %s", ErrAuthExpired, util.Truncate(string(b), 160))
	}
	var r struct {
		Error struct {
			Code    util.FlexStr `json:"code"`
			Message string       `json:"message"`
		} `json:"error"`
		Data struct {
			ConnectURL string `json:"connectURL"`
		} `json:"data"`
	}
	_ = json.Unmarshal(b, &r)
	if r.Error.Code.String() != "" && r.Error.Code.String() != "0" {
		if r.Error.Code.String() == "4001" {
			return "", fmt.Errorf("%w: %s", ErrAuthExpired, r.Error.Message)
		}
		return "", fmt.Errorf("instance/connect 失败: code=%s %s", r.Error.Code, r.Error.Message)
	}
	if r.Data.ConnectURL == "" {
		return "", fmt.Errorf("instance/connect 未返回 connectURL: %s", util.Truncate(string(b), 200))
	}
	return r.Data.ConnectURL, nil
}

// ExtractConnectToken 从回跳地址里取出一次性 token。
func ExtractConnectToken(raw string) string {
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil {
		if t := u.Query().Get("token"); t != "" {
			return t
		}
		frag := u.Fragment // 形如 /fullview?token=...
		if i := strings.Index(frag, "?"); i >= 0 {
			if q, err := url.ParseQuery(frag[i+1:]); err == nil {
				if t := q.Get("token"); t != "" {
					return t
				}
			}
		}
	}
	if i := strings.Index(raw, "token="); i >= 0 {
		rest := raw[i+len("token="):]
		if j := strings.IndexAny(rest, "&#"); j >= 0 {
			rest = rest[:j]
		}
		return rest
	}
	return ""
}

// ---------- 实例状态 ----------

var instanceStatusNames = map[int]string{
	0:   "未知",
	1:   "创建中",
	2:   "过渡中",
	3:   "已关机/已回收",
	4:   "启动中",
	5:   "开机中",
	6:   "重启中",
	7:   "重置中",
	100: "运行中",
}

// InstanceStatusName 返回实例状态的中文名称。
func InstanceStatusName(status int) string {
	if name, ok := instanceStatusNames[status]; ok {
		return name
	}
	return fmt.Sprintf("未知状态(%d)", status)
}

// instanceTransitional 表示实例正处于平台内部流转中，只能等待。
func instanceTransitional(status int) bool {
	switch status {
	case 1, 2, 4, 5, 6, 7:
		return true
	}
	return false
}

// InstanceNeedsStart 表示实例没有运行且不在流转中，需要（重新）开机。
// 3=已关机/已回收；未收录的状态码同样尝试开机，失败会继续轮询。
func InstanceNeedsStart(status int) bool {
	return status != 100 && !instanceTransitional(status)
}

// StatusReasonSuffix 返回“，原因：…”后缀（无原因时为空）。
func StatusReasonSuffix(inst map[string]interface{}) string {
	reason := util.JSONString(inst["statusReason"])
	if reason == "" || reason == "0" {
		return ""
	}
	return "，原因：" + util.Truncate(reason, 80)
}

// StartInstance 发起开机。start 报错不视为致命：实例可能已在开机中，
// 交给后续 instance/list 轮询判断即可。
func StartInstance(base, token, id string, logf func(string, ...interface{})) error {
	if err := InstanceAction(base, token, "start", id); err != nil {
		if errors.Is(err, ErrAuthExpired) {
			return err
		}
		logf("开机请求未成功（%v），继续等待实例状态…", err)
		return nil
	}
	logf("开机请求已受理，等待实例就绪（最长 15 分钟）")
	return nil
}

// WaitInstanceRunning 轮询到 status=100。
// 平台开机窗口约 900 秒；若实例长时间仍处于关机态，会在 5 分钟后重新发起一次开机。
func WaitInstanceRunning(base, token, id string, status int, logf func(string, ...interface{})) (map[string]interface{}, error) {
	begin := time.Now()
	deadline := begin.Add(15 * time.Minute)
	lastStatus := status
	lastLog := begin
	lastStart := time.Time{}
	if InstanceNeedsStart(status) {
		logf("实例未运行（status=%d %s），自动开机…", status, InstanceStatusName(status))
		if err := StartInstance(base, token, id, logf); err != nil {
			return nil, err
		}
		lastStart = time.Now()
	}

	for {
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("实例 %s 在 15 分钟内未就绪（status=%d %s）", id, lastStatus, InstanceStatusName(lastStatus))
		}
		time.Sleep(3 * time.Second)

		inst, err := ListInstance(base, token)
		if err != nil {
			return nil, err
		}
		st := int(util.JSONFloat(inst["status"]))
		if st != lastStatus {
			logf("实例状态 %d（%s）→ %d（%s）%s",
				lastStatus, InstanceStatusName(lastStatus), st, InstanceStatusName(st), StatusReasonSuffix(inst))
			lastStatus = st
			lastLog = time.Now()
		}
		if st == 100 {
			return inst, nil
		}
		// 仍处于关机态且已等待 5 分钟：再发一次开机（平台可能丢弃了首次请求）
		if InstanceNeedsStart(st) && !lastStart.IsZero() && time.Since(lastStart) > 5*time.Minute {
			logf("实例仍处于关机态，重新发起开机…")
			if err := StartInstance(base, token, id, logf); err != nil {
				return nil, err
			}
			lastStart = time.Now()
		}
		if time.Since(lastLog) > 30*time.Second {
			logf("等待实例就绪…（status=%d %s，已等待 %s）", st, InstanceStatusName(st), util.HumanDur(time.Since(begin)))
			lastLog = time.Now()
		}
	}
}

// ConnectWithRetry 申请桌面连接（connectURL 里是短时效一次性 token）。
func ConnectWithRetry(base, token, id string, logf func(string, ...interface{})) (string, error) {
	var lastErr error
	for i := 1; i <= 3; i++ {
		connectURL, err := InstanceConnectURL(base, token, id)
		if err == nil {
			return connectURL, nil
		}
		lastErr = err
		if errors.Is(err, ErrAuthExpired) {
			return "", err
		}
		logf("申请桌面连接失败（第 %d/3 次）：%v", i, err)
		if i < 3 {
			time.Sleep(3 * time.Second)
		}
	}
	return "", lastErr
}

// ---------- 状态巡检 ----------

// PatrolOne 查询一个账号的实例状态并打印（开关机由 CLINK worker 负责）。
func PatrolOne(cfg *config.Config, acc config.Account) {
	tag := "[" + acc.Alias + "]"
	token := SapiToken(acc)
	if token == "" {
		token = strings.TrimSpace(acc.Token)
	}
	st, b, err := doRequest(cfg, "GET", cfg.BaseURL+"/teleagent-manager/v1/instance/list", token, nil)
	if err == nil && st == 401 {
		if alt := strings.TrimSpace(acc.Token); alt != "" && alt != token {
			logf("%s 实例列表鉴权失败，尝试使用控制台令牌重试", tag)
			token = alt
			st, b, err = doRequest(cfg, "GET", cfg.BaseURL+"/teleagent-manager/v1/instance/list", token, nil)
		}
	}
	if err != nil {
		logf("%s 保活失败：%v", tag, err)
		return
	}
	if st == 401 {
		logf("%s 保活失败：凭证失效(401)，请运行 TeleAgentGo.exe -login cowork 重新登录", tag)
		return
	}
	v := util.ParseJSON(b)
	if v == nil {
		logf("%s 保活失败：HTTP %d 返回不是 JSON：%s", tag, st, util.Snippet(b))
		return
	}
	if c, ok := util.FindKey(v, "code"); ok {
		if f, isNum := util.Num(c); isNum && f == 2 {
			logf("%s 保活失败：code=2（token 可能已失效）", tag)
			return
		}
	}
	items := instanceItems(v)
	if len(items) == 0 {
		logf("%s 名下没有云电脑实例（或响应结构未识别：%s）", tag, util.Snippet(b))
		return
	}
	for _, it := range items {
		idv, _ := util.FindKey(it, "id")
		if idv == nil {
			idv, _ = util.FindKey(it, "instanceId")
		}
		sv, _ := util.FindKey(it, "status")
		sf, _ := util.Num(sv)
		status := int(sf)
		logf("%s 实例 %v：%s", tag, idv, InstanceStatusName(status))
		// 实例开关机与协议级会话由 CLINK worker 负责；这里只做状态巡检。
	}
}

// instanceItems 从响应中定位实例数组（data / data.list / data.instances 等层级）。
func instanceItems(v interface{}) []interface{} {
	if arr, ok := v.([]interface{}); ok {
		return arr
	}
	for _, key := range []string{"list", "instances", "records"} {
		if lv, ok := util.FindKey(v, key); ok {
			if arr, ok := lv.([]interface{}); ok {
				return arr
			}
		}
	}
	if dv, ok := util.FindKey(v, "data"); ok {
		if arr, ok := dv.([]interface{}); ok {
			return arr
		}
	}
	return nil
}

// PatrolRound 巡检所有已启用且配置了令牌的账号。
func PatrolRound(cfg *config.Config) {
	for _, a := range cfg.Accounts {
		if a.Enabled && SapiToken(a) != "" {
			PatrolOne(cfg, a)
		}
	}
}
