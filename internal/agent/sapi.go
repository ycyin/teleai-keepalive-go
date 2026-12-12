// Package agent 封装 TeleAgent 平台的管理端与签到接口。
//
// 已证实接口：
//   - GET {base}/superCowork/sapi/user/portal/companyStore/v3/checkDayTask?theme=light  查每日任务
//   - GET {base}/superCowork/sapi/user/portal/companyStore/checkTask?type=daily_login   领取每日积分
//   - GET {base}/superCowork/sapi/user/portal/companyStore/userCenter                   查积分余额
//   - GET {base}/teleagent-manager/v1/instance/list                                     实例列表
//   - POST {base}/teleagent-manager/v1/instance/{action}                               实例操作
package agent

import (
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

// SapiToken 签到/保活接口优先使用超级协作令牌（operationToken），
// 没有时退回控制台令牌（兼容旧配置）。
func SapiToken(acc config.Account) string {
	if s := strings.TrimSpace(acc.SSOToken); s != "" {
		return s
	}
	return strings.TrimSpace(acc.Token)
}

func sapiURL(cfg *config.Config, path, query, token string) string {
	if query != "" {
		query += "&"
	}
	return cfg.BaseURL + "/superCowork/sapi" + path + "?" + query + "operationToken=" + url.QueryEscape(token)
}

// doRequest 发起 sapi 请求。sapi 凭证走 operationToken 查询参数（由调用方拼好），
// 同时带上配置的鉴权头以最大化兼容。
func doRequest(cfg *config.Config, method, rawURL, token string, body []byte) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = strings.NewReader(string(body))
	}
	req, err := http.NewRequest(method, rawURL, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", util.UserAgent)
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
	resp, err := httpx.Client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, b, err
}

// ClaimOne 单账号领取每日积分。返回 true=本轮正常（含已领过）。
func ClaimOne(cfg *config.Config, acc config.Account) bool {
	tag := "[" + acc.Alias + "]"
	token := SapiToken(acc)
	// 空 token 也发起只读查询，便于探测接口连通性与鉴权响应（预期 401）

	// 1. 查任务状态（失败不阻塞，直接尝试领取——领取接口平台侧幂等）
	st, b, err := doRequest(cfg, "GET", sapiURL(cfg, "/user/portal/companyStore/v3/checkDayTask", "theme=light", token), token, nil)
	if err != nil {
		logf("%s 查任务状态失败（%v），直接尝试领取", tag, err)
	} else if st == 401 {
		logf("%s 凭证失效(401)，请运行 TeleAgentGo.exe -login cowork 重新登录", tag)
		return false
	} else if v := util.ParseJSON(b); v != nil {
		if c, ok := util.FindKey(v, "completed"); ok && c == true {
			logf("%s 今日积分已领取%s", tag, balanceSuffix(cfg, acc, token))
			return true
		}
	}

	// 2. 领取
	st, b, err = doRequest(cfg, "GET", sapiURL(cfg, "/user/portal/companyStore/checkTask", "type=daily_login", token), token, nil)
	if err != nil {
		logf("%s 领取接口失败：%v", tag, err)
		return false
	}
	if st == 401 {
		logf("%s 凭证失效(401)，请运行 TeleAgentGo.exe -login cowork 重新登录", tag)
		return false
	}
	if st != 200 {
		logf("%s 领取失败：HTTP %d %s", tag, st, util.Snippet(b))
		return false
	}
	v := util.ParseJSON(b)
	if v == nil {
		logf("%s 领取失败：返回不是 JSON：%s", tag, util.Snippet(b))
		return false
	}
	if c, ok := util.FindKey(v, "code"); ok {
		if f, isNum := util.Num(c); isNum && f == 2 {
			logf("%s 凭证已失效(code=2)，请运行 TeleAgentGo.exe -login cowork 重新登录", tag)
			return false
		}
	}

	// 3. 查余额确认
	suffix := balanceSuffix(cfg, acc, token)
	if suffix != "" {
		logf("%s 每日积分领取成功%s", tag, suffix)
		return true
	}
	// 余额没查到但领取接口正常返回：按响应 code 判定
	if c, ok := util.FindKey(v, "code"); ok {
		if f, isNum := util.Num(c); isNum && (f == 0 || f == 200) {
			logf("%s 每日积分领取成功（余额未读到）", tag)
			return true
		}
	}
	logf("%s 领取未成功：%s", tag, util.Snippet(b))
	return false
}

func balanceSuffix(cfg *config.Config, acc config.Account, token string) string {
	st, b, err := doRequest(cfg, "GET", sapiURL(cfg, "/user/portal/companyStore/userCenter", "", token), token, nil)
	if err != nil || st != 200 {
		return ""
	}
	v := util.ParseJSON(b)
	if v == nil {
		return ""
	}
	if bal, ok := util.FindKey(v, "current_points_balance"); ok {
		return fmt.Sprintf("，余额 %v", bal)
	}
	return ""
}

// ClaimRound 为所有启用账号领一轮。返回 true=全部正常。
func ClaimRound(cfg *config.Config) bool {
	var active []config.Account
	for _, a := range cfg.Accounts {
		if a.Enabled {
			active = append(active, a)
		}
	}
	if len(active) == 0 {
		logf("没有已启用的账号，跳过本轮")
		return true
	}
	logf("开始领取每日积分，共 %d 个账号", len(active))
	allOK := true
	for i, a := range active {
		if i > 0 && cfg.StaggerSec > 0 {
			time.Sleep(time.Duration(cfg.StaggerSec) * time.Second)
		}
		if !ClaimOne(cfg, a) {
			allOK = false
		}
	}
	if allOK {
		logf("本轮结束：%d 个账号，全部正常", len(active))
	} else {
		logf("本轮结束：%d 个账号，有失败", len(active))
	}
	return allOK
}

// SapiTokenWorks 用只读接口探测令牌是否可用（鉴权头 x-token）。
func SapiTokenWorks(cfg *config.Config, token string) bool {
	u := cfg.BaseURL + "/superCowork/sapi/user/portal/companyStore/v3/checkDayTask?theme=light"
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", util.UserAgent)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("x-token", token)
	resp, err := httpx.Client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode == 200
}
