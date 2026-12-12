// 登录命令行：-login browser（浏览器授权，支持扫码/一键登录/密码）、-login password、-import-token
package login

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/ycyin/teleai-keepalive-go/internal/agent"
	"github.com/ycyin/teleai-keepalive-go/internal/config"
	"github.com/ycyin/teleai-keepalive-go/internal/util"
)

// saveAccountTokens 把登录得到的令牌写回 config.json 对应账号（按别名，不存在则新增）。
func saveAccountTokens(configPath, alias string, tp *tokenPair, ssoToken string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	found := false
	for i := range cfg.Accounts {
		if cfg.Accounts[i].Alias == alias {
			cfg.Accounts[i].Token = tp.AccessToken
			cfg.Accounts[i].RefreshToken = tp.RefreshToken
			cfg.Accounts[i].SSOToken = ssoToken
			cfg.Accounts[i].Enabled = true
			found = true
			break
		}
	}
	if !found {
		cfg.Accounts = append(cfg.Accounts, config.Account{
			Alias: alias, Enabled: true, Token: tp.AccessToken,
			RefreshToken: tp.RefreshToken, SSOToken: ssoToken,
		})
	}
	return config.Save(configPath, cfg)
}

func openBrowser(u string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	case "darwin":
		cmd = exec.Command("open", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	_ = cmd.Start()
}

// saveSSOToken 只更新账号的超级协作令牌（operationToken），不动控制台令牌。
func saveSSOToken(configPath, alias, sso string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	found := false
	for i := range cfg.Accounts {
		if cfg.Accounts[i].Alias == alias {
			cfg.Accounts[i].SSOToken = sso
			cfg.Accounts[i].Enabled = true
			found = true
			break
		}
	}
	if !found {
		cfg.Accounts = append(cfg.Accounts, config.Account{Alias: alias, Enabled: true, SSOToken: sso})
	}
	return config.Save(configPath, cfg)
}

// coworkLoginState 授权完成后浏览器停留的默认页面；此时 operationToken 已写入浏览器 Cookie。
const coworkLoginState = "https://agent.teleai.com.cn/meter/teleagent-login/login"

// extractCoworkToken 从用户粘贴的内容里提取超级协作令牌：
// 支持整段 document.cookie、operationToken=... 片段、裸令牌、带 code 的回调 URL。
func extractCoworkToken(line string) (token, code string) {
	line = strings.TrimSpace(line)
	line = strings.Trim(line, "\"'")
	if strings.Contains(line, "://") {
		if u, err := url.Parse(line); err == nil {
			q := u.Query()
			for _, k := range []string{"operationToken", "operation_token", "x-token", "token"} {
				if v := q.Get(k); v != "" {
					token = v
					break
				}
			}
			if token == "" {
				code = q.Get("code")
			}
			if token != "" || code != "" {
				return token, code
			}
		}
	}
	for _, name := range []string{"operationToken", "operation_token", "x-token"} {
		if i := strings.Index(line, name+"="); i >= 0 {
			v := line[i+len(name)+1:]
			if j := strings.IndexAny(v, ";\"' \r\n\t"); j >= 0 {
				v = v[:j]
			}
			if dec, err := url.QueryUnescape(v); err == nil {
				v = dec
			}
			if v != "" {
				return v, ""
			}
		}
	}
	if dec, err := url.QueryUnescape(line); err == nil {
		line = dec
	}
	if strings.Count(line, ".") >= 2 && len(line) > 80 {
		return line, ""
	}
	return "", ""
}

// Cowork 超级协作（签到/保活所用）登录，按便利程度依次尝试：
//  1. 带 -user/-pass：统一认证密码登录，全程无浏览器；
//  2. 本机有 Chrome/Edge：打开专用登录窗口（扫码/一键登录），程序自动读取令牌；
//  3. 最后的备用方案：普通浏览器 + 手动粘贴 document.cookie。
func Cowork(cfg *config.Config, configPath, alias, loginName, password string) error {
	if loginName != "" && password != "" {
		return loginCoworkPassword(cfg, configPath, alias, loginName, password)
	}

	authURL, err := coworkAuthorizeURL(coworkLoginState)
	if err != nil {
		return fmt.Errorf("获取超级协作授权入口失败: %w", err)
	}

	if browser := findBrowser(); browser != "" {
		log.Printf("正在打开超级协作登录窗口（扫码/一键登录即可，程序会自动完成）...")
		fmt.Println(authURL)
		if err := loginCoworkAuto(cfg, configPath, alias, authURL, browser); err != nil {
			log.Printf("自动登录未完成（%v），改用粘贴方式（备用方案）", err)
		} else {
			return nil
		}
	} else {
		log.Printf("未找到 Chrome/Edge，改用粘贴方式（备用方案）")
	}

	return loginCoworkPaste(cfg, configPath, alias, authURL)
}

// loginCoworkPaste 备用登录方式：普通浏览器打开授权页，登录后手动粘贴 document.cookie。
func loginCoworkPaste(cfg *config.Config, configPath, alias, authURL string) error {
	log.Printf("正在打开超级协作授权页（登录后页面会停在天翼云电脑页面）...")
	fmt.Println(authURL)
	openBrowser(authURL)

	fmt.Print("\n登录完成后，请在停下的页面按 F12 → Console（控制台），输入 document.cookie 回车，\n" +
		"把整段输出（或其中 operationToken=... 的部分）粘贴到这里并回车：\n> ")
	reader := bufio.NewReader(os.Stdin)
	line, _ := reader.ReadString('\n')
	token, code := extractCoworkToken(line)
	debugLog("cowork pasted input len=%d tokenLen=%d code=%q", len(line), len(token), code)

	agentClient := newAgentClient(cfg.BaseURL)
	if token == "" && code != "" {
		data, err := agentClient.coworkSession(code)
		if err != nil {
			return fmt.Errorf("code 换令牌失败: %w", err)
		}
		debugLog("cowork session data=%v", data)
		token = pickCoworkToken(data)
	}
	if token == "" {
		return fmt.Errorf("没有从粘贴内容里识别到 operationToken（请确认粘贴的是 document.cookie 的完整输出）")
	}
	if !agent.SapiTokenWorks(cfg, token) {
		return fmt.Errorf("已识别令牌但签到接口仍拒绝（401），令牌可能已过期，请重新登录")
	}
	if err := saveSSOToken(configPath, alias, token); err != nil {
		return err
	}
	log.Printf("账号 [%s] 超级协作登录成功，签到/保活令牌已写入配置（有效期约至 %s）", alias, expText(token))
	return nil
}

// loginCoworkPassword 用统一认证账号密码直接换取超级协作令牌（无浏览器）。
func loginCoworkPassword(cfg *config.Config, configPath, alias, loginName, password string) error {
	sso := newSSOClient(ssoBase)
	redirect := "https://agent.teleai.com.cn/superCowork/sapi/cowork/auth?source=4&state=" + url.QueryEscape(coworkLoginState)
	res, err := sso.passwordLogin(loginName, password, coworkClient, redirect, "")
	if err != nil {
		return fmt.Errorf("%w（若提示需要滑块验证，请改用不带 -pass 的浏览器登录方式）", err)
	}
	code := ""
	if res.RedirectURI != "" {
		if u, err := url.Parse(res.RedirectURI); err == nil {
			code = u.Query().Get("code")
		}
	}
	if code == "" {
		return fmt.Errorf("密码登录成功但未取得授权 code，请改用浏览器登录方式")
	}
	agentClient := newAgentClient(cfg.BaseURL)
	data, err := agentClient.coworkSession(code)
	if err != nil {
		return fmt.Errorf("code 换令牌失败: %w", err)
	}
	debugLog("cowork password session data=%v", data)
	token := pickCoworkToken(data)
	if token == "" {
		return fmt.Errorf("未从 auth/session 返回中取得 operationToken")
	}
	if !agent.SapiTokenWorks(cfg, token) {
		return fmt.Errorf("已获取令牌但签到接口仍拒绝（401）")
	}
	if err := saveSSOToken(configPath, alias, token); err != nil {
		return err
	}
	log.Printf("账号 [%s] 超级协作登录成功，签到/保活令牌已写入配置（有效期约至 %s）", alias, expText(token))
	return nil
}

// Browser 浏览器授权流程：
// 本地起回调服务 → 打开平台授权页（用户在浏览器里扫码/一键登录/密码均可）→
// 平台回跳 agent 回调页 → 用户把地址栏完整 URL 粘贴回来 → 提取 code → 换 token。
func Browser(cfg *config.Config, configPath, alias string) error {
	agentClient := newAgentClient(cfg.BaseURL)
	authURL, err := authorizeURLFrom(ssoBase)
	if err != nil {
		return fmt.Errorf("获取授权入口失败: %w", err)
	}

	// 本地回调服务：若平台允许 localhost 回跳则自动收 code；否则仅提示用户粘贴 URL。
	codeCh := make(chan string, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		port := ln.Addr().(*net.TCPAddr).Port
		mux := http.NewServeMux()
		mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
			code := r.URL.Query().Get("code")
			if code != "" {
				fmt.Fprint(w, "<html><body><h2>登录成功，可以关闭本页回到程序。</h2></body></html>")
				select {
				case codeCh <- code:
				default:
				}
			} else {
				fmt.Fprint(w, "<html><body><h2>未收到 code，请把地址栏完整 URL 粘贴回程序。</h2></body></html>")
			}
		})
		srv := &http.Server{Handler: mux}
		go srv.Serve(ln)
		defer srv.Close()
		log.Printf("本地回调服务已启动: http://127.0.0.1:%d/callback", port)
	}

	log.Printf("正在打开浏览器授权页（可用天翼账号扫码/一键登录/密码登录）...")
	fmt.Println(authURL)
	openBrowser(authURL)

	reader := bufio.NewReader(os.Stdin)
	var code string
	var pastedTokens *tokenPair
	select {
	case code = <-codeCh:
		log.Printf("已自动收到授权 code")
	case <-time.After(3 * time.Second):
		fmt.Print("登录完成后，请把浏览器地址栏的完整 URL（或页面显示的 JSON 内容）粘贴到这里并回车：\n> ")
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return fmt.Errorf("未输入回调 URL")
		}
		if strings.HasPrefix(line, "{") || strings.HasPrefix(line, "[") {
			// 用户粘贴的是回调接口返回的 JSON：直接从中提取令牌
			pastedTokens = findTokensDeep([]byte(line))
			if pastedTokens == nil {
				return fmt.Errorf("粘贴的 JSON 中没有找到令牌字段（access_token/sso_token 等）")
			}
			debugLog("PASTED JSON -> tokens=%+v", pastedTokens)
		} else {
			u, err := url.Parse(line)
			if err != nil {
				return fmt.Errorf("URL 解析失败: %w", err)
			}
			code = u.Query().Get("code")
			if code == "" {
				return fmt.Errorf("URL 中没有 code 参数（请确认已完成登录且地址栏含 code=）")
			}
		}
	}

	// 调试模式：先直接访问平台 SSO 回调地址，观察它返回/下发的令牌（可能消耗 code，仅调试时做）
	var cbTokens *tokenPair
	if debugEnabled() && code != "" {
		st, b, hdr, err := agentClient.do("GET", "/ai-agent/sso/callback?code="+url.QueryEscape(code), nil, nil)
		debugLog("callback direct -> HTTP %d err=%v Set-Cookie=%v", st, err, hdr.Values("Set-Cookie"))
		if st == 200 {
			cbTokens = findTokensDeep(b)
			debugLog("callback tokens=%+v", cbTokens)
		}
		dumpJar(agentClient, cfg, "after-callback")
	}

	// code → 用户信息（可能直接含令牌）→ account/sync 换 JWT 对
	var tp *tokenPair
	if pastedTokens != nil {
		tp = pastedTokens
	}
	if tp == nil && cbTokens != nil {
		tp = cbTokens
	}
	if tp == nil && code != "" {
		info, err := agentClient.queryUserInfoByCode("", code)
		if err != nil {
			log.Printf("code 换用户信息失败（%v），尝试直接 account/sync", err)
		} else {
			debugLog("queryUserInfoByCode data=%v", info)
			if t := findTokens(info); t != nil {
				tp = t
			}
		}
		dumpJar(agentClient, cfg, "after-userinfo")
	}
	if tp == nil {
		var err error
		tp, err = agentClient.accountSync("")
		if err != nil {
			return fmt.Errorf("换取令牌失败: %w", err)
		}
		debugLog("account/sync tokens=%+v", tp)
		dumpJar(agentClient, cfg, "after-sync")
	}
	if err := saveAccountTokens(configPath, alias, tp, ""); err != nil {
		return err
	}
	log.Printf("账号 [%s] 登录成功，令牌已写入配置（access_token 有效期约至 %s）",
		alias, expText(tp.AccessToken))
	return nil
}

// Password 密码登录（统一认证接口）。滑块验证码自动取图保存，需人工输入缺口 x 坐标。
func Password(cfg *config.Config, configPath, alias, loginName, password string) error {
	sso := newSSOClient(ssoBase)

	// 滑块验证码：取图 → 保存 → 人工读 x → 校验
	captchaVerification := ""
	ch, err := sso.captchaGet()
	if err != nil {
		log.Printf("取滑块验证码失败（%v），尝试不带验证码登录", err)
	} else {
		orig, _ := base64.StdEncoding.DecodeString(ch.OriginalB64)
		jig, _ := base64.StdEncoding.DecodeString(ch.JigsawB64)
		_ = os.WriteFile("captcha_original.png", orig, 0644)
		_ = os.WriteFile("captcha_jigsaw.png", jig, 0644)
		fmt.Println("滑块验证码图片已保存：captcha_original.png（背景）、captcha_jigsaw.png（缺口块）")
		fmt.Print("请目测缺口在背景图中的横向像素位置 x（背景宽 310），输入数字回车：\n> ")
		reader := bufio.NewReader(os.Stdin)
		line, _ := reader.ReadString('\n')
		var x int
		if _, err := fmt.Sscanf(strings.TrimSpace(line), "%d", &x); err != nil {
			return fmt.Errorf("x 坐标输入无效")
		}
		captchaVerification, err = sso.captchaCheck(ch, x)
		if err != nil {
			return fmt.Errorf("滑块校验失败: %w", err)
		}
		log.Printf("滑块校验通过")
	}

	res, err := sso.passwordLogin(loginName, password, oauthClient, ssoRedirect, captchaVerification)
	if err != nil {
		return err
	}
	log.Printf("统一认证登录成功，回跳地址: %s", res.RedirectURI)

	// 从回跳地址提取 code，走 agent 换票
	code := ""
	if res.RedirectURI != "" {
		if u, err := url.Parse(res.RedirectURI); err == nil {
			code = u.Query().Get("code")
		}
	}
	agentClient := newAgentClient(cfg.BaseURL)
	var tp *tokenPair
	if code != "" {
		if info, err := agentClient.queryUserInfoByCode("", code); err != nil {
			log.Printf("code 换用户信息失败: %v", err)
		} else if t := findTokens(info); t != nil {
			tp = t
		}
	}
	if tp == nil {
		tp, err = agentClient.accountSync("")
		if err != nil {
			return fmt.Errorf("换取平台令牌失败: %w（统一认证已成功，可改用 -login browser 完成换票）", err)
		}
	}
	if err := saveAccountTokens(configPath, alias, tp, ""); err != nil {
		return err
	}
	log.Printf("账号 [%s] 登录成功，令牌已写入配置（有效期约至 %s）", alias, expText(tp.AccessToken))
	return nil
}

// Import 手动导入令牌（从浏览器开发者工具复制）。
func Import(configPath, alias, access, refresh string) error {
	tp := &tokenPair{AccessToken: strings.TrimSpace(access), RefreshToken: strings.TrimSpace(refresh)}
	if tp.AccessToken == "" {
		return fmt.Errorf("access token 不能为空")
	}
	if err := saveAccountTokens(configPath, alias, tp, ""); err != nil {
		return err
	}
	log.Printf("账号 [%s] 令牌已导入（有效期约至 %s）", alias, expText(tp.AccessToken))
	return nil
}

func expText(token string) string {
	e := util.JWTExp(token)
	if e == 0 {
		return "未知"
	}
	return time.Unix(e, 0).Format("2006-01-02 15:04")
}

// RefreshAll 对所有配置了 refresh_token 的账号续期（主循环定期调用）。
func RefreshAll(cfg *config.Config, configPath string) {
	agentClient := newAgentClient(cfg.BaseURL)
	for i := range cfg.Accounts {
		a := &cfg.Accounts[i]
		if !a.Enabled {
			continue
		}
		// 超级协作令牌有效期约 30 天，到期前提示重新登录
		if a.SSOToken != "" {
			if e := util.JWTExp(a.SSOToken); e > 0 && time.Until(time.Unix(e, 0)) < 72*time.Hour {
				log.Printf("[%s] 超级协作令牌将在 %s 过期，请重新运行 -login cowork 登录", a.Alias, expText(a.SSOToken))
			}
			continue
		}
		if a.RefreshToken == "" {
			continue
		}
		// 距过期不足 3 天才续期（与前端 5 分钟提前量不同，这里按天级策略减少请求）
		if e := util.JWTExp(a.Token); e > 0 && time.Until(time.Unix(e, 0)) > 72*time.Hour {
			continue
		}
		tp, err := agentClient.refreshToken(a.RefreshToken)
		if err != nil {
			log.Printf("[%s] 令牌续期失败: %v", a.Alias, err)
			continue
		}
		a.Token = tp.AccessToken
		if tp.RefreshToken != "" {
			a.RefreshToken = tp.RefreshToken
		}
		log.Printf("[%s] 令牌续期成功，新有效期约至 %s", a.Alias, expText(tp.AccessToken))
	}
	if err := config.Save(configPath, cfg); err != nil {
		log.Printf("续期结果写回配置失败: %v", err)
	}
}
