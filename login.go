// 登录与令牌续期模块
//
// 接口依据：对平台公开前端（agent.teleai.com.cn 与 www.teleai.com.cn/master-auth）的静态分析。
//
// 密码登录（www.teleai.com.cn，统一认证）：
//   GET  /teleai-api/upms/public/auth/getRsaPublicKey            取服务端 RSA 公钥 {keyId, publicKey}
//   POST /teleai-api/upms/public/captcha/get                     滑块验证码取图 {captchaType:"blockPuzzle"}
//   POST /teleai-api/upms/public/captcha/check                   滑块校验 {captchaType, pointJson(AES-ECB), token}
//   POST /teleai-api/upms/public/auth/accountNameLogin           密码登录（混合加密，见下）
//   POST /teleai-api/upms/public/operUser/getLoginUser           取登录用户信息（会话 cookie）
//
// 混合加密协议（逆向自 accountEncrypt 模块）：
//   随机 AES-128 密钥 + 12 字节 IV；AAD = "loginName=..&keyId=..&timestamp=..&requestId=..&clientId=.."
//   正文 AES-128-GCM(tag 16B)，ciphertext 与 tag 分开 base64；
//   encryptedKeyIv = RSA-OAEP-SHA256(服务端公钥, AESkey(16B)||IV(12B)) base64；
//   另附客户端自生成 RSA-2048 公钥(SPKI base64)，服务端用它加密回传会话 aesKey；
//   响应 data.aesKey 用客户端私钥 RSA-OAEP-SHA256 解密，data.aesIv 为 hex。
//
// OAuth 换票（agent.teleai.com.cn）：
//   GET  /aicloud-api/upms/public/auth/authorize?client_id=..&redirect_uri=..  → 302 master-auth（带 loginFlowId/state）
//   登录成功后服务端回跳 redirect_uri?code=..
//   GET  /console/api/upms/public/user/queryUserInfoByCode?accountId=&code=..  → 用户信息（含 accountId）
//   GET  /console/api/account/sync                               → {access_token, refresh_token}（console JWT 对）
//   POST /console/api/refresh-token  {"refresh_token": "..."}    → 新 {access_token, refresh_token}
//   鉴权头：Authorization: Bearer <access_token>；operToken: <sso_token>
//
// 扫码登录：平台 Web 端无二维码接口；"天翼一键登录"为 getOpenLoginUrl 返回的 iframe 页。
// 本程序以本地浏览器授权流程实现等价体验：打开授权页 → 用户扫码/密码/一键登录 → 本地回调收 code → 换 token。

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	ssoBase       = "https://www.teleai.com.cn"
	teleAPI       = "/teleai-api"
	oauthClient   = "uDqtlP82nJZqIduN3BDUBtxM6ijAttov"
	ssoRedirect   = "https://agent.teleai.com.cn/ai-agent/sso/callback"
	captchaECBKey = "XwKsGlMcdPMEhR1B"
)

// ---------- 加密原语 ----------

func rsaEncryptOAEP(pub *rsa.PublicKey, data []byte) (string, error) {
	b, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, data, nil)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func rsaDecryptOAEP(priv *rsa.PrivateKey, b64 string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, b, nil)
}

func parseSPKI(b64 string) (*rsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("不是 RSA 公钥")
	}
	return pub, nil
}

func aesGCMSeal(key, iv, plaintext, aad []byte) (ctB64, tagB64 string, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", "", err
	}
	g, err := cipher.NewGCMWithNonceSize(block, len(iv))
	if err != nil {
		return "", "", err
	}
	out := g.Seal(nil, iv, plaintext, aad)
	n := len(out) - 16
	return base64.StdEncoding.EncodeToString(out[:n]), base64.StdEncoding.EncodeToString(out[n:]), nil
}

func aesECBEncryptB64(plaintext, key []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	pad := aes.BlockSize - len(plaintext)%aes.BlockSize
	buf := make([]byte, len(plaintext)+pad)
	copy(buf, plaintext)
	for i := len(plaintext); i < len(buf); i++ {
		buf[i] = byte(pad)
	}
	out := make([]byte, len(buf))
	for i := 0; i < len(buf); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], buf[i:i+aes.BlockSize])
	}
	return base64.StdEncoding.EncodeToString(out), nil
}

func aesCBCDecryptB64(ctB64 string, key, iv []byte) ([]byte, error) {
	ct, err := base64.StdEncoding.DecodeString(ctB64)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ct)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("密文长度非法")
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	if n := int(out[len(out)-1]); n > 0 && n <= aes.BlockSize {
		out = out[:len(out)-n]
	}
	return out, nil
}

// ---------- SSO HTTP 客户端 ----------

type ssoClient struct {
	base string // 测试可替换
	hc   *http.Client
}

func newSSOClient(base string) *ssoClient {
	jar, _ := cookiejar.New(nil)
	return &ssoClient{base: strings.TrimRight(base, "/"), hc: &http.Client{
		Timeout: 30 * time.Second,
		Jar:     jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // 手动处理跳转，便于拿 code
		},
	}}
}

func (c *ssoClient) do(method, path string, body interface{}, headers map[string]string) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, b, err
}

// flexStr 兼容平台响应中数字/字符串两种形态的字段（如 code 可能返回 200 或 "200"）。
type flexStr string

func (f *flexStr) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		*f = ""
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = flexStr(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err == nil {
		*f = flexStr(n.String())
		return nil
	}
	*f = flexStr(string(b))
	return nil
}

func (f flexStr) String() string { return string(f) }

type ssoResp struct {
	Code    flexStr         `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func parseSSO(b []byte) (*ssoResp, error) {
	var r ssoResp
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("响应不是 JSON: %s", snippet(b))
	}
	return &r, nil
}

// ---------- 密码登录 ----------

type passwordLoginResult struct {
	RedirectURI string // 服务端回跳地址（可能带 code）
	AesKeyHex   string // 会话 AES 密钥（hex 字符串，RSA 解密后）
	AesIv       string
	RawData     map[string]interface{}
}

// passwordLogin 完整密码登录：取公钥 → 滑块验证（solveCaptcha 由调用方提供）→ 加密提交。
// captchaVerification 为空时跳过滑块（部分场景服务端不强制）。
func (c *ssoClient) passwordLogin(loginName, password, clientID, redirectURI, captchaVerification string) (*passwordLoginResult, error) {
	loginName = strings.ToLower(strings.TrimSpace(loginName))

	// 1. 服务端 RSA 公钥
	st, b, err := c.do("GET", teleAPI+"/upms/public/auth/getRsaPublicKey", nil, nil)
	if err != nil || st != 200 {
		return nil, fmt.Errorf("取公钥失败: HTTP %d %v", st, err)
	}
	r, err := parseSSO(b)
	if err != nil {
		return nil, err
	}
	if r.Code != "10980001" {
		return nil, fmt.Errorf("取公钥失败: %s %s", r.Code, r.Message)
	}
	var pk struct {
		PublicKey string `json:"publicKey"`
		KeyID     string `json:"keyId"`
	}
	if err := json.Unmarshal(r.Data, &pk); err != nil {
		return nil, err
	}
	serverPub, err := parseSPKI(pk.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("解析服务端公钥失败: %w", err)
	}

	// 2. 客户端 RSA 密钥对（用于解密响应中的会话 aesKey）
	clientPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&clientPriv.PublicKey)
	if err != nil {
		return nil, err
	}
	clientPubB64 := base64.StdEncoding.EncodeToString(spki)

	// 3. 混合加密
	aesKey := make([]byte, 16)
	iv := make([]byte, 12)
	if _, err := rand.Read(aesKey); err != nil {
		return nil, err
	}
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	ts := time.Now().UnixMilli()
	reqID := randomUUID()
	aad := fmt.Sprintf("loginName=%s&keyId=%s&timestamp=%d&requestId=%s&clientId=%s", loginName, pk.KeyID, ts, reqID, clientID)
	plain, _ := json.Marshal(map[string]string{"loginPassword": password})
	ctB64, tagB64, err := aesGCMSeal(aesKey, iv, plain, []byte(aad))
	if err != nil {
		return nil, err
	}
	keyIv := append(append([]byte{}, aesKey...), iv...)
	encKeyIv, err := rsaEncryptOAEP(serverPub, keyIv)
	if err != nil {
		return nil, err
	}

	payload := map[string]interface{}{
		"loginName":          loginName,
		"keyId":              pk.KeyID,
		"timestamp":          ts,
		"requestId":          reqID,
		"redirectUri":        redirectURI,
		"clientId":           clientID,
		"encryptedKeyIv":     encKeyIv,
		"ciphertext":         ctB64,
		"tag":                tagB64,
		"invitationCode":     "",
		"captchaCheckResult": captchaVerification,
		"publicKey":          clientPubB64,
	}

	// 4. 提交
	st, b, err = c.do("POST", teleAPI+"/upms/public/auth/accountNameLogin", payload, nil)
	if err != nil {
		return nil, fmt.Errorf("登录请求失败: %w", err)
	}
	r, err = parseSSO(b)
	if err != nil {
		return nil, err
	}
	if r.Code != "10980001" {
		return nil, fmt.Errorf("登录失败: code=%s %s", r.Code, r.Message)
	}
	var data map[string]interface{}
	if err := json.Unmarshal(r.Data, &data); err != nil {
		return nil, err
	}
	res := &passwordLoginResult{RawData: data}
	if v, ok := data["redirectUri"].(string); ok {
		res.RedirectURI = v
	}
	if v, ok := data["aesIv"].(string); ok {
		res.AesIv = v
	}
	if v, ok := data["aesKey"].(string); ok && v != "" {
		dec, err := rsaDecryptOAEP(clientPriv, v)
		if err != nil {
			return nil, fmt.Errorf("解密会话 aesKey 失败: %w", err)
		}
		res.AesKeyHex = string(dec)
	}
	return res, nil
}

// ---------- 滑块验证码 ----------

type captchaChallenge struct {
	Token       string `json:"token"`
	SecretKey   string `json:"secretKey"`
	OriginalB64 string `json:"originalImageBase64"`
	JigsawB64   string `json:"jigsawImageBase64"`
}

func (c *ssoClient) captchaGet() (*captchaChallenge, error) {
	st, b, err := c.do("POST", teleAPI+"/upms/public/captcha/get", map[string]string{"captchaType": "blockPuzzle"}, nil)
	if err != nil || st != 200 {
		return nil, fmt.Errorf("取验证码失败: HTTP %d %v", st, err)
	}
	var r struct {
		RepCode string           `json:"repCode"`
		RepData captchaChallenge `json:"repData"`
		RepMsg  string           `json:"repMsg"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	if r.RepCode != "0000" {
		return nil, fmt.Errorf("取验证码失败: %s", r.RepMsg)
	}
	return &r.RepData, nil
}

// captchaCheck 提交滑块位置 x（y 固定 5，与前端一致）。返回 captchaVerification。
func (c *ssoClient) captchaCheck(ch *captchaChallenge, x int) (string, error) {
	point := fmt.Sprintf(`{"x":%d,"y":5}`, x)
	var pointJson string
	if ch.SecretKey != "" {
		enc, err := aesECBEncryptB64([]byte(point), []byte(captchaECBKey))
		if err != nil {
			return "", err
		}
		pointJson = enc
	} else {
		pointJson = point
	}
	st, b, err := c.do("POST", teleAPI+"/upms/public/captcha/check", map[string]string{
		"captchaType": "blockPuzzle",
		"pointJson":   pointJson,
		"token":       ch.Token,
	}, nil)
	if err != nil || st != 200 {
		return "", fmt.Errorf("验证码校验失败: HTTP %d %v", st, err)
	}
	var r struct {
		RepCode string `json:"repCode"`
		RepMsg  string `json:"repMsg"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return "", err
	}
	if r.RepCode != "0000" {
		return "", fmt.Errorf("滑块位置不正确: %s", r.RepMsg)
	}
	if ch.SecretKey != "" {
		enc, err := aesECBEncryptB64([]byte(ch.Token+"---"+point), []byte(captchaECBKey))
		if err != nil {
			return "", err
		}
		return enc, nil
	}
	return ch.Token + "---" + point, nil
}

// ---------- OAuth 换票与续期（agent 平台） ----------

type agentClient struct {
	base string
	hc   *http.Client
}

func newAgentClient(base string) *agentClient {
	jar, _ := cookiejar.New(nil)
	return &agentClient{base: strings.TrimRight(base, "/"), hc: &http.Client{
		Timeout: 30 * time.Second,
		Jar:     jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

func (c *agentClient) do(method, path string, body interface{}, headers map[string]string) (int, []byte, http.Header, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	debugLog("HTTP %s %s -> %d\n  Req-Headers: %v\n  Set-Cookie: %v\n  Body: %s",
		method, path, resp.StatusCode, req.Header, resp.Header.Values("Set-Cookie"), snippetLong(b))
	return resp.StatusCode, b, resp.Header, err
}

// snippetLong 调试用：返回较长片段。
func snippetLong(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 4000 {
		s = s[:4000] + "…"
	}
	return s
}

// authorizeURL 发起 OAuth 授权，返回统一认证登录页地址（含 loginFlowId/state）。
// 实测：authorize 端点在 www.teleai.com.cn 上（agent 域名会被 SPA 兜底返回 200）。
func (c *agentClient) authorizeURL() (string, error) {
	return authorizeURLFrom(ssoBase)
}

func authorizeURLFrom(base string) (string, error) {
	ac := newAgentClient(base)
	q := url.Values{"client_id": {oauthClient}, "redirect_uri": {ssoRedirect}}
	st, _, hdr, err := ac.do("GET", "/aicloud-api/upms/public/auth/authorize?"+q.Encode(), nil, nil)
	if err != nil {
		return "", err
	}
	if st >= 300 && st < 400 {
		if loc := hdr.Get("Location"); loc != "" {
			if strings.HasPrefix(loc, "/") {
				loc = strings.TrimRight(base, "/") + loc
			}
			return loc, nil
		}
	}
	return "", fmt.Errorf("授权入口未返回跳转: HTTP %d", st)
}

// ---------- 超级协作（superCowork）登录 ----------
//
// 签到/保活接口 /superCowork/sapi 使用的是独立 OAuth 客户端（client_id=Z2ve...），
// 与星辰智能体平台的控制台令牌（Console API Passport）不是同一套。
// 未登录时 sapi 返回 {"code":"4001","message":"当前令牌是否存在","data":"<授权地址>"}。
//
// 流程：authorize(client_id=Z2ve..., redirect_uri=.../cowork/auth?source=4&state=<本地回调>)
//   → 统一认证登录 → cowork/auth?code=... → 平台 302 到 state → 本地收到 code
//   → GET /superCowork/sapi/api/v1/auth/session?code=... 换取 operationToken（JWE）。

const coworkClient = "Z2veLLEHhZfq3hb5hWIwqJuPajIuasYi"

// coworkAuthorizeURL 构造超级协作授权入口，state 指向本地回调，登录后可直接收 code。
func coworkAuthorizeURL(localState string) (string, error) {
	redirect := "https://agent.teleai.com.cn/superCowork/sapi/cowork/auth?source=4&state=" + url.QueryEscape(localState)
	q := url.Values{"client_id": {coworkClient}, "redirect_uri": {redirect}}
	ac := newAgentClient(ssoBase)
	st, b, hdr, err := ac.do("GET", "/teleai-api/upms/public/auth/authorize?"+q.Encode(), nil, nil)
	if err != nil {
		return "", err
	}
	if st >= 300 && st < 400 {
		if loc := hdr.Get("Location"); loc != "" {
			if strings.HasPrefix(loc, "/") {
				loc = strings.TrimRight(ssoBase, "/") + loc
			}
			return loc, nil
		}
	}
	return "", fmt.Errorf("超级协作授权入口未返回跳转: HTTP %d %s", st, snippet(b))
}

// coworkSession 用授权 code 换 operationToken。
func (c *agentClient) coworkSession(code string) (map[string]interface{}, error) {
	st, b, _, err := c.do("GET", "/superCowork/sapi/api/v1/auth/session?code="+url.QueryEscape(code), nil, nil)
	if err != nil || st != 200 {
		return nil, fmt.Errorf("auth/session 失败: HTTP %d %v %s", st, err, snippet(b))
	}
	var r struct {
		Code    flexStr                `json:"code"`
		Message string                 `json:"message"`
		Msg     string                 `json:"msg"`
		Data    map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("auth/session 响应不是 JSON: %s", snippet(b))
	}
	if r.Data == nil {
		return nil, fmt.Errorf("auth/session 未返回数据: code=%s %s %s", r.Code, r.Message, snippet(b))
	}
	return r.Data, nil
}

// pickCoworkToken 从 auth/session 的 data 里取令牌。
func pickCoworkToken(data map[string]interface{}) string {
	for _, k := range []string{"operationToken", "operation_token", "oper_token", "operToken", "access_token", "accessToken", "token"} {
		if v, ok := data[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// sapiTokenWorks 用只读接口探测令牌是否可用（鉴权头 x-token）。
func sapiTokenWorks(cfg *Config, token string) bool {
	u := cfg.BaseURL + "/superCowork/sapi/user/portal/companyStore/v3/checkDayTask?theme=light"
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("x-token", token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode == 200
}

// queryUserInfoByCode 用回跳 code 换用户信息（含 accountId）。
func (c *agentClient) queryUserInfoByCode(accountID, code string) (map[string]interface{}, error) {
	q := url.Values{"accountId": {accountID}, "code": {code}}
	st, b, _, err := c.do("GET", "/console/api/upms/public/user/queryUserInfoByCode?"+q.Encode(), nil, nil)
	if err != nil || st != 200 {
		return nil, fmt.Errorf("code 换用户信息失败: HTTP %d %v %s", st, err, snippet(b))
	}
	var r struct {
		Code flexStr                `json:"code"`
		Msg  string                 `json:"msg"`
		Data map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	if r.Data == nil {
		return nil, fmt.Errorf("code 换用户信息未返回数据: code=%s msg=%s %s", r.Code, r.Msg, snippet(b))
	}
	return r.Data, nil
}

type tokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

// accountSync 用 SSO 会话换取 console JWT 对。ssoToken 可为空（cookie 会话也可）。
func (c *agentClient) accountSync(ssoToken string) (*tokenPair, error) {
	hdr := map[string]string{}
	if ssoToken != "" {
		hdr["operToken"] = ssoToken
	}
	st, b, _, err := c.do("GET", "/console/api/account/sync", nil, hdr)
	if err != nil || st != 200 {
		return nil, fmt.Errorf("account/sync 失败: HTTP %d %v %s", st, err, snippet(b))
	}
	var r struct {
		Code flexStr         `json:"code"`
		Data json.RawMessage `json:"data"`
		Msg  string          `json:"msg"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	tp := extractTokenPair(r.Data, b)
	if tp == nil {
		return nil, fmt.Errorf("account/sync 未返回令牌: code=%s msg=%s %s", r.Code, r.Msg, snippet(b))
	}
	return tp, nil
}

// extractTokenPair 从 data、平铺、常见别名与嵌套 map 中递归提取令牌对。
func extractTokenPair(data json.RawMessage, flat []byte) *tokenPair {
	try := func(b []byte) *tokenPair {
		if len(b) == 0 {
			return nil
		}
		var m map[string]interface{}
		if json.Unmarshal(b, &m) != nil || m == nil {
			return nil
		}
		return findTokens(m)
	}
	if tp := try(data); tp != nil {
		return tp
	}
	return try(flat)
}

var accessKeys = []string{"access_token", "accessToken", "token"}
var refreshKeys = []string{"refresh_token", "refreshToken"}

func findTokens(m map[string]interface{}) *tokenPair {
	get := func(keys []string) string {
		for _, k := range keys {
			if v, ok := m[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	if a := get(accessKeys); a != "" {
		return &tokenPair{AccessToken: a, RefreshToken: get(refreshKeys)}
	}
	for _, v := range m {
		if sub, ok := v.(map[string]interface{}); ok {
			if tp := findTokens(sub); tp != nil {
				return tp
			}
		}
	}
	return nil
}

// refreshToken 续期：POST /console/api/refresh-token {"refresh_token": ...}
func (c *agentClient) refreshToken(refresh string) (*tokenPair, error) {
	st, b, _, err := c.do("POST", "/console/api/refresh-token", map[string]string{"refresh_token": refresh}, nil)
	if err != nil || st != 200 {
		return nil, fmt.Errorf("续期失败: HTTP %d %v %s", st, err, snippet(b))
	}
	var r struct {
		Code flexStr         `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	tp := extractTokenPair(r.Data, b)
	if tp == nil {
		return nil, fmt.Errorf("续期未返回令牌: code=%s %s", r.Code, snippet(b))
	}
	return tp, nil
}

// ---------- 工具 ----------

func randomUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// jwtExp 解析 JWT 的 exp（秒）；失败返回 0。
// ---------- 登录调试 ----------

// debugEnabled 设置环境变量 TELEAGENT_DEBUG=1 时开启登录链路调试日志。
func debugEnabled() bool { return os.Getenv("TELEAGENT_DEBUG") != "" }

func debugLog(format string, args ...interface{}) {
	if !debugEnabled() {
		return
	}
	_ = os.MkdirAll("logs", 0755)
	f, err := os.OpenFile(filepath.Join("logs", "login-debug.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "[%s] %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
}

// dumpJar 打印 agent 客户端 cookie 罐里与登录相关的 cookie。
func dumpJar(c *agentClient, cfg *Config, label string) {
	if !debugEnabled() || c.hc.Jar == nil {
		return
	}
	bases := []string{cfg.BaseURL, ssoBase}
	if cfg.BaseURL == ssoBase {
		bases = bases[:1]
	}
	for _, raw := range bases {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		var parts []string
		for _, ck := range c.hc.Jar.Cookies(u) {
			parts = append(parts, ck.Name+"="+ck.Value)
		}
		debugLog("COOKIES[%s] %s: %s", label, raw, strings.Join(parts, "; "))
	}
}

// findTokensDeep 从任意 JSON 响应中递归提取令牌（含 sso/console 各类命名）。
func findTokensDeep(b []byte) *tokenPair {
	var m map[string]interface{}
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return findTokens(m)
}

func jwtExp(token string) int64 {
	if i := strings.LastIndex(token, ":"); i >= 0 {
		token = token[i+1:]
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 0
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0
	}
	var c struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(b, &c) != nil {
		return 0
	}
	return c.Exp
}
