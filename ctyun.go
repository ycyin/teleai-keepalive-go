// 天翼云电脑（pc.ctyun.cn / desk.ctyun.cn）Web 客户端协议复刻（纯标准库）。
//
// 链路（参考 taol154/teleai-keepalive 的 ctyun-api.mjs）：
//  1. POST /api/auth/client/negotiationEncKey：本地生成 RSA-2048 公钥，服务端用
//     RSA PKCS#1 v1.5 加密回传 32 字节 AES key；
//  2. 之后请求体：{"data": base64(AES-256-CBC(JSON, key=evalue, iv=0))}，
//     响应头 ctg-rspdata-etype:2 时用同一 key 解密 body.edata；
//  3. POST /api/desktop/client/getConnectDataByToken：
//     用 teleagent-manager connect 返回的一次性 token 换桌面连接信息
//     （desktopId / 内部地址 / 证书 / CLINK 网关）。
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	ctyunBase      = "https://desk.ctyun.cn:8810"
	ctyunAppModel  = "2"
	ctyunDeviceTyp = "60"
	ctyunVersion   = "204000200"
	ctyunSoftware  = "web_client"
	ctyunOrigin    = "https://pc.ctyun.cn"
)

// errAuthExpired 表示 operationToken / 登录态失效，需要重新登录。
var errAuthExpired = errors.New("登录态已失效")

// ---------- 基础工具 ----------

func pkcs7Pad(b []byte, blockSize int) []byte {
	n := blockSize - len(b)%blockSize
	return append(b, bytes.Repeat([]byte{byte(n)}, n)...)
}

func pkcs7Unpad(b []byte, blockSize int) ([]byte, error) {
	if len(b) == 0 || len(b)%blockSize != 0 {
		return nil, errors.New("密文长度不是块大小的整数倍")
	}
	n := int(b[len(b)-1])
	if n == 0 || n > blockSize {
		return nil, errors.New("PKCS7 填充非法")
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil, errors.New("PKCS7 填充校验失败")
		}
	}
	return b[:len(b)-n], nil
}

func aesEncryptCBC(plain, key []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	iv := make([]byte, aes.BlockSize)
	padded := pkcs7Pad(plain, aes.BlockSize)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	return base64.StdEncoding.EncodeToString(out), nil
}

func aesDecryptCBC(encoded string, key []byte) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw)%aes.BlockSize != 0 {
		return nil, errors.New("密文长度非法")
	}
	iv := make([]byte, aes.BlockSize)
	out := make([]byte, len(raw))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, raw)
	return pkcs7Unpad(out, aes.BlockSize)
}

func randomDeviceCode() string {
	const alnum = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alnum[int(b[i])%len(alnum)]
	}
	return "web_" + string(b)
}

func jsonString(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case bool:
		return strconv.FormatBool(t)
	}
	return ""
}

func jsonFloat(v interface{}) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case json.Number:
		f, _ := t.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(t, 64)
		return f
	}
	return 0
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ---------- CtyunClient ----------

type CtyunClient struct {
	DeviceCode string
	EID        string
	EValue     string

	seq     int64
	lastReq int64
	hc      *http.Client
}

func newCtyunClient() *CtyunClient {
	return &CtyunClient{
		DeviceCode: randomDeviceCode(),
		hc:         &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *CtyunClient) nextReqID() string {
	v := time.Now().UnixMilli() + c.seq
	c.seq++
	if v <= c.lastReq {
		v = c.lastReq + 1
	}
	c.lastReq = v
	return strconv.FormatInt(v, 10)
}

func (c *CtyunClient) headers(reqID string, ts int64, encrypt bool) http.Header {
	h := http.Header{}
	h.Set("CTG-APPMODEL", ctyunAppModel)
	h.Set("CTG-DEVICECODE", c.DeviceCode)
	h.Set("CTG-DEVICETYPE", ctyunDeviceTyp)
	h.Set("CTG-REQUESTID", reqID)
	h.Set("CTG-SOFTWARECODE", ctyunSoftware)
	h.Set("CTG-TIMESTAMP", strconv.FormatInt(ts, 10))
	h.Set("CTG-VERSION", ctyunVersion)
	h.Set("Origin", ctyunOrigin)
	h.Set("Referer", ctyunOrigin+"/")
	h.Set("User-Agent", userAgent)
	if encrypt && c.EID != "" {
		h.Set("CTG-REQDATA-ETYPE", "2")
		h.Set("CTG-NEGO-EKEYID", c.EID)
	}
	return h
}

func (c *CtyunClient) do(method, fullURL string, payload interface{}, encrypt bool) (int, []byte, http.Header, error) {
	reqID := c.nextReqID()
	ts := time.Now().UnixMilli()
	h := c.headers(reqID, ts, encrypt)

	var body io.Reader
	if payload != nil {
		h.Set("Content-Type", "application/json")
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, nil, err
		}
		if encrypt && c.EValue != "" {
			enc, err := aesEncryptCBC(raw, []byte(c.EValue))
			if err != nil {
				return 0, nil, nil, err
			}
			raw, _ = json.Marshal(map[string]string{"data": enc})
		}
		body = bytes.NewReader(raw)
	}

	req, err := http.NewRequest(method, fullURL, body)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header = h
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, b, resp.Header, err
}

// negotiate 完成 RSA / AES 密钥协商。
func (c *CtyunClient) negotiate() error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("生成 RSA 密钥失败: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	payload := map[string]string{
		"etype":    "2",
		"certType": "2",
		"certData": base64.StdEncoding.EncodeToString(der),
	}
	st, b, _, err := c.do("POST", ctyunBase+"/api/auth/client/negotiationEncKey", payload, false)
	if err != nil {
		return fmt.Errorf("密钥协商请求失败: %w", err)
	}
	var r struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data struct {
			EncKey  string `json:"encKey"`
			EncData string `json:"encData"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return fmt.Errorf("密钥协商响应异常: HTTP %d %s", st, truncate(string(b), 200))
	}
	if r.Code != 0 {
		return fmt.Errorf("密钥协商失败: code=%d msg=%s", r.Code, r.Msg)
	}
	encKey, err := base64.StdEncoding.DecodeString(r.Data.EncKey)
	if err != nil {
		return fmt.Errorf("encKey 解码失败: %w", err)
	}
	raw, err := rsa.DecryptPKCS1v15(rand.Reader, key, encKey)
	if err != nil {
		return fmt.Errorf("encKey 解密失败: %w", err)
	}
	if len(raw) != 32 {
		return fmt.Errorf("AES key 长度异常: %d", len(raw))
	}
	aesKey := string(raw)

	var info struct {
		EID    string `json:"eid"`
		EValue string `json:"evalue"`
	}
	dec, derr := aesDecryptCBC(r.Data.EncData, []byte(aesKey))
	if derr != nil || json.Unmarshal(dec, &info) != nil {
		if err := json.Unmarshal(raw, &info); err != nil {
			return fmt.Errorf("encData 解密失败: %v", derr)
		}
	}
	if info.EID == "" || info.EValue == "" {
		return errors.New("密钥协商未返回 eid/evalue")
	}
	c.EID = info.EID
	c.EValue = info.EValue
	return nil
}

// requestEncrypted 发送加密请求并（按需）解密响应。
func (c *CtyunClient) requestEncrypted(path string, payload interface{}) (map[string]interface{}, error) {
	u := ctyunBase + "/api/" + strings.TrimPrefix(strings.TrimPrefix(path, "/"), "api/")
	st, b, hdr, err := c.do("POST", u, payload, c.EValue != "")
	if err != nil {
		return nil, fmt.Errorf("ctyun 请求失败: %w", err)
	}
	if st != 200 {
		return nil, fmt.Errorf("ctyun HTTP %d: %s", st, truncate(string(b), 200))
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("ctyun 响应不是 JSON: %s", truncate(string(b), 200))
	}
	if hdr.Get("ctg-rspdata-etype") == "2" && c.EValue != "" {
		if s, ok := m["edata"].(string); ok && s != "" {
			dec, err := aesDecryptCBC(s, []byte(c.EValue))
			if err != nil {
				return nil, fmt.Errorf("ctyun 响应解密失败: %w", err)
			}
			m = nil
			if err := json.Unmarshal(dec, &m); err != nil {
				return nil, fmt.Errorf("解密后响应不是 JSON: %s", truncate(string(dec), 200))
			}
		}
	}
	return m, nil
}

// connectByToken 用 connectURL 里的 token 换桌面连接信息（匿名）。
func (c *CtyunClient) connectByToken(connectToken string) (map[string]interface{}, error) {
	m, err := c.requestEncrypted("desktop/client/getConnectDataByToken", map[string]interface{}{
		"connectToken": connectToken,
		"osType":       "windows",
		"deviceType":   ctyunDeviceTyp,
		"from":         "_ai_target_",
	})
	if err != nil {
		return nil, err
	}
	if code := int(jsonFloat(m["code"])); code != 0 {
		return nil, fmt.Errorf("getConnectDataByToken 失败: code=%d msg=%s", code, jsonString(m["msg"]))
	}
	data, _ := m["data"].(map[string]interface{})
	if data == nil {
		return nil, errors.New("getConnectDataByToken 未返回 data")
	}
	return data, nil
}

// ---------- 连接信息 ----------

type desktopConnInfo struct {
	ClinkLvsOutHost string
	InternalIP      string
	InternalPort    int
	CaCert          string
	ClientCert      string
	ClientKey       string
	Token           string
	OsName          string
}

type connInfo struct {
	DesktopID   string
	DesktopInfo desktopConnInfo
	Instance    map[string]interface{}
}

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
	h.Set("User-Agent", userAgent)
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
		Code    flexStr `json:"code"`
		Message string  `json:"message"`
	} `json:"error"`
	Data []map[string]interface{} `json:"data"`
}

func listInstance(base, token string) (map[string]interface{}, error) {
	req, err := http.NewRequest("GET", strings.TrimRight(base, "/")+"/teleagent-manager/v1/instance/list", nil)
	if err != nil {
		return nil, err
	}
	req.Header = agentHeaders(token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == 401 {
		return nil, fmt.Errorf("%w: HTTP 401 %s", errAuthExpired, truncate(string(b), 160))
	}
	var r instanceListResp
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("instance/list 响应异常: HTTP %d %s", resp.StatusCode, truncate(string(b), 200))
	}
	if r.Error.Code.String() != "" && r.Error.Code.String() != "0" {
		msg := r.Error.Message
		if msg == "" {
			msg = truncate(string(b), 160)
		}
		if r.Error.Code.String() == "4001" {
			return nil, fmt.Errorf("%w: %s", errAuthExpired, msg)
		}
		return nil, fmt.Errorf("instance/list 失败: code=%s %s", r.Error.Code, msg)
	}
	if len(r.Data) == 0 {
		return nil, errors.New("账号下没有云电脑实例")
	}
	return r.Data[0], nil
}

func instanceAction(base, token, action, id string) error {
	body, _ := json.Marshal(map[string]string{"id": id})
	req, err := http.NewRequest("POST", strings.TrimRight(base, "/")+"/teleagent-manager/v1/instance/"+action, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header = agentHeaders(token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == 401 {
		return fmt.Errorf("%w: HTTP 401 %s", errAuthExpired, truncate(string(b), 160))
	}
	var r struct {
		Error struct {
			Code    flexStr `json:"code"`
			Message string  `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(b, &r)
	if r.Error.Code.String() != "" && r.Error.Code.String() != "0" {
		if r.Error.Code.String() == "4001" {
			return fmt.Errorf("%w: %s", errAuthExpired, r.Error.Message)
		}
		return fmt.Errorf("instance/%s 失败: code=%s %s", action, r.Error.Code, r.Error.Message)
	}
	return nil
}

func instanceConnectURL(base, token, id string) (string, error) {
	body, _ := json.Marshal(map[string]string{"id": id})
	req, err := http.NewRequest("POST", strings.TrimRight(base, "/")+"/teleagent-manager/v1/instance/connect", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header = agentHeaders(token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == 401 {
		return "", fmt.Errorf("%w: HTTP 401 %s", errAuthExpired, truncate(string(b), 160))
	}
	var r struct {
		Error struct {
			Code    flexStr `json:"code"`
			Message string  `json:"message"`
		} `json:"error"`
		Data struct {
			ConnectURL string `json:"connectURL"`
		} `json:"data"`
	}
	_ = json.Unmarshal(b, &r)
	if r.Error.Code.String() != "" && r.Error.Code.String() != "0" {
		if r.Error.Code.String() == "4001" {
			return "", fmt.Errorf("%w: %s", errAuthExpired, r.Error.Message)
		}
		return "", fmt.Errorf("instance/connect 失败: code=%s %s", r.Error.Code, r.Error.Message)
	}
	if r.Data.ConnectURL == "" {
		return "", fmt.Errorf("instance/connect 未返回 connectURL: %s", truncate(string(b), 200))
	}
	return r.Data.ConnectURL, nil
}

func extractConnectToken(raw string) string {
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

func instanceStatusName(status int) string {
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

// instanceNeedsStart 表示实例没有运行且不在流转中，需要（重新）开机。
// 3=已关机/已回收；未收录的状态码同样尝试开机，失败会继续轮询。
func instanceNeedsStart(status int) bool {
	return status != 100 && !instanceTransitional(status)
}

func statusReasonSuffix(inst map[string]interface{}) string {
	reason := jsonString(inst["statusReason"])
	if reason == "" || reason == "0" {
		return ""
	}
	return "，原因：" + truncate(reason, 80)
}

// startInstance 发起开机。start 报错不视为致命：实例可能已在开机中，
// 交给后续 instance/list 轮询判断即可（参考实现此处会直接失败，容易误伤）。
func startInstance(base, token, id string, logf func(string, ...interface{})) error {
	if err := instanceAction(base, token, "start", id); err != nil {
		if errors.Is(err, errAuthExpired) {
			return err
		}
		logf("开机请求未成功（%v），继续等待实例状态…", err)
		return nil
	}
	logf("开机请求已受理，等待实例就绪（最长 15 分钟）")
	return nil
}

// waitInstanceRunning 轮询到 status=100。
// 平台开机窗口约 900 秒（status 3→5→2→4→100，实测约 68 秒）；
// 若实例长时间仍处于关机态，会在 5 分钟后重新发起一次开机。
func waitInstanceRunning(base, token, id string, status int, logf func(string, ...interface{})) (map[string]interface{}, error) {
	begin := time.Now()
	deadline := begin.Add(15 * time.Minute)
	lastStatus := status
	lastLog := begin
	lastStart := time.Time{}
	if instanceNeedsStart(status) {
		logf("实例未运行（status=%d %s），自动开机…", status, instanceStatusName(status))
		if err := startInstance(base, token, id, logf); err != nil {
			return nil, err
		}
		lastStart = time.Now()
	}

	for {
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("实例 %s 在 15 分钟内未就绪（status=%d %s）", id, lastStatus, instanceStatusName(lastStatus))
		}
		time.Sleep(3 * time.Second)

		inst, err := listInstance(base, token)
		if err != nil {
			return nil, err
		}
		st := int(jsonFloat(inst["status"]))
		if st != lastStatus {
			logf("实例状态 %d（%s）→ %d（%s）%s",
				lastStatus, instanceStatusName(lastStatus), st, instanceStatusName(st), statusReasonSuffix(inst))
			lastStatus = st
			lastLog = time.Now()
		}
		if st == 100 {
			return inst, nil
		}
		// 仍处于关机态且已等待 5 分钟：再发一次开机（平台可能丢弃了首次请求）
		if instanceNeedsStart(st) && !lastStart.IsZero() && time.Since(lastStart) > 5*time.Minute {
			logf("实例仍处于关机态，重新发起开机…")
			if err := startInstance(base, token, id, logf); err != nil {
				return nil, err
			}
			lastStart = time.Now()
		}
		if time.Since(lastLog) > 30*time.Second {
			logf("等待实例就绪…（status=%d %s，已等待 %s）", st, instanceStatusName(st), humanDur(time.Since(begin)))
			lastLog = time.Now()
		}
	}
}

// connectWithRetry 申请桌面连接（connectURL 里是短时效一次性 token）。
func connectWithRetry(base, token, id string, logf func(string, ...interface{})) (string, error) {
	var lastErr error
	for i := 1; i <= 3; i++ {
		connectURL, err := instanceConnectURL(base, token, id)
		if err == nil {
			return connectURL, nil
		}
		lastErr = err
		if errors.Is(err, errAuthExpired) {
			return "", err
		}
		logf("申请桌面连接失败（第 %d/3 次）：%v", i, err)
		if i < 3 {
			time.Sleep(3 * time.Second)
		}
	}
	return "", lastErr
}

// fetchConn 获取桌面连接信息：instance/list → (必要时 start) → connect → ctyun 换连接参数。
func fetchConn(cfg *Config, token string, logf func(string, ...interface{})) (*connInfo, error) {
	base := cfg.BaseURL
	if base == "" {
		base = "https://agent.teleai.com.cn"
	}
	inst, err := listInstance(base, token)
	if err != nil {
		return nil, err
	}
	id := jsonString(inst["id"])
	if id == "" {
		id = jsonString(inst["instanceId"])
	}
	if id == "" {
		return nil, errors.New("实例列表中没有 id")
	}
	status := int(jsonFloat(inst["status"]))
	logf("实例 %s 状态 %d（%s）%s", id, status, instanceStatusName(status), statusReasonSuffix(inst))

	if status != 100 {
		inst, err = waitInstanceRunning(base, token, id, status, logf)
		if err != nil {
			return nil, err
		}
	}
	logf("实例已就绪，正在申请桌面连接…")

	connectURL, err := connectWithRetry(base, token, id, logf)
	if err != nil {
		return nil, err
	}
	ct := extractConnectToken(connectURL)
	if ct == "" {
		return nil, errors.New("connectURL 中没有 token")
	}

	cc := newCtyunClient()
	if err := cc.negotiate(); err != nil {
		return nil, err
	}
	data, err := cc.connectByToken(ct)
	if err != nil {
		return nil, err
	}

	di, _ := data["desktopInfo"].(map[string]interface{})
	if di == nil {
		return nil, errors.New("连接信息里没有 desktopInfo")
	}
	port := int(jsonFloat(di["internalPort"]))
	if port == 0 {
		port = 5900
	}
	info := &connInfo{
		DesktopID: jsonString(data["desktopId"]),
		DesktopInfo: desktopConnInfo{
			ClinkLvsOutHost: jsonString(di["clinkLvsOutHost"]),
			InternalIP:      jsonString(di["internalIp"]),
			InternalPort:    port,
			CaCert:          jsonString(di["caCert"]),
			ClientCert:      jsonString(di["clientCert"]),
			ClientKey:       jsonString(di["clientKey"]),
			Token:           jsonString(di["token"]),
			OsName:          jsonString(di["osName"]),
		},
		Instance: inst,
	}
	if info.DesktopID == "" {
		return nil, errors.New("连接信息里没有 desktopId")
	}
	if info.DesktopInfo.ClinkLvsOutHost == "" {
		info.DesktopInfo.ClinkLvsOutHost = "deskmsgz.ctyun.cn:9011"
	}
	if info.DesktopInfo.Token == "" {
		return nil, errors.New("连接信息里没有桌面 token")
	}
	logf("桌面连接就绪：desktopId=%s os=%s 网关=%s", info.DesktopID, info.DesktopInfo.OsName, info.DesktopInfo.ClinkLvsOutHost)
	return info, nil
}
