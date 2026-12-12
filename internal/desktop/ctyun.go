// Package desktop 复刻天翼云电脑 Web 客户端协议：
// RSA/AES 密钥协商、一次性 token 换桌面连接信息，并组装 CLINK 连接参数。
//
// 链路（参考 taol154/teleai-keepalive 的 ctyun-api.mjs）：
//  1. POST /api/auth/client/negotiationEncKey：本地生成 RSA-2048 公钥，服务端用
//     RSA PKCS#1 v1.5 加密回传 32 字节 AES key；
//  2. 之后请求体：{"data": base64(AES-256-CBC(JSON, key=evalue, iv=0))}，
//     响应头 ctg-rspdata-etype:2 时用同一 key 解密 body.edata；
//  3. POST /api/desktop/client/getConnectDataByToken：
//     用 teleagent-manager connect 返回的一次性 token 换桌面连接信息。
package desktop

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
	"strconv"
	"strings"
	"time"

	"github.com/ycyin/teleai-keepalive-go/internal/agent"
	"github.com/ycyin/teleai-keepalive-go/internal/config"
	"github.com/ycyin/teleai-keepalive-go/internal/util"
)

const (
	ctyunBase      = "https://desk.ctyun.cn:8810"
	ctyunAppModel  = "2"
	ctyunDeviceTyp = "60"
	ctyunVersion   = "204000200"
	ctyunSoftware  = "web_client"
	ctyunOrigin    = "https://pc.ctyun.cn"
)

// ---------- 基础加密工具 ----------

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

// ---------- CtyunClient ----------

type ctyunClient struct {
	DeviceCode string
	EID        string
	EValue     string

	seq     int64
	lastReq int64
	hc      *http.Client
}

func newCtyunClient() *ctyunClient {
	return &ctyunClient{
		DeviceCode: util.RandomDeviceCode(),
		hc:         &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *ctyunClient) nextReqID() string {
	v := time.Now().UnixMilli() + c.seq
	c.seq++
	if v <= c.lastReq {
		v = c.lastReq + 1
	}
	c.lastReq = v
	return strconv.FormatInt(v, 10)
}

func (c *ctyunClient) headers(reqID string, ts int64, encrypt bool) http.Header {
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
	h.Set("User-Agent", util.UserAgent)
	if encrypt && c.EID != "" {
		h.Set("CTG-REQDATA-ETYPE", "2")
		h.Set("CTG-NEGO-EKEYID", c.EID)
	}
	return h
}

func (c *ctyunClient) do(method, fullURL string, payload interface{}, encrypt bool) (int, []byte, http.Header, error) {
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
func (c *ctyunClient) negotiate() error {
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
		return fmt.Errorf("密钥协商响应异常: HTTP %d %s", st, util.Truncate(string(b), 200))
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
func (c *ctyunClient) requestEncrypted(path string, payload interface{}) (map[string]interface{}, error) {
	u := ctyunBase + "/api/" + strings.TrimPrefix(strings.TrimPrefix(path, "/"), "api/")
	st, b, hdr, err := c.do("POST", u, payload, c.EValue != "")
	if err != nil {
		return nil, fmt.Errorf("ctyun 请求失败: %w", err)
	}
	if st != 200 {
		return nil, fmt.Errorf("ctyun HTTP %d: %s", st, util.Truncate(string(b), 200))
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("ctyun 响应不是 JSON: %s", util.Truncate(string(b), 200))
	}
	if hdr.Get("ctg-rspdata-etype") == "2" && c.EValue != "" {
		if s, ok := m["edata"].(string); ok && s != "" {
			dec, err := aesDecryptCBC(s, []byte(c.EValue))
			if err != nil {
				return nil, fmt.Errorf("ctyun 响应解密失败: %w", err)
			}
			m = nil
			if err := json.Unmarshal(dec, &m); err != nil {
				return nil, fmt.Errorf("解密后响应不是 JSON: %s", util.Truncate(string(dec), 200))
			}
		}
	}
	return m, nil
}

// connectByToken 用 connectURL 里的 token 换桌面连接信息（匿名）。
func (c *ctyunClient) connectByToken(connectToken string) (map[string]interface{}, error) {
	m, err := c.requestEncrypted("desktop/client/getConnectDataByToken", map[string]interface{}{
		"connectToken": connectToken,
		"osType":       "windows",
		"deviceType":   ctyunDeviceTyp,
		"from":         "_ai_target_",
	})
	if err != nil {
		return nil, err
	}
	if code := int(util.JSONFloat(m["code"])); code != 0 {
		return nil, fmt.Errorf("getConnectDataByToken 失败: code=%d msg=%s", code, util.JSONString(m["msg"]))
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

// ConnInfo 是建立 CLINK 会话所需的完整桌面连接信息。
type ConnInfo struct {
	DesktopID   string
	DesktopInfo desktopConnInfo
	Instance    map[string]interface{}
}

// FetchConn 获取桌面连接信息：instance/list → (必要时 start) → connect → ctyun 换连接参数。
func FetchConn(cfg *config.Config, token string, logf func(string, ...interface{})) (*ConnInfo, error) {
	base := cfg.BaseURL
	if base == "" {
		base = "https://agent.teleai.com.cn"
	}
	inst, err := agent.ListInstance(base, token)
	if err != nil {
		return nil, err
	}
	id := util.JSONString(inst["id"])
	if id == "" {
		id = util.JSONString(inst["instanceId"])
	}
	if id == "" {
		return nil, errors.New("实例列表中没有 id")
	}
	status := int(util.JSONFloat(inst["status"]))
	logf("实例 %s 状态 %d（%s）%s", id, status, agent.InstanceStatusName(status), agent.StatusReasonSuffix(inst))

	if status != 100 {
		inst, err = agent.WaitInstanceRunning(base, token, id, status, logf)
		if err != nil {
			return nil, err
		}
	}
	logf("实例已就绪，正在申请桌面连接…")

	connectURL, err := agent.ConnectWithRetry(base, token, id, logf)
	if err != nil {
		return nil, err
	}
	ct := agent.ExtractConnectToken(connectURL)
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
	port := int(util.JSONFloat(di["internalPort"]))
	if port == 0 {
		port = 5900
	}
	info := &ConnInfo{
		DesktopID: util.JSONString(data["desktopId"]),
		DesktopInfo: desktopConnInfo{
			ClinkLvsOutHost: util.JSONString(di["clinkLvsOutHost"]),
			InternalIP:      util.JSONString(di["internalIp"]),
			InternalPort:    port,
			CaCert:          util.JSONString(di["caCert"]),
			ClientCert:      util.JSONString(di["clientCert"]),
			ClientKey:       util.JSONString(di["clientKey"]),
			Token:           util.JSONString(di["token"]),
			OsName:          util.JSONString(di["osName"]),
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
