package login

import (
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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ycyin/teleai-keepalive-go/internal/config"
	"github.com/ycyin/teleai-keepalive-go/internal/util"
)

func jsonReply(w http.ResponseWriter, code int, v interface{}) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

// 加密原语往返测试：GCM + AAD、RSA-OAEP(key||iv)、ECB、CBC
func TestCryptoRoundTrip(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pub, err := parseSPKI(base64.StdEncoding.EncodeToString(spki))
	if err != nil {
		t.Fatal(err)
	}

	key := make([]byte, 16)
	iv := make([]byte, 12)
	_, _ = rand.Read(key)
	_, _ = rand.Read(iv)
	aad := []byte("loginName=test&keyId=k1&timestamp=123&requestId=r1&clientId=c1")
	plain := []byte(`{"loginPassword":"secret"}`)

	ctB64, tagB64, err := aesGCMSeal(key, iv, plain, aad)
	if err != nil {
		t.Fatal(err)
	}
	ct, _ := base64.StdEncoding.DecodeString(ctB64)
	tag, _ := base64.StdEncoding.DecodeString(tagB64)
	block, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCMWithNonceSize(block, 12)
	dec, err := g.Open(nil, iv, append(ct, tag...), aad)
	if err != nil || string(dec) != string(plain) {
		t.Fatalf("GCM 往返失败: %v %s", err, dec)
	}

	keyIv := append(append([]byte{}, key...), iv...)
	enc, err := rsaEncryptOAEP(pub, keyIv)
	if err != nil {
		t.Fatal(err)
	}
	decKI, err := rsaDecryptOAEP(priv, enc)
	if err != nil || string(decKI) != string(keyIv) {
		t.Fatalf("RSA-OAEP 往返失败: %v", err)
	}

	// ECB（验证码 pointJson）
	ecb, err := aesECBEncryptB64([]byte(`{"x":123,"y":5}`), []byte(captchaECBKey))
	if err != nil || ecb == "" {
		t.Fatalf("ECB 失败: %v", err)
	}
	// CBC（会话 aesKey 解密路径）
	cbcKey := make([]byte, 32)
	cbcIV := make([]byte, 16)
	_, _ = rand.Read(cbcKey)
	bc, _ := aes.NewCipher(cbcKey)
	src := []byte("0123456789abcdef0123456789abcdef") // 32B 对齐
	encBuf := make([]byte, len(src))
	cipher.NewCBCEncrypter(bc, cbcIV).CryptBlocks(encBuf, src)
	decCBC, err := aesCBCDecryptB64(base64.StdEncoding.EncodeToString(encBuf), cbcKey, cbcIV)
	if err != nil || string(decCBC) != string(src) {
		t.Fatalf("CBC 往返失败: %v %s", err, decCBC)
	}
}

func TestJWTParse(t *testing.T) {
	mk := func(exp int64) string {
		h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
		p, _ := json.Marshal(map[string]int64{"exp": exp})
		return h + "." + base64.RawURLEncoding.EncodeToString(p) + ".sig"
	}
	if got := util.JWTExp(mk(1893456000)); got != 1893456000 {
		t.Fatalf("JWTExp=%d", got)
	}
	if util.JWTExp("not-a-jwt") != 0 {
		t.Fatal("非法 JWT 应返回 0")
	}
}

// 模拟统一认证 + agent 平台，验证密码登录全链路（含混合加密服务端校验）
func mockSSO(t *testing.T) (*httptest.Server, *httptest.Server) {
	t.Helper()
	serverPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	spki, _ := x509.MarshalPKIXPublicKey(&serverPriv.PublicKey)
	serverPubB64 := base64.StdEncoding.EncodeToString(spki)

	sso := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/getRsaPublicKey"):
			jsonReply(w, 200, map[string]interface{}{"code": "10980001", "data": map[string]string{"publicKey": serverPubB64, "keyId": "kid-1"}})
		case strings.HasSuffix(r.URL.Path, "/captcha/get"):
			jsonReply(w, 200, map[string]interface{}{"repCode": "0000", "repData": map[string]string{
				"token": "cap-token", "secretKey": "abcdefghijklmnop",
				"originalImageBase64": base64.StdEncoding.EncodeToString([]byte("img")),
				"jigsawImageBase64":   base64.StdEncoding.EncodeToString([]byte("jig")),
			}})
		case strings.HasSuffix(r.URL.Path, "/captcha/check"):
			jsonReply(w, 200, map[string]interface{}{"repCode": "0000"})
		case strings.HasSuffix(r.URL.Path, "/accountNameLogin"):
			body, _ := io.ReadAll(r.Body)
			var p map[string]interface{}
			_ = json.Unmarshal(body, &p)
			// 服务端视角解密校验
			ki, err := rsaDecryptOAEP(serverPriv, p["encryptedKeyIv"].(string))
			if err != nil || len(ki) != 28 {
				jsonReply(w, 200, map[string]interface{}{"code": "10980039", "message": "解密失败"})
				return
			}
			key, iv := ki[:16], ki[16:]
			aad := fmt.Sprintf("loginName=%s&keyId=%s&timestamp=%.0f&requestId=%s&clientId=%s",
				p["loginName"], p["keyId"], p["timestamp"], p["requestId"], p["clientId"])
			ct, _ := base64.StdEncoding.DecodeString(p["ciphertext"].(string))
			tag, _ := base64.StdEncoding.DecodeString(p["tag"].(string))
			block, _ := aes.NewCipher(key)
			g, _ := cipher.NewGCMWithNonceSize(block, 12)
			plain, err := g.Open(nil, iv, append(ct, tag...), []byte(aad))
			if err != nil {
				jsonReply(w, 200, map[string]interface{}{"code": "10980039", "message": "AAD/GCM 校验失败"})
				return
			}
			var pw map[string]string
			_ = json.Unmarshal(plain, &pw)
			if pw["loginPassword"] != "test-pass" {
				jsonReply(w, 200, map[string]interface{}{"code": "10980039", "message": "密码错误"})
				return
			}
			// 用客户端公钥加密会话 aesKey 回传
			clientPub, err := parseSPKI(p["publicKey"].(string))
			if err != nil {
				jsonReply(w, 200, map[string]interface{}{"code": "10980039", "message": "客户端公钥非法"})
				return
			}
			sessKey := "0123456789abcdef0123456789abcdef"
			encSess, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, clientPub, []byte(sessKey), nil)
			jsonReply(w, 200, map[string]interface{}{"code": "10980001", "data": map[string]interface{}{
				"redirectUri": "https://agent.teleai.com.cn/ai-agent/sso/callback?code=mock-code-123",
				"aesKey":      base64.StdEncoding.EncodeToString(encSess),
				"aesIv":       "00000000000000000000000000000000",
			}})
		default:
			jsonReply(w, 404, map[string]interface{}{"code": "404"})
		}
	}))

	agentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/auth/authorize"):
			w.Header().Set("Location", "/master-auth?client_id=x&state=s")
			w.WriteHeader(302)
		case strings.Contains(r.URL.Path, "queryUserInfoByCode"):
			if r.URL.Query().Get("code") != "mock-code-123" {
				jsonReply(w, 200, map[string]interface{}{"code": "4001", "msg": "code 无效"})
				return
			}
			jsonReply(w, 200, map[string]interface{}{"code": "1", "data": map[string]interface{}{"accountId": "acc-1"}})
		case strings.Contains(r.URL.Path, "/account/sync"):
			jsonReply(w, 200, map[string]interface{}{"code": "1", "data": map[string]string{
				"access_token": "access-abc", "refresh_token": "refresh-abc",
			}})
		case strings.Contains(r.URL.Path, "/refresh-token"):
			body, _ := io.ReadAll(r.Body)
			var p map[string]string
			_ = json.Unmarshal(body, &p)
			if p["refresh_token"] != "refresh-abc" {
				jsonReply(w, 401, map[string]interface{}{"code": "4001"})
				return
			}
			jsonReply(w, 200, map[string]interface{}{"code": "1", "data": map[string]string{
				"access_token": "access-new", "refresh_token": "refresh-new",
			}})
		default:
			jsonReply(w, 404, map[string]interface{}{"code": "404"})
		}
	}))
	return sso, agentSrv
}

func TestPasswordLoginFlow(t *testing.T) {
	sso, agentSrv := mockSSO(t)
	defer sso.Close()
	defer agentSrv.Close()

	c := newSSOClient(sso.URL)
	ch, err := c.captchaGet()
	if err != nil {
		t.Fatal(err)
	}
	cv, err := c.captchaCheck(ch, 123)
	if err != nil || cv == "" {
		t.Fatalf("滑块校验失败: %v", err)
	}
	res, err := c.passwordLogin("TestUser", "test-pass", "client-1", ssoRedirect, cv)
	if err != nil {
		t.Fatalf("密码登录失败: %v", err)
	}
	if !strings.Contains(res.RedirectURI, "code=mock-code-123") {
		t.Fatalf("回跳地址无 code: %s", res.RedirectURI)
	}
	if res.AesKeyHex != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("会话 aesKey 解密不符: %s", res.AesKeyHex)
	}

	ac := newAgentClient(agentSrv.URL)
	if _, err := ac.queryUserInfoByCode("", "mock-code-123"); err != nil {
		t.Fatal(err)
	}
	tp, err := ac.accountSync("")
	if err != nil || tp.AccessToken != "access-abc" {
		t.Fatalf("account/sync 失败: %v %+v", err, tp)
	}
	tp2, err := ac.refreshToken(tp.RefreshToken)
	if err != nil || tp2.AccessToken != "access-new" || tp2.RefreshToken != "refresh-new" {
		t.Fatalf("续期失败: %v %+v", err, tp2)
	}
}

func TestAuthorizeURL(t *testing.T) {
	sso, agentSrv := mockSSO(t)
	defer sso.Close()
	defer agentSrv.Close()
	u, err := authorizeURLFrom(agentSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(u, agentSrv.URL+"/master-auth?") {
		t.Fatalf("相对跳转未正确拼接: %s", u)
	}
}

func TestPasswordLoginWrongPassword(t *testing.T) {
	sso, agentSrv := mockSSO(t)
	defer sso.Close()
	defer agentSrv.Close()
	c := newSSOClient(sso.URL)
	if _, err := c.passwordLogin("u", "wrong", "c", ssoRedirect, ""); err == nil {
		t.Fatal("错误密码应失败")
	}
}

func TestRefreshAllUpdatesConfig(t *testing.T) {
	sso, agentSrv := mockSSO(t)
	defer sso.Close()
	defer agentSrv.Close()

	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	// 构造一个即将过期的 JWT
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	p, _ := json.Marshal(map[string]int64{"exp": time.Now().Add(1 * time.Hour).Unix()})
	expiring := h + "." + base64.RawURLEncoding.EncodeToString(p) + ".sig"
	cfg := config.Default()
	cfg.BaseURL = agentSrv.URL
	cfg.Accounts = []config.Account{{Alias: "a", Enabled: true, Token: expiring, RefreshToken: "refresh-abc"}}
	buf, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(path, buf, 0600); err != nil {
		t.Fatal(err)
	}
	RefreshAll(cfg, path)
	if cfg.Accounts[0].Token != "access-new" || cfg.Accounts[0].RefreshToken != "refresh-new" {
		t.Fatalf("续期未更新: %+v", cfg.Accounts[0])
	}
}

// 回归：平台部分接口 code 返回数字而非字符串；用户信息可能直接携带驼峰命名令牌。
func TestNumericCodeAndNestedTokens(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "queryUserInfoByCode"):
			jsonReply(w, 200, map[string]interface{}{"code": 200, "msg": "ok", "data": map[string]interface{}{
				"accountId": "acc-1", "accessToken": "at-nested", "refreshToken": "rt-nested"}})
		case strings.Contains(r.URL.Path, "/account/sync"):
			jsonReply(w, 200, map[string]interface{}{"code": 200, "data": map[string]interface{}{
				"access_token": "at-sync", "refresh_token": "rt-sync"}})
		case strings.Contains(r.URL.Path, "/refresh-token"):
			jsonReply(w, 200, map[string]interface{}{"code": 200, "data": map[string]interface{}{
				"accessToken": "at-new", "refreshToken": "rt-new"}})
		case strings.Contains(r.URL.Path, "getRsaPublicKey"):
			jsonReply(w, 200, map[string]interface{}{"code": 10980001, "data": map[string]string{"publicKey": "x", "keyId": "k"}})
		default:
			jsonReply(w, 404, map[string]interface{}{"code": 404})
		}
	}))
	defer srv.Close()

	ac := newAgentClient(srv.URL)
	info, err := ac.queryUserInfoByCode("", "c1")
	if err != nil {
		t.Fatalf("数字 code 解析失败: %v", err)
	}
	if tp := findTokens(info); tp == nil || tp.AccessToken != "at-nested" || tp.RefreshToken != "rt-nested" {
		t.Fatalf("嵌套令牌提取失败: %+v", tp)
	}
	tp, err := ac.accountSync("")
	if err != nil || tp.AccessToken != "at-sync" || tp.RefreshToken != "rt-sync" {
		t.Fatalf("数字 code account/sync 失败: %v %+v", err, tp)
	}
	tp2, err := ac.refreshToken("rt-sync")
	if err != nil || tp2.AccessToken != "at-new" || tp2.RefreshToken != "rt-new" {
		t.Fatalf("数字 code 续期失败: %v %+v", err, tp2)
	}
	// 数字 code 的统一认证响应也应可解析（后续因公钥非法而失败属预期）
	sc := newSSOClient(srv.URL)
	if _, err := sc.passwordLogin("u", "p", "c", ssoRedirect, ""); err == nil {
		t.Fatal("非法公钥应失败")
	} else if strings.Contains(err.Error(), "cannot unmarshal") {
		t.Fatalf("数字 code 仍导致解析错误: %v", err)
	}
}

func TestExtractCoworkToken(t *testing.T) {
	cases := []struct {
		in    string
		token string
		code  string
	}{
		{"operationToken=abc.def.ghi", "abc.def.ghi", ""},
		{"a=1; operationToken=abc%2Edef.ghi; b=2", "abc.def.ghi", ""},
		{"https://agent.teleai.com.cn/x?code=xyz", "", "xyz"},
		{"https://agent.teleai.com.cn/superCowork/cowork/auth?code=xyz&source=4", "", "xyz"},
		{"https://agent.teleai.com.cn/x?operationToken=tok", "tok", ""},
		{"hello", "", ""},
	}
	for _, c := range cases {
		tok, code := extractCoworkToken(c.in)
		if tok != c.token || code != c.code {
			t.Errorf("extractCoworkToken(%q)=(%q,%q), want (%q,%q)", c.in, tok, code, c.token, c.code)
		}
	}
}
