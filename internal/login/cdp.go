// 自动登录：用 Chrome/Edge 的 DevTools 协议（CDP）驱动一个专用浏览器窗口，
// 用户扫码/一键登录后由程序自动读取 operationToken，无需再按 F12 复制 Cookie。
//
// 只需标准库：这里手写了一个最小的 WebSocket 客户端（仅用于本机 DevTools 回环连接）。
package login

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ycyin/teleai-keepalive-go/internal/agent"
	"github.com/ycyin/teleai-keepalive-go/internal/config"
)

// findBrowser 返回本机可用的 Chrome/Edge 可执行文件路径；找不到返回空串。
func findBrowser() string {
	switch runtime.GOOS {
	case "windows":
		cands := []string{
			filepath.Join(os.Getenv("ProgramFiles"), `Google\Chrome\Application\chrome.exe`),
			filepath.Join(os.Getenv("ProgramFiles(x86)"), `Google\Chrome\Application\chrome.exe`),
			filepath.Join(os.Getenv("LocalAppData"), `Google\Chrome\Application\chrome.exe`),
			filepath.Join(os.Getenv("ProgramFiles"), `Microsoft\Edge\Application\msedge.exe`),
			filepath.Join(os.Getenv("ProgramFiles(x86)"), `Microsoft\Edge\Application\msedge.exe`),
		}
		for _, p := range cands {
			if p != "" {
				if _, err := os.Stat(p); err == nil {
					return p
				}
			}
		}
	case "darwin":
		for _, p := range []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		} {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	default:
		for _, name := range []string{"google-chrome", "chromium", "chromium-browser", "microsoft-edge"} {
			if p, err := exec.LookPath(name); err == nil {
				return p
			}
		}
	}
	return ""
}

// freePort 取一个当前空闲的本地端口。
func freePort() int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 9222
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// waitDevtools 等待浏览器 DevTools HTTP 端口就绪。
func waitDevtools(port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	u := fmt.Sprintf("http://127.0.0.1:%d/json/version", port)
	for time.Now().Before(deadline) {
		resp, err := http.Get(u)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				return nil
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("浏览器调试端口未就绪（可能被安全软件拦截）")
}

// pageWS 在 DevTools 目标列表中挑选登录页的 WebSocket 地址。
func pageWS(port int) (string, error) {
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/json/list", port))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	var list []struct {
		Type                 string `json:"type"`
		URL                  string `json:"url"`
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.Unmarshal(b, &list); err != nil {
		return "", err
	}
	fallback := ""
	for _, t := range list {
		if t.Type != "page" || t.WebSocketDebuggerURL == "" {
			continue
		}
		if strings.Contains(t.URL, "agent.teleai.com.cn") {
			return t.WebSocketDebuggerURL, nil
		}
		if fallback == "" {
			fallback = t.WebSocketDebuggerURL
		}
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", fmt.Errorf("未找到可用的浏览器页面")
}

// ---------- 最小 WebSocket 客户端 ----------

type wsConn struct {
	c  net.Conn
	br *bufio.Reader
}

func dialWS(rawurl string) (*wsConn, error) {
	u, err := url.Parse(rawurl)
	if err != nil {
		return nil, err
	}
	host := u.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		host += ":80"
	}
	c, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		return nil, err
	}
	var kb [16]byte
	_, _ = rand.Read(kb[:])
	key := base64.StdEncoding.EncodeToString(kb[:])
	req := "GET " + u.RequestURI() + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		_ = c.Close()
		return nil, err
	}
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	if !strings.Contains(status, " 101 ") {
		_ = c.Close()
		return nil, fmt.Errorf("WebSocket 握手失败: %s", strings.TrimSpace(status))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}
	return &wsConn{c: c, br: br}, nil
}

func (w *wsConn) writeFrame(opcode byte, payload []byte) error {
	n := len(payload)
	buf := make([]byte, 0, n+14)
	buf = append(buf, 0x80|opcode)
	switch {
	case n < 126:
		buf = append(buf, byte(n)|0x80)
	case n <= 65535:
		buf = append(buf, 126|0x80, byte(n>>8), byte(n))
	default:
		buf = append(buf, 127|0x80)
		var lb [8]byte
		binary.BigEndian.PutUint64(lb[:], uint64(n))
		buf = append(buf, lb[:]...)
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	buf = append(buf, mask[:]...)
	for i := 0; i < n; i++ {
		buf = append(buf, payload[i]^mask[i%4])
	}
	_, err := w.c.Write(buf)
	return err
}

func (w *wsConn) readMessage() ([]byte, error) {
	var msg []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(w.br, h[:]); err != nil {
			return nil, err
		}
		fin := h[0]&0x80 != 0
		op := h[0] & 0x0f
		masked := h[1]&0x80 != 0
		n := int64(h[1] & 0x7f)
		switch n {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return nil, err
			}
			n = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return nil, err
			}
			n = int64(binary.BigEndian.Uint64(ext[:]))
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, mask[:]); err != nil {
				return nil, err
			}
		}
		if n < 0 || n > 64<<20 {
			return nil, fmt.Errorf("WebSocket 帧长度异常: %d", n)
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(w.br, payload); err != nil {
			return nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
		switch op {
		case 0x8: // close
			return nil, io.EOF
		case 0x9: // ping
			_ = w.writeFrame(0xA, payload)
			continue
		case 0xA: // pong
			continue
		case 0x0, 0x1, 0x2:
			msg = append(msg, payload...)
			if fin {
				return msg, nil
			}
		default:
			continue
		}
	}
}

type cdpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *cdpError) Error() string { return fmt.Sprintf("DevTools 错误 %d: %s", e.Code, e.Message) }

func (w *wsConn) call(id int, method string, params interface{}) (json.RawMessage, error) {
	m := map[string]interface{}{"id": id, "method": method}
	if params != nil {
		m["params"] = params
	}
	b, _ := json.Marshal(m)
	if err := w.writeFrame(0x1, b); err != nil {
		return nil, err
	}
	for {
		msg, err := w.readMessage()
		if err != nil {
			return nil, err
		}
		var r struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *cdpError       `json:"error"`
		}
		if json.Unmarshal(msg, &r) != nil {
			continue
		}
		if r.ID != id {
			continue // 事件消息，跳过
		}
		if r.Error != nil {
			return nil, r.Error
		}
		return r.Result, nil
	}
}

// evalString 在页面里执行表达式并返回字符串结果。
func (w *wsConn) evalString(id int, expr string) (string, error) {
	res, err := w.call(id, "Runtime.evaluate", map[string]interface{}{
		"expression":    expr,
		"returnByValue": true,
	})
	if err != nil {
		return "", err
	}
	var r struct {
		Result struct {
			Type  string      `json:"type"`
			Value interface{} `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(res, &r); err != nil {
		return "", err
	}
	if s, ok := r.Result.Value.(string); ok {
		return s, nil
	}
	return "", nil
}

// loginCoworkAuto 用专用浏览器打开授权页，轮询页面 Cookie 自动取 token。
// 成功会直接写入配置；任何失败都返回错误，由调用方回退到粘贴方式。
func loginCoworkAuto(cfg *config.Config, configPath, alias, authURL, browser string) error {
	port := freePort()
	profile := filepath.Join(os.TempDir(), fmt.Sprintf("teleagent-login-%d", time.Now().UnixNano()))
	if err := os.MkdirAll(profile, 0700); err != nil {
		return fmt.Errorf("创建临时浏览器配置失败: %w", err)
	}
	cmd := exec.Command(browser,
		"--remote-debugging-port="+strconv.Itoa(port),
		"--remote-allow-origins=*",
		"--user-data-dir="+profile,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-features=Translate",
		authURL,
	)
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(profile)
		return fmt.Errorf("启动浏览器失败: %w", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		time.Sleep(300 * time.Millisecond)
		_ = os.RemoveAll(profile)
	}()

	log.Printf("已打开专用登录浏览器：扫码 / 一键登录即可，程序会自动读取登录状态（无需 F12）")
	if err := waitDevtools(port, 20*time.Second); err != nil {
		return err
	}

	var wsURL string
	for i := 0; i < 25 && wsURL == ""; i++ {
		wsURL, _ = pageWS(port)
		if wsURL == "" {
			time.Sleep(200 * time.Millisecond)
		}
	}
	if wsURL == "" {
		return fmt.Errorf("未连接到浏览器登录页面")
	}
	ws, err := dialWS(wsURL)
	if err != nil {
		return fmt.Errorf("连接浏览器调试接口失败: %w", err)
	}
	defer ws.c.Close()

	nextID := 1
	deadline := time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		cookie, err := ws.evalString(nextID, "document.cookie")
		nextID++
		if err == nil {
			if tok, _ := extractCoworkToken(cookie); tok != "" {
				if agent.SapiTokenWorks(cfg, tok) {
					if err := saveSSOToken(configPath, alias, tok); err != nil {
						return err
					}
					log.Printf("账号 [%s] 超级协作登录成功（已自动读取登录状态），令牌已写入配置（有效期约至 %s）", alias, expText(tok))
					return nil
				}
				debugLog("自动读取到 token 但签到接口仍拒绝: len=%d", len(tok))
			}
		}
		time.Sleep(2 * time.Second)
	}
	return fmt.Errorf("等待登录超时（5 分钟）")
}
