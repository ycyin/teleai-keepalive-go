// Package clink 是 CLINK 协议（天翼云电脑桌面会话）的纯标准库 Go 实现，
// 并包含协议级保活 worker 与会话自愈状态机。
//
// 参考 taol154/teleai-keepalive 的 clink-core.mjs：
//   - WSS 连接 wss://<clinkLvsOutHost>/clinkProxy/<desktopId>/<MAIN|DISPLAY|INPUTS>
//   - 首帧发 JSON（内网地址 + base64 证书）让代理建连
//   - REDQ 帧头 + link 消息（含 162 字节 RSA 公钥）
//   - SPICE 票据：SHA1-OAEP 填充 + 裸 RSA（口令为空）
//   - READY 后按 type(u16)+size(u32)+data 收发，MAIN 每 5s、其余每 30s 心跳
package clink

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ycyin/teleai-keepalive-go/internal/util"
)

const (
	clinkOrigin   = "https://pc.ctyun.cn"
	clinkUA       = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	clinkMaxFrame = 8 << 20 // 单帧上限，防止异常长度导致超大分配
)

// ---------- 最小 WebSocket 客户端（支持 wss / 自定义头 / 二进制帧） ----------

type clinkWS struct {
	conn      net.Conn
	br        *bufio.Reader
	mu        sync.Mutex
	closed    atomic.Bool
	closeOnce sync.Once
	onMessage func(opcode byte, data []byte)
	onClose   func(code int)
}

func dialClinkWS(rawURL, origin, ua string, protocols []string) (*clinkWS, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	host := u.Host
	hostOnly := host
	if h, p, err := net.SplitHostPort(host); err == nil {
		hostOnly = h
		_ = p
	} else if u.Scheme == "wss" {
		host += ":443"
	} else {
		host += ":80"
	}

	var conn net.Conn
	d := &net.Dialer{Timeout: 15 * time.Second}
	if u.Scheme == "wss" {
		conn, err = tls.DialWithDialer(d, "tcp", host, &tls.Config{
			ServerName: hostOnly,
			MinVersion: tls.VersionTLS12,
		})
	} else {
		conn, err = d.Dial("tcp", host)
	}
	if err != nil {
		return nil, err
	}

	var kb [16]byte
	_, _ = rand.Read(kb[:])
	key := base64.StdEncoding.EncodeToString(kb[:])

	var req strings.Builder
	req.WriteString("GET " + u.RequestURI() + " HTTP/1.1\r\n")
	req.WriteString("Host: " + u.Host + "\r\n")
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	req.WriteString("Sec-WebSocket-Key: " + key + "\r\n")
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	if origin != "" {
		req.WriteString("Origin: " + origin + "\r\n")
	}
	if ua != "" {
		req.WriteString("User-Agent: " + ua + "\r\n")
	}
	if len(protocols) > 0 {
		req.WriteString("Sec-WebSocket-Protocol: " + strings.Join(protocols, ", ") + "\r\n")
	}
	req.WriteString("\r\n")

	if _, err := io.WriteString(conn, req.String()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if !strings.Contains(status, " 101 ") {
		_ = conn.Close()
		return nil, fmt.Errorf("WebSocket 握手失败: %s", strings.TrimSpace(status))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}
	return &clinkWS{conn: conn, br: br}, nil
}

func (w *clinkWS) start() {
	go w.readLoop()
}

func (w *clinkWS) readLoop() {
	var msg []byte
	var msgOp byte
	for {
		fin, op, payload, err := w.readFrame()
		if err != nil {
			w.finish(1006)
			return
		}
		switch op {
		case 0x8:
			code := 1005
			if len(payload) >= 2 {
				code = int(binary.BigEndian.Uint16(payload[:2]))
			}
			w.finish(code)
			return
		case 0x9:
			_ = w.writeFrame(0xA, payload)
		case 0xA:
			continue
		case 0x1, 0x2:
			msg = append(msg, payload...)
			msgOp = op
			if fin {
				if w.onMessage != nil {
					w.onMessage(msgOp, msg)
				}
				msg = nil
			}
		case 0x0:
			msg = append(msg, payload...)
			if fin {
				if w.onMessage != nil {
					w.onMessage(msgOp, msg)
				}
				msg = nil
			}
		}
	}
}

func (w *clinkWS) readFrame() (bool, byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(w.br, h[:]); err != nil {
		return false, 0, nil, err
	}
	fin := h[0]&0x80 != 0
	op := h[0] & 0x0f
	masked := h[1]&0x80 != 0
	n := int64(h[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(w.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		n = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(w.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		n = int64(binary.BigEndian.Uint64(ext[:]))
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(w.br, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}
	if n < 0 || n > 64<<20 {
		return false, 0, nil, fmt.Errorf("WebSocket 帧长度异常: %d", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(w.br, payload); err != nil {
		return false, 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return fin, op, payload, nil
}

func (w *clinkWS) writeFrame(op byte, payload []byte) error {
	if w.closed.Load() {
		return io.ErrClosedPipe
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed.Load() {
		return io.ErrClosedPipe
	}
	n := len(payload)
	buf := make([]byte, 0, n+14)
	buf = append(buf, 0x80|op)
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
	_, err := w.conn.Write(buf)
	return err
}

func (w *clinkWS) SendBinary(b []byte) error { return w.writeFrame(0x2, b) }
func (w *clinkWS) SendText(b []byte) error   { return w.writeFrame(0x1, b) }

func (w *clinkWS) finish(code int) {
	w.closeOnce.Do(func() {
		w.closed.Store(true)
		_ = w.conn.Close()
		if w.onClose != nil {
			w.onClose(code)
		}
	})
}

func (w *clinkWS) Close() { w.finish(1000) }

// ---------- CLINK 通道状态机 ----------

const (
	stConnecting = iota
	stOpen
	stStart
	stLink
	stTicket
	stReady
	stBody
	stClosed
)

type clinkCommon struct {
	Base         string // wss://host/clinkProxy
	DesktopID    string
	Host         string
	Port         int
	CA           string
	Cert         string
	Key          string
	ServerName   string
	ConnectionID uint32
}

type clinkChannel struct {
	name       string
	typ        byte
	channelID  byte
	common     clinkCommon
	commonCaps []uint32
	chanCaps   []uint32
	heartMs    time.Duration

	ws    *clinkWS
	buf   []byte
	need  int
	state int
	msgTy uint16

	ready      atomic.Bool
	heartbeats atomic.Int64
	hbAcks     atomic.Int64
	lastRecv   atomic.Int64
	connAt     atomic.Int64 // 开始建立连接的时刻（用于检测连接超时）
	downAt     atomic.Int64 // 最近一次断开/失败的时刻
	readyAt    atomic.Int64 // 最近一次 READY 的时刻（用于识别刚就绪就断开）
	closeCode  int

	// 服务端通过 SET_ACK(3) 下发 ack_window，客户端每收到 window 条消息回一次 ACK(2)。
	// 与官方客户端一致；DISPLAY 通道不按窗口 ACK 会被服务端判定为消费停滞。
	ackWindow    uint32
	msgsUntilAck int

	closing  atomic.Bool
	done     chan struct{}
	doneOnce sync.Once

	onReady     func(*clinkChannel)
	onMessage   func(*clinkChannel, uint16, []byte)
	onText      func(*clinkChannel, string)
	onClose     func(*clinkChannel, int)
	onAuthFail  func(*clinkChannel, uint32)
	onHeartbeat func(*clinkChannel)
	onNotify    func(*clinkChannel, string)
	logf        func(string, ...interface{})
}

func (c *clinkChannel) markDone() {
	c.doneOnce.Do(func() { close(c.done) })
}

func (c *clinkChannel) connect() {
	wsURL := c.common.Base + "/" + c.common.DesktopID + "/" + c.name
	c.connAt.Store(time.Now().UnixNano())
	c.logf("ws → %s", wsURL)
	ws, err := dialClinkWS(wsURL, clinkOrigin, clinkUA, []string{"binary"})
	if err != nil {
		c.logf("ws 连接失败: %v", err)
		c.downAt.Store(time.Now().UnixNano())
		if c.onClose != nil {
			c.onClose(c, 1006)
		}
		return
	}
	if c.closing.Load() {
		ws.Close()
		return
	}
	c.ws = ws
	ws.onMessage = func(op byte, data []byte) {
		c.lastRecv.Store(time.Now().UnixNano())
		if op == 0x1 {
			// CLINK 二进制流里偶尔会夹带文本通知（例如通道空闲回收提示），
			// 不能交给二进制状态机解析，否则会错位。
			text := util.Truncate(string(data), 160)
			c.logf("服务端文本：%s", text)
			if c.onText != nil {
				c.onText(c, text)
			}
			return
		}
		c.feed(data)
	}
	ws.onClose = func(code int) { c.handleClose(code) }
	c.buf = c.buf[:0]
	c.need = 1
	c.state = stOpen
	ws.start()

	init := map[string]interface{}{
		"type":       int(c.typ),
		"ssl":        1,
		"host":       c.common.Host,
		"port":       c.common.Port,
		"ca":         c.common.CA,
		"cert":       c.common.Cert,
		"key":        c.common.Key,
		"servername": c.common.ServerName,
		"oqs":        0,
	}
	b, _ := json.Marshal(init)
	if err := ws.SendText(b); err != nil {
		c.logf("发送代理初始化失败: %v", err)
		ws.finish(1006)
		return
	}
}

func (c *clinkChannel) feed(data []byte) {
	c.buf = append(c.buf, data...)
	for c.need > 0 && len(c.buf) >= c.need {
		chunk := make([]byte, c.need)
		copy(chunk, c.buf[:c.need])
		c.buf = c.buf[c.need:]
		c.step(chunk)
		if c.ws != nil && c.ws.closed.Load() {
			c.buf = c.buf[:0]
			return
		}
	}
}

// fail 处理通道自身异常（协议错位/发送失败等）：关闭底层连接并通知上层重建。
// 与 close() 不同，fail() 不抑制 onClose 回调。
func (c *clinkChannel) fail(format string, args ...interface{}) {
	c.logf(format+"，关闭通道等待重连", args...)
	c.ready.Store(false)
	c.downAt.Store(time.Now().UnixNano())
	if c.ws != nil {
		c.ws.finish(1006)
		return
	}
	c.markDone()
	if c.onClose != nil {
		c.onClose(c, 1006)
	}
}

func (c *clinkChannel) step(chunk []byte) {
	switch c.state {
	case stOpen:
		if len(chunk) < 1 || chunk[0] != 1 {
			c.fail("proxy rejected: %q", string(chunk))
			return
		}
		mess := linkMess(c.typ, c.channelID, []uint32{9}, c.chanCaps)
		binary.LittleEndian.PutUint32(mess[0:4], c.common.ConnectionID)
		frame := append(linkHeader(len(mess)), mess...)
		if err := c.sendRaw(frame); err != nil {
			c.fail("发送 link 失败: %v", err)
			return
		}
		c.state = stStart
		c.need = 16

	case stStart:
		if len(chunk) < 16 || string(chunk[:4]) != "REDQ" {
			c.fail("bad magic")
			return
		}
		n := int(binary.LittleEndian.Uint32(chunk[12:16]))
		if n <= 0 || n > clinkMaxFrame {
			c.fail("link 帧长度异常: %d", n)
			return
		}
		c.need = n
		c.state = stLink

	case stLink:
		if len(chunk) < 178 {
			c.fail("link 回复长度异常: %d", len(chunk))
			return
		}
		if code := binary.LittleEndian.Uint32(chunk[0:4]); code != 0 {
			c.fail("link error %d", code)
			return
		}
		der := chunk[4:166]
		ticket, err := spiceTicket(der)
		if err != nil {
			c.fail("生成 SPICE 票据失败: %v", err)
			return
		}
		auth := make([]byte, 4+len(ticket))
		binary.LittleEndian.PutUint32(auth[0:4], 1) // AUTH_SPICE
		copy(auth[4:], ticket)
		if err := c.sendRaw(auth); err != nil {
			c.fail("发送票据失败: %v", err)
			return
		}
		c.state = stTicket
		c.need = 4

	case stTicket:
		code := binary.LittleEndian.Uint32(chunk[0:4])
		if code != 0 {
			c.logf("auth failed code=%d", code)
			c.ready.Store(false)
			if c.onAuthFail != nil {
				c.onAuthFail(c, code)
				return
			}
			c.fail("认证被拒 code=%d", code)
			return
		}
		c.state = stReady
		c.need = 6
		c.ready.Store(true)
		now := time.Now().UnixNano()
		c.lastRecv.Store(now)
		c.readyAt.Store(now)
		c.logf("READY (auth ok), heartbeat %dms", c.heartMs.Milliseconds())
		c.startHeartbeat()
		if c.onReady != nil {
			c.onReady(c)
		}

	case stReady:
		if len(chunk) < 6 {
			c.fail("消息头长度异常: %d", len(chunk))
			return
		}
		typ := binary.LittleEndian.Uint16(chunk[0:2])
		size := int(binary.LittleEndian.Uint32(chunk[2:6]))
		if size < 0 || size > clinkMaxFrame {
			c.fail("消息长度异常: type=%d size=%d", typ, size)
			return
		}
		if size == 0 {
			c.handle(typ, nil)
			c.need = 6
			return
		}
		c.msgTy = typ
		c.need = size
		c.state = stBody

	case stBody:
		c.handle(c.msgTy, chunk)
		c.state = stReady
		c.need = 6
	}
}

func (c *clinkChannel) handle(typ uint16, data []byte) {
	switch typ {
	case 4: // PING → PONG
		if len(data) >= 12 {
			_ = c.sendRaw(msgFrame(3, data[:12]))
		}
	case 3: // SET_ACK → ACK_SYNC，并记录服务端下发的确认窗口
		if gen, window, ok := setAckFields(data); ok {
			c.ackWindow = window
			c.msgsUntilAck = int(window)
			c.logf("SET_ACK generation=%d window=%d", gen, window)
			_ = c.sendRaw(msgFrame(1, u32le(gen)))
		} else if len(data) >= 4 {
			_ = c.sendRaw(msgFrame(1, data[:4]))
		}
	case 9: // HEARTBEAT_RES
		c.hbAcks.Add(1)
		if c.onHeartbeat != nil {
			c.onHeartbeat(c)
		}
	case 7: // NOTIFY
		msg := ""
		if len(data) > 4 {
			msg = string(data[4:])
		}
		c.logf("NOTIFY: %s", util.Truncate(msg, 120))
		if c.onNotify != nil {
			c.onNotify(c, msg)
		}
	default:
		if c.onMessage != nil {
			c.onMessage(c, typ, data)
		}
	}
	c.tickAck()
}

// setAckFields 解析 SET_ACK(3) 载荷：generation u32 + window u32。
// 老服务端可能只给 generation，此时返回 ok=false 由调用方兜底。
func setAckFields(data []byte) (generation, window uint32, ok bool) {
	if len(data) < 8 {
		return 0, 0, false
	}
	return binary.LittleEndian.Uint32(data[0:4]), binary.LittleEndian.Uint32(data[4:8]), true
}

// tickAck 按官方客户端逻辑统计消息：每收到 ack_window 条回一次 ACK(2)。
// DISPLAY 通道的显示线程依赖这个窗口确认，长时间不回会被服务端回收成 zombie。
func (c *clinkChannel) tickAck() {
	if c.ackWindow == 0 {
		return
	}
	c.msgsUntilAck--
	if c.msgsUntilAck <= 0 {
		c.msgsUntilAck = int(c.ackWindow)
		_ = c.sendRaw(msgFrame(2, nil))
	}
}

func (c *clinkChannel) startHeartbeat() {
	interval := c.heartMs
	if interval <= 0 {
		interval = 30 * time.Second
	}
	c.lastRecv.Store(time.Now().UnixNano())
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-c.done:
				return
			case <-t.C:
				if !c.ready.Load() {
					return
				}
				if err := c.sendRaw(msgFrame(7, nil)); err == nil {
					c.heartbeats.Add(1)
				}
			}
		}
	}()
	c.startWatchdog()
}

// startWatchdog 在通道长时间收不到任何数据时主动重连。
// 服务端对每次心跳都会回 HEARTBEAT_RES(9)，因此正常通道不会静默。
func (c *clinkChannel) startWatchdog() {
	timeout := 3 * c.heartMs
	if timeout < 60*time.Second {
		timeout = 60 * time.Second
	}
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-c.done:
				return
			case <-t.C:
				if !c.ready.Load() {
					return
				}
				last := c.lastRecv.Load()
				if last == 0 {
					continue
				}
				if time.Since(time.Unix(0, last)) > timeout {
					c.fail("%s 超过 %s 未收到数据", c.name, util.HumanDur(timeout))
					return
				}
			}
		}
	}()
}

func (c *clinkChannel) send(typ uint16, data []byte) bool {
	if !c.ready.Load() {
		return false
	}
	return c.sendRaw(msgFrame(typ, data)) == nil
}

func (c *clinkChannel) sendRaw(b []byte) error {
	if c.ws == nil {
		return io.ErrClosedPipe
	}
	return c.ws.SendBinary(b)
}

func (c *clinkChannel) handleClose(code int) {
	c.markDone()
	c.ready.Store(false)
	c.downAt.Store(time.Now().UnixNano())
	c.closeCode = code
	if c.closing.Load() {
		return
	}
	if c.onClose != nil {
		c.onClose(c, code)
	}
}

func (c *clinkChannel) close() {
	c.closing.Store(true)
	c.markDone()
	c.ready.Store(false)
	if c.ws != nil {
		c.ws.Close()
	}
}

// ---------- 二进制编码 ----------

func u16le(n uint16) []byte {
	b := make([]byte, 2)
	binary.LittleEndian.PutUint16(b, n)
	return b
}

func u32le(n uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, n)
	return b
}

func linkHeader(size int) []byte {
	b := make([]byte, 16)
	copy(b[0:4], "REDQ")
	binary.LittleEndian.PutUint32(b[4:8], 2)
	binary.LittleEndian.PutUint32(b[8:12], 2)
	binary.LittleEndian.PutUint32(b[12:16], uint32(size))
	return b
}

func linkMess(typ, channelID byte, commonCaps, channelCaps []uint32) []byte {
	b := make([]byte, 18+4*(len(commonCaps)+len(channelCaps)))
	b[4] = typ
	b[5] = channelID
	binary.LittleEndian.PutUint32(b[6:10], uint32(len(commonCaps)))
	binary.LittleEndian.PutUint32(b[10:14], uint32(len(channelCaps)))
	binary.LittleEndian.PutUint32(b[14:18], 18)
	off := 18
	for _, v := range commonCaps {
		binary.LittleEndian.PutUint32(b[off:off+4], v)
		off += 4
	}
	for _, v := range channelCaps {
		binary.LittleEndian.PutUint32(b[off:off+4], v)
		off += 4
	}
	return b
}

func msgFrame(typ uint16, data []byte) []byte {
	b := make([]byte, 6+len(data))
	binary.LittleEndian.PutUint16(b[0:2], typ)
	binary.LittleEndian.PutUint32(b[2:6], uint32(len(data)))
	copy(b[6:], data)
	return b
}

// spiceTicket 生成 SPICE 票据：SHA1-OAEP 填充 + 裸 RSA（口令为空）。
func spiceTicket(der []byte) ([]byte, error) {
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := pubAny.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("票据公钥不是 RSA")
	}
	return rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, []byte{}, nil)
}

// clinkLoginInfo 组装 MAIN_CLIENT_LOGIN_INFO(112) 载荷。
func clinkLoginInfo(desktopID, token, deviceType, deviceCode, userAccount string) []byte {
	parts := []string{token, deviceType, deviceCode, userAccount}
	off := 36
	head := make([]byte, 36)
	d, _ := parseU64(desktopID)
	binary.LittleEndian.PutUint32(head[0:4], uint32(d))
	pos := 4
	for _, p := range parts {
		binary.LittleEndian.PutUint32(head[pos:pos+4], uint32(len(p)+1))
		binary.LittleEndian.PutUint32(head[pos+4:pos+8], uint32(off))
		pos += 8
		off += len(p) + 1
	}
	var body []byte
	for _, p := range parts {
		body = append(body, []byte(p)...)
		body = append(body, 0)
	}
	return append(head, body...)
}

func parseU64(s string) (uint64, error) {
	var v uint64
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("not a number: %s", s)
		}
		v = v*10 + uint64(c-'0')
	}
	return v, nil
}

// displayInitPayload 组装 DISPLAY_INIT(101) 载荷，必须与官方客户端一致：
//
//	u8  pixmap_cache_id            = 1
//	u64 pixmap_cache_size          = 10485760
//	u8  glz_dictionary_id          = 0
//	u32 glz_dictionary_window_size = 0
//
// 旧实现按 4 个 u32 拼成 16 字节，服务端会把 cache_size 解析成 0，
// 显示线程运行几分钟后就会退化成 zombie。
func displayInitPayload() []byte {
	b := make([]byte, 14)
	b[0] = 1
	binary.LittleEndian.PutUint64(b[1:9], 10485760)
	b[9] = 0
	binary.LittleEndian.PutUint32(b[10:14], 0)
	return b
}

// displaySettingPayload 组装 DISPLAY_SETTING(108) 载荷，与官方 Web 客户端默认值一致：
//
//	display_mode   = 2 (ADAPTION)
//	image_fps      = 12
//	image_type     = 4 (BIT_32)
//	stream_fps     = 24
//	stream_quality = 3 (BEST)
func displaySettingPayload() []byte {
	return []byte{2, 12, 4, 24, 3}
}
