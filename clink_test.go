package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/binary"
	"testing"
	"time"
)

func TestAESCBCText(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	plain := []byte(`{"connectToken":"abc","osType":"windows","名称":"云电脑"}`)
	enc, err := aesEncryptCBC(plain, key)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := aesDecryptCBC(enc, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatalf("AES 往返不一致: %s", dec)
	}
}

func TestSpiceTicket(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := spiceTicket(der)
	if err != nil {
		t.Fatal(err)
	}
	if len(ticket) != 128 {
		t.Fatalf("1024 位 RSA 票据应为 128 字节，实际 %d", len(ticket))
	}
	plain, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, key, ticket, nil)
	if err != nil {
		t.Fatalf("票据解不开: %v", err)
	}
	if len(plain) != 0 {
		t.Fatalf("空口令票据解密后应为空，实际 %d 字节", len(plain))
	}
}

func TestLinkMessLayout(t *testing.T) {
	m := linkMess(1, 0, []uint32{9}, []uint32{2052})
	if len(m) != 18+4*2 {
		t.Fatalf("link 消息长度错误: %d", len(m))
	}
	if m[4] != 1 || m[5] != 0 {
		t.Fatalf("type/channel 错误: %d/%d", m[4], m[5])
	}
	if n := binary.LittleEndian.Uint32(m[6:10]); n != 1 {
		t.Fatalf("common caps 数量错误: %d", n)
	}
	if n := binary.LittleEndian.Uint32(m[10:14]); n != 1 {
		t.Fatalf("channel caps 数量错误: %d", n)
	}
	if off := binary.LittleEndian.Uint32(m[14:18]); off != 18 {
		t.Fatalf("caps offset 错误: %d", off)
	}
	if cap := binary.LittleEndian.Uint32(m[18:22]); cap != 9 {
		t.Fatalf("common cap 错误: %d", cap)
	}
	if cap := binary.LittleEndian.Uint32(m[22:26]); cap != 2052 {
		t.Fatalf("channel cap 错误: %d", cap)
	}
}

func TestClinkLoginInfo(t *testing.T) {
	b := clinkLoginInfo("25292147", "tok", "60", "web_abc", "")
	if len(b) < 36 {
		t.Fatalf("LOGIN_INFO 长度错误: %d", len(b))
	}
	if id := binary.LittleEndian.Uint32(b[0:4]); id != 25292147 {
		t.Fatalf("desktopId 错误: %d", id)
	}
	// 头部 4 个 (长度,偏移)，随后是 4 个 NUL 结尾串
	off := binary.LittleEndian.Uint32(b[8:12])
	if off != 36 {
		t.Fatalf("第一个字符串偏移应为 36，实际 %d", off)
	}
	if b[len(b)-1] != 0 {
		t.Fatal("最后一个字符串应以 NUL 结尾")
	}
}

func TestExtractConnectToken(t *testing.T) {
	cases := map[string]string{
		"https://pc.ctyun.cn/#/fullview?token=abc123": "abc123",
		"https://pc.ctyun.cn/?token=xyz":              "xyz",
		"https://pc.ctyun.cn/#/x?token=1&foo=2":       "1",
		"token=rawvalue&x=1":                          "rawvalue",
		"":                                            "",
	}
	for in, want := range cases {
		if got := extractConnectToken(in); got != want {
			t.Errorf("extractConnectToken(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestNormalizeCookie(t *testing.T) {
	const tok = "Em9xR4:eyJhbGciOiJIUzI1NiJ9.abc.def"
	cases := map[string]string{
		tok:                                    "operationToken=" + tok,
		"operationToken=" + tok:                "operationToken=" + tok,
		"a=1; operationToken=" + tok + "; b=2": "operationToken=" + tok,
	}
	for in, want := range cases {
		if got := normalizeCookie(in); got != want {
			t.Errorf("normalizeCookie(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestBackoffDelay(t *testing.T) {
	want := []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	for i := 1; i <= len(want); i++ {
		if got := backoffDelay(i); got != want[i-1] {
			t.Errorf("backoffDelay(%d)=%v, want %v", i, got, want[i-1])
		}
	}
}

func TestInstanceStatusPlan(t *testing.T) {
	cases := []struct {
		status       int
		needsStart   bool
		transitional bool
	}{
		{3, true, false},    // 已关机/已回收 → 开机
		{2, false, true},    // 过渡中 → 等待
		{1, false, true},    // 创建中 → 等待
		{4, false, true},    // 启动中 → 等待
		{5, false, true},    // 开机中 → 等待
		{6, false, true},    // 重启中 → 等待
		{7, false, true},    // 重置中 → 等待
		{100, false, false}, // 运行中 → 直接连接
		{9, true, false},    // 未收录状态 → 尝试开机
	}
	for _, c := range cases {
		if got := instanceNeedsStart(c.status); got != c.needsStart {
			t.Errorf("instanceNeedsStart(%d)=%v, want %v", c.status, got, c.needsStart)
		}
		if got := instanceTransitional(c.status); got != c.transitional {
			t.Errorf("instanceTransitional(%d)=%v, want %v", c.status, got, c.transitional)
		}
	}
	if instanceStatusName(100) != "运行中" || instanceStatusName(3) != "已关机/已回收" {
		t.Fatalf("状态名称不符: %s / %s", instanceStatusName(100), instanceStatusName(3))
	}
}

func TestNotifyCritical(t *testing.T) {
	critical := []string{"资源回收通知", "云电脑即将关机", "recycled by platform", "IDLE_TIMEOUT", "session expired"}
	benign := []string{"", "AGENT_CONNECTED", "hello", "display resize"}
	for _, msg := range critical {
		if !notifyCritical(msg) {
			t.Errorf("notifyCritical(%q) 应为关键通知", msg)
		}
	}
	for _, msg := range benign {
		if notifyCritical(msg) {
			t.Errorf("notifyCritical(%q) 不应判为关键通知", msg)
		}
	}
}

func TestJitterDurBounds(t *testing.T) {
	d := 5 * time.Minute
	lo, hi := d*9/10, d*11/10
	for i := 0; i < 500; i++ {
		got := jitterDur(d)
		if got < lo || got > hi {
			t.Fatalf("jitterDur(%v)=%v 超出 [%v, %v]", d, got, lo, hi)
		}
	}
	if jitterDur(0) != 0 {
		t.Fatal("jitterDur(0) 应保持 0")
	}
	if got := jitterDur(100 * time.Millisecond); got < time.Second {
		t.Fatalf("抖动后不应小于 1 秒，实际 %v", got)
	}
}

func TestMousePayload(t *testing.T) {
	b := mousePayload(1180, 680)
	if len(b) != 11 {
		t.Fatalf("鼠标消息应为 11 字节，实际 %d", len(b))
	}
	if x := binary.LittleEndian.Uint32(b[0:4]); x != 1180 {
		t.Fatalf("x 坐标错误: %d", x)
	}
	if y := binary.LittleEndian.Uint32(b[4:8]); y != 680 {
		t.Fatalf("y 坐标错误: %d", y)
	}
	if buttons := binary.LittleEndian.Uint16(b[8:10]); buttons != 0 {
		t.Fatalf("按键应为 0，实际 %d", buttons)
	}
	if b[10] != 0 {
		t.Fatalf("display_id 应为 0，实际 %d", b[10])
	}
}

func TestSessionLive(t *testing.T) {
	s := &kaSession{done: make(chan struct{})}
	if !s.live() {
		t.Fatal("新会话应视为存活")
	}
	s.stopped.Store(true)
	if s.live() {
		t.Fatal("已停止的会话不应视为存活")
	}
	s.stopped.Store(false)
	close(s.done)
	if s.live() {
		t.Fatal("已结束的会话不应视为存活")
	}
}

func TestChannelStuck(t *testing.T) {
	s := &kaSession{}
	ch := &clinkChannel{}
	ch.connAt.Store(time.Now().Add(-2 * time.Minute).UnixNano())
	if !s.channelStuck(ch, time.Minute) {
		t.Fatal("连接超过 1 分钟仍未就绪应判为停滞")
	}
	ch.ready.Store(true)
	if s.channelStuck(ch, time.Minute) {
		t.Fatal("已就绪通道不应判为停滞")
	}
	ch.ready.Store(false)
	ch.downAt.Store(time.Now().UnixNano())
	if s.channelStuck(ch, time.Minute) {
		t.Fatal("刚断开的通道不应立刻判为停滞")
	}
}

func TestDisplayInitPayload(t *testing.T) {
	b := displayInitPayload()
	if len(b) != 14 {
		t.Fatalf("DISPLAY_INIT 应为 14 字节，实际 %d", len(b))
	}
	if b[0] != 1 {
		t.Fatalf("pixmap_cache_id 应为 1，实际 %d", b[0])
	}
	if n := binary.LittleEndian.Uint64(b[1:9]); n != 10485760 {
		t.Fatalf("pixmap_cache_size 应为 10485760，实际 %d", n)
	}
	if b[9] != 0 {
		t.Fatalf("glz_dictionary_id 应为 0，实际 %d", b[9])
	}
	if n := binary.LittleEndian.Uint32(b[10:14]); n != 0 {
		t.Fatalf("glz_dictionary_window_size 应为 0，实际 %d", n)
	}
}

func TestDisplaySettingPayload(t *testing.T) {
	want := []byte{2, 12, 4, 24, 3}
	got := displaySettingPayload()
	if !bytes.Equal(got, want) {
		t.Fatalf("DISPLAY_SETTING 载荷不符: %v, want %v", got, want)
	}
}

func TestSetAckFields(t *testing.T) {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint32(b[0:4], 123)
	binary.LittleEndian.PutUint32(b[4:8], 32)
	gen, window, ok := setAckFields(b)
	if !ok || gen != 123 || window != 32 {
		t.Fatalf("SET_ACK 解析错误: ok=%v gen=%d window=%d", ok, gen, window)
	}
	if _, _, ok := setAckFields(b[:4]); ok {
		t.Fatal("4 字节旧格式不应返回 ok")
	}
}

func TestDisplayThreadDead(t *testing.T) {
	dead := []string{": light thread is : zombie", "LIGHT THREAD IS : ZOMBIE"}
	for _, msg := range dead {
		if !displayThreadDead(msg) {
			t.Errorf("displayThreadDead(%q) 应为 true", msg)
		}
	}
	for _, msg := range []string{"", "AGENT_CONNECTED", "display resize"} {
		if displayThreadDead(msg) {
			t.Errorf("displayThreadDead(%q) 应为 false", msg)
		}
	}
}

func TestNoteRapidClose(t *testing.T) {
	s := &kaSession{}
	ch := &clinkChannel{}
	ch.readyAt.Store(time.Now().UnixNano())
	if n := s.noteRapidClose("DISPLAY", ch); n != 1 {
		t.Fatalf("首次快速断开计数应为 1，实际 %d", n)
	}
	if n := s.noteRapidClose("DISPLAY", ch); n != 2 {
		t.Fatalf("第二次快速断开计数应为 2，实际 %d", n)
	}
	ch.readyAt.Store(time.Now().Add(-time.Minute).UnixNano())
	if n := s.noteRapidClose("DISPLAY", ch); n != 0 {
		t.Fatalf("稳定运行后断开应清零，实际 %d", n)
	}
}

func TestKeepaliveParamsDefaults(t *testing.T) {
	cfg := &Config{}
	move, x, y, kick := keepaliveParams(cfg)
	if move != 30 || x != 1180 || y != 680 || kick != 30*time.Minute {
		t.Fatalf("默认保活参数不符: %d %d %d %v", move, x, y, kick)
	}
	cfg.KeepaliveMoveSec = 5
	cfg.KeepaliveMouseX = 300
	cfg.KeepaliveMouseY = 200
	cfg.KickWaitMin = 0 // 0 表示使用默认 30 分钟
	if move, x, y, kick = keepaliveParams(cfg); move != 5 || x != 300 || y != 200 || kick != 30*time.Minute {
		t.Fatalf("自定义保活参数不符: %d %d %d %v", move, x, y, kick)
	}
}
