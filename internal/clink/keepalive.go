// 协议级保活：每个账号维持一条真实 CLINK 桌面会话
// （MAIN / DISPLAY / INPUTS 三通道 + 心跳 + 假鼠标），
// 被回收时自动开机，被他人接管时退避 30 分钟避免互踢。
//
// 自愈逻辑（参考 taol154/teleai-keepalive 的 clink-worker.mjs，并补强其薄弱点）：
//   - MAIN 就绪后 25 秒内收不到 MAIN_INIT → 丢弃会话、重新申请连接信息；
//   - DISPLAY / INPUTS 断开 3 秒后单独重连，停滞超过 90 秒则重建整条会话；
//   - DISPLAY 按官方协议发送设置/初始化并回 ACK；显示线程若已 zombie 或刚就绪即断开，
//     立即重建整条会话，避免每 3 秒无休止重连；
//   - 辅助通道认证被拒（尤其 code=8 BAD_CONNECTION_ID）→ 会话已失效，立即重建；
//   - 服务端 NOTIFY 提示回收/关机时主动重取实例状态（status=3 自动开机）；
//   - 假鼠标坐标可配置、带轻微抖动，通道就绪立即发首批；
//   - 配置文件热同步：账号启用/停用、鼠标间隔与坐标改动无需重启程序。
package clink

import (
	"encoding/binary"
	"errors"
	"log"
	"math/rand"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ycyin/teleai-keepalive-go/internal/agent"
	"github.com/ycyin/teleai-keepalive-go/internal/config"
	"github.com/ycyin/teleai-keepalive-go/internal/desktop"
	"github.com/ycyin/teleai-keepalive-go/internal/util"
)

const (
	kaInitTimeout   = 25 * time.Second // MAIN 就绪后等待 MAIN_INIT 的上限
	kaAuxDownLimit  = 90 * time.Second // 辅助通道停滞多久后重建整条会话
	kaAuxMaxRetries = 3                // 辅助通道连续认证失败次数上限
	kaRestartDelay  = 3 * time.Second  // 单个通道断开后的重连延迟
	kaDefaultMouseX = 1180             // 假鼠标基准点（参考实现同款）
	kaDefaultMouseY = 680
)

type kaResult int

const (
	resStopped kaResult = iota
	resKicked
	resAuth
	resStale
	resError
)

type kaWorker struct {
	cfg        *config.Config
	alias      string
	configPath string
	deviceCode string

	// 可由配置热同步调整的参数（单位：秒 / 纳秒 / 像素）
	moveSec    atomic.Int64
	kickWait   atomic.Int64
	mouseX     atomic.Int64
	mouseY     atomic.Int64
	reconnects atomic.Int64

	stopCh   chan struct{}
	stopOnce sync.Once

	curMu   sync.Mutex
	session *kaSession
}

type kaSession struct {
	w    *kaWorker
	info *desktop.ConnInfo

	common clinkCommon

	mu        sync.Mutex
	main      *clinkChannel
	display   *clinkChannel
	inputs    *clinkChannel
	sessionID uint32
	mouseMode int
	mouseStop chan struct{}

	auxMu       sync.Mutex
	auxPending  map[string]bool
	auxRestarts map[string]int
	auxRapid    map[string]int

	initOK      atomic.Bool
	initAt      atomic.Int64
	mainReadyAt atomic.Int64

	stopped    atomic.Bool
	kicked     atomic.Bool
	authFail   atomic.Bool
	stale      atomic.Bool
	auxStarted atomic.Bool
	closeCode  int32
	sentCount  int64
	ackCount   int64

	startedAt time.Time

	done     chan struct{}
	doneOnce sync.Once
}

func (w *kaWorker) logf(format string, args ...interface{}) {
	log.Printf("[%s] "+format, append([]interface{}{w.alias}, args...)...)
}

func (w *kaWorker) moveInterval() time.Duration {
	sec := w.moveSec.Load()
	if sec < 2 {
		sec = 2
	}
	return time.Duration(sec) * time.Second
}

func (w *kaWorker) kickDelay() time.Duration {
	d := time.Duration(w.kickWait.Load())
	if d < 0 {
		d = 0
	}
	return d
}

func (w *kaWorker) mouseBase() (int, int) {
	x, y := int(w.mouseX.Load()), int(w.mouseY.Load())
	if x <= 0 {
		x = kaDefaultMouseX
	}
	if y <= 0 {
		y = kaDefaultMouseY
	}
	return x, y
}

func (w *kaWorker) Start() { go w.loop() }

func (w *kaWorker) Stop() {
	w.stopOnce.Do(func() { close(w.stopCh) })
	w.curMu.Lock()
	s := w.session
	w.curMu.Unlock()
	if s != nil {
		s.stop()
	}
}

func (w *kaWorker) sleep(d time.Duration) bool {
	if d <= 0 {
		return false
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-w.stopCh:
		return true
	case <-t.C:
		return false
	}
}

// currentToken 每次重连时重新读配置，重新登录后无需重启程序。
func (w *kaWorker) currentToken() string {
	cfg, err := config.Load(w.configPath)
	if err != nil {
		return ""
	}
	for _, a := range cfg.Accounts {
		if a.Alias == w.alias && a.Enabled {
			return agent.SapiToken(a)
		}
	}
	return ""
}

func (w *kaWorker) loop() {
	netFailures := 0
	attempt := 0
	for {
		select {
		case <-w.stopCh:
			return
		default:
		}

		if attempt > 0 {
			n := w.reconnects.Add(1)
			w.logf("开始第 %d 次重连", n)
		}
		attempt++

		token := w.currentToken()
		if token == "" {
			w.logf("未配置超级协作令牌（或账号已停用），60 秒后重试")
			if w.sleep(60 * time.Second) {
				return
			}
			continue
		}

		info, err := desktop.FetchConn(w.cfg, token, w.logf)
		if err != nil {
			if errors.Is(err, agent.ErrAuthExpired) {
				w.logf("凭证失效：%v（请重新运行 -login cowork）", err)
				if w.sleep(60 * time.Second) {
					return
				}
				continue
			}
			netFailures++
			d := jitterDur(backoffDelay(netFailures))
			w.logf("获取连接信息失败：%v；%s 后重试", err, util.HumanDur(d))
			if w.sleep(d) {
				return
			}
			continue
		}
		netFailures = 0

		res := w.runSession(info)
		switch res {
		case resStopped:
			return
		case resKicked:
			w.logf("会话被其他客户端接管/服务端关闭，等待 %s 后重连（避免顶掉手动连接）", util.HumanDur(w.kickDelay()))
			if w.sleep(w.kickDelay()) {
				return
			}
		case resAuth:
			w.logf("认证被拒（可能有人正在使用云电脑），等待 %s 后重连", util.HumanDur(w.kickDelay()))
			if w.sleep(w.kickDelay()) {
				return
			}
		case resStale:
			netFailures++
			d := jitterDur(backoffDelay(netFailures))
			w.logf("会话已失效，%s 后重新获取连接信息", util.HumanDur(d))
			if w.sleep(d) {
				return
			}
		case resError:
			netFailures++
			d := jitterDur(backoffDelay(netFailures))
			w.logf("连接异常断开，%s 后重连", util.HumanDur(d))
			if w.sleep(d) {
				return
			}
		}
	}
}

func (w *kaWorker) runSession(info *desktop.ConnInfo) kaResult {
	s := &kaSession{
		w:           w,
		info:        info,
		mouseMode:   1,
		startedAt:   time.Now(),
		auxPending:  map[string]bool{},
		auxRestarts: map[string]int{},
		auxRapid:    map[string]int{},
		done:        make(chan struct{}),
		mouseStop:   make(chan struct{}),
	}
	s.common = clinkCommon{
		Base:       "wss://" + info.DesktopInfo.ClinkLvsOutHost + "/clinkProxy",
		DesktopID:  info.DesktopID,
		Host:       info.DesktopInfo.InternalIP,
		Port:       info.DesktopInfo.InternalPort,
		CA:         info.DesktopInfo.CaCert,
		Cert:       info.DesktopInfo.ClientCert,
		Key:        info.DesktopInfo.ClientKey,
		ServerName: info.DesktopInfo.InternalIP + ":" + util.Itoa(info.DesktopInfo.InternalPort),
	}

	w.curMu.Lock()
	w.session = s
	w.curMu.Unlock()
	defer func() {
		w.curMu.Lock()
		w.session = nil
		w.curMu.Unlock()
	}()

	s.startMain()
	s.startStats()
	s.startSupervise()

	select {
	case <-s.done:
	case <-w.stopCh:
		s.stop()
		return resStopped
	}
	s.stop()

	var res kaResult
	switch {
	case s.authFail.Load():
		res = resAuth
	case s.kicked.Load():
		res = resKicked
	case s.stale.Load():
		res = resStale
	default:
		code := int(atomic.LoadInt32(&s.closeCode))
		if code == 1000 || code == 1001 || code == 1005 || code == 0 {
			res = resKicked
		} else {
			res = resError
		}
	}
	s.w.logf("本次会话结束（持续 %s）：心跳发送 MAIN=%d DISPLAY=%d INPUTS=%d；心跳响应 %d/%d/%d；鼠标发送 %d / ACK %d",
		util.HumanDur(time.Since(s.startedAt)),
		s.channelHeartbeats("MAIN"), s.channelHeartbeats("DISPLAY"), s.channelHeartbeats("INPUTS"),
		s.channelAcks("MAIN"), s.channelAcks("DISPLAY"), s.channelAcks("INPUTS"),
		atomic.LoadInt64(&s.sentCount), atomic.LoadInt64(&s.ackCount))
	return res
}

func (s *kaSession) channelByName(name string) *clinkChannel {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch name {
	case "MAIN":
		return s.main
	case "DISPLAY":
		return s.display
	case "INPUTS":
		return s.inputs
	}
	return nil
}

func (s *kaSession) channelHeartbeats(name string) int64 {
	ch := s.channelByName(name)
	if ch == nil {
		return 0
	}
	return ch.heartbeats.Load()
}

func (s *kaSession) channelAcks(name string) int64 {
	ch := s.channelByName(name)
	if ch == nil {
		return 0
	}
	return ch.hbAcks.Load()
}

// commonSnapshot 复制通道公共参数（startAux 之后 connection_id 会被更新）。
func (s *kaSession) commonSnapshot() clinkCommon {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.common
}

// startStats 每分钟输出一次保活统计，便于确认心跳与鼠标 ACK 正常。
func (s *kaSession) startStats() {
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-s.done:
				return
			case <-s.w.stopCh:
				return
			case <-t.C:
				s.w.logf("保活中（已运行 %s，重连 %d 次）：心跳发送 MAIN=%d DISPLAY=%d INPUTS=%d；响应 %d/%d/%d；鼠标发送 %d / ACK %d",
					util.HumanDur(time.Since(s.startedAt)), s.w.reconnects.Load(),
					s.channelHeartbeats("MAIN"), s.channelHeartbeats("DISPLAY"), s.channelHeartbeats("INPUTS"),
					s.channelAcks("MAIN"), s.channelAcks("DISPLAY"), s.channelAcks("INPUTS"),
					atomic.LoadInt64(&s.sentCount), atomic.LoadInt64(&s.ackCount))
			}
		}
	}()
}

func (s *kaSession) finish() {
	s.doneOnce.Do(func() { close(s.done) })
}

// live 判断会话是否仍在运行：已结束/正在停止的会话不允许再拉起通道，
// 避免重连协程在会话结束后建出一条无人监管的连接。
func (s *kaSession) live() bool {
	if s.stopped.Load() {
		return false
	}
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

func (s *kaSession) startMain() {
	w := s.w
	info := s.info
	main := &clinkChannel{
		name:       "MAIN",
		typ:        1,
		common:     s.common,
		commonCaps: []uint32{9},
		chanCaps:   []uint32{2052},
		heartMs:    5 * time.Second,
		done:       make(chan struct{}),
		logf:       w.logf,
	}
	main.onReady = func(ch *clinkChannel) {
		s.mainReadyAt.Store(time.Now().UnixNano())
		payload := clinkLoginInfo(info.DesktopID, info.DesktopInfo.Token, "60", w.deviceCode, "")
		if !ch.send(112, payload) {
			w.logf("MAIN 发送 LOGIN_INFO 失败，重建会话")
			s.stale.Store(true)
			s.finish()
			return
		}
		w.logf("MAIN 登录信息已发送（%d 字节）", len(payload))
	}
	main.onMessage = func(ch *clinkChannel, typ uint16, data []byte) {
		switch typ {
		case 103:
			if len(data) < 16 {
				w.logf("MAIN_INIT 载荷过短（%d 字节），忽略", len(data))
				return
			}
			sid := binary.LittleEndian.Uint32(data[0:4])
			mode := 1
			if binary.LittleEndian.Uint32(data[12:16]) == 2 {
				mode = 2
			}
			s.startAux(sid, mode)
		case 107:
			w.logf("桌面 agent 已连接")
		case 108:
			w.logf("桌面 agent 已断开")
		case 119:
			w.logf("会话被其他客户端接管（CLIENT_OFFLINE）")
			s.kicked.Store(true)
			s.finish()
		}
	}
	main.onNotify = func(ch *clinkChannel, msg string) {
		if notifyCritical(msg) {
			w.logf("服务端通知会话即将结束（%s），重建会话以刷新实例状态", util.Truncate(msg, 80))
			s.stale.Store(true)
			s.finish()
		}
	}
	main.onAuthFail = func(ch *clinkChannel, code uint32) {
		s.authFail.Store(true)
		s.finish()
	}
	main.onClose = func(ch *clinkChannel, code int) {
		if s.stopped.Load() {
			return
		}
		w.logf("MAIN 断开（code=%d）", code)
		atomic.StoreInt32(&s.closeCode, int32(code))
		s.finish()
	}
	s.mu.Lock()
	s.main = main
	s.mu.Unlock()
	main.connect()
}

func (s *kaSession) startAux(sessionID uint32, mouseMode int) {
	if !s.live() {
		return
	}
	if !s.auxStarted.CompareAndSwap(false, true) {
		return
	}
	s.mu.Lock()
	s.sessionID = sessionID
	s.mouseMode = mouseMode
	s.common.ConnectionID = sessionID
	s.mu.Unlock()

	modeName := "SERVER(相对)"
	if mouseMode == 2 {
		modeName = "CLIENT(位置)"
	}
	s.w.logf("MAIN_INIT session=%d 鼠标模式=%s", sessionID, modeName)
	s.startDisplay()
	s.startInputs()

	s.initOK.Store(true)
	s.initAt.Store(time.Now().UnixNano())
}

func (s *kaSession) startDisplay() {
	if !s.live() {
		return
	}
	ch := &clinkChannel{
		name:     "DISPLAY",
		typ:      2,
		common:   s.commonSnapshot(),
		chanCaps: []uint32{1},
		heartMs:  30 * time.Second,
		done:     make(chan struct{}),
		logf:     s.w.logf,
	}
	ch.onReady = func(c *clinkChannel) {
		s.resetAuxRestart("DISPLAY")
		// 先发显示参数，再初始化 pixmap 缓存；顺序与官方客户端一致。
		c.send(108, displaySettingPayload())
		c.send(101, displayInitPayload())
	}
	ch.onText = func(c *clinkChannel, msg string) {
		if !displayThreadDead(msg) {
			return
		}
		s.w.logf("DISPLAY 显示线程已被服务端回收（%s），重建整条会话", util.Truncate(msg, 80))
		s.stale.Store(true)
		s.finish()
	}
	ch.onAuthFail = func(c *clinkChannel, code uint32) { s.auxAuthFail("DISPLAY", c, code) }
	ch.onClose = func(c *clinkChannel, code int) {
		if !s.live() {
			return
		}
		if n := s.noteRapidClose("DISPLAY", c); n >= 2 {
			s.w.logf("DISPLAY 连续 %d 次刚就绪即断开（code=%d），显示线程已失效，重建整条会话", n, code)
			s.stale.Store(true)
			s.finish()
			return
		}
		s.scheduleRestart("DISPLAY")
	}
	s.mu.Lock()
	s.display = ch
	s.mu.Unlock()
	go ch.connect()
}

func (s *kaSession) startInputs() {
	if !s.live() {
		return
	}
	ch := &clinkChannel{
		name:    "INPUTS",
		typ:     3,
		common:  s.commonSnapshot(),
		heartMs: 30 * time.Second,
		done:    make(chan struct{}),
		logf:    s.w.logf,
	}
	ch.onReady = func(c *clinkChannel) {
		s.resetAuxRestart("INPUTS")
		c.send(103, u16le(0))
		s.startMouse(c)
	}
	ch.onMessage = func(c *clinkChannel, typ uint16, data []byte) {
		if typ == 111 { // MOUSE_MOTION_ACK：每 4 条输入回一次
			atomic.AddInt64(&s.ackCount, 1)
		}
	}
	ch.onAuthFail = func(c *clinkChannel, code uint32) { s.auxAuthFail("INPUTS", c, code) }
	ch.onClose = func(c *clinkChannel, code int) {
		if !s.live() {
			return
		}
		s.scheduleRestart("INPUTS")
	}
	s.mu.Lock()
	s.inputs = ch
	s.mu.Unlock()
	go ch.connect()
}

func (s *kaSession) resetAuxRestart(name string) {
	s.auxMu.Lock()
	s.auxRestarts[name] = 0
	s.auxMu.Unlock()
}

// auxAuthFail 处理 DISPLAY / INPUTS 认证被拒。
// code=8 是 BAD_CONNECTION_ID：MAIN_INIT 给出的 session_id 已失效，
// 只能重取连接信息；其余错误按次数退避重建，避免卡死在半连接状态。
func (s *kaSession) auxAuthFail(name string, ch *clinkChannel, code uint32) {
	if !s.live() {
		return
	}
	ch.close() // 主动关闭，抑制 onClose 回调
	if code == 8 {
		s.w.logf("%s 认证被拒（code=8 BAD_CONNECTION_ID），会话已失效，重新获取连接信息", name)
		s.stale.Store(true)
		s.finish()
		return
	}
	s.auxMu.Lock()
	s.auxRestarts[name]++
	n := s.auxRestarts[name]
	s.auxMu.Unlock()
	if n > kaAuxMaxRetries {
		s.w.logf("%s 连续 %d 次认证失败（code=%d），重新获取连接信息", name, n, code)
		s.stale.Store(true)
		s.finish()
		return
	}
	s.w.logf("%s 认证被拒（code=%d），准备重连（%d/%d）", name, code, n, kaAuxMaxRetries)
	s.scheduleRestart(name)
}

func (s *kaSession) scheduleRestart(name string) {
	if !s.live() {
		return
	}
	s.auxMu.Lock()
	if s.auxPending[name] {
		s.auxMu.Unlock()
		return
	}
	s.mu.Lock()
	main := s.main
	s.mu.Unlock()
	if main == nil || !main.ready.Load() {
		s.auxMu.Unlock()
		return
	}
	s.auxPending[name] = true
	s.auxMu.Unlock()

	s.w.logf("%s 断开，%s 后单独重连…", name, util.HumanDur(kaRestartDelay))
	go func() {
		defer func() {
			s.auxMu.Lock()
			delete(s.auxPending, name)
			s.auxMu.Unlock()
		}()
		select {
		case <-time.After(kaRestartDelay):
		case <-s.done:
			return
		case <-s.w.stopCh:
			return
		}
		if !s.live() {
			return
		}
		s.mu.Lock()
		main := s.main
		s.mu.Unlock()
		if main == nil || !main.ready.Load() {
			return
		}
		switch name {
		case "DISPLAY":
			s.mu.Lock()
			old := s.display
			s.mu.Unlock()
			if old != nil {
				old.close()
			}
			s.startDisplay()
		case "INPUTS":
			s.mu.Lock()
			old := s.inputs
			s.mu.Unlock()
			if old != nil {
				old.close()
			}
			s.stopMouse()
			s.startInputs()
		}
	}()
}

// displayThreadDead 判断服务端文本是否表示显示线程已失效。
// 典型文本：": light thread is : zombie"。此时同一条 MAIN 会话下的
// DISPLAY 无法再恢复（重连仍会立刻收到同一提示），只能重建整条会话。
func displayThreadDead(msg string) bool {
	low := strings.ToLower(msg)
	return strings.Contains(low, "zombie")
}

// noteRapidClose 记录“刚 READY 就断开”的连续次数。
// 稳定运行超过 10 秒后才断开则清零，避免把正常空闲回收算成故障。
func (s *kaSession) noteRapidClose(name string, ch *clinkChannel) int {
	s.auxMu.Lock()
	defer s.auxMu.Unlock()
	if s.auxRapid == nil {
		s.auxRapid = map[string]int{}
	}
	at := ch.readyAt.Load()
	if at == 0 || time.Since(time.Unix(0, at)) >= 10*time.Second {
		s.auxRapid[name] = 0
		return 0
	}
	s.auxRapid[name]++
	return s.auxRapid[name]
}

// startSupervise 周期检查会话完整性：MAIN_INIT 超时或辅助通道长时间未就绪时重建会话。
func (s *kaSession) startSupervise() {
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-s.done:
				return
			case <-s.w.stopCh:
				return
			case <-t.C:
				if s.stopped.Load() {
					return
				}
				s.mu.Lock()
				main, display, inputs := s.main, s.display, s.inputs
				s.mu.Unlock()
				if main == nil {
					continue
				}
				if !s.initOK.Load() {
					if readyAt := s.mainReadyAt.Load(); readyAt > 0 &&
						time.Since(time.Unix(0, readyAt)) > kaInitTimeout {
						s.w.logf("MAIN 就绪后 %s 仍未收到 MAIN_INIT，重建会话", util.HumanDur(kaInitTimeout))
						s.stale.Store(true)
						s.finish()
						return
					}
					continue
				}
				if display == nil || s.channelStuck(display, kaAuxDownLimit) {
					s.w.logf("DISPLAY 停滞超过 %s，重建会话", util.HumanDur(kaAuxDownLimit))
					s.stale.Store(true)
					s.finish()
					return
				}
				if inputs == nil || s.channelStuck(inputs, kaAuxDownLimit) {
					s.w.logf("INPUTS 停滞超过 %s，重建会话", util.HumanDur(kaAuxDownLimit))
					s.stale.Store(true)
					s.finish()
					return
				}
			}
		}
	}()
}

// channelStuck 判断通道是否已经断开/连接超时超过 limit。
func (s *kaSession) channelStuck(ch *clinkChannel, limit time.Duration) bool {
	if ch == nil || ch.ready.Load() {
		return false
	}
	ts := ch.downAt.Load()
	if ts == 0 {
		ts = ch.connAt.Load()
	}
	if ts == 0 {
		return false
	}
	return time.Since(time.Unix(0, ts)) > limit
}

// mousePayload 构造 11 字节鼠标消息：x u32, y u32, buttons u16, display_id u8。
func mousePayload(x, y int) []byte {
	buf := make([]byte, 11)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(x))
	binary.LittleEndian.PutUint32(buf[4:8], uint32(y))
	binary.LittleEndian.PutUint16(buf[8:10], 0)
	buf[10] = 0
	return buf
}

func (s *kaSession) startMouse(ch *clinkChannel) {
	s.stopMouse()
	s.mu.Lock()
	stop := make(chan struct{})
	s.mouseStop = stop
	mode := s.mouseMode
	s.mu.Unlock()

	moveSec := s.w.moveInterval()
	baseX, baseY := s.w.mouseBase()
	typ := uint16(111)
	if mode == 2 {
		typ = 112
	}
	s.w.logf("INPUTS 就绪，假鼠标每 %s 发送一次（基准点 %d,%d）", util.HumanDur(moveSec), baseX, baseY)

	ring := [4][2]int{{0, 0}, {20, 0}, {20, 20}, {0, 20}}
	send := func(step int) bool {
		select {
		case <-stop:
			return false
		case <-s.done:
			return false
		default:
		}
		r := ring[step%len(ring)]
		// 轻微抖动，避免每次坐标完全相同
		x := baseX + r[0] + rand.Intn(3) - 1
		y := baseY + r[1] + rand.Intn(3) - 1
		if ch.send(typ, mousePayload(x, y)) {
			atomic.AddInt64(&s.sentCount, 1)
		}
		return true
	}

	go func() {
		step := 0
		batch := func() bool {
			for i := 0; i < len(ring); i++ {
				if !send(step) {
					return false
				}
				step++
				select {
				case <-stop:
					return false
				case <-s.done:
					return false
				case <-time.After(250 * time.Millisecond):
				}
			}
			return true
		}
		batch() // 就绪后立即发一批，让服务端马上看到输入
		tick := time.NewTicker(moveSec)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-s.done:
				return
			case <-tick.C:
				batch()
			}
		}
	}()
}

func (s *kaSession) stopMouse() {
	s.mu.Lock()
	ch := s.mouseStop
	s.mouseStop = nil
	s.mu.Unlock()
	if ch != nil {
		close(ch)
	}
}

func (s *kaSession) stop() {
	s.stopped.Store(true)
	s.stopMouse()
	s.mu.Lock()
	chans := []*clinkChannel{s.main, s.display, s.inputs}
	s.main, s.display, s.inputs = nil, nil, nil
	s.mu.Unlock()
	for _, c := range chans {
		if c != nil {
			c.close()
		}
	}
}

// notifyCritical 判断 NOTIFY 文本是否意味着会话即将结束/资源被回收。
func notifyCritical(msg string) bool {
	if msg == "" {
		return false
	}
	low := strings.ToLower(msg)
	for _, kw := range []string{
		"回收", "关机", "关闭", "recycle", "reclaim", "shutdown",
		"idle timeout", "idle_timeout", "expired", "offline",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// ---------- 全局 worker 管理 ----------

var kaRegistry = struct {
	mu      sync.Mutex
	m       map[string]*kaWorker
	lastErr string
}{m: map[string]*kaWorker{}}

// keepaliveParams 从配置里取保活参数并兜底。
func keepaliveParams(cfg *config.Config) (moveSec, mouseX, mouseY int, kick time.Duration) {
	moveSec = cfg.KeepaliveMoveSec
	if moveSec <= 0 {
		moveSec = 30
	}
	kickMin := cfg.KickWaitMin
	if kickMin <= 0 {
		kickMin = 30
	}
	kick = time.Duration(kickMin) * time.Minute
	mouseX = cfg.KeepaliveMouseX
	if mouseX <= 0 {
		mouseX = kaDefaultMouseX
	}
	mouseY = cfg.KeepaliveMouseY
	if mouseY <= 0 {
		mouseY = kaDefaultMouseY
	}
	return
}

// SyncWorkers 按最新配置增删 worker：
// 新启用/刚登录的账号自动启动，停用/删除的账号自动停止，参数改动即时生效。
// 返回本次使用的配置，便于主循环同步签到等其它热更新字段。
func SyncWorkers(cfg *config.Config, configPath string) *config.Config {
	latest, err := config.Load(configPath)
	if err != nil {
		kaRegistry.mu.Lock()
		if msg := err.Error(); msg != kaRegistry.lastErr {
			log.Printf("保活配置同步失败：%v（沿用上次配置）", err)
			kaRegistry.lastErr = msg
		}
		kaRegistry.mu.Unlock()
		latest = cfg
	} else {
		kaRegistry.mu.Lock()
		kaRegistry.lastErr = ""
		kaRegistry.mu.Unlock()
	}

	desired := map[string]config.Account{}
	if latest.KeepaliveEnabled {
		for _, a := range latest.Accounts {
			if a.Enabled && agent.SapiToken(a) != "" {
				desired[a.Alias] = a
			}
		}
	}
	moveSec, mouseX, mouseY, kick := keepaliveParams(latest)

	var stop, start []*kaWorker
	kaRegistry.mu.Lock()
	for alias, w := range kaRegistry.m {
		if _, ok := desired[alias]; !ok {
			delete(kaRegistry.m, alias)
			stop = append(stop, w)
		}
	}
	for alias := range desired {
		if _, ok := kaRegistry.m[alias]; ok {
			continue
		}
		w := &kaWorker{
			cfg:        latest,
			alias:      alias,
			configPath: configPath,
			deviceCode: util.RandomDeviceCode(),
			stopCh:     make(chan struct{}),
		}
		w.moveSec.Store(int64(moveSec))
		w.kickWait.Store(int64(kick))
		w.mouseX.Store(int64(mouseX))
		w.mouseY.Store(int64(mouseY))
		kaRegistry.m[alias] = w
		start = append(start, w)
	}
	for alias, w := range kaRegistry.m {
		if _, ok := desired[alias]; !ok {
			continue
		}
		w.moveSec.Store(int64(moveSec))
		w.kickWait.Store(int64(kick))
		w.mouseX.Store(int64(mouseX))
		w.mouseY.Store(int64(mouseY))
	}
	kaRegistry.mu.Unlock()

	for _, w := range stop {
		log.Printf("[%s] 已停用或令牌为空，停止 CLINK 协议级保活", w.alias)
		w.Stop()
	}
	for _, w := range start {
		log.Printf("[%s] 启动 CLINK 协议级保活", w.alias)
		w.Start()
	}
	return latest
}

// StartWorkers 启动与当前配置匹配的保活 worker。
func StartWorkers(cfg *config.Config, configPath string) {
	SyncWorkers(cfg, configPath)
}

// StopWorkers 停止全部保活 worker。
func StopWorkers() {
	kaRegistry.mu.Lock()
	workers := make([]*kaWorker, 0, len(kaRegistry.m))
	for k, w := range kaRegistry.m {
		workers = append(workers, w)
		delete(kaRegistry.m, k)
	}
	kaRegistry.mu.Unlock()
	for _, w := range workers {
		w.Stop()
	}
}

func backoffDelay(n int) time.Duration {
	if n < 1 {
		n = 1
	}
	shift := n - 1
	if shift > 5 {
		shift = 5
	}
	d := 15 * time.Second * time.Duration(1<<uint(shift))
	if d > 5*time.Minute {
		d = 5 * time.Minute
	}
	return d
}

// jitterDur 在退避时间上叠加 ±10% 抖动，多账号同时重连时避免扎堆。
func jitterDur(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	span := int64(d) / 5 // [-10%, +10%]
	if span <= 0 {
		return d
	}
	v := int64(d) - span/2 + rand.Int63n(span+1)
	if v < int64(time.Second) {
		v = int64(time.Second)
	}
	return time.Duration(v)
}
