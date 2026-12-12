// Package manager 负责管理端（TeleAgent Manager）活跃保活。
//
// 背景：平台对云电脑有“长时间未活跃自动关机”策略，约 60 分钟触发一次。
// 关机由平台通过 clipa（QEMU Guest Agent）下发，事件日志中表现为
// clipa.win.exe 发起的 1074 计划内关机。拦截该命令会让平台升级为强制断电
// （Kernel-Power 41），因此程序不再修改 clipa，而是主动刷新管理端的活跃计时。
//
// 管理端前端在以下场景调用接口，程序按同样节奏发送：
//   - GET  /teleagent-manager/v1/instance/list       查询实例状态
//   - POST /teleagent-manager/v1/instance/heartbeat  活跃心跳
//   - POST /teleagent-manager/v1/instance/refresh    前端每次云盘操作前都会调用
//   - POST /teleagent-manager/v1/instance/start      实例已关机时自动开机
//
// 凭证使用账号的 sso_token（超级协作 operationToken），与控制台令牌不同。
package manager

import (
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/ycyin/teleai-keepalive-go/internal/agent"
	"github.com/ycyin/teleai-keepalive-go/internal/config"
	"github.com/ycyin/teleai-keepalive-go/internal/util"
)

const (
	startCooldown   = 5 * time.Minute  // 两次开机请求的最小间隔
	authLogEvery    = 30 * time.Minute // 凭证失效提示的去重间隔
	runningLogEvery = 30 * time.Minute // “运行中”日志的输出间隔
	errLogEvery     = 10 * time.Minute // 相同错误的去重间隔
)

type state struct {
	lastStatus   int
	lastStatusAt time.Time
	lastStart    time.Time
	lastRunLog   time.Time
	lastAuthLog  time.Time
	lastErr      string
	lastErrLog   time.Time
	runningSince time.Time
}

// Worker 是管理端活跃保活协程的句柄。
type Worker struct {
	configPath string

	stopCh   chan struct{}
	stopOnce sync.Once

	mu     sync.Mutex
	states map[string]*state
}

// Start 启动管理端活跃保活协程。
func Start(configPath string) *Worker {
	w := &Worker{
		configPath: configPath,
		stopCh:     make(chan struct{}),
		states:     map[string]*state{},
	}
	go w.run()
	return w
}

// Stop 停止保活协程。
func (w *Worker) Stop() {
	w.stopOnce.Do(func() { close(w.stopCh) })
}

func (w *Worker) state(alias string) *state {
	w.mu.Lock()
	defer w.mu.Unlock()
	st := w.states[alias]
	if st == nil {
		st = &state{}
		w.states[alias] = st
	}
	return st
}

func managerInterval(cfg *config.Config) time.Duration {
	sec := cfg.ManagerIntervalSec
	if sec < 30 {
		sec = 60
	}
	if sec > 3600 {
		sec = 3600
	}
	return time.Duration(sec) * time.Second
}

// run 每轮重新读取配置，令牌续期或账号启用/停用后无需重启程序。
func (w *Worker) run() {
	// 稍等片刻，给启动时的令牌续期和 CLINK 会话让路。
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()

	for {
		select {
		case <-w.stopCh:
			return
		case <-timer.C:
		}

		cfg, err := config.Load(w.configPath)
		if err != nil {
			log.Printf("管理端保活：读取配置失败（%v），30 秒后重试", err)
			timer.Reset(30 * time.Second)
			continue
		}
		if !cfg.ManagerKeepalive {
			timer.Reset(time.Minute)
			continue
		}
		w.tick(cfg)
		timer.Reset(managerInterval(cfg))
	}
}

func (w *Worker) tick(cfg *config.Config) {
	base := cfg.BaseURL
	if base == "" {
		base = "https://agent.teleai.com.cn"
	}
	interval := managerInterval(cfg)
	for _, acc := range cfg.Accounts {
		if !acc.Enabled {
			continue
		}
		token := managerToken(acc)
		if token == "" {
			continue
		}
		w.keepAlive(base, token, acc.Alias, interval)
	}
}

// managerToken 管理端接口使用超级协作令牌（sso_token），旧配置回退 token。
func managerToken(acc config.Account) string {
	if s := strings.TrimSpace(acc.SSOToken); s != "" {
		return s
	}
	return strings.TrimSpace(acc.Token)
}

func (w *Worker) keepAlive(base, token, alias string, interval time.Duration) {
	tag := "[" + alias + "]"
	st := w.state(alias)
	logf := func(format string, args ...interface{}) {
		log.Printf(tag+" "+format, args...)
	}

	inst, err := agent.ListInstance(base, token)
	if err != nil {
		w.logError(st, tag, "查询实例状态失败", err)
		if errors.Is(err, agent.ErrAuthExpired) && time.Since(st.lastAuthLog) >= authLogEvery {
			logf("管理端凭证已失效，请运行 TeleAgentGo.exe -login cowork 重新登录")
			st.lastAuthLog = time.Now()
		}
		return
	}

	id := util.JSONString(inst["id"])
	if id == "" {
		id = util.JSONString(inst["instanceId"])
	}
	if id == "" {
		w.logError(st, tag, "实例列表", errors.New("没有 id 字段"))
		return
	}

	status := int(util.JSONFloat(inst["status"]))
	if status != st.lastStatus || st.lastStatusAt.IsZero() {
		if st.lastStatusAt.IsZero() {
			logf("管理端保活启动：实例 %s 状态 %d（%s）%s", id, status, agent.InstanceStatusName(status), agent.StatusReasonSuffix(inst))
		} else {
			logf("实例状态 %d（%s）→ %d（%s）%s",
				st.lastStatus, agent.InstanceStatusName(st.lastStatus),
				status, agent.InstanceStatusName(status), agent.StatusReasonSuffix(inst))
		}
		st.lastStatus = status
		st.lastStatusAt = time.Now()
	}

	switch {
	case status == 100:
		if st.runningSince.IsZero() {
			st.runningSince = time.Now()
		}
		if err := agent.InstanceAction(base, token, "heartbeat", id); err != nil {
			w.logError(st, tag, "发送活跃心跳失败", err)
			return
		}
		if err := agent.InstanceAction(base, token, "refresh", id); err != nil {
			w.logError(st, tag, "刷新实例活跃状态失败", err)
			return
		}
		st.lastErr = ""
		if st.lastRunLog.IsZero() {
			logf("管理端活跃心跳已就绪（heartbeat + refresh，每 %s一次）", util.HumanDur(interval))
			st.lastRunLog = time.Now()
		} else if time.Since(st.lastRunLog) >= runningLogEvery {
			logf("管理端心跳正常，实例已连续运行 %s", util.HumanDur(time.Since(st.runningSince)))
			st.lastRunLog = time.Now()
		}

	case agent.InstanceNeedsStart(status):
		st.runningSince = time.Time{}
		if !st.lastStart.IsZero() && time.Since(st.lastStart) < startCooldown {
			return
		}
		st.lastStart = time.Now()
		if err := agent.InstanceAction(base, token, "start", id); err != nil {
			w.logError(st, tag, "发起开机失败", err)
		} else {
			logf("实例未运行（status=%d %s），已请求开机", status, agent.InstanceStatusName(status))
		}

	default:
		// 平台正在流转（创建/启动/重启中），下一轮继续观察即可。
		st.runningSince = time.Time{}
	}
}

// logError 对相同错误做节流，避免断网时每分钟刷屏。
func (w *Worker) logError(st *state, tag, what string, err error) {
	msg := what + "：" + err.Error()
	if st.lastErr == msg && time.Since(st.lastErrLog) < errLogEvery {
		return
	}
	log.Printf("%s %s", tag, msg)
	st.lastErr = msg
	st.lastErrLog = time.Now()
}
