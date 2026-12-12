// Package app 负责常驻主循环：签到调度、保活巡检、配置热同步、
// 令牌续期、管理端心跳与本机守护的编排。
package app

import (
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ycyin/teleai-keepalive-go/internal/agent"
	"github.com/ycyin/teleai-keepalive-go/internal/clink"
	"github.com/ycyin/teleai-keepalive-go/internal/config"
	"github.com/ycyin/teleai-keepalive-go/internal/hostguard"
	"github.com/ycyin/teleai-keepalive-go/internal/login"
	"github.com/ycyin/teleai-keepalive-go/internal/manager"
)

// runner 持有主循环的全部可变状态，避免包级全局变量。
type runner struct {
	cfg        *config.Config
	configPath string

	lastClaimDate string
	failCount     int
	nextRetry     time.Time
	kaNext        time.Time
	kaSyncNext    time.Time
	refreshNext   time.Time
}

// Run 启动常驻模式，直到收到退出信号。
func Run(cfg *config.Config, configPath string) {
	(&runner{cfg: cfg, configPath: configPath}).run()
}

func (r *runner) run() {
	cfg := r.cfg
	log.Printf("天翼云签到保活 Go 版已启动：签到 %s，保活间隔 %d 分钟（开关=%v，配置同步 %d 秒，假鼠标 %d,%d），账号 %d 个",
		cfg.ClaimTime, cfg.KeepaliveIntervalMin, cfg.KeepaliveEnabled, cfg.KeepaliveSyncSec,
		cfg.KeepaliveMouseX, cfg.KeepaliveMouseY, len(cfg.Accounts))
	log.Printf("管理端活跃保活=%v（每 %d 秒 heartbeat + refresh，关机自动开机），本机守护=%v（每 %d 秒）",
		cfg.ManagerKeepalive, cfg.ManagerIntervalSec, cfg.HostGuard, cfg.HostGuardIntervalSec)

	if cfg.CatchupOnStart {
		log.Printf("启动补跑一次（已领过会自动跳过）")
		if agent.ClaimRound(cfg) {
			// 补跑成功则今天不再重复触发定时领取
			r.lastClaimDate = time.Now().Format("2006-01-02")
		}
	} else if time.Now().Format("15:04") >= cfg.ClaimTime {
		// 明确关闭启动补跑：当天已过签到时间也不补，等明天
		r.lastClaimDate = time.Now().Format("2006-01-02")
	}
	if cfg.KeepaliveEnabled {
		clink.StartWorkers(cfg, r.configPath)
		agent.PatrolRound(cfg)
		r.kaNext = time.Now().Add(time.Duration(cfg.KeepaliveIntervalMin) * time.Minute)
	}
	r.kaSyncNext = time.Now().Add(time.Duration(cfg.KeepaliveSyncSec) * time.Second)
	login.RefreshAll(cfg, r.configPath)
	r.refreshNext = time.Now().Add(6 * time.Hour)

	var mgr *manager.Worker
	if cfg.ManagerKeepalive {
		mgr = manager.Start(r.configPath)
	}
	if cfg.HostGuard {
		hostguard.Start(time.Duration(cfg.HostGuardIntervalSec)*time.Second, cfg.ShutdownEventLog)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()

	for {
		select {
		case <-sig:
			log.Printf("收到退出信号，再见")
			if mgr != nil {
				mgr.Stop()
			}
			clink.StopWorkers()
			return
		case now := <-tick.C:
			today := now.Format("2006-01-02")
			due := now.Format("15:04") >= cfg.ClaimTime
			if r.lastClaimDate != today && due && (r.failCount == 0 || now.After(r.nextRetry)) {
				if agent.ClaimRound(cfg) {
					r.lastClaimDate = today
					r.failCount = 0
				} else {
					r.failCount++
					if r.failCount >= 5 {
						log.Printf("今日重试已达 5 次，放弃，明天再试")
						r.lastClaimDate = today
					} else {
						r.nextRetry = now.Add(10 * time.Minute)
						log.Printf("本轮有失败，10 分钟后重试（%d/5）", r.failCount)
					}
				}
			}
			if cfg.KeepaliveEnabled && !now.Before(r.kaNext) {
				agent.PatrolRound(cfg)
				r.kaNext = now.Add(time.Duration(cfg.KeepaliveIntervalMin) * time.Minute)
			}
			// 配置热同步：账号启用/停用、令牌补齐、鼠标参数改动无需重启
			if !now.Before(r.kaSyncNext) {
				cfg = clink.SyncWorkers(cfg, r.configPath)
				r.cfg = cfg
				r.kaSyncNext = now.Add(time.Duration(cfg.KeepaliveSyncSec) * time.Second)
			}
			// 令牌续期：每 6 小时检查一次，距过期不足 3 天的账号自动续期
			if !now.Before(r.refreshNext) {
				login.RefreshAll(cfg, r.configPath)
				r.refreshNext = now.Add(6 * time.Hour)
			}
		}
	}
}
