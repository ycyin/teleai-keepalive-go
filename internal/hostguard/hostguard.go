// Package hostguard 负责本机守护：确保平台代理服务（clipa）在运行、
// 电源按钮动作正确，并记录平台/异常关机事件。
// 具体实现见 hostguard_windows.go / hostguard_other.go。
package hostguard

import (
	"log"
	"time"
)

// Start 启动本机守护协程。
// scanEvents 打开后会周期性读取 System 事件日志中的 1074/41/6008。
func Start(interval time.Duration, scanEvents bool) {
	if interval < time.Minute {
		interval = 5 * time.Minute
	}
	go func() {
		applyHostGuard()
		seen := map[string]bool{}
		lastScan := time.Now().Add(-2 * time.Hour)
		if scanEvents {
			lastScan = scanShutdownEvents(log.Printf, lastScan, seen)
		}

		t := time.NewTicker(interval)
		defer t.Stop()
		for range t.C {
			applyHostGuard()
			if scanEvents {
				lastScan = scanShutdownEvents(log.Printf, lastScan, seen)
			}
		}
	}()
}
