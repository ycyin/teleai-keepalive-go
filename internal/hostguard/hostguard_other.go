//go:build !windows

package hostguard

import "time"

// 非 Windows 平台没有 clipa / 电源按钮 / 事件日志，保留空实现以便交叉编译。
func applyHostGuard() {}

func scanShutdownEvents(logf func(string, ...interface{}), since time.Time, seen map[string]bool) time.Time {
	return since
}
