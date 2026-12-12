package agent

import (
	"errors"
	"log"
)

// ErrAuthExpired 表示 operationToken / 登录态失效，需要重新登录。
var ErrAuthExpired = errors.New("登录态已失效")

// logf 统一走标准库日志，便于 main 包集中配置输出与时间戳。
func logf(format string, args ...interface{}) {
	log.Printf(format, args...)
}
