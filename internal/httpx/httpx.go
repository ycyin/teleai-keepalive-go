// Package httpx 提供全程序共享的 HTTP 客户端。
//
// 所有平台 API 共用同一个客户端，保留原有 30 秒超时行为。
package httpx

import (
	"net/http"
	"time"
)

// Client 是平台 API 的共享 HTTP 客户端。
var Client = &http.Client{Timeout: 30 * time.Second}
