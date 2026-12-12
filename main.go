// 天翼云电脑 自动签到 + 保活（Go 版，无授权校验，纯标准库）
//
// 程序结构：
//
//	internal/config     配置结构、默认值、加载/保存与归一化
//	internal/util       JSON/字符串/时长/随机标识等通用小工具
//	internal/httpx      共享 HTTP 客户端
//	internal/agent      管理端实例接口与每日积分接口
//	internal/desktop    天翼云电脑 Web 协议（RSA/AES 协商、连接信息）
//	internal/clink      CLINK 桌面会话协议与协议级保活
//	internal/login      登录、令牌续期与浏览器自动登录
//	internal/manager    管理端活跃保活（heartbeat + refresh + 自动开机）
//	internal/hostguard  本机守护（clipa 服务、电源按钮、关机事件）
//	internal/app        常驻主循环编排
//
// 登录：TeleAgentGo.exe -login cowork（自动打开登录窗口读取 operationToken，
// 或带 -user/-pass 直接密码登录）。控制台令牌（-login browser）不再用于签到/保活。
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/ycyin/teleai-keepalive-go/internal/agent"
	"github.com/ycyin/teleai-keepalive-go/internal/app"
	"github.com/ycyin/teleai-keepalive-go/internal/config"
	"github.com/ycyin/teleai-keepalive-go/internal/login"
)

func main() {
	configPath := flag.String("config", "config.json", "配置文件路径")
	once := flag.Bool("once", false, "立即领一轮积分后退出（不常驻）")
	loginMode := flag.String("login", "", "登录获取令牌：cowork=超级协作(签到保活，浏览器自动读取) browser=控制台(旧) password=账号密码")
	alias := flag.String("alias", "账号1", "登录/导入令牌对应的账号别名")
	loginName := flag.String("user", "", "密码登录的账号名（手机号/邮箱/账号名）")
	password := flag.String("pass", "", "密码登录的密码")
	importAccess := flag.String("import-token", "", "手动导入 access_token（从浏览器复制）")
	importRefresh := flag.String("import-refresh", "", "手动导入 refresh_token（可选）")
	refreshNow := flag.Bool("refresh", false, "立即对所有账号执行一次令牌续期后退出")
	flag.Parse()

	exeDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	if !filepath.IsAbs(*configPath) {
		*configPath = filepath.Join(exeDir, *configPath)
	}

	logDir := filepath.Join(exeDir, "logs")
	_ = os.MkdirAll(logDir, 0755)
	logFile, err := os.OpenFile(filepath.Join(logDir, "teleagent-go.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err == nil {
		defer logFile.Close()
		log.SetOutput(io.MultiWriter(os.Stdout, logFile))
	}
	log.SetFlags(0)
	log.SetPrefix("")
	// 统一带时间戳
	stdLog := log.Writer()
	log.SetOutput(&tsWriter{w: stdLog})

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("读取配置失败：%v", err)
	}

	switch {
	case *importAccess != "":
		if err := login.Import(*configPath, *alias, *importAccess, *importRefresh); err != nil {
			log.Fatalf("导入失败：%v", err)
		}
		return
	case *loginMode == "browser":
		if err := login.Browser(cfg, *configPath, *alias); err != nil {
			log.Fatalf("登录失败：%v", err)
		}
		return
	case *loginMode == "cowork":
		if err := login.Cowork(cfg, *configPath, *alias, *loginName, *password); err != nil {
			log.Fatalf("登录失败：%v", err)
		}
		return
	case *loginMode == "password":
		if *loginName == "" || *password == "" {
			log.Fatalf("密码登录需要 -user 和 -pass 参数")
		}
		if err := login.Password(cfg, *configPath, *alias, *loginName, *password); err != nil {
			log.Fatalf("登录失败：%v", err)
		}
		return
	case *loginMode != "":
		log.Fatalf("未知登录模式：%s（可选 browser / password）", *loginMode)
	case *refreshNow:
		login.RefreshAll(cfg, *configPath)
		return
	}

	if *once {
		agent.ClaimRound(cfg)
		return
	}

	app.Run(cfg, *configPath)
}

// tsWriter 给每条日志加时间戳
type tsWriter struct{ w io.Writer }

func (t *tsWriter) Write(p []byte) (int, error) {
	if _, err := fmt.Fprintf(t.w, "%s %s", time.Now().In(time.Local).Format("2006-01-02 15:04:05"), string(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}
