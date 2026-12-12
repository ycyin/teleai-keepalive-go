//go:build windows

package hostguard

import (
	"encoding/json"
	"fmt"
	"log"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ycyin/teleai-keepalive-go/internal/util"
)

// runQuiet 执行系统命令并隐藏控制台窗口。
func runQuiet(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

var announced bool

// applyHostGuard 保证 clipa 服务运行，并把电源按钮恢复为“关机/睡眠”。
// 不会修改 clipa 二进制：拦截 guest-shutdown 只会让平台升级为强制断电。
func applyHostGuard() {
	out, err := runQuiet("sc.exe", "query", "clipa")
	switch {
	case err != nil:
		log.Printf("系统守护：查询 clipa 服务失败（%v），未安装可忽略", err)
	case !strings.Contains(out, "RUNNING"):
		if _, serr := runQuiet("sc.exe", "start", "clipa"); serr != nil {
			log.Printf("系统守护：clipa 未运行且启动失败（%v），请以管理员身份运行", serr)
		} else {
			log.Printf("系统守护：clipa 未运行，已启动")
		}
	}

	// 7648efa3…=电源按钮，96996bc0…=睡眠按钮。
	for _, args := range [][]string{
		{"-setacvalueindex", "SCHEME_CURRENT", "SUB_BUTTONS", "7648efa3-dd9c-4e3e-b566-50f929386280", "3"},
		{"-setdcvalueindex", "SCHEME_CURRENT", "SUB_BUTTONS", "7648efa3-dd9c-4e3e-b566-50f929386280", "3"},
		{"-setacvalueindex", "SCHEME_CURRENT", "SUB_BUTTONS", "96996bc0-ad50-47ec-923b-6f41874dd9eb", "1"},
		{"-setdcvalueindex", "SCHEME_CURRENT", "SUB_BUTTONS", "96996bc0-ad50-47ec-923b-6f41874dd9eb", "1"},
		{"-setactive", "SCHEME_CURRENT"},
	} {
		_, _ = runQuiet("powercfg", args...)
	}

	if !announced {
		log.Printf("系统守护已启用：clipa 服务运行检查、电源按钮（关机/睡眠）")
		announced = true
	}
}

type psEvent struct {
	TimeCreated  string `json:"TimeCreated"`
	ID           int    `json:"Id"`
	ProviderName string `json:"ProviderName"`
	Message      string `json:"Message"`
}

// eventQuery 让 PowerShell 以 UTF-8 输出最近 200 条关机相关事件。
// wevtutil 在管道里按控制台代码页（GBK）输出，直接解析会得到非法 UTF-8，
// 因此改用 PowerShell 显式设置输出编码。
const eventScript = `[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; ` +
	`ConvertTo-Json -InputObject @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=1074,41,6008} -MaxEvents 200 -ErrorAction SilentlyContinue | ` +
	`Select-Object @{n='TimeCreated';e={$_.TimeCreated.ToString('o')}},Id,ProviderName,@{n='Message';e={if($_.Message){$_.Message.Substring(0,[Math]::Min(300,$_.Message.Length))}}}) -Compress`

// scanShutdownEvents 读取 1074（计划内关机）/41（强制断电）/6008（意外关机）
// 事件并写入日志。返回下一次扫描的起点。
func scanShutdownEvents(logf func(string, ...interface{}), since time.Time, seen map[string]bool) time.Time {
	if len(seen) > 2000 {
		for k := range seen {
			delete(seen, k)
		}
	}
	out, err := runQuiet("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", eventScript)
	if err != nil {
		logf("事件日志读取失败：%v", err)
		return since
	}
	if out == "" || out == "[]" {
		return since
	}

	var events []psEvent
	if err := json.Unmarshal([]byte(out), &events); err != nil {
		logf("事件日志解析失败：%v（%s）", err, util.Truncate(out, 120))
		return since
	}

	latest := since
	for _, e := range events {
		at, perr := time.Parse(time.RFC3339Nano, e.TimeCreated)
		if perr != nil {
			// PowerShell 5.1 的时间格式可能不带时区，再试一次本地时间。
			at, perr = time.ParseInLocation("2006-01-02T15:04:05.9999999", e.TimeCreated, time.Local)
		}
		if perr != nil || at.Before(since) {
			continue
		}
		key := at.Format(time.RFC3339) + "/" + strconv.Itoa(e.ID)
		if seen[key] {
			continue
		}
		seen[key] = true
		if at.After(latest) {
			latest = at
		}

		msg := fmt.Sprintf("关机事件 %d（%s，%s）",
			e.ID, e.ProviderName, at.Local().Format("2006-01-02 15:04:05"))
		if detail := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(e.Message, "\r", " "), "\n", " ")); detail != "" {
			msg += "：" + util.Truncate(detail, 200)
		}
		logf("%s", msg)
	}
	return latest
}
