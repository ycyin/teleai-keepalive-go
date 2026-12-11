# 部署与关机问题处置（2026-12-11）

## 结论

云电脑反复关机**不是本机故障，也不是保活程序的问题**：

- System 事件 1074：`clipa.win.exe` 以 `NT AUTHORITY\SYSTEM` 身份发起“计划内关机”；
- `clipa` 是云电脑平台的 QEMU Guest Agent（`C:\Program Files (x86)\ctyun\clipa\clipa.win.exe`）；
- 每次开机后约 **60 分钟**触发一次，对应平台“长时间未活跃自动关机”策略；
- 拦截 `guest-shutdown` 会让平台升级为**强制断电**（Kernel-Power 41），因此**不要修改 clipa 二进制**。

## 程序内置的处置（v1.1.0 起）

`TeleAgentGo.exe` 启动后自动执行，不再依赖看门狗脚本：

| 项目 | 行为 |
| --- | --- |
| 管理端活跃 | 每 `manager_interval_sec`（默认 60 秒）`GET instance/list` + `POST instance/heartbeat` + `POST instance/refresh` |
| 自动开机 | 实例 `status=3` 时 `POST instance/start`；两次请求至少间隔 5 分钟 |
| 本机守护 | 每 `host_guard_interval_sec`（默认 600 秒）确保 `clipa` 服务运行、电源按钮为“关机/睡眠” |
| 关机留痕 | 启动时回看 2 小时，运行中每轮扫描 1074/41/6008，写入 `logs\teleagent-go.log` |

对应配置：

```json
{
  "manager_keepalive": true,
  "manager_interval_sec": 60,
  "host_guard": true,
  "host_guard_interval_sec": 600,
  "shutdown_event_log": true
}
```

## 看门狗（只负责进程存活）

`watchdog.ps1` 现在只做一件事：发现 `TeleAgentGo` 进程不存在时拉起它。
计划任务保持每分钟运行一次即可：

- `TeleAgentGo Watchdog`（每分钟）
- `TeleAgentGo Watchdog Boot`（开机时）

## 验证

```powershell
# 进程
Get-Process TeleAgentGo,clipa.win | Select-Object ProcessName,Id,StartTime

# 日志应出现管理端心跳与关机事件
Get-Content C:\TeleAgentGo\logs\teleagent-go.log -Tail 30 -Encoding UTF8
Get-Content C:\TeleAgentGo\logs\watchdog.log -Tail 10 -Encoding UTF8
```

正常时能看到：

- `管理端活跃心跳已就绪（heartbeat + refresh，每 60 秒一次）`
- `[账号] 管理端心跳正常，实例已连续运行 …`
- `关机事件 1074（User32…）` / `41` / `6008`（如果有）

## 仍被关机时的兜底

1. 控制台关闭“空闲关机 / 定时关机”，或配置定时开机；
2. 在另一台常开机器上定时运行 `poweron-external.ps1`（每 5 分钟检查，`status=3` 就开机）；
3. 在 TeleAgent 中每 30–50 分钟发起一个小任务（平台文案：“重新发起云端任务可激活云电脑”）。

## 注意

- `config.json` 含 `token` / `sso_token` / `refresh_token`，**不要提交到仓库或发给他人**；
- `sso_token` 过期后管理端接口返回 401，日志会提示重新运行 `TeleAgentGo.exe -login cowork`。
