# 天翼云电脑 自动签到 + 保活（Go 版）

无任何授权/卡密校验，纯 Go 标准库，无第三方依赖。接口依据对 TeleAgent 客户端的静态分析实现；CLINK 协议逻辑参考 [taol154/teleai-keepalive](https://github.com/taol154/teleai-keepalive)（Node.js 版），并做了 Go 重写与增强。

## 代码结构

```text
main.go                 CLI 入口：flag、日志文件与时间戳、模式分发
internal/config         配置结构、默认值、加载/保存与归一化
internal/util           JSON、字符串、时长、随机标识与 JWT 工具
internal/httpx          全局共享 HTTP 客户端（30 秒超时）
internal/agent          每日积分接口、实例列表/操作、状态巡检
internal/desktop        天翼云电脑 Web 协议（RSA/AES 协商、连接信息）
internal/clink          CLINK 协议实现与协议级保活 worker
internal/login          登录、令牌续期、浏览器 CDP 自动登录
internal/manager        管理端活跃保活（heartbeat + refresh + 自动开机）
internal/hostguard      本机守护（clipa、电源按钮、关机事件，按平台构建）
internal/app            常驻主循环（签到调度、配置热同步、退出处理）
```

所有包只依赖标准库；`go vet ./...` 与 `go test ./...` 覆盖配置归一化、签到/巡检、加密与 CLINK 协议编码、登录换票、保活状态机等关键路径。

## 仓库与上游同步

- `main`：与上游 [taol154/teleai-keepalive](https://github.com/taol154/teleai-keepalive) 保持一致，仅用于跟进上游；GitHub 上可直接点 **Sync fork**。
- `go`：Go 重写版（当前代码，仓库默认分支）。
- 远端约定：`origin` = 本仓库，`upstream` = 上游原仓库。

```bash
git clone https://github.com/ycyin/teleai-keepalive-go.git
cd teleai-keepalive-go

# 1. 同步上游（只更新 main）
git fetch upstream
git checkout main
git merge --ff-only upstream/main

# 2. 查看上游新改动，按需移植到 go 分支
git log --oneline go..upstream/main
git diff go..upstream/main --stat
git checkout go
```

> Go 版是对上游协议的独立实现，不能机械合并；建议阅读上游提交后手动移植对应逻辑。
> 本机若 GitHub 直连不稳定，可临时用镜像只读克隆：`git clone https://ghproxy.net/https://github.com/ycyin/teleai-keepalive-go.git`；推送仍需能正常访问 GitHub（HTTPS 或 SSH-over-443）。

## 功能

| 功能 | 说明 |
|---|---|
| 每日签到 | 每天 `claim_time`（默认 08:05）领福利社每日积分；启动补跑一次；平台侧幂等，已领过自动跳过；失败 10 分钟重试，最多 5 次；多账号按 `stagger_sec` 错开 |
| 协议级保活 | 每个账号维持一条真实 CLINK 桌面会话（MAIN/DISPLAY/INPUTS 三通道）：MAIN 每 5 秒、其余每 30 秒心跳，并每 `keepalive_move_sec` 秒注入一次假鼠标输入（服务端会回 ACK，等价真实使用） |
| 会话自愈 | MAIN_INIT 超时、辅助通道停滞、认证被拒（含 BAD_CONNECTION_ID）时自动重建会话；单通道断开 3 秒后单独重连；服务端 NOTIFY 提示回收时主动刷新实例状态 |
| 自动恢复 | 实例被回收（status=3 或未收录状态）时自动开机并等待就绪（最长 15 分钟，5 分钟后重发开机）；被其他客户端接管时退避 `kick_wait_min` 分钟再重连，避免互踢；网络异常按 15s→5min 指数退避（带 ±10% 抖动） |
| 状态巡检 | 每 `keepalive_interval_min`（默认 15）分钟查一次实例列表，日志输出各实例状态 |
| 管理端活跃保活 | 每 `manager_interval_sec`（默认 60）秒调用 `instance/list` + `heartbeat` + `refresh`，刷新平台的“长时间未活跃”计时；发现实例已关机（status=3）自动 `start`。治理平台约 60 分钟自动关机 |
| 本机守护 | 每 `host_guard_interval_sec`（默认 600）秒确保 `clipa` 服务运行、电源按钮为“关机/睡眠”；启动时和运行中记录 1074/41/6008 关机事件，便于定位 |
| 配置热同步 | 每 `keepalive_sync_sec`（默认 60）秒重读配置：新启用/补令牌的账号自动启动，停用账号自动停止，鼠标间隔与坐标改动即时生效，无需重启 |

## 登录获取令牌（重点）

签到/保活接口 `/superCowork/sapi` 与实例管理接口 `/teleagent-manager` 用的是**超级协作令牌**：
统一认证登录后由独立 OAuth 客户端（`client_id=Z2ve...`）签发的 `operationToken`，有效期约 **30 天**，
请求时放在 **`x-token` 请求头**里。它和 `-login browser` 拿到的控制台令牌（Console API Passport，6 小时）
不是同一套，控制台令牌不能用于签到/保活。

### 方式一：`-login cowork`（推荐，全自动）

```powershell
.\TeleAgentGo.exe -login cowork -alias 我的云电脑
```

程序会自动打开一个**专用登录窗口**（Chrome/Edge），你只需在里面用天翼账号**扫码或一键登录**。
登录完成后程序会自己读取 `operationToken`、验证签到接口并写入 `config.json` —— **不需要按 F12，也不需要复制粘贴**。

- 该窗口使用独立临时配置，登录完成会自动关闭；
- 手动点击窗口右上角关闭也没关系，程序会继续等待，重新运行即可。

### 方式二：账号密码直登

```powershell
.\TeleAgentGo.exe -login cowork -alias 我的云电脑 -user 手机号 -pass 密码
```

走统一认证密码登录协议，直接在程序内换令牌，无需浏览器。
注意：密码错误 3 次会触发账号锁定（平台策略）；若平台要求滑块验证，请改用方式一。

### 方式三：手动粘贴（最后的备用方案）

仅当本机没有 Chrome/Edge、或自动读取失败时才会用到。程序会打开普通浏览器，登录后：

1. 按 `F12` 打开开发者工具 → **Console（控制台）**；
2. 输入 `document.cookie` 回车；
3. 把整段输出（或其中 `operationToken=...` 一段）粘贴回程序回车。

### 方式四：手动导入

```powershell
.\TeleAgentGo.exe -import-token "访问令牌" -import-refresh "刷新令牌" -alias 我的云电脑
```

或直接编辑 `config.json`，把令牌填进对应账号的 `sso_token` 字段。

> `-login browser` 仍保留，用于获取星辰平台控制台令牌（`token` 字段），但它不用于签到/保活。

## 令牌有效期

- 超级协作令牌（`sso_token`）有效期约 **30 天**，常驻运行时每 6 小时检查一次，到期不足 3 天会在日志提示重新 `-login cowork`。
- 控制台令牌（`token`，可选）有效期约 6 小时；仅在未配置 `sso_token` 时作为兜底使用。

## 保活实现（协议级 CLINK）

参考 `taol154/teleai-keepalive` 的 `ctyun-api.mjs` / `clink-core.mjs` / `clink-worker.mjs` 移植为纯 Go：

1. `operationToken` → `GET /teleagent-manager/v1/instance/list`；
2. 实例被回收（status=3）则 `POST instance/start` 并轮询到 status=100；
3. `POST instance/connect` 取 `connectURL` 里的一次性 token；
4. `desk.ctyun.cn` 密钥协商（RSA-2048 PKCS#1 v1.5 + AES-256-CBC），
   调 `getConnectDataByToken` 换 `desktopId / 内网地址 / 证书 / CLINK 网关`；
5. 连接 `wss://<clinkLvsOutHost>/clinkProxy/<desktopId>/<通道>`：
   - `MAIN`：READY 后发 `LOGIN_INFO(112)`，5 秒心跳；
   - `MAIN_INIT(103)` 拿到 `session_id` 后开 `DISPLAY`/`INPUTS`（否则 auth code 8）；
   - `INPUTS`：READY 后每 `keepalive_move_sec` 秒发 4 条鼠标位置/相对移动（约 1 秒内完成）；
   - 服务端 `PING(4)` 回 `PONG(3)`，`SET_ACK(3)` 回 `ACK_SYNC(1)` 并按窗口回 `ACK(2)`。

这是目前能做到的最强保活形态：服务端看到的是一个持续在线的桌面客户端 + 真实输入，
而不是单纯轮询状态。日志里出现 `READY (auth ok)`、`MAIN_INIT`、`INPUTS 就绪` 即表示会话已建立。

## 保活自愈逻辑（2026-12-10 增强）

在参考实现的基础上补齐了长时间运行最容易出问题的几处：

| 场景 | 判定 | 处理 |
|---|---|---|
| MAIN 已 READY，但 25 秒内没有 `MAIN_INIT(103)` | 会话在半连接状态卡住 | 丢弃本次会话，重新 `instance/connect` 换新 token 后重建 |
| DISPLAY / INPUTS 断开 | 服务端会周期性回收空闲辅助通道 | 3 秒后单独重连，不影响 MAIN 与其他通道 |
| DISPLAY 重连后立刻收到 `light thread is : zombie` 或刚 READY 即断开 | 同一条 MAIN 会话的显示线程已死，单独重连无效 | 连续 2 次仍失败则重建整条会话，避免每 3 秒无休止重连 |
| DISPLAY / INPUTS 断开后 90 秒仍未就绪 | 重连反复失败 | 重建整条会话（重新取连接信息） |
| 辅助通道认证被拒 `code=8 (BAD_CONNECTION_ID)` | MAIN_INIT 的 session_id 已失效 | 立即重建会话 |
| 辅助通道其他认证错误连续超过 3 次 | 无法自行恢复 | 重建会话 |
| 收到 `NOTIFY(7)` 且文本包含回收/关机/过期等关键词 | 平台准备回收桌面 | 主动结束会话，重新查询实例状态（status=3 会自动开机） |
| `instance/start` 返回错误 | 实例可能已在开机中 | 不再直接失败，继续轮询状态；仍为关机态时 5 分钟后重发 |
| `instance/connect` 偶发失败 | 一次性 token 申请抖动 | 最多重试 3 次（间隔 3 秒） |
| MAIN 异常断开（1006） | 网络问题 | 15s→30→60→120→240→300s 指数退避，叠加 ±10% 抖动避免多账号扎堆 |
| MAIN 正常关闭（1000/1001/1005）或 119/认证被拒 | 有人接管桌面 | 等待 `kick_wait_min`（默认 30）分钟再连，避免互踢 |

其他细节：

- DISPLAY 通道按官方客户端协议组装：`DISPLAY_SETTING(108)` + 14 字节 `DISPLAY_INIT(101)`（pixmap cache 10MB，旧实现误把 cache size 写成 0，约 5 分钟后显示线程会变 zombie），并按 `SET_ACK` 窗口回 `ACK(2)`；
- 假鼠标通道 READY 后**立即发送首批**输入，之后每隔 `keepalive_move_sec` 秒在 `(keepalive_mouse_x, keepalive_mouse_y)` 附近画 20px 小方框（4 条、间隔 250ms、带 ±1px 抖动），不点击；
- 配置热同步：程序运行中改 `config.json`，启用/停用账号、换 token、调鼠标间隔与坐标会在 `keepalive_sync_sec` 内生效；
- 配置文件兼容 UTF-8 BOM（记事本另存为不会导致解析失败）；
- `catchup_on_start=false` 现在真正表示“启动时不补跑”：若启动时当天签到时间已过，会跳过当天，次日再领。

## 与原程序的差异

- 保活不再是“定时查 instance/list”，而是维持真实 CLINK 长连接 + 假鼠标输入（已对本账号实测三通道 READY）。
- 签到/保活接口统一使用 `x-token: <operationToken>` 请求头鉴权（已实测 200）；管理接口同样可用 Cookie/`x-token`。
- `auto_restart` 字段保留兼容，但实例开关机现在由保活 worker 自动处理。
- 实例开机等待窗口由 3 分钟放宽到 15 分钟（对齐平台 `timeoutAt=+900s`），避免冷启动时误判失败。
- 平台“长时间未活跃自动关机”的处置已内置：管理端心跳 + 本机守护 + 关机事件记录，不再依赖外部 PowerShell 看门狗。

## 云电脑反复关机：原因与内置修复（2026-12-11）

**不是本机故障，也不是保活程序导致。** System 日志 1074 记录：由 `clipa.win.exe`
以 `NT AUTHORITY\SYSTEM` 身份发起“计划内关机”。`clipa` 是云电脑平台的 QEMU Guest Agent
（`C:\Program Files (x86)\ctyun\clipa\clipa.win.exe`）。实测每次开机后约 **60 分钟**触发一次，
对应 TeleAgent 前端文案“TeleAgent云电脑长时间未活跃已关机”。

**不要拦截 `guest-shutdown`。** 把 clipa 命令表里的 `guest-shutdown` 改名后，平台会升级为
强制断电（Kernel-Power 41），既不能阻止关机，还增加文件系统损坏风险。程序只保证 clipa 服务
正常运行，不修改其二进制。

程序启动后自动执行：

1. 管理端每 `manager_interval_sec` 秒：`instance/list` → `heartbeat` → `refresh`；
2. 实例 `status=3`（已关机）时调用 `instance/start`，两次开机请求至少间隔 5 分钟；
3. 每 `host_guard_interval_sec` 秒检查 `clipa` 服务与电源按钮动作（电源=关机，睡眠=睡眠）；
4. 启动时回看最近 2 小时的 1074/41/6008 事件，运行中每轮扫描新增事件，写入 `logs\teleagent-go.log`。

若开机满 60 分钟仍被关机，说明平台只看“云端任务/AI 会话”而不看接口心跳，可改用：

- 在控制台关闭“空闲关机/定时关机”，或配置定时开机；
- 在另一台常开的机器上定时调用 `POST /teleagent-manager/v1/instance/start`（`deploy\poweron-external.ps1`）；
- 在 TeleAgent 里每 30–50 分钟发起一个小任务（官方文案：“重新发起云端任务可激活云电脑”）。


## 已完成的测试（2026-12-09 / 2026-12-10 增强）

- 编译环境：Go 1.27.4（便携安装于上级目录 go-env\，未改系统 PATH）
- `go vet` 通过；单元测试覆盖：签到/保活接口、加密原语往返（GCM+AAD、RSA-OAEP、ECB、CBC）、JWT 解析、密码登录全链路、授权跳转、续期写回，以及 CLINK 协议（AES-CBC、SPICE 票据、link 帧布局、LOGIN_INFO、connectURL token 解析、退避序列）、实例状态决策、NOTIFY 关键字、假鼠标载荷、通道停滞判定、BOM 配置解析
- 2026-12-10 自愈逻辑本地验证：配置热同步（停用 30 秒内停止 worker、重新启用后自动启动）、带 BOM 的 `config.json` 正常加载、按实例状态区分“开机/等待/直连”、退避抖动范围
- 2026-12-11 管理端保活验证（Go 1.27.5）：`instance/list` → `heartbeat` → `refresh` 均 200，实例 status=100；`status=3` 自动开机逻辑沿用原有轮询；本机守护可拉起 clipa、设置电源按钮；关机事件 1074/41/6008 已能从 Windows 事件日志读出并写入日志
- 真实平台验证（2026-12-09）：
  - 浏览器自动登录（CDP 读取 operationToken）已实现并自测
  - 签到：`每日积分领取成功，余额 6613.15`
  - **协议级保活实测打通**：`desktopId=25292147`、网关 `hbwh5b2-deskmgr.ctyun.cn:9011`，
    `MAIN READY → LOGIN_INFO → MAIN_INIT session=… → DISPLAY/INPUTS READY → 假鼠标已启动`
- 待观察：长时间运行的稳定性（服务端 1 小时空闲判定未公开，不能保证 100% 不被回收）

## 编译（需 Go 1.21+）

```powershell
cd 天翼云签到保活Go版
go build -ldflags "-s -w" -o TeleAgentGo.exe .
```

交叉编译（在任意平台产出 Windows exe）：

```powershell
$env:GOOS="windows"; $env:GOARCH="amd64"; go build -ldflags "-s -w" -o TeleAgentGo.exe .
```

## 使用

1. 首次运行会在 exe 同目录生成 `config.json`；
2. 登录超级协作：`TeleAgentGo.exe -login cowork -alias 我的云电脑`（自动打开登录窗口，扫码/一键登录后程序自动读取令牌）；
3. 双击或命令行运行 `TeleAgentGo.exe` 常驻；日志在 `logs\teleagent-go.log`；
4. 只想立即领一次积分：`TeleAgentGo.exe -once`；
5. 开机自启：把 exe 快捷方式放进 `shell:startup`；或使用 `deploy\watchdog.ps1` + 计划任务（每分钟检查进程，掉线自动拉起）。看门狗现在只负责“让程序活着”，所有保活/管理端心跳/本机守护都由程序内部完成。

## 配置示例

```json
{
  "base_url": "https://agent.teleai.com.cn",
  "auth_header": "x-token",
  "claim_time": "08:05",
  "catchup_on_start": true,
  "stagger_sec": 8,
  "keepalive_enabled": true,
  "keepalive_interval_min": 15,
  "keepalive_move_sec": 30,
  "keepalive_mouse_x": 1180,
  "keepalive_mouse_y": 680,
  "keepalive_sync_sec": 60,
  "kick_wait_min": 30,
  "auto_restart": false,
  "manager_keepalive": true,
  "manager_interval_sec": 60,
  "host_guard": true,
  "host_guard_interval_sec": 600,
  "shutdown_event_log": true,
  "accounts": [
    { "alias": "我的云电脑", "enabled": true, "sso_token": "粘贴 operationToken（约30天）" }
  ]
}
```

> `keepalive_mouse_x/y` 是假鼠标的基准坐标，默认 (1180,680)，按自己云电脑的分辨率调整到桌面空白处即可；`keepalive_sync_sec` 控制配置热同步间隔（30–3600 秒）。
> `manager_keepalive` 默认开启，负责刷新平台活跃计时；`host_guard` 默认开启，仅在 Windows 上生效（clipa 服务 + 电源按钮 + 关机事件），非 Windows 自动跳过。

## 已证实 / 未证实接口对照

| 接口 | 状态 |
|---|---|
| GET /superCowork/sapi/user/portal/companyStore/v3/checkDayTask?theme=light | 已证实（原程序字符串） |
| GET /superCowork/sapi/user/portal/companyStore/checkTask?type=daily_login | 已证实 |
| GET /superCowork/sapi/user/portal/companyStore/userCenter | 已证实 |
| GET /teleagent-manager/v1/instance/list | 已证实（原程序日志） |
| POST /teleagent-manager/v1/instance/restart {"id": …} | 已证实（原前端注释） |
| GET www.teleai.com.cn/aicloud-api/upms/public/auth/authorize | 已实测（302 → master-auth） |
| GET /teleai-api/upms/public/auth/getRsaPublicKey | 已实测（返回 keyId/publicKey） |
| POST /teleai-api/upms/public/auth/accountNameLogin | 前端逆向 + 模拟服务端解密校验通过；真实账号待验证 |
| POST /teleai-api/upms/public/captcha/get、/captcha/check | 前端逆向（AJ-Captcha blockPuzzle，AES-ECB） |
| GET /console/api/upms/public/user/queryUserInfoByCode | 前端逆向（code 换用户信息） |
| GET /console/api/account/sync | 前端逆向（换 access_token/refresh_token） |
| POST /console/api/refresh-token {"refresh_token":…} | 已实测（接口存在，401 处理正确） |
| GET /superCowork/sapi/api/v1/auth/session?code=… | 已实测（code 换 operationToken） |
| GET /superCowork/sapi/cowork/auth?code=… | 已实测（授权回跳，写入 operationToken Cookie） |
| GET /teleagent-manager/v1/instance/list（x-token） | 已实测 200，返回实例列表与状态 |
| 签到/保活鉴权头 x-token: <operationToken> | 已实测 200（2026-12-09） |
| 鉴权头 Authorization: Bearer + operToken | 控制台 API 使用；签到/保活不使用 |
| status=2 表示过渡态、status=3 表示已关机/已回收、status=100 表示运行中 | 已实测（本程序据此自动开机并等待就绪） |
| POST desk.ctyun.cn:8810/api/auth/client/negotiationEncKey | 已实测（RSA-2048 协商，返回加密的 eid/evalue） |
| POST desk.ctyun.cn:8810/api/desktop/client/getConnectDataByToken | 已实测（匿名 + AES-256-CBC，返回桌面连接信息） |
| CLINK 三通道（MAIN/DISPLAY/INPUTS）+ 心跳 + 假鼠标 | 已实测：全部 READY，MAIN_INIT 拿到 session，鼠标输入收到服务端 ACK |

## 风险提示

- config.json 内含账号 token，等同凭证，勿外传、勿提交到仓库。
- 本工具用于维持本人账号的云电脑活跃，属规避平台资源回收策略的用法，可能触发平台风控，请自行评估。
- 响应结构未全部实测，程序对未知结构做了容错（递归找关键字段），首次运行请观察日志确认领取/保活是否生效。
