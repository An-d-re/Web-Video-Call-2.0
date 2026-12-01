# e2e 测试

四层测试，从「协议」到「接线」到「1:1 / 3 人 Mesh 真实浏览器」，越往后越接近用户看到的东西：

| 脚本 | 验证什么 | 依赖 | 需要浏览器 |
| --- | --- | --- | --- |
| `ws-smoke.js` | C++ 信令服务的协议状态机：鉴权超时、凭证类型隔离、4 人容量上限、`joined` 名单与 ICE 签发、定向转发（`to/from` 防冒名）、扇出、`bye`/`leave_room`、空房间回收、聊天截断、`/stats` `/metrics`、限流（52 项） | 只需能连到信令端口 | 否 |
| `e2e-fullstack.js` | 整条链路的接线：nginx 反代、Go 认证服务 + PostgreSQL、wss 升级、建房/密码/解散、新协议定向转发（35 项） | 已按 `deploy/install.sh` 部署 | 否 |
| `browser-e2e.js` | 1:1 浏览器里真的能打通：getUserMedia、SDP/ICE 协商、远端画面渲染、自动播放兜底、屏幕共享（替换视频源不重协商）、通话质量面板、文字聊天（含 XSS 转义）、设备热切换、手机布局、挂断（57 项）；加 `--relay` 验证 TURN 中继（62 项） | 两个 Chromium 内核浏览器 + 完整部署 | 是 |
| `mesh-e2e.js` | 3 人 Mesh 浏览器端到端：A 建加密房 → B/C 依次输密码进房 → 三方各自建立 2 条 RTCPeerConnection 并看到两路远端画面 → 房间聊天 → C 退房后 A/B 宫格收掉（24 项） | 三个 Chromium 内核浏览器 + 完整部署 | 是 |
| `graceful-restart.js` | 服务端优雅下线：重启时客户端收到 `server_shutdown`（而不是被无声掐断）、按 `retryAfterMs` 重连、重启后房间与计数归零（6 项）；加 `--hard` 改成 `SIGKILL`（模拟 OOM），断言客户端**收不到**通知、靠退避 10 秒内自愈（5 项） | 能 ssh 到服务器并 `systemctl restart` / `systemctl kill` | 否 |

> 故障演练类脚本里，备份恢复与数据库停机在 `tools/ops/`（`restore-drill.sh`、`pg-outage-drill.js`），
> 它们要能操作 PostgreSQL；长稳采样器 `tools/ops/soak-sample.sh` 也在那里。

三者互补，不能互相替代：`ws-smoke` 通过只说明信令状态机对，`browser-e2e` 才说明媒体真的流起来了。
历史上「远端画面全黑但页面显示通话中」这个 bug 就是 `browser-e2e` 抓出来的，前两层全绿。

## 准备

脚本用 `ws` 库，复用 dev-gateway 里已装好的那份，所以不用额外安装：

```bash
pnpm install                      # 或者在 tools/dev-gateway 下 npm install
```

`browser-e2e.js` 需要 Chromium 内核浏览器，按顺序找 `EDGE_PATH` 环境变量、Edge 默认安装路径、
macOS/Linux 的 Chrome/Chromium。找不到会直接报错退出（退出码 2），不会静默跳过。

## 跑

```bash
# 1) 信令协议冒烟（默认 127.0.0.1:8888）
node tools/e2e/ws-smoke.js 192.168.220.128 8888

# 2) 全栈接线（默认 127.0.0.1:443）
node tools/e2e/e2e-fullstack.js 192.168.220.128

# 3) 真实浏览器通话（默认 127.0.0.1，用自签证书所以要放宽 TLS）
node tools/e2e/browser-e2e.js 192.168.220.128

# 4) 强制走 TURN 中继（验证 coturn 真的在转发媒体）
node tools/e2e/browser-e2e.js 192.168.220.128 --relay

# 4b) 3 人 Mesh 真实浏览器通话（启动 3 个 headless Edge）
node tools/e2e/mesh-e2e.js 192.168.220.128

# 5) 优雅下线：重启服务端，看客户端有没有被"好好送走"
SSH_KEY=~/.ssh/vmkey SSH_USER=andres SSH_HOST=192.168.220.128 SSH_PASSWORD='***' \
  node tools/e2e/graceful-restart.js 192.168.220.128 8888

# 5b) 强杀：进程来不及做任何事（模拟 OOM），客户端必须自己恢复
SSH_KEY=~/.ssh/vmkey SSH_USER=andres SSH_HOST=192.168.220.128 SSH_PASSWORD='***' \
  node tools/e2e/graceful-restart.js 192.168.220.128 8888 --hard
```

`graceful-restart.js` 会用 ssh 在服务器上执行 `systemctl restart webrtc-signaling`，所以要么给
`SSH_KEY` + `SSH_USER` + `SSH_HOST` + `SSH_PASSWORD`（脚本内部用 `echo pw | sudo -S`），要么直接给
`RESTART_CMD='systemctl restart webrtc-signaling'` 在服务器本机跑。断言清单：重启前双方已在通话中 →
收到 `server_shutdown` 且带 `reason=restart`、`retryAfterMs>=1000` → 连接被关闭 → 按 `retryAfterMs`
重连成功 → `/stats` 里 `uptimeSeconds` 归零、`rooms.total === 0`。

`--hard`（或 `RESTART_MODE=hard`）把远端命令换成 `systemctl kill -s SIGKILL webrtc-signaling`，
断言反过来：**收不到** `server_shutdown`、连接被内核断开、靠指数退避在 10 秒内重连成功。
两条路径必须分开测——优雅下线证明"我们主动做对了"，SIGKILL 证明"即使保护全失效，用户也能自愈"。

### `--relay` 是怎么强制中继的

页面里 `new RTCPeerConnection(...)` 被包了一层：注入的脚本把 `iceTransportPolicy` 改成 `'relay'`，
于是浏览器只会用 TURN 分配的候选地址，P2P 直连根本不会尝试。然后断言：

- `window.__relayForced === true`（包装确实生效了）；
- 两端 `connectionState` 都是 `connected`；
- `getStats()` 里选中的 `candidate-pair`，其 `localCandidate.candidateType === 'relay'`。

同网段下 P2P 必然能通，所以**只有 `--relay` 全绿才能说明 TURN 可用**。想确认"到底走的哪条路"，
看脚本抬头打印的「强制 TURN 中继」/「P2P 直连」。

### 屏幕共享是怎么测的

headless 里没有屏幕选择器，`getDisplayMedia()` 会直接 reject。脚本注入一个替身：把
`navigator.mediaDevices.getDisplayMedia` 换成 `getUserMedia({video:true})`（同样产出一条真实视频轨），
这样能完整验证**页面自己的逻辑**——按钮状态、`replaceTrack` 换源、`signalingState` 不变（证明没重协商）、
对端 `screen` 标记与角标、停止共享后恢复摄像头。真实屏幕采集属于浏览器能力，用人工演示验证（见
`docs/demo-script.md`）。

### 质量面板 / 聊天 / 设备切换 / 手机布局是怎么测的

这四项都是页面逻辑，用 `Runtime.evaluate` 直接读 DOM 与全局变量断言：

- **质量面板**：等 `#statsPanel.active`，再断言 `#statsBitrate` 出现数字。注意码率是两次
  `getStats()` 的差分，第一次轮询只记基线，所以这条必须 `waitFor` 而不是立刻断言（踩过）。
- **聊天**：A 输入 → 点发送 → 断言 A 列表里有 `.chat-msg.mine`、B 出现未读红点、B 打开抽屉看到
  `.chat-msg.theirs`。还发一条 `<img src=x onerror=...>` 验证**纯文本渲染**：断言 `#chatList img`
  数量为 0 且 `window.__pwned` 没有被置位。
- **设备切换**：读 `cameraTrack.id` → 在弹窗里重选摄像头 → 断言新 track id 变了、`readyState==='live'`、
  已在 sender 上，且 `signalingState` 仍是 `stable`（证明没重协商）。
- **手机布局**：`Emulation.setDeviceMetricsOverride` 模拟 390×844，断言 `scrollWidth<=391`
  （无横向滚动）、本地画面宽度 ≤160 且右边缘在视口内、控制按钮高度 ≥44、聊天抽屉宽度 ≥380。

## 环境变量

| 变量 | 用在哪 | 说明 |
| --- | --- | --- |
| `JWT_SECRET` | `ws-smoke.js` | 必须和服务端一致。**部署后的服务用的是 `install.sh` 随机生成的密钥**，见 `/opt/webrtc/signaling.env`；不设则用开发默认值，值不对会看到「自签 token 被拒」的连锁失败。 |
| `EDGE_PATH` | `browser-e2e.js` | 指定浏览器可执行文件（Chromium 内核）。 |
| `BROWSER_HEADLESS=0` | `browser-e2e.js` | 打开真实窗口，方便肉眼看。默认 headless。 |
| `BROWSER_RELAY=1` | `browser-e2e.js` | 等价于 `--relay`（强制中继）。 |
| `NODE_TLS_REJECT_UNAUTHORIZED=0` | `e2e-fullstack.js` | 自签证书时放宽校验（脚本内部请求也传了 `rejectUnauthorized: false`，一般不用设）。 |
| `STATS_TOKEN` | `graceful-restart.js`、`ws-smoke.js` | `/stats` 的令牌，见 `/opt/webrtc/signaling.env`。不设则跳过 `/stats` 相关断言。 |
| `SSH_KEY` / `SSH_USER` / `SSH_HOST` / `SSH_PASSWORD` | `graceful-restart.js` | 用来在远端重启服务；也可以改用单个 `RESTART_CMD`。 |

## 几个坑，写在这里省得再踩

- **注册限流是真的**：`auth/server.go` 里 `registerIP` 是 5 次/分钟、突发 3。连着跑两遍 e2e 就会 429，
  两个脚本都做了自动等待重试（`e2e-fullstack` 等 16 秒/轮，`browser-e2e` 撞到限流等 62 秒）。
- **假摄像头必须成对配参数**：`--use-file-for-fake-video-capture=<file>` 单独给是没用的，还要有
  `--use-fake-device-for-media-stream`，否则 Chromium 退回去开真摄像头，第二个实例会
  `NotReadableError: Device in use`。
- **每个浏览器实例用自己那份 y4m**：两个 Chromium 同时打开同一个文件时，后启动的拿不到视频。
  脚本里会复制成 `fake-camera-<name>.y4m`。
- **为什么不用内置图案设备**：headless 下 `--use-fake-device-for-media-stream` 的图案会间歇性不产帧，
  症状是"一边有画面一边全黑、每轮换边"，看着像协商 bug 其实是采集源没帧。改用确定性 y4m
  （`tools/e2e/make-y4m.js` 生成，30 帧移动方块）后稳定复现。
- **Edge 必须给足权限跑**：受限沙箱里 Edge 报 `mojo ... Check failed ... 拒绝访问 (0x5)`，
  DevTools 说 listening 但连不上。
- **`--no-proxy-server` 不能少**：宿主系统代理会把内网 IP 的请求也套进去，页面白屏。
- **每次跑前清 profile**：`--user-data-dir` 里残留的 refresh cookie 会让 `/login.html` 直接跳主页，
  于是等不到登录框。脚本已自动清理。
- **跑完要杀浏览器**：headless 浏览器不随 node 退出，残留进程占着调试端口，下次会接到上一轮的旧页面。
- **`--relay` 失败先看 TURN 本身**：先用 `turnutils_uclient -u "<过期时间戳>:<id>" -W <secret> -p 3478 -e <ip> -r 3480 <ip>`
  打一发（`-W` 让它自己算 REST 凭据；注意 `-r` 才是 peer 端口，`-g` 是 DONT_FRAGMENT 标志）。
  通了说明 coturn 没问题，问题在 `joined` 下发的 `iceServers` 或防火墙。
