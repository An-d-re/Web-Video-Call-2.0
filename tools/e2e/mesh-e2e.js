// 多人（3 人）真实浏览器端到端：三个 Chromium 内核浏览器 + 三个独立 profile，
// 走完「A 建房 → B 输密码进房 → C 输密码进房 → 三方互见 → 聊天 → C 退出」。
//
// 这一层补的是 browser-e2e.js 证明不了的东西：一个房间里多条 RTCPeerConnection
// 能不能同时建立、每人是不是真的看到两路远端画面、有人离开后格子会不会收掉。
// 服务端的定向转发/扇出已由 ws-smoke.js 覆盖，这里只验证浏览器里的 Mesh 行为。
//
// 用法：
//   node tools/e2e/mesh-e2e.js [host]          # 默认 127.0.0.1
//   set BROWSER_HEADLESS=0                     # 想看真实窗口
//   set EDGE_PATH=...                          # 非默认安装路径
const { spawn, execSync } = require('child_process');
const http = require('http');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
function requireWs() {
  try { return require('ws'); } catch (_) { /* 走下面的本地路径 */ }
  return require(path.join(ROOT, 'tools', 'dev-gateway', 'node_modules', 'ws'));
}
const WebSocket = requireWs();
const makeY4m = require('./make-y4m');

const HOST = process.argv[2] || '127.0.0.1';
const BASE = `https://${HOST}`;
const TMP = path.join(ROOT, '.tmp', 'e2e');
const PROFILES = path.join(TMP, 'profiles');
const FAKE_VIDEO = path.join(TMP, 'fake-camera.y4m');
const HEADLESS = process.env.BROWSER_HEADLESS !== '0';

const EDGE_CANDIDATES = [
  process.env.EDGE_PATH,
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
].filter(Boolean);
const EDGE = EDGE_CANDIDATES.find((p) => fs.existsSync(p));
if (!EDGE) {
  console.error('找不到浏览器可执行文件，可用 EDGE_PATH 环境变量指定（Chromium 内核即可）');
  process.exit(2);
}

let pass = 0, fail = 0;
const ok = (name, cond, extra) => {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (extra !== undefined ? '  => ' + String(JSON.stringify(extra)).slice(0, 300) : '')); }
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- 极简 CDP 客户端（和 browser-e2e.js 同一套）----------
class CDP {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl, { perMessageDeflate: false, maxPayload: 64 * 1024 * 1024 });
    this.seq = 0;
    this.pending = new Map();
    this.listeners = {};
    this.ready = new Promise((res, rej) => {
      this.ws.on('open', res);
      this.ws.on('error', rej);
    });
    this.ws.on('message', (raw) => {
      const msg = JSON.parse(raw.toString());
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        msg.error ? reject(new Error(msg.error.message)) : resolve(msg.result);
      } else if (msg.method) {
        (this.listeners[msg.method] || []).forEach((fn) => { try { fn(msg.params || {}); } catch (_) {} });
      }
    });
  }
  on(method, fn) { (this.listeners[method] = this.listeners[method] || []).push(fn); }
  send(method, params = {}) {
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
      setTimeout(() => {
        if (this.pending.has(id)) { this.pending.delete(id); reject(new Error('CDP 超时: ' + method)); }
      }, 30000);
    });
  }
  async evaluate(expr) {
    const r = await this.send('Runtime.evaluate', {
      expression: `(() => { try { return (${expr}); } catch (e) { return '__ERR__' + e.message; } })()`,
      returnByValue: true, awaitPromise: true,
    });
    if (r.exceptionDetails) return '__ERR__' + (r.exceptionDetails.text || '');
    return r.result && r.result.value;
  }
  close() { try { this.ws.close(); } catch (_) {} }
}

function getJson(url) {
  return new Promise((resolve, reject) => {
    http.get(url, (res) => {
      let b = '';
      res.on('data', (c) => (b += c));
      res.on('end', () => { try { resolve(JSON.parse(b)); } catch (e) { reject(e); } });
    }).on('error', reject);
  });
}

const launched = [];

// 上一轮被强杀时 headless 浏览器会残留并占住调试端口，新实例就会接到旧页面。
// 先清掉该端口上的监听进程（只清测试实例，用户自己的浏览器没有调试端口）。
function freePort(port) {
  if (process.platform !== 'win32') return;
  let out = '';
  try {
    out = require('child_process').execSync(`netstat -ano | findstr :${port}`, { encoding: 'latin1' });
  } catch (_) { return; }
  const pids = new Set();
  out.split(/\r?\n/).forEach((line) => {
    if (!/LISTENING/i.test(line)) return;
    const m = line.trim().match(/(\d+)\s*$/);
    if (m) pids.add(m[1]);
  });
  pids.forEach((pid) => {
    try {
      require('child_process').execSync(`taskkill /PID ${pid} /T /F`, { stdio: 'ignore' });
      console.log(`   端口 ${port} 被占用，已清理残留浏览器进程 ${pid}`);
    } catch (_) { /* 已退出 */ }
  });
}

async function launch(name, port) {
  freePort(port);
  const profile = path.join(PROFILES, 'mesh-' + name);
  fs.rmSync(profile, { recursive: true, force: true });
  fs.mkdirSync(profile, { recursive: true });
  // 每个实例一份独立的 y4m：同一份文件被多个 Chromium 同时打开时，后启动的拿不到视频
  const videoFile = path.join(TMP, `fake-camera-mesh-${name}.y4m`);
  fs.copyFileSync(FAKE_VIDEO, videoFile);
  const args = [
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${profile}`,
    '--no-first-run', '--no-default-browser-check',
    '--ignore-certificate-errors', '--allow-insecure-localhost',
    '--no-proxy-server',
    `--use-file-for-fake-video-capture=${videoFile}`,
    '--use-fake-device-for-media-stream',
    '--use-fake-ui-for-media-stream',
    '--autoplay-policy=no-user-gesture-required',
    '--disable-features=Translate,MediaRouter',
    '--window-size=1024,768',
    'about:blank',
  ];
  if (HEADLESS) args.unshift('--headless=new');
  const child = spawn(EDGE, args, { detached: true, stdio: 'ignore' });
  child.unref();
  launched.push({ name, pid: child.pid });

  for (let i = 0; i < 60; i++) {
    try {
      const v = await getJson(`http://127.0.0.1:${port}/json/version`);
      if (v.webSocketDebuggerUrl) return { child, port, version: v.Browser };
    } catch (_) { /* 还没起 */ }
    await sleep(500);
  }
  throw new Error(`${name} 的调试端口 ${port} 没起来`);
}

async function attachPage(port) {
  let list = await getJson(`http://127.0.0.1:${port}/json/list`);
  let page = list.find((t) => t.type === 'page');
  if (!page) {
    await getJson(`http://127.0.0.1:${port}/json/new?about:blank`).catch(() => null);
    list = await getJson(`http://127.0.0.1:${port}/json/list`);
    page = list.find((t) => t.type === 'page');
  }
  const cdp = new CDP(page.webSocketDebuggerUrl);
  await cdp.ready;
  await cdp.send('Runtime.enable');
  await cdp.send('Page.enable');
  // 把页面里的 error / exception 打出来：mesh 协商失败时 console 里通常有确切原因
  cdp.on('Runtime.consoleAPICalled', (m) => {
    if (m.type !== 'error' && m.type !== 'warning') return;
    const text = (m.args || []).map((a) => a.value || a.description || '').join(' ');
    console.log(`   [console.${m.type}] ${String(text).slice(0, 180)}`);
  });
  cdp.on('Runtime.exceptionThrown', (p) => {
    const d = p.exceptionDetails || {};
    console.log(`   [EXCEPTION] ${String(d.text || '').slice(0, 180)} ${String((d.exception && d.exception.description) || '').slice(0, 180)}`);
  });
  return cdp;
}

async function nav(cdp, url) {
  await cdp.send('Page.navigate', { url });
  for (let i = 0; i < 60; i++) {
    await sleep(250);
    if ((await cdp.evaluate('document.readyState')) === 'complete') return;
  }
}

async function waitFor(cdp, expr, ms, label) {
  const until = Date.now() + ms;
  let last;
  while (Date.now() < until) {
    last = await cdp.evaluate(expr);
    if (last && String(last).indexOf('__ERR__') !== 0) return last;
    await sleep(300);
  }
  throw new Error(`等不到「${label}」，最后取值: ${JSON.stringify(last)}（表达式: ${expr}）`);
}

const setVal = (cdp, sel, val) => cdp.evaluate(`(() => {
  const el = document.querySelector(${JSON.stringify(sel)});
  if (!el) return 'NO_EL';
  el.value = ${JSON.stringify(val)};
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
  return el.value;
})()`);

const click = (cdp, sel) => cdp.evaluate(`(() => {
  const el = document.querySelector(${JSON.stringify(sel)});
  if (!el) return 'NO_EL';
  if (el.disabled) return 'DISABLED';
  el.click();
  return 'clicked';
})()`);

async function loginFlow(cdp, user, pass, displayName) {
  await nav(cdp, `${BASE}/login.html`);
  await waitFor(cdp, "!!document.querySelector('#username')", 10000, '登录页输入框');
  // 注册限流：5 次/分钟、突发 3。本脚本一次注册三个号，撞上就等窗口过去重试。
  for (let attempt = 0; attempt < 4; attempt++) {
    if (displayName) {
      await click(cdp, '#tabRegister');
      await sleep(200);
      await setVal(cdp, '#displayName', displayName);
    }
    await setVal(cdp, '#username', user);
    await setVal(cdp, '#password', pass);
    await click(cdp, '#submitBtn');
    try {
      await waitFor(cdp, "/(^\\/$|index\\.html$)/.test(location.pathname) && !!document.querySelector('#roomList')", 20000, '登录后跳主页');
      return;
    } catch (e) {
      const msg = await cdp.evaluate("(document.querySelector('#msg') || {}).textContent || '(无提示)'");
      if (/频繁|稍后|too many/i.test(String(msg))) {
        console.log(`   （注册限流：${msg}，等 62 秒重试）`);
        await sleep(62000);
        await nav(cdp, `${BASE}/login.html`);
        await waitFor(cdp, "!!document.querySelector('#username')", 10000, '登录页输入框');
        continue;
      }
      throw new Error(`${e.message}｜页面提示: ${msg}`);
    }
  }
  throw new Error('注册重试多次仍被限流，请稍后再跑');
}

async function joinByCode(cdp, roomId, password) {
  await setVal(cdp, '#roomIdInput', roomId);
  await click(cdp, '#joinBtn');
  try {
    await waitFor(cdp, "document.querySelector('#pwdMask').classList.contains('show')", 8000, '密码弹窗');
    await setVal(cdp, '#pwdInput', password);
    await click(cdp, '#pwdConfirm');
  } catch (_) {
    // 没弹密码框说明房间没加密，直接等进房
  }
  await waitFor(cdp, `typeof currentRoomId === 'string' && currentRoomId === ${JSON.stringify(roomId)}`,
    15000, '进入同一房间');
}

function killAll() {
  for (const l of launched) {
    try {
      if (process.platform === 'win32') {
        execSync(`taskkill /PID ${l.pid} /T /F`, { stdio: 'ignore' });
      } else {
        try { process.kill(-l.pid, 'SIGKILL'); } catch (_) { process.kill(l.pid, 'SIGKILL'); }
      }
    } catch (_) { /* 已经退了 */ }
  }
}

(async () => {
  const suffix = Date.now().toString(36).slice(-5);
  const uA = 'mia_' + suffix, uB = 'nina_' + suffix, uC = 'owen_' + suffix;
  const PASS = 'Passw0rd!23';

  console.log(`== 三人 Mesh 浏览器 e2e：${BASE}（${HEADLESS ? 'headless' : '有界面'}）==`);
  if (!fs.existsSync(FAKE_VIDEO)) makeY4m(FAKE_VIDEO);

  const a = await launch('a', 9224);
  const b = await launch('b', 9225);
  const c = await launch('c', 9226);
  console.log(`   三个浏览器已启动：${a.version}`);
  const pa = await attachPage(9224);
  const pb = await attachPage(9225);
  const pc = await attachPage(9226);

  try {
    console.log('\n-- 三个账号登录 --');
    await loginFlow(pa, uA, PASS, '米娅');
    await loginFlow(pb, uB, PASS, '妮娜');
    await loginFlow(pc, uC, PASS, '欧文');
    ok('三个浏览器都登录并进入主页',
      /(^\/$|index\.html$)/.test(await pa.evaluate('location.pathname')) &&
      /(^\/$|index\.html$)/.test(await pb.evaluate('location.pathname')) &&
      /(^\/$|index\.html$)/.test(await pc.evaluate('location.pathname')));

    for (const [cdp, who] of [[pa, 'A'], [pb, 'B'], [pc, 'C']]) {
      await waitFor(cdp, '!!(window.Auth && Auth.user && Auth.user.username)', 10000, who + ' 的 Auth.user');
    }

    console.log('\n-- 建房 + 依次加入 --');
    await click(pa, '#newRoomBtn');
    await waitFor(pa, "document.querySelector('#createMask').classList.contains('show')", 5000, '新建房间弹窗');
    const title = '三人房' + suffix;
    await setVal(pa, '#newTitle', title);
    await setVal(pa, '#newPassword', '1234');
    await click(pa, '#createConfirm');
    const roomId = await waitFor(pa, "typeof currentRoomId === 'string' && currentRoomId || null", 15000, '房间创建成功');
    ok('A 创建房间并进入（' + roomId + '）', !!roomId);

    // 按需开启设备：进房不会自动开摄像头
    for (const cdp of [pa, pb, pc]) {
      await click(cdp, '#videoBtn');
      await click(cdp, '#micBtn');
    }
    ok('A 拿到了本地音视频',
      await waitFor(pa, 'localStream && localStream.getVideoTracks().length > 0 && localStream.getAudioTracks().length > 0', 15000, 'A localStream'));

    await joinByCode(pb, roomId, '1234');
    ok('B 输密码进入同一房间', true);
    // 真实场景：进房后都会开自己的摄像头/麦克风。B、C 不开设备的话 B↔C
    // 两边都没有轨道，本来就不该建立连接（服务端只负责转发 offer/answer/ICE）。
    await click(pb, '#videoBtn');
    await click(pb, '#micBtn');
    await waitFor(pb, 'localStream && localStream.getVideoTracks().length > 0', 15000, 'B localStream');
    ok('A 看到 1 条 P2P 连接（B 进来后由 B 发起）',
      await waitFor(pa, 'meshPeers.size === 1', 20000, 'A 的 meshPeers=1'));

    await joinByCode(pc, roomId, '1234');
    ok('C 输密码进入同一房间', true);
    await click(pc, '#videoBtn');
    await click(pc, '#micBtn');
    await waitFor(pc, 'localStream && localStream.getVideoTracks().length > 0', 15000, 'C localStream');
    ok('A 有 2 条连接（三人全互联）',
      await waitFor(pa, 'meshPeers.size === 2', 25000, 'A 的 meshPeers=2'));
    ok('B 有 2 条连接',
      await waitFor(pb, 'meshPeers.size === 2', 25000, 'B 的 meshPeers=2'));
    ok('C 有 2 条连接',
      await waitFor(pc, 'meshPeers.size === 2', 25000, 'C 的 meshPeers=2'));

    console.log('\n-- 媒体互通 --');
    // 连不上时先把每条连接的协商状态打出来，否则只看到一句"等不到"没法定位
    const meshDump = `JSON.stringify({ self: selfPeerId, peers: [...meshPeers.entries()].map(([id, e]) => ({
      id, sig: e.pc.signalingState, ice: e.pc.iceConnectionState,
      conn: e.pc.connectionState, gather: e.pc.iceGatheringState,
      senders: e.pc.getSenders().length,
      loc: e.pc.localDescription && e.pc.localDescription.type,
      rem: e.pc.remoteDescription && e.pc.remoteDescription.type,
      queued: e.pendingCandidates.length,
    })) })`;
    const dumpAll = async (label) => {
      for (const [tag, cdp] of [['A', pa], ['B', pb], ['C', pc]]) {
        console.log(`   [${label} ${tag}] ` + await cdp.evaluate(meshDump));
      }
    };
    const allConnected = async (cdp, ms, label) => {
      try {
        return await waitFor(cdp, "[...meshPeers.values()].every(e => e.pc.connectionState === 'connected')", ms, label);
      } catch (e) {
        await dumpAll(label);
        throw e;
      }
    };
    ok('A 的两条连接都 connected', await allConnected(pa, 30000, 'A 全部 connected'));
    ok('B 的两条连接都 connected', await allConnected(pb, 30000, 'B 全部 connected'));
    ok('C 的两条连接都 connected', await allConnected(pc, 30000, 'C 全部 connected'));

    ok('A 页面上有 3 个视频卡（自己 + 2 个远端）',
      await waitFor(pa, "document.querySelectorAll('#videoGrid .video-card').length === 3", 20000, 'A 的视频卡数量'));
    ok('A 为主对端复用了 #remoteVideo（一对一界面不退化）',
      (await pa.evaluate("meshPeers.values().next().value.useLegacyCard")) === true);

    // 两路远端画面都要真的有像素：只看 connectionState 证明不了渲染
    const remotePixels = `(async () => {
      const out = [];
      const legacy = document.querySelector('#remoteVideo');
      out.push(legacy ? legacy.videoWidth : 0);
      document.querySelectorAll('#videoGrid .mesh-tile video').forEach(v => out.push(v.videoWidth));
      return JSON.stringify(out);
    })()`;
    const px = JSON.parse(await waitFor(pa, remotePixels + '.then(s => JSON.parse(s).every(w => w > 0) ? s : null)', 25000, 'A 的两路远端画面'));
    ok('A 的两路远端画面都有像素', px.length === 2 && px.every((w) => w > 0), px);

    // 三人时采集应降到 480p（Mesh 下每人要上行 N-1 路）
    const settings = JSON.parse(await pa.evaluate("JSON.stringify(cameraTrack && cameraTrack.getSettings ? cameraTrack.getSettings() : {})"));
    ok('三人时采集分辨率降到 480p 以内',
      Number(settings.height || 0) > 0 && Number(settings.height) <= 480 && Number(settings.width) <= 640, settings);

    // 三人质量面板应显示对端切换按钮，点击后切换到另一名成员
    const peerBtnBefore = await waitFor(pa,
      "document.querySelector('#statsPeerRow') && getComputedStyle(document.querySelector('#statsPeerRow')).display !== 'none' ? document.querySelector('#statsPeerBtn').textContent : null",
      10000, 'A 的多人质量面板切换按钮');
    await click(pa, '#statsPeerBtn');
    await sleep(200);
    const peerBtnAfter = await pa.evaluate("document.querySelector('#statsPeerBtn').textContent");
    ok('三人质量面板支持切换查看不同对端',
      !!peerBtnBefore && !!peerBtnAfter && peerBtnBefore !== peerBtnAfter,
      { before: peerBtnBefore, after: peerBtnAfter });

    console.log('\n-- 聊天三方互通 --');
    await click(pa, '#chatBtn');
    await waitFor(pa, "document.querySelector('#chatDrawer').classList.contains('show')", 5000, 'A 的聊天抽屉');
    await setVal(pa, '#chatInput', '三方你好');
    await click(pa, '#chatSend');
    ok('B 收到 A 的消息', await waitFor(pb,
      "[...document.querySelectorAll('#chatList .chat-msg')].some(el => el.textContent.includes('三方你好'))",
      15000, 'B 收到消息'));
    ok('C 也收到 A 的消息（服务端扇出）', await waitFor(pc,
      "[...document.querySelectorAll('#chatList .chat-msg')].some(el => el.textContent.includes('三方你好'))",
      15000, 'C 收到消息'));

    console.log('\n-- 有人离开（主对端 B 先离场，验证主卡片接管无冻帧）--');
    await click(pb, '#leaveBtn');
    await sleep(500);
    const leaveConfirm = await pb.evaluate("!!document.querySelector('.confirm-ok, #confirmOk')");
    if (leaveConfirm) await pb.evaluate("document.querySelector('.confirm-ok, #confirmOk').click()");
    ok('主对端 B 退出后 A 只剩 1 条连接',
      await waitFor(pa, 'meshPeers.size === 1', 25000, 'A 的 meshPeers=1'));
    ok('B 退出后 A 的多余视频卡被移除（C 提升到主卡片）',
      await waitFor(pa, "document.querySelectorAll('#videoGrid .mesh-tile').length === 0", 15000, 'A 的 mesh-tile 归零'));
    ok('A 剩余对端 C 已接管主卡片（useLegacyCard=true）',
      (await pa.evaluate("meshPeers.values().next().value.useLegacyCard")) === true);
    ok('A 的主卡片 #remoteVideo 正常渲染 C 的画面（videoWidth > 0）',
      await waitFor(pa, "document.querySelector('#remoteVideo') && document.querySelector('#remoteVideo').videoWidth > 0", 15000, 'A 主卡片渲染 C'));
    ok('A 与 C 仍在通话中',
      (await pa.evaluate('inCall')) === true && (await pc.evaluate('inCall')) === true);
    ok('A 的状态文案提到了对方离开', await waitFor(pa,
      "/离开|挂断/.test(document.querySelector('#status').textContent)", 10000, 'A 的状态文案'));

    console.log('\n-- 结束 --');
    await click(pa, '#hangupBtn');
    await sleep(800);
    ok('A 挂断后连接全部关闭',
      (await pa.evaluate('meshPeers.size')) === 0 && (await pa.evaluate('inCall')) === false);
    ok('C 收到 A 离开（连接也清了）',
      await waitFor(pc, 'meshPeers.size === 0', 20000, 'C 的 meshPeers 归零'));
  } catch (e) {
    fail++;
    console.log('FAIL  脚本抛出异常: ' + e.message);
  } finally {
    for (const cdp of [pa, pb, pc]) cdp.close();
    killAll();
    console.log(`\n合计：${pass} 通过，${fail} 失败`);
    process.exit(fail === 0 ? 0 : 1);
  }
})();
