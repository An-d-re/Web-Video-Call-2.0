// 慢客户端背压演练：实测验证"接收端卡死不读数据时，服务端不会无限积压内存，而是主动断开它"。
//
// 为什么值得单独演练：
//   server.cpp 实现了 256 KiB 发送缓冲背压水位（kSlowClientBytes），超过即 forceClose 并计入
//   errors.slow_client。但在常规压测和长稳里客户端都在及时读数据，这条路径从未真正触发过。
//   本脚本故意让接收端调用 socket.pause() 停止读 TCP，另一端以低于限流阈值（<60 条/秒）的速率
//   发送大消息，把内核缓冲与 muduo outputBuffer 填满，实证服务端能及时断开慢客户端且内存不失控。
//
// 用法：
//   JWT_SECRET=... STATS_TOKEN=... node tools/ops/slow-client-drill.js 192.168.220.128 8888
'use strict';

const crypto = require('crypto');
const http = require('http');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
function requireWs() {
  try { return require('ws'); } catch (_) { /* 走下面的本地路径 */ }
  return require(path.join(ROOT, 'tools', 'dev-gateway', 'node_modules', 'ws'));
}
const WebSocket = requireWs();

const HOST = process.argv[2] || '127.0.0.1';
const PORT = Number(process.argv[3] || 8888);
const SECRET = process.env.JWT_SECRET || '';
const STATS_TOKEN = process.env.STATS_TOKEN || '';

let pass = 0;
let fail = 0;
function ok(name, cond, extra) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (extra !== undefined ? '  => ' + JSON.stringify(extra) : '')); }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const b64u = (buf) => Buffer.from(buf).toString('base64')
  .replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
function sign(claims) {
  const header = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = b64u(JSON.stringify(claims));
  const data = header + '.' + payload;
  const sig = crypto.createHmac('sha256', SECRET).update(data).digest();
  return data + '.' + b64u(sig);
}
const now = () => Math.floor(Date.now() / 1000);
const accessToken = (id, name) => sign({
  sub: id, username: name, displayName: name, typ: 'access', iat: now(), exp: now() + 3600, jti: 'sa' + id,
});
const roomToken = (id, name, room) => sign({
  sub: id, username: name, displayName: name, typ: 'room', room, iat: now(), exp: now() + 600, jti: 'sr' + id,
});

function httpGet(p) {
  return new Promise((resolve) => {
    const req = http.get({ host: HOST, port: PORT, path: p }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.on('error', (e) => resolve({ status: 0, body: String(e) }));
    req.setTimeout(5000, () => { req.destroy(); resolve({ status: 0, body: 'timeout' }); });
  });
}

async function getStats() {
  const q = STATS_TOKEN ? '?token=' + encodeURIComponent(STATS_TOKEN) : '';
  const r = await httpGet('/stats' + q);
  if (r.status !== 200) return null;
  try { return JSON.parse(r.body); } catch (_) { return null; }
}

async function getSlowMetric() {
  const q = STATS_TOKEN ? '?token=' + encodeURIComponent(STATS_TOKEN) : '';
  const r = await httpGet('/metrics' + q);
  if (r.status !== 200) return null;
  const m = /^webrtc_errors_total\{code="slow_client"\} (\d+)$/m.exec(r.body);
  return m ? Number(m[1]) : null;
}

class Client {
  constructor(tag) {
    this.tag = tag;
    this.msgs = [];
    this.waiters = [];
    this.closed = false;
  }
  connect() {
    return new Promise((resolve, reject) => {
      this.ws = new WebSocket(`ws://${HOST}:${PORT}/ws`, { perMessageDeflate: false });
      this.ws.on('open', () => resolve(this));
      this.ws.on('error', reject);
      this.ws.on('close', () => { this.closed = true; this._drain(); });
      this.ws.on('message', (raw) => {
        let m;
        try { m = JSON.parse(raw.toString()); } catch (_) { return; }
        this.msgs.push(m);
        this._drain();
      });
    });
  }
  _drain() {
    for (let i = 0; i < this.waiters.length; i++) {
      const w = this.waiters[i];
      const idx = this.msgs.findIndex(w.pred);
      if (idx >= 0) { this.waiters.splice(i, 1); i--; w.resolve(this.msgs.splice(idx, 1)[0]); }
      else if (w.onClose && this.closed) { this.waiters.splice(i, 1); i--; w.resolve(null); }
    }
  }
  wait(pred, ms = 5000, onClose = false) {
    const idx = this.msgs.findIndex(pred);
    if (idx >= 0) return Promise.resolve(this.msgs.splice(idx, 1)[0]);
    return new Promise((resolve) => {
      const w = { pred, resolve, onClose };
      this.waiters.push(w);
      setTimeout(() => {
        const i = this.waiters.indexOf(w);
        if (i >= 0) { this.waiters.splice(i, 1); resolve(undefined); }
      }, ms);
    });
  }
  send(obj) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(obj));
    }
  }
  close() { try { this.ws.close(); } catch (_) {} }
}

const isType = (t) => (m) => m.type === t;

(async () => {
  if (!SECRET) {
    console.log('需要 JWT_SECRET（部署环境：sudo grep JWT_SECRET /opt/webrtc/signaling.env）');
    process.exit(2);
  }
  console.log(`== 慢客户端背压演练：${HOST}:${PORT} ==`);

  const before = await getStats();
  const metricBefore = await getSlowMetric();
  ok('演练前 /stats 与 /metrics 可读', !!before && metricBefore !== null,
    { hasStats: !!before, metricBefore });
  if (!before) process.exit(2);

  const slowBefore = before.errors.slow_client || 0;
  const rateBefore = before.errors.rate_limited || 0;
  const rssBefore = before.resources.rssMb || 0;

  // 1. 建两个连接并进同一房间
  const room = 'SLOW' + Math.random().toString(36).slice(2, 6).toUpperCase();
  const alice = new Client('alice');
  const bob = new Client('bob');
  await alice.connect();
  alice.send({ type: 'auth', token: accessToken(401, 'slow_alice') });
  const aok = await alice.wait(isType('auth_ok'));
  if (!aok) {
    console.log('  ！鉴权失败：请确认 JWT_SECRET 与服务端一致');
    process.exit(2);
  }
  await bob.connect();
  bob.send({ type: 'auth', token: accessToken(402, 'slow_bob') });
  const bok = await bob.wait(isType('auth_ok'));

  alice.send({ type: 'join_room', roomToken: roomToken(401, 'slow_alice', room) });
  await alice.wait(isType('joined'));
  bob.send({ type: 'join_room', roomToken: roomToken(402, 'slow_bob', room) });
  await bob.wait(isType('joined'));
  const pj = await alice.wait(isType('peer_joined'), 4000);
  ok('演练前双方已在同一房间（收到 peer_joined）', !!pj && !!aok.peerId && !!bok.peerId, pj);

  // 2. Bob 暂停读取 TCP，彻底制造接收端阻塞；Alice 匀速发送大包（40 条/秒 < 60 条/秒限流阈值）
  console.log('==> 暂停 Bob 的 TCP 读取（socket.pause），Alice 以 40 条/秒发送 64 KiB 定向消息');
  bob.ws._socket.pause();

  const payload = 'X'.repeat(64 * 1024); // 64 KiB，远小于 1 MiB 单帧上限
  let peerLeft = null;
  let sentCount = 0;
  const startedAt = Date.now();
  const leftPromise = alice.wait((m) => m.type === 'peer_left', 25000, true).then((m) => { peerLeft = m; });

  while (!peerLeft && !alice.closed && Date.now() - startedAt < 20000) {
    alice.send({
      type: 'ice',
      from: aok.peerId,
      to: bok.peerId,
      candidate: payload,
    });
    sentCount++;
    await sleep(25); // 40 条/秒，安全低于 60 条/秒限流上限
  }
  await leftPromise;
  const elapsedMs = Date.now() - startedAt;
  const totalMB = ((sentCount * 64) / 1024).toFixed(1);
  console.log(`    已发 ${sentCount} 条（约 ${totalMB} MiB），耗时 ${elapsedMs} ms`);

  ok('慢客户端被服务端强制断开，发送端收到 peer_left(disconnect)',
    !!peerLeft && peerLeft.type === 'peer_left' && peerLeft.reason === 'disconnect',
    { peerLeft, sentCount, elapsedMs });
  ok('发送端自身保持在线（未被误伤断开）', alice.closed === false, { aliceClosed: alice.closed });

  // 恢复 Bob 侧 socket 让其收到 FIN/RST 并完成关闭回调
  try { bob.ws._socket.resume(); } catch (_) {}
  await sleep(300);

  // 3. 检查 /stats 与 /metrics
  const after = await getStats();
  const metricAfter = await getSlowMetric();
  const slowDelta = after ? (after.errors.slow_client - slowBefore) : -1;
  const rateDelta = after ? (after.errors.rate_limited - rateBefore) : -1;
  ok('/stats 的 errors.slow_client 精确增加（背压计数已记录）',
    slowDelta >= 1,
    { slowBefore, slowAfter: after && after.errors.slow_client, slowDelta });
  ok('/stats 的 errors.rate_limited 未增加（确实是背压触发而非限流）',
    rateDelta === 0,
    { rateBefore, rateAfter: after && after.errors.rate_limited });
  ok('/metrics 的 webrtc_errors_total{code="slow_client"} 同步增加',
    metricAfter !== null && metricAfter >= metricBefore + 1,
    { metricBefore, metricAfter });

  // 4. 清理 Alice，确认房间回收且 RSS 未失控
  alice.send({ type: 'bye' });
  await alice.wait(isType('bye_ack'), 3000, true);
  alice.close();
  bob.close();
  await sleep(300);

  const finalStats = await getStats();
  const rssDelta = finalStats ? (finalStats.resources.rssMb - rssBefore) : 999;
  ok('演练结束后房间归零且服务端 RSS 未失控（增长 < 15 MB）',
    !!finalStats && finalStats.rooms.total === 0 && rssDelta < 15,
    {
      rooms: finalStats && finalStats.rooms,
      rssBeforeMb: Number(rssBefore.toFixed(2)),
      rssAfterMb: finalStats ? Number(finalStats.resources.rssMb.toFixed(2)) : null,
      rssDeltaMb: Number(rssDelta.toFixed(2)),
    });

  console.log(`\n合计: ${pass} 通过, ${fail} 失败`);
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('演练崩溃:', e); process.exit(2); });
