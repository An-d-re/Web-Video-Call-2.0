// 真 C++ 信令服务的协议冒烟测试（不经过浏览器，直接开 WebSocket 说协议）。
//
// 这套用例刻意绕开 HTTP 和浏览器，只验证 server.cpp 自己的行为：鉴权超时、凭证类型隔离、
// 座位分配、offer/answer/bye 转发、空房间回收。跑通它只说明信令状态机是对的，
// 媒体能不能通要看 browser-e2e.js。
//
// 用法：
//   node tools/e2e/ws-smoke.js [host] [port]
//   set JWT_SECRET=...        # 必须和服务端一致，默认 dev-secret-at-least-32-bytes-long-0001
//
// host 默认 127.0.0.1，port 默认 8888（server.cpp 里的 PORT 常量）。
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
const SECRET = process.env.JWT_SECRET || 'dev-secret-at-least-32-bytes-long-0001';

let pass = 0, fail = 0, skipped = 0;
function ok(name, cond, extra) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (extra ? '  => ' + JSON.stringify(extra) : '')); }
}
function skip(name, why) {
  skipped++;
  console.log('SKIP  ' + name + '  (' + why + ')');
}

const b64u = (buf) => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// 信封格式必须和 auth/jwt.go 里签出来的一致，否则服务端验签直接失败——
// 那样测出来的"拒绝"是假阳性，所以下面每条用例都先确认"该通的确实通了"。
function sign(claims) {
  const header = b64u(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = b64u(JSON.stringify(claims));
  const data = header + '.' + payload;
  const sig = b64u(crypto.createHmac('sha256', SECRET).update(data).digest());
  return data + '.' + sig;
}

const now = () => Math.floor(Date.now() / 1000);
const accessToken = (id, name) => sign({ sub: id, username: name, typ: 'access', iat: now(), exp: now() + 3600, jti: 'j' + id });
const roomToken = (id, name, room) => sign({ sub: id, username: name, typ: 'room', room, iat: now(), exp: now() + 120, jti: 'r' + id });

// ---- 简易 ws 客户端：收消息进队列，可按条件等待 ----
class Client {
  constructor(tag) {
    this.tag = tag;
    this.msgs = [];
    this.waiters = [];
    this.closed = false;
  }
  connect() {
    return new Promise((resolve, reject) => {
      this.ws = new WebSocket(`ws://${HOST}:${PORT}/ws`);
      this.ws.on('open', () => resolve(this));
      this.ws.on('error', reject);
      this.ws.on('close', () => { this.closed = true; this._drain(); });
      this.ws.on('message', (raw) => {
        let m;
        try { m = JSON.parse(raw.toString()); } catch (e) { m = { raw: raw.toString() }; }
        this.msgs.push(m);
        this._drain();
      });
    });
  }
  _drain() {
    for (let i = 0; i < this.waiters.length; i++) {
      const w = this.waiters[i];
      const idx = this.msgs.findIndex((m) => w.pred(m));
      if (idx >= 0) { this.waiters.splice(i, 1); i--; w.resolve(this.msgs.splice(idx, 1)[0]); }
      else if (w.onClose && this.closed) { this.waiters.splice(i, 1); i--; w.resolve(null); }
    }
  }
  wait(pred, ms = 4000, onClose = false) {
    return new Promise((resolve) => {
      const idx = this.msgs.findIndex(pred);
      if (idx >= 0) return resolve(this.msgs.splice(idx, 1)[0]);
      this.waiters.push({ pred, resolve, onClose });
      setTimeout(() => {
        const i = this.waiters.findIndex((w) => w.resolve === resolve);
        if (i >= 0) { this.waiters.splice(i, 1); resolve(undefined); }
      }, ms);
    });
  }
  send(obj) { this.ws.send(JSON.stringify(obj)); }
  close() { try { this.ws.close(); } catch (e) {} }
}

const isType = (t) => (m) => m.type === t;
const isErr = (code) => (m) => m.type === 'error' && m.code === code;

function get(p) {
  return new Promise((resolve) => {
    const req = http.get({ host: HOST, port: PORT, path: p }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve({ status: res.statusCode, body, headers: res.headers }));
    });
    req.on('error', (e) => resolve({ status: 0, body: String(e) }));
    req.setTimeout(5000, () => { req.destroy(); resolve({ status: 0, body: 'timeout' }); });
  });
}

(async () => {
  console.log(`== 目标 ${HOST}:${PORT} ==`);

  // 1. 静态文件（server.cpp 自己也能托管静态页，不依赖 nginx）
  const idx = await get('/');
  ok('静态页 / 返回 200', idx.status === 200, { status: idx.status });
  ok('静态页含 <html 且是登录后的主页面', /<html/i.test(idx.body) && idx.body.includes('roomList'), { len: idx.body.length });

  // 2. 错误凭证
  const bad = new Client('bad');
  await bad.connect();
  bad.send({ type: 'auth', token: 'not-a-jwt' });
  const e1 = await bad.wait(isType('error'));
  ok('伪造 token -> invalid_token', !!e1 && e1.code === 'invalid_token', e1);

  // 3. 进房凭证冒充登录凭证
  const confused = new Client('confused');
  await confused.connect();
  confused.send({ type: 'auth', token: roomToken(1, 'alice', 'ROOM1') });
  const e2 = await confused.wait(isType('error'));
  ok('room token 不能当 access token 用 -> invalid_token', !!e2 && e2.code === 'invalid_token', e2);

  // 4. 正常鉴权
  const alice = new Client('alice');
  await alice.connect();
  alice.send({ type: 'auth', token: accessToken(101, 'alice') });
  const aok = await alice.wait(isType('auth_ok'));
  ok('access token 鉴权成功 -> auth_ok', !!aok && aok.username === 'alice' && aok.userId === 101, aok);
  if (!aok) {
    // 这一条挂了基本只有一个原因：JWT_SECRET 和服务端不一致。部署后的服务用的是
    // install.sh 随机生成的密钥（/opt/webrtc/signaling.env），不是这里的开发默认值。
    // 后面的用例会连锁全红，所以直接把排查方向说出来，别让人一个个去猜。
    console.log('  ！自签 token 被拒：请确认 JWT_SECRET 与服务端一致'
      + '（部署环境看 /opt/webrtc/signaling.env，当前用的长度是 ' + SECRET.length + ' 字节）');
  }

  // 5. 未鉴权就 list_rooms
  const sneak = new Client('sneak');
  await sneak.connect();
  sneak.send({ type: 'list_rooms' });
  const e3 = await sneak.wait(isType('error'), 3000);
  ok('未鉴权 list_rooms -> unauthorized', !!e3 && e3.code === 'unauthorized', e3);

  // 6. 用登录凭证冒充进房凭证
  alice.send({ type: 'join_room', roomToken: accessToken(101, 'alice') });
  const e4 = await alice.wait(isType('error'));
  ok('access token 不能当 roomToken 用 -> invalid_room_token', !!e4 && e4.code === 'invalid_room_token', e4);

  // 7. 正常入房（第一人）。多人版协议：joined 里带自己的名片 + 房里其他成员名单
  //    （不再是"人数"），ICE 配置也跟着 joined 下发——start_call 已经删掉了，
  //    因为"后进来的人主动给每个先来者发 offer"是固定方向，不会产生 glare。
  alice.send({ type: 'join_room', roomToken: roomToken(101, 'alice', 'ROOM1') });
  const j1 = await alice.wait(isType('joined'));
  const aliceId = j1 && j1.self && j1.self.peerId;
  ok('第一人入房 -> joined 名单为空、不在通话中',
    !!j1 && j1.roomId === 'ROOM1' && Array.isArray(j1.peers) && j1.peers.length === 0
      && j1.peerCount === 1 && j1.inCall === false
      && j1.self && j1.self.username === 'alice' && !!aliceId, j1);
  ok('joined 里带房间人数上限（默认 4）', !!j1 && j1.maxPeers === 4, j1 && j1.maxPeers);

  // ICE 配置：没配 TURN 时不下发（属预期）；配了 TURN 就必须带一次性凭据。
  const turnEntry = (msg) => ((msg && msg.iceServers) || [])
    .find((s) => [].concat(s.urls).some((u) => String(u).startsWith('turn:')));
  const turnAlice = turnEntry(j1);
  if (!turnAlice) {
    ok('未配置 TURN -> joined 不带 iceServers（属预期）', !!j1 && j1.iceServers === undefined, j1 && j1.iceServers);
  } else {
    ok('joined 下发了 turn: 服务器', !!turnAlice, turnAlice);
    ok('TURN 用户名是"过期时间戳:userId"格式', /^\d{10,}:\d+$/.test(turnAlice.username || ''), turnAlice.username);
    ok('TURN 凭据带 credential（非静态密码）',
      typeof turnAlice.credential === 'string' && turnAlice.credential.length >= 20, turnAlice.credential);
    ok('TURN 用户名里的时间戳在未来（未过期）',
      Number(String(turnAlice.username).split(':')[0]) > Math.floor(Date.now() / 1000), turnAlice.username);
  }

  // 8. 重复入房幂等（前端重连时可能重发 join_room）
  alice.send({ type: 'join_room', roomToken: roomToken(101, 'alice', 'ROOM1') });
  const j1b = await alice.wait(isType('joined'));
  ok('同一连接重复入房 -> 幂等，名单仍未空且 peerId 不变',
    !!j1b && j1b.peers.length === 0 && j1b.self.peerId === aliceId, j1b);

  // 9. 第二人入房：新人拿到名单，老人收到 peer_joined 广播
  const bob = new Client('bob');
  await bob.connect();
  bob.send({ type: 'auth', token: accessToken(102, 'bob') });
  await bob.wait(isType('auth_ok'));
  bob.send({ type: 'join_room', roomToken: roomToken(102, 'bob', 'ROOM1') });
  const j2 = await bob.wait(isType('joined'));
  const bobId = j2 && j2.self && j2.self.peerId;
  ok('第二人入房 -> joined 名单里是 alice',
    !!j2 && j2.peers.length === 1 && j2.peers[0].username === 'alice'
      && j2.inCall === true && j2.peerCount === 2, j2);
  ok('名单里的 peerId 就是先来者自己的 peerId（谁主动发 offer 靠它对上号）',
    !!j2 && j2.peers[0].peerId === aliceId, j2 && j2.peers[0]);
  const pj1 = await alice.wait(isType('peer_joined'));
  ok('已在房的人收到 peer_joined（带 bob 的名片）',
    !!pj1 && pj1.peer && pj1.peer.username === 'bob' && pj1.peer.peerId === bobId, pj1);

  // TURN 凭据按用户签发，两个人不能拿到同一份
  const turnBob = turnEntry(j2);
  if (turnAlice && turnBob) {
    ok('TURN 凭据按用户区分（两人 username 不同）',
      turnAlice.username !== turnBob.username, { u1: turnAlice.username, u2: turnBob.username });
  }

  // 10. 多人：第三人、第四人都能进（上限 4）
  const carol = new Client('carol');
  await carol.connect();
  carol.send({ type: 'auth', token: accessToken(103, 'carol') });
  await carol.wait(isType('auth_ok'));
  carol.send({ type: 'join_room', roomToken: roomToken(103, 'carol', 'ROOM1') });
  const j3 = await carol.wait(isType('joined'));
  const carolId = j3 && j3.self && j3.self.peerId;
  ok('第三人入房 -> 名单里有 2 个人', !!j3 && j3.peers.length === 2 && j3.peerCount === 3, j3);
  ok('第三人加入会同时通知房里已有的两个人',
    !!(await alice.wait(isType('peer_joined'))) && !!(await bob.wait(isType('peer_joined'))), null);

  const dave = new Client('dave');
  await dave.connect();
  dave.send({ type: 'auth', token: accessToken(104, 'dave') });
  await dave.wait(isType('auth_ok'));
  dave.send({ type: 'join_room', roomToken: roomToken(104, 'dave', 'ROOM1') });
  const j4 = await dave.wait(isType('joined'));
  const daveId = j4 && j4.self && j4.self.peerId;
  ok('第四人入房成功（名单 3 人，正好满员）',
    !!j4 && j4.peers.length === 3 && j4.peerCount === 4, j4);

  // 11. 第五人被拒：房间上限 4
  const frank = new Client('frank');
  await frank.connect();
  frank.send({ type: 'auth', token: accessToken(105, 'frank') });
  await frank.wait(isType('auth_ok'));
  frank.send({ type: 'join_room', roomToken: roomToken(105, 'frank', 'ROOM1') });
  const e5 = await frank.wait(isType('error'));
  ok('第五人入同一房间 -> room_full', !!e5 && e5.code === 'room_full', e5);

  // 12. 实时房间列表
  alice.send({ type: 'list_rooms' });
  const live = await alice.wait(isType('live_rooms'));
  const room1 = live && (live.rooms || []).find((r) => r.roomId === 'ROOM1');
  ok('list_rooms -> live_rooms 里 ROOM1 有 4 人', !!room1 && room1.peers === 4, live);

  // 13. 定向转发：offer 只给 to 指定的那个人，并补上 from
  alice.send({ type: 'offer', to: bobId, from: aliceId, sdp: { type: 'offer', sdp: 'v=0 fake' } });
  const fwd = await bob.wait(isType('offer'));
  ok('定向 offer 送到了 to 指定的那个人', !!fwd && fwd.sdp && fwd.sdp.sdp === 'v=0 fake', fwd);
  ok('转发时服务端补上了 from（对端知道是谁发的）', !!fwd && fwd.from === aliceId, fwd && fwd.from);
  const noise = await carol.wait(isType('offer'), 800);
  ok('房里的其他人收不到这条 offer（不再无脑扇出）', !noise, noise);

  // 13.1 与 offer 打交道的三种错误：没有 to、不认识 to、冒用别人的 from
  alice.send({ type: 'offer', from: aliceId, sdp: { type: 'offer', sdp: 'v=0 x' } });
  const eNoTo = await alice.wait(isType('error'), 3000);
  ok('offer 缺 to -> bad_request', !!eNoTo && eNoTo.code === 'bad_request', eNoTo);

  alice.send({ type: 'offer', to: 'p99999999', from: aliceId, sdp: { type: 'offer', sdp: 'v=0 x' } });
  const eNoPeer = await alice.wait(isType('error'), 3000);
  ok('offer 的 to 不在房里 -> peer_not_found', !!eNoPeer && eNoPeer.code === 'peer_not_found', eNoPeer);

  alice.send({ type: 'offer', to: bobId, from: bobId, sdp: { type: 'offer', sdp: 'v=0 x' } });
  const eSpoof = await alice.wait(isType('error'), 3000);
  ok('from 不是自己的 peerId -> bad_request（不能冒名）', !!eSpoof && eSpoof.code === 'bad_request', eSpoof);

  // 14. 扇出：chat / video_mute / mic_mute 发给房里其他所有人，且带 from
  carol.send({ type: 'chat', text: '大家好，我是 carol' });
  const chatA = await alice.wait(isType('chat'));
  const chatB = await bob.wait(isType('chat'));
  const chatC = await carol.wait(isType('chat'), 800);
  ok('chat 扇出给了房里其他所有人',
    !!chatA && !!chatB && chatA.text === '大家好，我是 carol' && chatB.text === '大家好，我是 carol', { chatA, chatB });
  ok('扇出的 chat 带 from（知道是谁说的）', !!chatA && chatA.from === carolId, chatA && chatA.from);
  ok('自己的 chat 不会被回给自己', !chatC, chatC);

  // 14.1 超长截断：按「字符」截到 500，不能把多字节汉字切成半个
  const longCn = '字'.repeat(600);   // 每个汉字 3 字节，共 1800 字节
  carol.send({ type: 'chat', text: longCn });
  const chat2 = await bob.wait(isType('chat'), 4000);
  const cutBytes = chat2 && typeof chat2.text === 'string' ? Buffer.byteLength(chat2.text, 'utf8') : -1;
  ok('超长 chat 被截到 500 字符（1500 字节，未切坏汉字）',
    !!chat2 && Array.from(chat2.text).length === 500 && cutBytes === 1500,
    { chars: chat2 ? Array.from(chat2.text).length : -1, bytes: cutBytes });

  // 14.2 只有 type 没有 text：不能静默转发空消息，要明确报错
  carol.send({ type: 'chat' });
  const eChat = await carol.wait(isType('error'), 4000);
  ok('缺 text 的 chat -> bad_request', !!eChat && eChat.code === 'bad_request', eChat);

  // 14.3 静音状态也是扇出，而且必须补 from，否则前端不知道是谁静音的
  dave.send({ type: 'video_mute', muted: true });
  const vm1 = await alice.wait(isType('video_mute'));
  ok('video_mute 扇出且带 from', !!vm1 && vm1.muted === true && vm1.from === daveId, vm1);

  // 15. 挂断=离开房间：自己收到 bye_ack，别人收到 peer_left(reason=bye)
  bob.send({ type: 'bye' });
  const backBob = await bob.wait(isType('bye_ack'), 3000);
  ok('挂断的人收到 bye_ack', !!backBob, backBob);
  const leftA = await alice.wait((m) => m.type === 'peer_left' && m.peer && m.peer.peerId === bobId, 3000);
  ok('其他人收到 peer_left（reason=bye）',
    !!leftA && leftA.reason === 'bye' && leftA.peer && leftA.peer.peerId === bobId, leftA);

  // 15.1 座位真的腾出来了：第五人现在能进（原本 4 人满员）
  frank.send({ type: 'join_room', roomToken: roomToken(105, 'frank', 'ROOM1') });
  const j5 = await frank.wait(isType('joined'), 4000);
  ok('有人挂断后，第五个人能进房（座位确实释放了）',
    !!j5 && j5.peers.length === 3 && j5.peerCount === 4, j5);

  // 16. leave_room：离开房间（不是结束通话），其余人收到 peer_left(reason=left)
  carol.send({ type: 'leave_room' });
  const backCarol = await carol.wait(isType('bye_ack'), 3000);
  ok('离开房间的人收到 bye_ack', !!backCarol, backCarol);
  const leftD = await dave.wait((m) => m.type === 'peer_left' && m.peer && m.peer.peerId === carolId, 3000);
  ok('其他人收到 peer_left（reason=left）',
    !!leftD && leftD.reason === 'left' && leftD.peer && leftD.peer.peerId === carolId, leftD);

  // 16.1 离开之后能重新进来（房间此时 3 人，还有空位）
  carol.send({ type: 'join_room', roomToken: roomToken(103, 'carol', 'ROOM1') });
  const j6 = await carol.wait(isType('joined'), 4000);
  ok('离开房间后可以再进来（名单 3 人）', !!j6 && j6.peers.length === 3, j6);

  // 16.2 当初两个 P0 bug 的回归：bob 已 bye，他若还占着座位，第 6 个人就会 room_full
  const grace = new Client('grace');
  await grace.connect();
  grace.send({ type: 'auth', token: accessToken(106, 'grace') });
  await grace.wait(isType('auth_ok'));
  grace.send({ type: 'join_room', roomToken: roomToken(106, 'grace', 'ROOM1') });
  const eGrace = await grace.wait(isType('error'), 4000);
  ok('房间此刻仍是满的（4 人）-> 第六人 room_full，说明离开的人没有占座',
    !!eGrace && eGrace.code === 'room_full', eGrace);

  // 15. 鉴权超时（连上后 5 秒不发 auth 必须被踢，否则空连接能白占线程）
  const mute = new Client('mute');
  await mute.connect();
  const t0 = Date.now();
  const e6 = await mute.wait(isErr('auth_timeout'), 8000, true);
  const dt = Date.now() - t0;
  ok('建连后不发 auth，5 秒后被踢 -> auth_timeout',
    (!!e6 && e6.code === 'auth_timeout') || (e6 === null && mute.closed), { waitedMs: dt, got: e6 });

  // 16. 限流：单条连接狂刷消息必须被掐断。
  //     没有它，一条连接就能把服务端 CPU 打满，或者靠高频转发把对端带宽占满。
  //     令牌桶是 60 条/秒、突发 120，所以一次性灌 400 条必然超限。
  const flood = new Client('flood');
  await flood.connect();
  flood.send({ type: 'auth', token: accessToken(104, 'flood') });
  await flood.wait(isType('auth_ok'));
  for (let i = 0; i < 400; i++) {
    if (flood.closed) break;
    try { flood.send({ type: 'list_rooms' }); } catch (e) { break; }
  }
  const e7 = await flood.wait(isErr('rate_limited'), 5000, true);
  ok('单连接高频发消息 -> rate_limited', !!e7 && e7.code === 'rate_limited', e7);
  await flood.wait(isType('__never__'), 3000, true);
  ok('被限流的连接随后被断开', flood.closed === true, { closed: flood.closed });

  // 17. /stats 指标接口：没 token 必须 403（不能让人白看内部状态）
  const st1 = await get('/stats');
  ok('/stats 不带 token -> 403', st1.status === 403, { status: st1.status });

  // 18. /stats 带对 token -> 200 且结构齐全（压测脚本和运维都靠它）
  const statsToken = process.env.STATS_TOKEN || '';
  if (!statsToken) {
    skip('/stats 带 token 返回结构正确的 JSON', '未设置 STATS_TOKEN，跳过');
  } else {
    const st2 = await get('/stats?token=' + encodeURIComponent(statsToken));
    let j = null;
    try { j = JSON.parse(st2.body); } catch (e) { /* 保持 null */ }
    const need = ['uptimeSeconds', 'pid', 'connections', 'rooms', 'messages', 'errors', 'latencyUs', 'resources'];
    const missing = j ? need.filter((k) => !(k in j)) : need;
    ok('/stats 带 token -> 200 且字段齐全', st2.status === 200 && missing.length === 0,
      { status: st2.status, missing, sample: j ? { uptime: j.uptimeSeconds, ws: j.connections && j.connections.ws } : st2.body.slice(0, 120) });
    const shapeOk = !!j && j.latencyUs && j.latencyUs.join_room && j.latencyUs.forward
      && typeof j.messages.auth === 'number' && typeof j.errors.auth_fail === 'number'
      && typeof j.errors.rate_limited === 'number' && typeof j.errors.slow_client === 'number';
    ok('/stats 延迟与计数结构可直接用于压测', shapeOk, j ? { joinSamples: j.latencyUs.join_room.samples } : null);
    // 刚才那条 flood 连接必须被记到 rate_limited 上，否则等于"限流生效了但没人知道"
    ok('/stats 里记到了 rate_limited', !!j && j.errors.rate_limited >= 1, j && j.errors);
  }

  // 19. /metrics 给 Prometheus 抓的文本接口，鉴权规则与 /stats 相同
  const mx1 = await get('/metrics');
  ok('/metrics 不带 token -> 403', mx1.status === 403, { status: mx1.status });

  if (!statsToken) {
    skip('/metrics 带 token 返回 Prometheus 文本', '未设置 STATS_TOKEN，跳过');
    skip('/metrics 的数值与 /stats 对得上', '未设置 STATS_TOKEN，跳过');
  } else {
    const mx2 = await get('/metrics?token=' + encodeURIComponent(statsToken));
    const text = mx2.body || '';
    const ctype = String(mx2.headers && mx2.headers['content-type']);
    // 三个必须具备的东西：200、text/plain 的 exposition 格式、TYPE 声明
    const hasType = /# TYPE webrtc_connections gauge/.test(text)
      && /# TYPE webrtc_messages_total counter/.test(text);
    const hasSeries = /^webrtc_connections\{state="ws"\} \d+$/m.test(text)
      && /^webrtc_errors_total\{code="rate_limited"\} \d+$/m.test(text);
    ok('/metrics 带 token 返回 Prometheus 文本',
      mx2.status === 200 && /text\/plain/.test(ctype) && /version=0\.0\.4/.test(ctype) && hasType && hasSeries,
      { status: mx2.status, ctype, hasType, hasSeries, head: text.slice(0, 90) });

    // 同一个进程的同一时刻，两条出口的读数应该一致：不一致说明有一边算错了
    const wsLine = /^webrtc_connections\{state="ws"\} (\d+)$/m.exec(text);
    const st3 = await get('/stats?token=' + encodeURIComponent(statsToken));
    let j3 = null;
    try { j3 = JSON.parse(st3.body); } catch (e) { /* 保持 null */ }
    ok('/metrics 的数值与 /stats 对得上',
      !!wsLine && !!j3 && Number(wsLine[1]) === j3.connections.ws,
      { fromMetrics: wsLine ? Number(wsLine[1]) : null, fromStats: j3 ? j3.connections.ws : null });
  }

  // 20. WS 防 DoS：单帧 > 1 MiB 或分片重组总长 > 1 MiB 必须被拒并断连
  const big1 = new Client('big1');
  await big1.connect();
  big1.send({ type: 'auth', token: accessToken(91, 'big1') });
  await big1.wait(isType('auth_ok'));
  big1.ws.send('A'.repeat(1024 * 1024 + 128));
  const bigErr1 = await big1.wait((m) => m.type === 'error' && m.code === 'message_too_large', 4000, true);
  await new Promise((r) => setTimeout(r, 200));
  ok('超 1 MiB 单帧 -> message_too_large 且断连', !!bigErr1 && big1.closed,
    { err: bigErr1, closed: big1.closed });

  // 分片重组超 1 MiB：手拼 3 个 400 KiB 掩码分片（FIN=0 opcode=1 → FIN=0 opcode=0 → FIN=1 opcode=0）
  const big2 = new Client('big2');
  await big2.connect();
  big2.send({ type: 'auth', token: accessToken(92, 'big2') });
  await big2.wait(isType('auth_ok'));
  const makeMaskedFrame = (fin, opcode, payloadBuf) => {
    const mask = Buffer.from([0x12, 0x34, 0x56, 0x78]);
    const len = payloadBuf.length;
    let hdr;
    if (len < 126) {
      hdr = Buffer.from([(fin ? 0x80 : 0) | opcode, 0x80 | len]);
    } else if (len <= 65535) {
      hdr = Buffer.alloc(4);
      hdr[0] = (fin ? 0x80 : 0) | opcode;
      hdr[1] = 0x80 | 126;
      hdr.writeUInt16BE(len, 2);
    } else {
      hdr = Buffer.alloc(10);
      hdr[0] = (fin ? 0x80 : 0) | opcode;
      hdr[1] = 0x80 | 127;
      hdr.writeUInt32BE(0, 2);
      hdr.writeUInt32BE(len, 6);
    }
    const body = Buffer.allocUnsafe(len);
    for (let i = 0; i < len; i++) body[i] = payloadBuf[i] ^ mask[i & 3];
    return Buffer.concat([hdr, mask, body]);
  };
  const chunk = Buffer.alloc(400 * 1024, 0x42);
  big2.ws._socket.write(makeMaskedFrame(false, 1, chunk));
  big2.ws._socket.write(makeMaskedFrame(false, 0, chunk));
  big2.ws._socket.write(makeMaskedFrame(true, 0, chunk));
  const bigErr2 = await big2.wait((m) => m.type === 'error' && m.code === 'message_too_large', 4000, true);
  await new Promise((r) => setTimeout(r, 200));
  ok('分片重组超 1 MiB -> message_too_large 且断连', !!bigErr2 && big2.closed,
    { err: bigErr2, closed: big2.closed });

  [bad, confused, sneak, alice, bob, carol, mute, flood, big1, big2].forEach((c) => c.close());

  console.log(`\n合计: ${pass} 通过, ${fail} 失败${skipped ? ', ' + skipped + ' 跳过' : ''}`);
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('测试崩溃:', e); process.exit(2); });
