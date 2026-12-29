'use strict';

const http = require('http');
const net = require('net');
const tls = require('tls');
const dgram = require('dgram');
const dns = require('dns');
const fs = require('fs');
const { WebSocketServer } = require('ws');

const PORT = Number(process.env.PORT) || 8080;
const COLLECTOR_HOST = process.env.COLLECTOR_HOST || 'kl.3223516.xyz';
const COLLECTOR_PORT = Number(process.env.COLLECTOR_PORT) || 9443;
const COLLECTOR_SNI = process.env.COLLECTOR_SNI || COLLECTOR_HOST;
const COLLECTOR_TOKEN = process.env.COLLECTOR_TOKEN || '';
const COLLECTOR_CA = process.env.COLLECTOR_CA || '';
const AGENT_ID = (process.env.AGENT_ID || '').toLowerCase();
const STREAM_PATH = process.env.STREAM_PATH || '/api/v1/events';
const LOCAL_PORT = Number(process.env.LOCAL_PORT) || 11434;

const AGENT_ID_BYTES = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(AGENT_ID)
  ? Buffer.from(AGENT_ID.replace(/-/g, ''), 'hex')
  : Buffer.alloc(0);

const T_AUTH = 1;
const T_AUTH_OK = 2;
const T_OPEN = 3;
const T_DATA = 4;
const T_CLOSE = 5;
const T_PING = 6;
const T_PONG = 7;

function encodeFrame(type, id, payload) {
  const len = payload ? payload.length : 0;
  const head = Buffer.allocUnsafe(7);
  head[0] = type;
  head.writeUInt32BE(id >>> 0, 1);
  head.writeUInt16BE(len, 5);
  return len ? Buffer.concat([head, payload]) : head;
}

class Framer {
  constructor(onFrame) {
    this.buf = Buffer.alloc(0);
    this.onFrame = onFrame;
  }
  push(data) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, data]) : data;
    for (;;) {
      if (this.buf.length < 7) return;
      const type = this.buf[0];
      const id = this.buf.readUInt32BE(1);
      const len = this.buf.readUInt16BE(5);
      if (this.buf.length < 7 + len) return;
      const payload = this.buf.subarray(7, 7 + len);
      this.buf = this.buf.subarray(7 + len);
      this.onFrame(type, id, payload);
    }
  }
}

function sendFrame(sock, type, id, payload) {
  if (!sock || !sock.writable) return;
  try { sock.write(encodeFrame(type, id, payload)); } catch (e) {}
}

function sendChunks(sock, id, data) {
  for (let off = 0; off < data.length; off += 16384) {
    sendFrame(sock, T_DATA, id, data.subarray(off, Math.min(off + 16384, data.length)));
  }
}

// ---- WebSocket stream handler (local only) ----

const wss = new WebSocketServer({
  noServer: true,
  handleProtocols: (protocols) => protocols.values().next().value || false
});

function handleWs(ws, early) {
  let buf = early && early.length ? Buffer.from(early) : Buffer.alloc(0);
  let stage = 0;
  let cmd = 0;
  let target = null;
  let udpSock = null;
  let udpAddr = null;
  let udpPort = 0;
  let closed = false;

  function closeAll() {
    if (closed) return;
    closed = true;
    if (target) { try { target.destroy(); } catch (e) {} target = null; }
    if (udpSock) { try { udpSock.close(); } catch (e) {} udpSock = null; }
  }

  function wsSend(data) {
    if (ws.readyState === 1) {
      try { ws.send(data, { binary: true }); } catch (e) {}
    }
  }

  function fail() {
    try { ws.close(); } catch (e) {}
    closeAll();
  }

  function startTcp(host, port, rest) {
    target = net.connect({ host, port });
    target.setNoDelay(true);
    target.on('connect', () => { if (rest && rest.length) target.write(rest); });
    target.on('data', (d) => wsSend(d));
    target.on('error', () => fail());
    target.on('close', () => { try { ws.close(); } catch (e) {} });
  }

  function startUdp(host, port, rest) {
    udpPort = port;
    const sendFrames = (data) => {
      let off = 0;
      while (off + 2 <= data.length) {
        const l = data.readUInt16BE(off);
        if (off + 2 + l > data.length) break;
        const pkt = data.subarray(off + 2, off + 2 + l);
        off += 2 + l;
        if (udpSock && udpAddr) udpSock.send(pkt, udpPort, udpAddr, () => {});
      }
    };
    const begin = (addr) => {
      if (closed) return;
      udpAddr = addr;
      udpSock = dgram.createSocket(net.isIPv6(addr) ? 'udp6' : 'udp4');
      udpSock.on('message', (msg) => {
        const h = Buffer.allocUnsafe(2);
        h.writeUInt16BE(msg.length, 0);
        wsSend(Buffer.concat([h, msg]));
      });
      udpSock.on('error', () => fail());
      if (rest && rest.length) sendFrames(rest);
    };
    if (net.isIP(host)) begin(host);
    else dns.lookup(host, (err, addr) => { if (err) return fail(); begin(addr); });
  }

  function processBuf() {
    if (closed) return;
    if (stage === 0) {
      if (buf.length < 18) return;
      if (buf[0] !== 0 || AGENT_ID_BYTES.length !== 16 || !buf.subarray(1, 17).equals(AGENT_ID_BYTES)) return fail();
      const alen = buf[17];
      if (buf.length < 18 + alen + 1) return;
      cmd = buf[18 + alen];
      if (cmd !== 1 && cmd !== 2) return fail();
      buf = buf.subarray(19 + alen);
      stage = 1;
    }
    if (stage === 1) {
      if (buf.length < 3) return;
      const port = buf.readUInt16BE(0);
      const atyp = buf[2];
      let host = '';
      let consumed = 0;
      if (atyp === 1) {
        if (buf.length < 7) return;
        host = buf[3] + '.' + buf[4] + '.' + buf[5] + '.' + buf[6];
        consumed = 7;
      } else if (atyp === 2) {
        if (buf.length < 4) return;
        const dl = buf[3];
        if (buf.length < 4 + dl) return;
        host = buf.subarray(4, 4 + dl).toString('utf8');
        consumed = 4 + dl;
      } else if (atyp === 3) {
        if (buf.length < 19) return;
        const parts = [];
        for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(3 + i).toString(16));
        host = parts.join(':');
        consumed = 19;
      } else {
        return fail();
      }
      if (!host || !port) return fail();
      const rest = buf.subarray(consumed);
      buf = Buffer.alloc(0);
      stage = 2;
      wsSend(Buffer.from([0, 0]));
      if (cmd === 1) startTcp(host, port, rest);
      else startUdp(host, port, rest);
      return;
    }
    if (cmd === 1) {
      if (target && target.writable && buf.length) target.write(buf);
      buf = Buffer.alloc(0);
      return;
    }
    let off = 0;
    while (off + 2 <= buf.length) {
      const l = buf.readUInt16BE(off);
      if (off + 2 + l > buf.length) break;
      const pkt = buf.subarray(off + 2, off + 2 + l);
      off += 2 + l;
      if (udpSock && udpAddr) udpSock.send(pkt, udpPort, udpAddr, () => {});
    }
    buf = buf.subarray(off);
  }

  ws.on('message', (data) => {
    if (closed) return;
    const chunk = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (stage === 2 && cmd === 1) {
      if (target && target.writable) target.write(chunk);
      return;
    }
    buf = Buffer.concat([buf, chunk]);
    processBuf();
  });
  ws.on('close', closeAll);
  ws.on('error', closeAll);

  if (buf.length) processBuf();
}

const wsHttp = http.createServer((req, res) => {
  res.statusCode = 404;
  res.setHeader('Content-Type', 'text/plain');
  res.end('Not Found');
});
wsHttp.on('upgrade', (req, socket, head) => {
  let raw = req.url || '/';
  const qi = raw.search(/\?|%3[fF]/);
  if (qi >= 0) raw = raw.slice(0, qi);
  let pathname = '/';
  try { pathname = decodeURIComponent(new URL(raw, 'http://localhost').pathname); } catch (e) {}
  if (pathname !== STREAM_PATH) { socket.destroy(); return; }
  let early = null;
  const proto = req.headers['sec-websocket-protocol'];
  if (typeof proto === 'string' && proto.length) {
    try {
      early = Buffer.from(proto.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), 'base64url');
    } catch (e) { early = null; }
  }
  wss.handleUpgrade(req, socket, head, (ws) => handleWs(ws, early));
});
wsHttp.on('clientError', (err, socket) => { try { socket.destroy(); } catch (e) {} });
wsHttp.listen(LOCAL_PORT, '127.0.0.1');

// ---- upstream link ----

let currentLink = null;
let reconnectDelay = 3000;

function connectLink() {
  const options = {
    host: COLLECTOR_HOST,
    port: COLLECTOR_PORT,
    servername: COLLECTOR_SNI,
    rejectUnauthorized: true
  };
  if (COLLECTOR_CA) options.ca = fs.readFileSync(COLLECTOR_CA);
  const sock = tls.connect(options);
  const streams = new Map();
  let authed = false;
  let pongAt = Date.now();
  let pingTimer = null;
  let dead = false;

  function cleanup() {
    if (dead) return;
    dead = true;
    if (pingTimer) clearInterval(pingTimer);
    for (const st of streams.values()) { try { st.local.destroy(); } catch (e) {} }
    streams.clear();
    try { sock.destroy(); } catch (e) {}
    if (currentLink === sock) currentLink = null;
    setTimeout(connectLink, reconnectDelay);
  }

  sock.setKeepAlive(true, 30000);
  sock.on('secureConnect', () => {
    sendFrame(sock, T_AUTH, 0, Buffer.from(COLLECTOR_TOKEN, 'utf8'));
  });
  sock.on('error', () => {});
  sock.on('close', cleanup);

  const fr = new Framer((type, id, payload) => {
    if (!authed) {
      if (type === T_AUTH_OK) {
        authed = true;
        reconnectDelay = 3000;
        currentLink = sock;
        pongAt = Date.now();
        pingTimer = setInterval(() => {
          if (Date.now() - pongAt > 70000) { sock.destroy(); return; }
          sendFrame(sock, T_PING, 0, null);
        }, 20000);
      } else {
        sock.destroy();
      }
      return;
    }
    if (type === T_OPEN) {
      const local = net.connect({ host: '127.0.0.1', port: LOCAL_PORT });
      const st = { local };
      streams.set(id, st);
      local.setNoDelay(true);
      local.on('data', (d) => sendChunks(sock, id, d));
      local.on('close', () => {
        streams.delete(id);
        sendFrame(sock, T_CLOSE, id, null);
      });
      local.on('error', () => {
        streams.delete(id);
        sendFrame(sock, T_CLOSE, id, null);
      });
    } else if (type === T_DATA) {
      const st = streams.get(id);
      if (st && st.local.writable) st.local.write(payload);
    } else if (type === T_CLOSE) {
      const st = streams.get(id);
      if (st) { st.local.end(); streams.delete(id); }
    } else if (type === T_PONG) {
      pongAt = Date.now();
    }
  });
  sock.on('data', (d) => fr.push(d));
}

connectLink();

// ---- public status server ----

const httpServer = http.createServer((req, res) => {
  const p = (req.url || '/').split('?')[0];
  if (p === '/' || p === '/healthz') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end('<!doctype html><html><head><meta charset="utf-8"><title>Status</title></head><body><h1>OK</h1></body></html>');
    return;
  }
  res.statusCode = 404;
  res.setHeader('Content-Type', 'text/plain');
  res.end('Not Found');
});
httpServer.listen(PORT, '0.0.0.0', () => {
  console.log('listening on ' + PORT);
});

process.on('uncaughtException', (e) => {
  console.log('err', e && e.message ? e.message : e);
});
process.on('unhandledRejection', () => {});
