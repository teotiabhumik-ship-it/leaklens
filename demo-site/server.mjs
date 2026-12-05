/**
 * Local multi-port demo server for LEAKLENS.
 * Zero external dependencies—uses only Node's built-in `http`, `crypto`, `fs`, and `path`.
 *
 * Serves:
 *  - Main newsletter page on `http://localhost:4100` (and `?v=2`)
 *  - Simulated third-party tracker endpoints on distinct hostnames (`*.localhost`) & ports:
 *      4101: tracker1.localhost  (raw email in query string)
 *      4102: tracker2.localhost  (SHA-256 JSON POST on blur)
 *      4103: tracker3.localhost  (MD5 inside Base64 form field)
 *      4104: tracker4.localhost  (gzip-compressed JSON POST)
 *      4105: tracker5.localhost  (WebSocket message)
 *      4106: tracker6.localhost  (keystroke-by-keystroke replay POST)
 *      4107: control.localhost   (benign request with NO email - false-positive control)
 *      4108: pixelbook.localhost (added in ?v=2)
 *      4109: idgraph.localhost   (added in ?v=2)
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

const TRACKER_SPECS = [
  { key: 'tracker1', host: 'tracker1.localhost', offset: 1, role: 'Raw email in query string' },
  { key: 'tracker2', host: 'tracker2.localhost', offset: 2, role: 'SHA-256 in JSON POST on blur' },
  { key: 'tracker3', host: 'tracker3.localhost', offset: 3, role: 'MD5 inside Base64 form field' },
  { key: 'tracker4', host: 'tracker4.localhost', offset: 4, role: 'Gzip-compressed body' },
  { key: 'tracker5', host: 'tracker5.localhost', offset: 5, role: 'WebSocket message', ws: true },
  { key: 'tracker6', host: 'tracker6.localhost', offset: 6, role: 'Keystroke-by-keystroke capture' },
  { key: 'control', host: 'control.localhost', offset: 7, role: 'Innocent control (no email)' },
  { key: 'pixelbook', host: 'pixelbook.localhost', offset: 8, role: 'v2 added tracker (hashed)' },
  { key: 'idgraph', host: 'idgraph.localhost', offset: 9, role: 'v2 added tracker (raw)' },
];

function addCorsHeaders(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Content-Encoding');
}

function sendJson(res, status, data) {
  addCorsHeaders(res);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

function createTrackerServer(spec, receivedLog) {
  const server = http.createServer((req, res) => {
    addCorsHeaders(res);
    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const rawBuf = Buffer.concat(chunks);
      receivedLog.push({
        tracker: spec.key,
        host: spec.host,
        method: req.method,
        url: req.url,
        bytes: rawBuf.byteLength,
        time: Date.now(),
      });

      if (req.url?.startsWith('/pixel.gif')) {
        // 1x1 transparent GIF for image-pixel leaks
        const gif = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
        res.writeHead(200, { 'Content-Type': 'image/gif', 'Cache-Control': 'no-store' });
        res.end(gif);
        return;
      }

      sendJson(res, 200, { ok: true, tracker: spec.key, receivedBytes: rawBuf.byteLength });
    });
  });

  // Minimal RFC 6455 WebSocket upgrade + frame reader so ws://tracker5.localhost:<port>/ws works natively
  if (spec.ws) {
    server.on('upgrade', (req, socket) => {
      const wsKey = req.headers['sec-websocket-key'];
      if (!wsKey) {
        socket.destroy();
        return;
      }
      const accept = crypto.createHash('sha1').update(`${wsKey}${WS_GUID}`).digest('base64');
      socket.write(
        [
          'HTTP/1.1 101 Switching Protocols',
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Accept: ${accept}`,
          '',
          '',
        ].join('\r\n')
      );

      socket.on('data', (buf) => {
        if (buf.length < 2) return;
        const opcode = buf[0] & 0x0f;
        if (opcode === 0x08) {
          socket.end();
          return;
        }
        const masked = Boolean(buf[1] & 0x80);
        let len = buf[1] & 0x7f;
        let offset = 2;
        if (len === 126 && buf.length >= 4) {
          len = buf.readUInt16BE(2);
          offset = 4;
        }
        let payload = '';
        if (masked && buf.length >= offset + 4 + len) {
          const mask = buf.subarray(offset, offset + 4);
          const data = Buffer.alloc(len);
          for (let i = 0; i < len; i++) {
            data[i] = buf[offset + 4 + i] ^ mask[i % 4];
          }
          payload = data.toString('utf8');
        }
        receivedLog.push({
          tracker: spec.key,
          host: spec.host,
          method: 'WS',
          url: req.url,
          payload,
          time: Date.now(),
        });
      });
    });
  }

  return server;
}

/**
 * Starts the demo site plus all simulated tracker servers cleanly.
 * Pass `{ basePort: 0 }` in automated tests for OS-assigned ephemeral ports.
 */
export async function startDemoServers(options = {}) {
  const basePort = options.basePort ?? 4100;
  const host = options.host || '127.0.0.1';
  const receivedLog = [];
  const ports = {};
  const servers = [];

  // 1. Start tracker servers first so we know exact bound ports to inject into index.html
  for (const spec of TRACKER_SPECS) {
    const port = basePort === 0 ? 0 : basePort + spec.offset;
    const srv = createTrackerServer(spec, receivedLog);
    await new Promise((resolve, reject) => {
      srv.once('error', reject);
      srv.listen(port, host, resolve);
    });
    const addr = srv.address();
    ports[spec.key] = {
      host: spec.host,
      port: typeof addr === 'object' && addr ? addr.port : port,
      role: spec.role,
    };
    servers.push(srv);
  }

  // 2. Start main newsletter page server
  const htmlTemplate = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
  const demoJs = fs.readFileSync(path.join(__dirname, 'demo.js'), 'utf8');

  const mainServer = http.createServer((req, res) => {
    const urlPath = (req.url || '/').split('?')[0];

    if (urlPath === '/demo.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
      res.end(demoJs);
      return;
    }

    if (urlPath === '/api/subscribe' && req.method === 'POST') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        sendJson(res, 200, { ok: true, message: 'First-party newsletter signup received.' });
      });
      return;
    }

    if (urlPath === '/' || urlPath === '/index.html') {
      const injected = htmlTemplate.replace(
        '/*__DEMO_CONFIG__*/',
        `window.LEAKLENS_DEMO_ENDPOINTS = ${JSON.stringify(ports)};`
      );
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(injected);
      return;
    }

    res.writeHead(404);
    res.end('Not found');
  });

  await new Promise((resolve, reject) => {
    mainServer.once('error', reject);
    mainServer.listen(basePort, host, resolve);
  });
  const mainAddr = mainServer.address();
  const mainPort = typeof mainAddr === 'object' && mainAddr ? mainAddr.port : basePort;
  servers.unshift(mainServer);

  return {
    baseUrl: `http://localhost:${mainPort}`,
    ports,
    receivedLog,
    async close() {
      await Promise.all(
        servers.map(
          (s) =>
            new Promise((resolve) => {
              s.close(() => resolve());
            })
        )
      );
    },
  };
}

// Run when invoked directly via `node demo-site/server.mjs` or `npm run demo`
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  startDemoServers({ basePort: 4100 })
    .then(({ baseUrl, ports }) => {
      console.log(`LEAKLENS Demo Site running at ${baseUrl}`);
      console.log(`Demo v2 (adds 2 new trackers): ${baseUrl}/?v=2`);
      console.log('Simulated tracker hosts:');
      for (const [k, info] of Object.entries(ports)) {
        console.log(`  - ${k}: http://${info.host}:${info.port} (${info.role})`);
      }
    })
    .catch((err) => {
      console.error('Failed to start LEAKLENS demo site:', err);
      process.exit(1);
    });
}
