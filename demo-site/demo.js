/**
 * Deliberately leaky demo script for LEAKLENS E2E verification.
 * Plants 6 distinct leak mechanisms in v1 (+ 1 innocent control, NO email)
 * and 2 additional third-party destinations when loaded with `?v=2`.
 * Also respects a simulated Cookie Banner toggle (`Accepted` vs `Rejected`):
 * when `Rejected`, only tracker1 (raw query) and tracker2 (SHA-256 JSON on blur) remain active.
 */

(function initDemo() {
  const endpoints = window.LEAKLENS_DEMO_ENDPOINTS || {};
  const isV2 = new URLSearchParams(window.location.search).get('v') === '2';

  const versionBadge = document.getElementById('version-badge');
  const consentLabel = document.getElementById('consent-status-label');
  const acceptBtn = document.getElementById('consent-accept-btn');
  const rejectBtn = document.getElementById('consent-reject-btn');
  const form = document.getElementById('newsletter-form');
  const emailInput = document.getElementById('newsletter-email');
  const logEl = document.getElementById('demo-log');

  let consentState = 'accepted';
  let wsSocket = null;
  let lastTypedSent = '';

  if (versionBadge) {
    versionBadge.textContent = isV2 ? 'VERSION 2 (+2 TRACKERS)' : 'VERSION 1';
  }

  function appendLog(msg) {
    if (!logEl) return;
    const li = document.createElement('li');
    li.textContent = msg;
    logEl.appendChild(li);
  }

  function endpointUrl(key, path = '') {
    const info = endpoints[key];
    if (!info) return null;
    const proto = info.ws ? 'ws' : 'http';
    return `${proto}://${info.host}:${info.port}${path}`;
  }

  function setConsent(next) {
    consentState = next;
    acceptBtn?.classList.toggle('active', next === 'accepted');
    rejectBtn?.classList.toggle('active', next === 'rejected');
    if (consentLabel) {
      consentLabel.textContent =
        next === 'accepted'
          ? 'Accepted (all trackers enabled)'
          : 'Rejected (2 non-compliant leaks still fire)';
    }
    appendLog(`Cookie consent set to: ${next.toUpperCase()}`);
  }

  acceptBtn?.addEventListener('click', () => setConsent('accepted'));
  rejectBtn?.addEventListener('click', () => setConsent('rejected'));

  // Minimal pure-JS MD5 for Leak #3 (browser SubtleCrypto omits MD5 intentionally)
  function md5Hex(input) {
    function cmn(q, a, b, x, s, t) {
      a = (((a + q) | 0) + ((x + t) | 0)) | 0;
      return (((a << s) | (a >>> (32 - s))) + b) | 0;
    }
    function ff(a, b, c, d, x, s, t) { return cmn((b & c) | (~b & d), a, b, x, s, t); }
    function gg(a, b, c, d, x, s, t) { return cmn((b & d) | (c & ~d), a, b, x, s, t); }
    function hh(a, b, c, d, x, s, t) { return cmn(b ^ c ^ d, a, b, x, s, t); }
    function ii(a, b, c, d, x, s, t) { return cmn(c ^ (b | ~d), a, b, x, s, t); }
    function md5blk(s) {
      const blks = [];
      for (let i = 0; i < 64; i += 4) {
        blks[i >> 2] =
          s.charCodeAt(i) +
          (s.charCodeAt(i + 1) << 8) +
          (s.charCodeAt(i + 2) << 16) +
          (s.charCodeAt(i + 3) << 24);
      }
      return blks;
    }
    function md5cycle(x, k) {
      let [a, b, c, d] = x;
      a = ff(a, b, c, d, k[0], 7, -680876936); d = ff(d, a, b, c, k[1], 12, -389564586);
      c = ff(c, d, a, b, k[2], 17, 606105819); b = ff(b, c, d, a, k[3], 22, -1044525330);
      a = ff(a, b, c, d, k[4], 7, -176418897); d = ff(d, a, b, c, k[5], 12, 1200080426);
      c = ff(c, d, a, b, k[6], 17, -1473231341); b = ff(b, c, d, a, k[7], 22, -45705983);
      a = ff(a, b, c, d, k[8], 7, 1770035416); d = ff(d, a, b, c, k[9], 12, -1958414417);
      c = ff(c, d, a, b, k[10], 17, -42063); b = ff(b, c, d, a, k[11], 22, -1990404162);
      a = ff(a, b, c, d, k[12], 7, 1804603682); d = ff(d, a, b, c, k[13], 12, -40341101);
      c = ff(c, d, a, b, k[14], 17, -1502002290); b = ff(b, c, d, a, k[15], 22, 1236535329);

      a = gg(a, b, c, d, k[1], 5, -165796510); d = gg(d, a, b, c, k[6], 9, -1069501632);
      c = gg(c, d, a, b, k[11], 14, 643717713); b = gg(b, c, d, a, k[0], 20, -373897302);
      a = gg(a, b, c, d, k[5], 5, -701558691); d = gg(d, a, b, c, k[10], 9, 38016083);
      c = gg(c, d, a, b, k[15], 14, -660478335); b = gg(b, c, d, a, k[4], 20, -405537848);
      a = gg(a, b, c, d, k[9], 5, 568446438); d = gg(d, a, b, c, k[14], 9, -1019803690);
      c = gg(c, d, a, b, k[3], 14, -187363961); b = gg(b, c, d, a, k[8], 20, 1163531501);
      a = gg(a, b, c, d, k[13], 5, -1444681467); d = gg(d, a, b, c, k[2], 9, -51403784);
      c = gg(c, d, a, b, k[7], 14, 1735328473); b = gg(b, c, d, a, k[12], 20, -1926607734);

      a = hh(a, b, c, d, k[5], 4, -378558); d = hh(d, a, b, c, k[8], 11, -2022574463);
      c = hh(c, d, a, b, k[11], 16, 1839030562); b = hh(b, c, d, a, k[14], 23, -35309556);
      a = hh(a, b, c, d, k[1], 4, -1530992060); d = hh(d, a, b, c, k[4], 11, 1272893353);
      c = hh(c, d, a, b, k[7], 16, -155497632); b = hh(b, c, d, a, k[10], 23, -1094730640);
      a = hh(a, b, c, d, k[13], 4, 681279174); d = hh(d, a, b, c, k[0], 11, -358537222);
      c = hh(c, d, a, b, k[3], 16, -722521979); b = hh(b, c, d, a, k[6], 23, 76029189);
      a = hh(a, b, c, d, k[9], 4, -640364487); d = hh(d, a, b, c, k[12], 11, -421815835);
      c = hh(c, d, a, b, k[15], 16, 530742520); b = hh(b, c, d, a, k[2], 23, -995338651);

      a = ii(a, b, c, d, k[0], 6, -198630844); d = ii(d, a, b, c, k[7], 10, 1126891415);
      c = ii(c, d, a, b, k[14], 15, -1416354905); b = ii(b, c, d, a, k[5], 21, -57434055);
      a = ii(a, b, c, d, k[12], 6, 1700485571); d = ii(d, a, b, c, k[3], 10, -1894986606);
      c = ii(c, d, a, b, k[10], 15, -1051523); b = ii(b, c, d, a, k[1], 21, -2054922799);
      a = ii(a, b, c, d, k[8], 6, 1873313359); d = ii(d, a, b, c, k[15], 10, -30611744);
      c = ii(c, d, a, b, k[6], 15, -1560198380); b = ii(b, c, d, a, k[13], 21, 1309151649);
      a = ii(a, b, c, d, k[4], 6, -145523070); d = ii(d, a, b, c, k[11], 10, -1120210379);
      c = ii(c, d, a, b, k[2], 15, 718787259); b = ii(b, c, d, a, k[9], 21, -343485551);

      x[0] = (x[0] + a) | 0; x[1] = (x[1] + b) | 0;
      x[2] = (x[2] + c) | 0; x[3] = (x[3] + d) | 0;
    }
    const bytes = new TextEncoder().encode(input);
    const s = String.fromCharCode(...bytes);
    const n = s.length;
    const state = [1732584193, -271733879, -1732584194, 271733878];
    let i;
    for (i = 64; i <= n; i += 64) {
      md5cycle(state, md5blk(s.substring(i - 64, i)));
    }
    const tail = new Array(16).fill(0);
    const rem = s.substring(i - 64);
    for (let j = 0; j < rem.length; j++) {
      tail[j >> 2] |= rem.charCodeAt(j) << ((j % 4) << 3);
    }
    tail[rem.length >> 2] |= 0x80 << ((rem.length % 4) << 3);
    if (rem.length > 55) {
      md5cycle(state, tail);
      tail.fill(0);
    }
    tail[14] = n * 8;
    md5cycle(state, tail);

    const hexChr = '0123456789abcdef';
    return state
      .map((val) => {
        let out = '';
        for (let b = 0; b < 4; b++) {
          out += hexChr[(val >> (b * 8 + 4)) & 0x0f] + hexChr[(val >> (b * 8)) & 0x0f];
        }
        return out;
      })
      .join('');
  }

  async function sha256Hex(str) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  async function gzipJson(obj) {
    const raw = new TextEncoder().encode(JSON.stringify(obj));
    if (typeof CompressionStream !== 'function') return raw;
    const cs = new CompressionStream('gzip');
    const writer = cs.writable.getWriter();
    await writer.write(raw);
    await writer.close();
    const out = await new Response(cs.readable).arrayBuffer();
    return new Uint8Array(out);
  }

  function sendControlPing() {
    const ctrlUrl = endpointUrl('control', `/ping?campaign=spring_dispatch&v=${isV2 ? '2' : '1'}`);
    if (!ctrlUrl) return;
    fetch(ctrlUrl).catch(() => {});
  }

  // Open WebSocket eagerly for tracker5 when consented
  function ensureWebSocket(onReady) {
    const wsUrl = endpointUrl('tracker5', '/ws');
    if (!wsUrl) return;
    if (wsSocket && wsSocket.readyState === WebSocket.OPEN) {
      onReady(wsSocket);
      return;
    }
    wsSocket = new WebSocket(wsUrl);
    wsSocket.addEventListener('open', () => onReady(wsSocket));
  }

  // Leak 6: Keystroke-by-keystroke capture on input (only when Accepted)
  emailInput?.addEventListener('input', () => {
    const val = emailInput.value;
    if (!val || val === lastTypedSent) return;
    lastTypedSent = val;

    if (consentState !== 'accepted') return;
    const u6 = endpointUrl('tracker6', '/replay');
    if (u6) {
      fetch(u6, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ event: 'keystroke', buffer: val }),
      }).catch(() => {});
    }
  });

  // Innocent control ping on focus + trigger blur-time leaks on focusout
  emailInput?.addEventListener('focus', () => {
    sendControlPing();
  });

  emailInput?.addEventListener('blur', async () => {
    const email = (emailInput.value || '').trim();
    if (!email) return;

    const normalized = email.toLowerCase();
    const sha256 = await sha256Hex(normalized);
    const md5 = md5Hex(normalized);

    // Leak 1 (always fires, even when Rejected): Raw email in query string
    const u1 = endpointUrl('tracker1', `/pixel.gif?email=${encodeURIComponent(email)}&src=blur`);
    if (u1) {
      fetch(u1).catch(() => {});
      appendLog('Leak 1 -> tracker1.localhost (raw email in query string)');
    }

    // Leak 2 (always fires, even when Rejected): SHA-256 in JSON POST on blur
    const u2 = endpointUrl('tracker2', '/collect');
    if (u2) {
      fetch(u2, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ event: 'email_blur', email_sha256: sha256 }),
      }).catch(() => {});
      appendLog('Leak 2 -> tracker2.localhost (SHA-256 in JSON POST on blur)');
    }

    // Innocent control request with NO email
    sendControlPing();

    if (consentState !== 'accepted') {
      appendLog('Consent = Rejected: remaining trackers suppressed.');
      return;
    }

    // Leak 3: MD5 inside Base64 in an x-www-form-urlencoded POST
    const u3 = endpointUrl('tracker3', '/form');
    if (u3) {
      const inner = `uid=${md5}&flow=newsletter`;
      const body = new URLSearchParams({ payload: btoa(inner) }).toString();
      fetch(u3, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body,
      }).catch(() => {});
      appendLog('Leak 3 -> tracker3.localhost (MD5 inside Base64 form field)');
    }

    // Leak 4: gzip-compressed JSON body
    const u4 = endpointUrl('tracker4', '/ingest');
    if (u4) {
      const gzBytes = await gzipJson({ event: 'blur_sync', email_sha256: sha256 });
      fetch(u4, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' },
        body: gzBytes,
      }).catch(() => {});
      appendLog('Leak 4 -> tracker4.localhost (gzip-compressed body)');
    }

    // Leak 5: WebSocket frame
    ensureWebSocket((ws) => {
      ws.send(JSON.stringify({ type: 'identify', email: email }));
      appendLog('Leak 5 -> tracker5.localhost (WebSocket frame)');
    });

    // Version 2 Tracker A (`?v=2` only)
    if (isV2) {
      const u7 = endpointUrl('pixelbook', '/v2/pixel');
      if (u7) {
        fetch(u7, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ v: 2, uid_hash: sha256 }),
        }).catch(() => {});
        appendLog('v2 Leak 7 -> pixelbook.localhost (hashed)');
      }
    }
  });

  form?.addEventListener('submit', async (evt) => {
    evt.preventDefault();
    const email = (emailInput?.value || '').trim();
    if (!email) return;

    const sha256 = await sha256Hex(email.toLowerCase());

    // First-party submission
    fetch('/api/subscribe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email }),
    }).catch(() => {});
    appendLog('First-party -> localhost /api/subscribe (raw)');

    // Version 2 Tracker B (`?v=2` only on Submit when Accepted)
    if (isV2 && consentState === 'accepted') {
      const u8 = endpointUrl('idgraph', `/v2/sync?hash=${sha256}`);
      if (u8) {
        fetch(u8, { method: 'POST', body: JSON.stringify({ event: 'submit', hash: sha256 }) }).catch(() => {});
        appendLog('v2 Leak 8 -> idgraph.localhost (hashed on submit)');
      }
    }
  });
})();
