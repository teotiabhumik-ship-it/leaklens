import crypto from 'node:crypto';
import http from 'node:http';
import zlib from 'node:zlib';
import { describe, it, expect } from 'vitest';
import { startDemoServers } from '../demo-site/server.mjs';
import { buildVariants } from '../extension/src/engine/variants.js';
import { matchRequests } from '../extension/src/engine/matcher.js';
import { buildTimeline } from '../extension/src/engine/timeline.js';
import { buildSummary } from '../extension/src/engine/summary.js';
import { compareConsentChoices, compareScans } from '../extension/src/engine/diff.js';

function hashHex(alg, val) {
  return crypto.createHash(alg).update(val, 'utf8').digest('hex');
}

function sendHttp(url, method = 'GET', headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

describe('LEAKLENS local demo-site server and planted leak verification', () => {
  it('serves demo HTML/JS and verifies every planted leak, ignores control, tests Rejected consent, and diffs ?v=2', async () => {
    const demo = await startDemoServers({ basePort: 0 });

    try {
      // 1. Verify HTML & JS endpoints serve cleanly
      const pageRes = await sendHttp(`${demo.baseUrl}/?v=2`);
      expect(pageRes.status).toBe(200);
      expect(pageRes.body).toContain('LEAKLENS_DEMO_ENDPOINTS');
      expect(pageRes.body).toContain('Weekly Dispatch Newsletter');

      const jsRes = await sendHttp(`${demo.baseUrl}/demo.js`);
      expect(jsRes.status).toBe(200);
      expect(jsRes.body).toContain('newsletter-form');

      // 2. Simulate realistic CDP captured records produced by the demo script
      const email = 'trace-demo1234@probe.invalid';
      const normalized = email.toLowerCase();
      const sha256 = hashHex('sha256', normalized);
      const md5 = hashHex('md5', normalized);
      const t0 = 1_700_000_000_000;

      // Actually hit live demo tracker servers via 127.0.0.1 + Host header so Windows DNS quirks don't block *.localhost
      await sendHttp(
        `http://127.0.0.1:${demo.ports.tracker1.port}/pixel.gif?email=${encodeURIComponent(email)}`,
        'GET',
        { Host: `${demo.ports.tracker1.host}:${demo.ports.tracker1.port}` }
      );
      await sendHttp(
        `http://127.0.0.1:${demo.ports.control.port}/ping?campaign=spring_dispatch&v=1`,
        'GET',
        { Host: `${demo.ports.control.host}:${demo.ports.control.port}` }
      );
      expect(demo.receivedLog.some((e) => e.tracker === 'tracker1')).toBe(true);
      expect(demo.receivedLog.some((e) => e.tracker === 'control')).toBe(true);

      const gzippedPayload = zlib.gzipSync(
        Buffer.from(JSON.stringify({ event: 'blur_sync', email_sha256: sha256 }), 'utf8')
      );

      const v1AcceptedRecords = [
        // Control (NO email) -> must NOT be flagged
        {
          id: 'ctrl-1',
          time: t0 + 100,
          method: 'GET',
          url: `http://${demo.ports.control.host}:${demo.ports.control.port}/ping?campaign=spring_dispatch&v=1`,
          headers: {},
        },
        // Leak 6: keystroke-by-keystroke while typing
        {
          id: 'leak-6',
          time: t0 + 600,
          method: 'POST',
          url: `http://${demo.ports.tracker6.host}:${demo.ports.tracker6.port}/replay`,
          headers: { 'Content-Type': 'application/json' },
          bodyText: JSON.stringify({ event: 'keystroke', buffer: email.slice(0, 10) }),
        },
        // Leak 1: Raw email in query string on blur
        {
          id: 'leak-1',
          time: t0 + 1500,
          method: 'GET',
          url: `http://${demo.ports.tracker1.host}:${demo.ports.tracker1.port}/pixel.gif?email=${encodeURIComponent(email)}&src=blur`,
          headers: {},
        },
        // Leak 2: SHA-256 in JSON POST on blur
        {
          id: 'leak-2',
          time: t0 + 1520,
          method: 'POST',
          url: `http://${demo.ports.tracker2.host}:${demo.ports.tracker2.port}/collect`,
          headers: { 'Content-Type': 'application/json' },
          bodyText: JSON.stringify({ event: 'email_blur', email_sha256: sha256 }),
        },
        // Leak 3: MD5 inside Base64 in form-urlencoded POST
        {
          id: 'leak-3',
          time: t0 + 1540,
          method: 'POST',
          url: `http://${demo.ports.tracker3.host}:${demo.ports.tracker3.port}/form`,
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          bodyText: new URLSearchParams({
            payload: Buffer.from(`uid=${md5}&flow=newsletter`, 'utf8').toString('base64'),
          }).toString(),
        },
        // Leak 4: gzip-compressed body
        {
          id: 'leak-4',
          time: t0 + 1560,
          method: 'POST',
          url: `http://${demo.ports.tracker4.host}:${demo.ports.tracker4.port}/ingest`,
          headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' },
          bodyBase64: gzippedPayload.toString('base64'),
        },
        // Leak 5: WebSocket frame
        {
          id: 'leak-5',
          time: t0 + 1580,
          method: 'WS',
          url: `ws://${demo.ports.tracker5.host}:${demo.ports.tracker5.port}/ws`,
          headers: {},
          bodyText: JSON.stringify({ type: 'identify', email }),
        },
        // Benign first-party submit -> classified as 'first', NOT third-party leak
        {
          id: 'first-submit',
          time: t0 + 3500,
          method: 'POST',
          url: `${demo.baseUrl}/api/subscribe`,
          headers: { 'Content-Type': 'application/json' },
          bodyText: JSON.stringify({ email }),
        },
      ];

      const markers = [
        { name: 'field_focus', time: t0 + 100 },
        { name: 'typing_started', time: t0 + 300 },
        { name: 'typing_finished', time: t0 + 900 },
        { name: 'field_blur', time: t0 + 1450 },
        { name: 'submit_clicked', time: t0 + 3450 },
      ];

      const variants = buildVariants(email);
      const matchesV1 = await matchRequests(v1AcceptedRecords, variants, {
        email,
        detectPrefixes: true,
      });
      const timelineV1 = buildTimeline(matchesV1, markers);
      const summaryV1 = buildSummary(timelineV1, { firstPartyUrl: demo.baseUrl });

      // All 6 planted third-party leaks detected, control NOT flagged, first-party is 'info'
      expect(summaryV1.distinctThirdPartyDomainCount).toBe(6);
      expect(summaryV1.thirdPartyDomains.sort()).toEqual([
        'tracker1.localhost',
        'tracker2.localhost',
        'tracker3.localhost',
        'tracker4.localhost',
        'tracker5.localhost',
        'tracker6.localhost',
      ]);
      expect(summaryV1.thirdPartyDomains).not.toContain('control.localhost');

      const byDomain = Object.fromEntries(
        summaryV1.findings.filter((f) => f.party === 'third').map((f) => [f.domain, f])
      );
      expect(byDomain['tracker1.localhost'].form).toBe('raw');
      expect(byDomain['tracker1.localhost'].phase).toBe('after_leaving_field_before_submit');
      expect(byDomain['tracker2.localhost'].form).toBe('hashed');
      expect(byDomain['tracker3.localhost'].form).toBe('hashed');
      expect(byDomain['tracker4.localhost'].form).toBe('hashed');
      expect(byDomain['tracker5.localhost'].form).toBe('raw');
      expect(byDomain['tracker6.localhost'].form).toBe('keystroke');
      expect(byDomain['tracker6.localhost'].phase).toBe('while_typing');

      // 3. Rejected consent simulation leaves only 2 active leaks (tracker1 + tracker2) + control
      const rejectedRecords = v1AcceptedRecords.filter((r) =>
        ['ctrl-1', 'leak-1', 'leak-2', 'first-submit'].includes(r.id)
      );
      const matchesRejected = await matchRequests(rejectedRecords, variants, { email });
      const summaryRejected = buildSummary(buildTimeline(matchesRejected, markers), {
        firstPartyUrl: demo.baseUrl,
      });
      expect(summaryRejected.distinctThirdPartyDomainCount).toBe(2);
      const consentDiff = compareConsentChoices(
        { origin: demo.baseUrl, findings: summaryV1.findings },
        { origin: demo.baseUrl, findings: summaryRejected.findings }
      );
      expect(consentDiff.headline).toBe('Rejecting cookies still sent data to 2 domains.');

      // 4. v2 (?v=2) adds pixelbook.localhost and idgraph.localhost -> diff shows exact 2 new destinations
      const v2Records = [
        ...v1AcceptedRecords,
        {
          id: 'v2-pixelbook',
          time: t0 + 1600,
          method: 'POST',
          url: `http://${demo.ports.pixelbook.host}:${demo.ports.pixelbook.port}/v2/pixel`,
          headers: { 'Content-Type': 'application/json' },
          bodyText: JSON.stringify({ v: 2, uid_hash: sha256 }),
        },
        {
          id: 'v2-idgraph',
          time: t0 + 3600,
          method: 'POST',
          url: `http://${demo.ports.idgraph.host}:${demo.ports.idgraph.port}/v2/sync?hash=${sha256}`,
          headers: { 'Content-Type': 'application/json' },
          bodyText: JSON.stringify({ event: 'submit', hash: sha256 }),
        },
      ];
      const matchesV2 = await matchRequests(v2Records, variants, { email, detectPrefixes: true });
      const summaryV2 = buildSummary(buildTimeline(matchesV2, markers), {
        firstPartyUrl: `${demo.baseUrl}/?v=2`,
      });
      expect(summaryV2.distinctThirdPartyDomainCount).toBe(8);

      const scanDiff = compareScans(
        { startedAt: t0, findings: summaryV1.findings },
        { startedAt: t0 + 60_000, findings: summaryV2.findings }
      );
      expect(scanDiff.newDestinations.map((d) => d.domain)).toEqual([
        'idgraph.localhost',
        'pixelbook.localhost',
      ]);
      expect(scanDiff.removedDestinations).toEqual([]);
      expect(scanDiff.changedFormats).toEqual([]);
    } finally {
      await demo.close();
    }
  });
});
