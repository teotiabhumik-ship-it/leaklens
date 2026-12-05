import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { extractRegistrableDomain } from '../extension/src/engine/classify.js';
import { diffScans } from '../extension/src/engine/diff.js';
import { matchRequests } from '../extension/src/engine/matcher.js';
import { buildSummary } from '../extension/src/engine/summary.js';
import { buildVariants, hashString } from '../extension/src/engine/variants.js';

describe('LEAKLENS plain-JS engine (variants, decoders, matcher)', () => {
  it('builds 300 to 600 deduplicated variants across hashes, encodings, chains, and normalizations', () => {
    const email = ' Alice.Smith+promo@gmail.com ';
    const variants = buildVariants(email, { includePartials: true });

    expect(variants.length).toBeGreaterThanOrEqual(300);
    expect(variants.length).toBeLessThanOrEqual(600);

    for (const v of variants) {
      expect(typeof v.label).toBe('string');
      expect(typeof v.value).toBe('string');
      expect(typeof v.kind).toBe('string');
      expect(Array.isArray(v.chain)).toBe(true);
    }

    // Deduplication preserves all labels that produced an identical value (e.g. hex vs url(hex)).
    const sha256Hex = hashString('sha256', email.trim().toLowerCase());
    const shaEntry = variants.find((v) => v.value === sha256Hex);
    expect(shaEntry).toBeDefined();
    expect(shaEntry.labels.some((l) => l.includes('/ hex'))).toBe(true);
    expect(shaEntry.labels.some((l) => l.includes('/ url(hex)'))).toBe(true);

    // Chained hashes at depth 2: md5(sha256(x))
    const chainedMd5OfSha256 = hashString('md5', sha256Hex);
    expect(variants.some((v) => v.value === chainedMd5OfSha256)).toBe(true);

    // Low-confidence partial identifiers present when enabled
    expect(variants.some((v) => v.kind === 'partial_identifier' && v.value === 'gmail.com')).toBe(true);
  });

  it('detects all 6 hidden leak vectors: raw query, JSON SHA-256, form base64(MD5), gzip body, cookie, and WebSocket frame', async () => {
    const email = 'trace-abc12345@probe.invalid';
    const variants = buildVariants(email);

    const sha256Hex = hashString('sha256', email);
    const md5Hex = hashString('md5', email);
    const sha512Hex = hashString('sha512', email);
    const md5InsideBase64 = Buffer.from(md5Hex, 'utf8').toString('base64');
    const gzippedJson = zlib
      .gzipSync(JSON.stringify({ nested: { contact_sha256: sha256Hex } }))
      .toString('base64');

    const records = [
      // 1. Raw query parameter
      {
        id: 'req-raw-query',
        time: 1000,
        method: 'GET',
        url: `https://tracker1.test/pixel?em=${encodeURIComponent(email)}`,
        headers: {},
        cookies: {},
      },
      // 2. SHA-256 in JSON body
      {
        id: 'req-json-sha256',
        time: 1100,
        method: 'POST',
        url: 'https://tracker2.test/events',
        headers: { 'Content-Type': 'application/json' },
        bodyText: JSON.stringify({ user: { email_sha256: sha256Hex.toUpperCase() } }),
      },
      // 3. MD5 inside Base64 inside a form-urlencoded field
      {
        id: 'req-form-b64-md5',
        time: 1200,
        method: 'POST',
        url: 'https://tracker3.test/collect',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        bodyText: `site=shop&payload=${encodeURIComponent(md5InsideBase64)}`,
      },
      // 4. Gzipped body
      {
        id: 'req-gzip-body',
        time: 1300,
        method: 'POST',
        url: 'https://tracker4.test/batch',
        headers: { 'Content-Encoding': 'gzip', 'Content-Type': 'application/json' },
        bodyBase64: gzippedJson,
      },
      // 5. Cookie
      {
        id: 'req-cookie',
        time: 1400,
        method: 'GET',
        url: 'https://tracker5.test/sync',
        headers: { Cookie: `uid_hash=${sha512Hex}` },
        cookies: { uid_hash: sha512Hex },
      },
      // 6. WebSocket frame
      {
        id: 'req-ws',
        time: 1500,
        method: 'WS',
        resourceType: 'WebSocket',
        url: 'wss://socket6.test/live',
        headers: {},
        bodyText: JSON.stringify({ event: 'blur', target: email }),
      },
    ];

    const findings = await matchRequests(records, variants);

    const byReq = new Map(findings.map((f) => [f.requestId, f]));
    expect(byReq.get('req-raw-query')?.location).toBe('url_query');
    expect(byReq.get('req-raw-query')?.fieldName).toBe('em');
    expect(byReq.get('req-raw-query')?.confidence).toBe('high');

    expect(byReq.get('req-json-sha256')?.location).toBe('body');
    expect(byReq.get('req-json-sha256')?.fieldName).toBe('user.email_sha256');

    expect(byReq.get('req-form-b64-md5')?.location).toBe('body');
    expect(byReq.get('req-form-b64-md5')?.fieldName).toBe('payload');
    expect(byReq.get('req-form-b64-md5')?.matchedVariant.label).toContain('md5');

    expect(byReq.get('req-gzip-body')?.location).toBe('body');
    expect(byReq.get('req-gzip-body')?.fieldName).toBe('nested.contact_sha256');

    expect(byReq.get('req-cookie')?.location).toBe('cookie');
    expect(byReq.get('req-cookie')?.fieldName).toBe('uid_hash');

    expect(byReq.get('req-ws')?.location).toBe('websocket');
    expect(byReq.get('req-ws')?.fieldName).toBe('target');
  });

  it('rejects random hex strings, enforces base64 case sensitivity, detects keystroke prefixes, and parses multipart', async () => {
    const email = 'trace-zz998877@probe.invalid';
    const variants = buildVariants(email);

    const randomHex32 = crypto.randomBytes(16).toString('hex');
    const randomHex64 = crypto.randomBytes(32).toString('hex');
    const sha256B64 = Buffer.from(hashString('sha256', email), 'hex').toString('base64');
    // Flip case in base64 -> represents completely different bytes, must NOT match
    const wrongCaseB64 = sha256B64
      .split('')
      .map((ch) => (ch >= 'A' && ch <= 'Z' ? ch.toLowerCase() : ch >= 'a' && ch <= 'z' ? ch.toUpperCase() : ch))
      .join('');

    const negativeRecords = [
      {
        id: 'clean-random-hex',
        time: 2000,
        method: 'POST',
        url: `https://clean.test/api?token=${randomHex32}`,
        headers: { 'Content-Type': 'application/json', Cookie: `sid=${randomHex64}` },
        bodyText: JSON.stringify({ traceId: randomHex64, badB64: wrongCaseB64 }),
      },
    ];

    expect(await matchRequests(negativeRecords, variants)).toEqual([]);

    // Progressive keystroke prefixes across separate requests + multipart body + duplicate value dedup
    const prefixFindings = await matchRequests(
      [
        {
          id: 'prefix-1',
          time: 2100,
          method: 'POST',
          url: 'https://replay.test/k1',
          bodyText: JSON.stringify({ typed: email.slice(0, 8) }),
        },
        {
          id: 'multipart-1',
          time: 2200,
          method: 'POST',
          url: 'https://forms.test/upload',
          headers: { 'Content-Type': 'multipart/form-data; boundary=BOUND123' },
          bodyText: `--BOUND123\r\nContent-Disposition: form-data; name="contact"\r\n\r\n${email}\r\n--BOUND123--\r\n`,
        },
      ],
      variants,
      { email, detectPrefixes: true }
    );

    expect(prefixFindings.some((f) => f.requestId === 'prefix-1' && f.matchedVariant.kind === 'keystroke_capture' && f.confidence === 'medium')).toBe(true);
    expect(prefixFindings.some((f) => f.requestId === 'multipart-1' && f.fieldName === 'contact')).toBe(true);
  });

  it('extracts registrable domains via tldts, diffs scans, and validates MV3 manifest', () => {
    expect(extractRegistrableDomain('https://stats.g.doubleclick.net/r')).toBe('doubleclick.net');
    expect(buildSummary({ findings: [{ domain: 'facebook.com', party: 'third' }] }).distinctThirdPartyDomainCount).toBe(1);
    expect(diffScans(['google-analytics.com'], ['google-analytics.com', 'facebook.com'])).toEqual({
      added: ['facebook.com'],
      removed: [],
    });

    const manifest = JSON.parse(fs.readFileSync(path.resolve('extension/manifest.json'), 'utf8'));
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.host_permissions).toBeUndefined();
  });
});
