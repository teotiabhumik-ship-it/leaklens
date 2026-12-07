import crypto from 'node:crypto';
import { describe, it, expect } from 'vitest';
import {
  analyzeCanaryFlow,
  formatCanaryReachHeadline,
  generateCanaryPersona,
} from '../extension/src/features/canary-probes.js';
import { analyzeFingerprinting } from '../extension/src/features/fingerprinting.js';
import { analyzeKeystrokeAndReplay } from '../extension/src/features/replay-detector.js';
import { analyzeIdentitySync } from '../extension/src/features/identity-sync.js';

function sha256(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

describe('LEAKLENS 4 rule-based privacy detectors', () => {
  it('Detector 1 (Canary Multi-Field): traces email, phone, name, DOB, address, card-like number and formats per-field reach', async () => {
    const persona = generateCanaryPersona({
      email: 'trace-abcd1234@probe.invalid',
      phone: '+15550194821',
      name: 'Trace Canary4821',
      dob: '1992-07-14',
      address: '742 Probe Terrace',
      cardNumber: '4111112233445566',
    });

    const records = [
      // Phone reached 3 domains (in E.164, dashed, and SHA-256)
      {
        id: 'p1',
        time: 1000,
        method: 'POST',
        url: 'https://ads1.example/sync',
        headers: { 'Content-Type': 'application/json' },
        bodyText: JSON.stringify({ phone: '(555) 019-4821' }),
      },
      {
        id: 'p2',
        time: 1100,
        method: 'POST',
        url: 'https://ads2.example/sync',
        headers: { 'Content-Type': 'application/json' },
        bodyText: JSON.stringify({ ph_hash: sha256('5550194821') }),
      },
      {
        id: 'p3',
        time: 1200,
        method: 'GET',
        url: 'https://ads3.example/p?ph=555-019-4821',
        headers: {},
      },
      // DOB reached 1 domain (US format 07/14/1992)
      {
        id: 'd1',
        time: 1300,
        method: 'POST',
        url: 'https://broker.example/profile',
        headers: { 'Content-Type': 'application/json' },
        bodyText: JSON.stringify({ dob: '07/14/1992' }),
      },
      // Card-like number + address + name sent to 1 domain
      {
        id: 'c1',
        time: 1400,
        method: 'POST',
        url: 'https://risk.example/check',
        headers: { 'Content-Type': 'application/json' },
        bodyText: JSON.stringify({
          cc: '4111-1122-3344-5566',
          addr: '742 Probe Terrace',
          customer: 'Trace Canary4821',
        }),
      },
    ];

    const res = await analyzeCanaryFlow(records, persona);
    expect(res.findings.some((f) => f.canaryType === 'phone')).toBe(true);
    expect(res.findings.some((f) => f.canaryType === 'dob')).toBe(true);
    expect(res.findings.some((f) => f.canaryType === 'cardNumber')).toBe(true);
    expect(res.findings.some((f) => f.canaryType === 'address')).toBe(true);
    expect(res.findings.some((f) => f.canaryType === 'name')).toBe(true);

    // Verify exact headline format for phone (3) and DOB (1)
    expect(
      formatCanaryReachHeadline([
        { domain: 'ads1.example', party: 'third', canaryType: 'phone' },
        { domain: 'ads2.example', party: 'third', canaryType: 'phone' },
        { domain: 'ads3.example', party: 'third', canaryType: 'phone' },
        { domain: 'broker.example', party: 'third', canaryType: 'dob' },
      ])
    ).toBe('Your phone number reached 3 domains, your DOB reached 1.');
  });

  it('Detector 2 (Fingerprinting): flags third-party scripts calling 3+ APIs and ignores <3 or first-party', () => {
    const events = [
      // First-party calling 4 APIs -> ignored
      { api: 'canvas_toDataURL', scriptUrl: 'https://shop.test/app.js', time: 100 },
      { api: 'webgl_renderer', scriptUrl: 'https://shop.test/app.js', time: 101 },
      { api: 'audio_context', scriptUrl: 'https://shop.test/app.js', time: 102 },
      { api: 'screen_size', scriptUrl: 'https://shop.test/app.js', time: 103 },
      // Third-party calling only 2 APIs -> not flagged
      { api: 'navigator_props', scriptUrl: 'https://benign.cdn/metrics.js', time: 200 },
      { api: 'screen_size', scriptUrl: 'https://benign.cdn/metrics.js', time: 201 },
      // Third-party calling 4 APIs -> flagged with scriptUrl evidence
      { api: 'canvas_toDataURL', scriptUrl: 'https://fp.ads-vendor.net/fp.js', time: 300 },
      { api: 'webgl_renderer', scriptUrl: 'https://fp.ads-vendor.net/fp.js', time: 301 },
      { api: 'audio_context', scriptUrl: 'https://fp.ads-vendor.net/fp.js', time: 302 },
      { api: 'font_enumeration', scriptUrl: 'https://fp.ads-vendor.net/fp.js', time: 303 },
    ];

    const res = analyzeFingerprinting(events, { firstPartyUrl: 'https://shop.test' });
    expect(res.flaggedCount).toBe(1);
    expect(res.findings[0].scriptUrl).toBe('https://fp.ads-vendor.net/fp.js');
    expect(res.findings[0].distinctApiCount).toBe(4);
    expect(res.findings[0].apisUsed).toEqual([
      'audio_context',
      'canvas_toDataURL',
      'font_enumeration',
      'webgl_renderer',
    ]);
  });

  it('Detector 3 (Keystroke & Replay): detects third-party input listeners, DOM-mutation streaming, and proven pre-submit canary capture', () => {
    const res = analyzeKeystrokeAndReplay(
      {
        listenerEvents: [
          {
            eventType: 'keydown',
            targetTag: 'input',
            scriptUrl: 'https://script.hotjar.com/modules.js',
            time: 100,
          },
          // First-party input listener -> ignored
          {
            eventType: 'input',
            targetTag: 'input',
            scriptUrl: 'https://shop.test/validate.js',
            time: 105,
          },
        ],
        mutationEvents: [{ time: 200 }],
        records: [
          { id: 'r1', time: 350, method: 'POST', url: 'https://in.hotjar.com/api/v2/client/sites/1/recording' },
          { id: 'r2', time: 400, method: 'POST', url: 'https://replay-custom.example/stream' },
          { id: 'r3', time: 450, method: 'POST', url: 'https://replay-custom.example/stream' },
        ],
        canaryFindings: [
          {
            domain: 'hotjar.com',
            company: 'Hotjar',
            category: 'session_replay',
            party: 'third',
            canaryType: 'email',
            phase: 'while_typing',
            time: 350,
            matchedVariant: { kind: 'keystroke_capture' },
          },
        ],
        markers: [
          { name: 'typing_started', time: 150 },
          { name: 'submit_clicked', time: 900 },
        ],
      },
      { firstPartyUrl: 'https://shop.test' }
    );

    expect(res.hasProvenKeystrokeLeak).toBe(true);
    expect(res.findings.some((f) => f.rule === 'third_party_input_listener' && f.domain === 'hotjar.com')).toBe(true);
    expect(res.findings.some((f) => f.rule === 'canary_captured_while_typing' && f.proofConfirmed)).toBe(true);
    expect(res.findings.some((f) => f.rule === 'dom_mutation_streaming' && f.domain === 'replay-custom.example')).toBe(true);
  });

  it('Detector 4 (Identity Sync): detects cookie/storage ID syncing across 2+ third parties, 1x1 pixels, and CNAME cloaking', () => {
    const sharedTrackingId = 'uid_9f8a7b6c5d4e3f2a';
    const res = analyzeIdentitySync(
      {
        records: [
          {
            id: 'c1',
            url: 'https://shop.test/home',
            cookies: { _uid_sync: sharedTrackingId },
          },
          {
            id: 's1',
            url: `https://adpartner1.net/match?partner_uid=${sharedTrackingId}`,
            resourceType: 'Image',
          },
          {
            id: 's2',
            url: `https://adpartner2.org/pixel.gif?cid=${sharedTrackingId}`,
            resourceType: 'Image',
          },
        ],
        storageItems: [{ key: 'local_sync_id', value: sharedTrackingId }],
        cnameMap: {
          'metrics.shop.test': 'shop.omtrdc.net',
          'cdn.shop.test': 'origin-cdn.shop.test', // same-party -> ignored
        },
      },
      { firstPartyUrl: 'https://shop.test' }
    );

    expect(res.findings.some((f) => f.rule === 'cookie_storage_sync' && f.domains.length === 2)).toBe(true);
    expect(res.findings.some((f) => f.rule === 'tracking_pixel_1x1' && f.domain === 'adpartner1.net')).toBe(true);
    expect(res.findings.some((f) => f.rule === 'tracking_pixel_1x1' && f.domain === 'adpartner2.org')).toBe(true);
    expect(
      res.findings.some(
        (f) => f.rule === 'cname_cloaking' && f.cloakedSubdomain === 'metrics.shop.test' && f.domain === 'omtrdc.net'
      )
    ).toBe(true);
    expect(res.findings.some((f) => f.cloakedSubdomain === 'cdn.shop.test')).toBe(false);
  });
});
