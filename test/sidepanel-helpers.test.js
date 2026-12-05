import fs from 'node:fs';
import path from 'node:path';
import { describe, it, expect } from 'vitest';
import { buildTimeline } from '../extension/src/engine/timeline.js';
import {
  buildCurlCommand,
  buildTimelineTicks,
  computeCaseNumber,
  escapeHtml,
  extractMatchedSlice,
  formatCaseDate,
  formatFormatChip,
  formatPhaseLabel,
  formatTimeOffset,
  formatVariantDescription,
  redactHashPreview,
  splitHeadlineCountSegment,
  splitTextForHighlight,
} from '../extension/src/sidepanel/render-helpers.js';

describe('LEAKLENS Case File Side Panel UI helpers & security rules', () => {
  it('contains all 6 required screens in index.html and enforces Case File UI & a11y rules in CSS/JS', () => {
    const html = fs.readFileSync(path.resolve('extension/src/sidepanel/index.html'), 'utf8');
    for (const screen of ['start', 'live', 'report', 'evidence', 'history', 'settings']) {
      expect(html).toContain(`data-screen="${screen}"`);
    }
    expect(html).toContain('I own this site or have permission to test it.');
    expect(html).toContain('See where your site sends customer data.');
    expect(html).toContain('Copy as curl');

    const css = fs.readFileSync(path.resolve('extension/src/sidepanel/sidepanel.css'), 'utf8');
    expect(css).toContain('border-radius: 0');
    expect(css).toContain('1.5px solid');
    expect(css).toContain('min-height: 40px');
    expect(css).toContain(':focus-visible');
    expect(css).toContain('prefers-reduced-motion');

    // Enforce XSS protection rule: no innerHTML / outerHTML / insertAdjacentHTML in sidepanel.js code
    const js = fs.readFileSync(path.resolve('extension/src/sidepanel/sidepanel.js'), 'utf8');
    const codeOnly = js.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    expect(codeOnly).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
  });

  it('escapes malicious HTML injection strings and safely splits highlighted text', () => {
    const malicious = '<img src=x onerror="alert(1)"> & \'foo\'';
    expect(escapeHtml(malicious)).toBe(
      '&lt;img src=x onerror=&quot;alert(1)&quot;&gt; &amp; &#39;foo&#39;'
    );

    const segments = splitTextForHighlight(
      'https://ads.example/collect?uid=9f86d081884c7d65&src=form',
      '9f86d081884c7d65'
    );
    expect(segments).toEqual([
      { text: 'https://ads.example/collect?uid=', highlight: false },
      { text: '9f86d081884c7d65', highlight: true },
      { text: '&src=form', highlight: false },
    ]);
  });

  it('formats headlines with red-underline segments, variant descriptions, phases, and timeline ticks', () => {
    expect(
      splitHeadlineCountSegment(
        "Your site sent the customer's email, hashed, to 6 third-party domains before Submit."
      )
    ).toEqual({
      before: "Your site sent the customer's email, hashed, to ",
      countSegment: '6 third-party domains',
      after: ' before Submit.',
    });

    expect(formatVariantDescription({ label: 'hash / lowercase / sha256 / hex' })).toBe(
      'SHA-256 of lowercase email, hex'
    );
    expect(formatPhaseLabel('while_typing')).toBe('While typing');
    expect(formatPhaseLabel('after_leaving_field_before_submit')).toBe(
      'After leaving field, before Submit'
    );
    expect(formatFormatChip({ form: 'hashed' })).toBe('HASH');
    expect(formatTimeOffset(2200, 1000)).toBe('+1.2s');
    expect(redactHashPreview('...[[a1b2c3d4e5f67890]]...')).toBe('a1b2c3...7890');
    expect(extractMatchedSlice('uid=[[deadbeef]]&k=1')).toBe('deadbeef');
    expect(computeCaseNumber(3, { id: 'scan-3' })).toBe('CASE #LL-003');
    expect(formatCaseDate(new Date('2026-12-05T12:00:00Z').getTime())).toContain('2026');

    // Timeline phase inference + tick marks
    const tl = buildTimeline(
      [
        { requestId: 'r1', time: 1400, domain: 'ads.test', party: 'third', form: 'hashed' },
        { requestId: 'r2', time: 2600, domain: 'pixel.test', party: 'third', form: 'raw' },
        { requestId: 'r3', time: 4200, domain: 'crm.test', party: 'third', form: 'hashed' },
      ],
      [
        { name: 'typing_started', time: 1100 },
        { name: 'field_blur', time: 2200 },
        { name: 'submit_clicked', time: 4000 },
      ]
    );

    expect(tl.findings.map((f) => f.phase)).toEqual([
      'while_typing',
      'after_leaving_field_before_submit',
      'after_submit',
    ]);

    const ticks = buildTimelineTicks({
      startedAt: 1000,
      endedAt: 5000,
      markers: tl.markers,
      findings: tl.findings,
    });
    expect(ticks.durationLabel).toBe('+4.0s');
    expect(ticks.markerTicks.map((m) => m.shortCode)).toEqual(['T', 'B', 'S']);
    expect(ticks.leakTicks).toHaveLength(3);
  });

  it('builds safe Copy as curl commands without exposing discarded bodies', () => {
    const cmd = buildCurlCommand({
      method: 'POST',
      url: "https://tracker.example/collect?id=1'2",
      fieldName: 'email_hash',
    });
    expect(cmd).toContain('curl -i -X POST');
    expect(cmd).toContain("id=1'\\''2");
    expect(cmd).toContain('email_hash=<REDACTED_TEST_EMAIL_OR_HASH>');
  });
});
