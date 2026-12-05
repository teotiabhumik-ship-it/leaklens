import fs from 'node:fs';
import path from 'node:path';
import { describe, it, expect } from 'vitest';
import {
  buildAuditHtmlReport,
  buildExecutiveSummarySentences,
  buildExportFilename,
  buildExportableReport,
  redactLongHashes,
  serializeAuditJson,
} from '../extension/src/report/export.js';

describe('LEAKLENS company-ready HTML, JSON, and PDF export', () => {
  const sampleSha256 = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';
  const startedAt = new Date('2026-12-05T10:15:00Z').getTime();

  const sampleScan = {
    id: 'scan-1',
    origin: 'https://shop.example.com',
    pageUrl: 'https://shop.example.com/checkout',
    startedAt,
    endedAt: startedAt + 3500,
    consentChoice: 'rejected',
    submitUsed: false,
    gradeOrScore: 'D',
    testEmail: 'trace-abcd1234@probe.invalid',
    headline: "Your site sent the customer's email, hashed, to 2 third-party domains before Submit.",
    distinctThirdPartyDomainCount: 2,
    markers: [
      { name: 'typing_started', time: startedAt + 500 },
      { name: 'field_blur', time: startedAt + 1800 },
    ],
    findings: [
      {
        requestId: 'req-1',
        time: startedAt + 900,
        method: 'POST',
        url: `https://ads.tracker.test/collect?eh=${sampleSha256}&tag=<script>alert(1)</script>`,
        domain: 'tracker.test',
        party: 'third',
        company: 'Evil <img src=x onerror=alert(1)> Co',
        category: 'advertising',
        severity: 'high',
        form: 'hashed',
        beforeSubmit: true,
        phase: 'while_typing',
        location: 'url',
        fieldName: 'eh',
        matchedVariant: { label: 'hash / lowercase / sha256 / hex', kind: 'hash' },
        evidenceSnippet: `eh=[[${sampleSha256}]]`,
        remediation: {
          title: 'Hashed email sent before consent',
          whyItMatters: 'Hash matches rainbow tables.',
          whatToCheck: 'Audit container tag triggers.',
          suggestedFix: 'Gate tag behind consent.',
        },
      },
      {
        requestId: 'req-2',
        time: startedAt + 2200,
        method: 'GET',
        url: 'https://metrics.analytics.test/p?uid=abcdef',
        domain: 'analytics.test',
        party: 'third',
        company: 'Analytics Vendor',
        category: 'analytics',
        severity: 'high',
        form: 'hashed',
        beforeSubmit: true,
        phase: 'after_leaving_field_before_submit',
        location: 'url',
        fieldName: 'uid',
        matchedVariant: { label: 'hash / lowercase / sha256 / hex', kind: 'hash' },
        evidenceSnippet: 'uid=[[abcdef]]',
        remediation: {
          title: 'Fired on blur before Submit',
          whyItMatters: 'Captures abandoned form entries.',
          whatToCheck: 'Check blur listeners.',
          suggestedFix: 'Move trigger to explicit form submit.',
        },
      },
    ],
  };

  it('builds standardized filenames like leaklens-shop.example.com-2026-12-05.html', () => {
    expect(buildExportFilename('https://shop.example.com:8443/checkout', startedAt, 'html')).toBe(
      'leaklens-shop.example.com-2026-12-05.html'
    );
    expect(buildExportFilename('shop.example.com', startedAt, 'json')).toBe(
      'leaklens-shop.example.com-2026-12-05.json'
    );
  });

  it('middle-redacts long hashes and escapes malicious HTML from page-derived strings', () => {
    const redacted = redactLongHashes(`https://a.test/c?h=${sampleSha256}`);
    expect(redacted).not.toContain(sampleSha256);
    expect(redacted).toContain('9f86d081...f00a08');

    const envelope = buildExportableReport(
      sampleScan,
      {
        headline: '1 new destination since Dec 1: tracker.test.',
        newDestinations: [{ domain: 'tracker.test', kind: 'hashed' }],
        removedDestinations: [],
        changedFormats: [],
      },
      {
        stillSentCount: 2,
        rejectedDomains: ['tracker.test', 'analytics.test'],
        headline: 'Rejecting cookies still sent data to 2 domains.',
      },
      { browserVersion: 'Chrome/132.0', testEmail: 'trace-abcd1234@probe.invalid' }
    );

    const html = buildAuditHtmlReport(envelope);

    // Self-contained: no external HTTP assets
    expect(html).not.toMatch(/https?:\/\/fonts\.|src="https?:|href="https?:/i);

    // A4 print layout & Case File design
    expect(html).toContain('@page { size: A4; margin: 12mm; }');
    expect(html).toContain('@media print');
    expect(html).toContain('break-inside: avoid');
    expect(html).toContain('#F3EFE6');
    expect(html).toContain('#C8321E');

    // Escaped malicious payloads, never unescaped tags
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).not.toContain('<img src=x onerror=alert(1)>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).toContain('Evil &lt;img src=x onerror=alert(1)&gt; Co');

    // Middle-redacted hash in printed evidence
    expect(html).not.toContain(sampleSha256);
    expect(html).toContain('9f86d081...f00a08');

    // All required sections present
    expect(html).toContain('Chrome/132.0');
    expect(html).toContain('rejected');
    expect(html).toContain('SUBMIT USED</span>No');
    expect(html).toContain('trace-abcd1234@probe.invalid');
    expect(html).toContain('Executive Summary');
    expect(html).toContain('Counts by Severity');
    expect(html).toContain('Trace Timeline');
    expect(html).toContain('Destination Table');
    expect(html).toContain('Forensic Evidence &amp; Remediation');
    expect(html).toContain('Comparison with Previous Scan');
    expect(html).toContain('Consent Choice Comparison');
    expect(html).toContain('Audit Scope &amp; Limitations');
  });

  it('produces a 3-sentence executive summary and redacted JSON export for ticketing tools', () => {
    const sentences = buildExecutiveSummarySentences(sampleScan, null, {
      stillSentCount: 2,
      headline: 'Rejecting cookies still sent data to 2 domains.',
    });
    expect(sentences).toHaveLength(3);
    expect(sentences[0]).toContain('shop.example.com');
    expect(sentences[2]).toContain('rejecting cookies still sent data to 2 domains');

    const jsonText = serializeAuditJson(buildExportableReport(sampleScan));
    const parsed = JSON.parse(jsonText);
    expect(parsed.tool).toBe('LEAKLENS');
    expect(parsed.severityCounts.high).toBe(2);
    expect(parsed.scan.findings[0].url).not.toContain(sampleSha256);
    expect(parsed.scan.findings[0].url).toContain('9f86d081...f00a08');
  });

  it('provides a print-ready extension page invoking window.print() safely without innerHTML', () => {
    const printHtml = fs.readFileSync(path.resolve('extension/src/report/print.html'), 'utf8');
    expect(printHtml).toContain('@page { size: A4; margin: 12mm; }');
    expect(printHtml).toContain('src="print.js"');

    const printJs = fs.readFileSync(path.resolve('extension/src/report/print.js'), 'utf8');
    const codeOnly = printJs.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    expect(codeOnly).toContain('window.print()');
    expect(codeOnly).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML/);
  });
});
