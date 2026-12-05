import { describe, it, expect } from 'vitest';
import trackersCatalog from '../extension/src/data/trackers.json' with { type: 'json' };
import remediationCatalog from '../extension/src/data/remediation.json' with { type: 'json' };
import {
  extractRegistrableDomain,
  parseRegistrableDomain,
  classifyFinding,
  assignSeverity,
  countTrackerDomains,
  SEVERITY_RULES,
} from '../extension/src/engine/classify.js';
import {
  getRemediationForFinding,
  getRemediation,
} from '../extension/src/engine/remediation.js';
import {
  buildSummary,
  formatHeadline,
  HONEST_ZERO_FINDINGS_NOTE,
  HASHED_EMAIL_PII_NOTE,
} from '../extension/src/engine/summary.js';
import {
  convertDisconnectJson,
  convertEasyPrivacyText,
  convertDdgTrackerRadarEntry,
} from '../scripts/convert-trackers.mjs';

describe('LEAKLENS tracker catalog, classification, remediation, and summary', () => {
  it('seeds at least 60 tracker domains across all 9 required categories', () => {
    const count = countTrackerDomains(trackersCatalog);
    expect(count).toBeGreaterThanOrEqual(60);

    const categoriesPresent = new Set(
      Object.entries(trackersCatalog)
        .filter(([k]) => !k.startsWith('_'))
        .map(([, v]) => v.category)
    );

    for (const requiredCat of [
      'advertising',
      'analytics',
      'session_replay',
      'social',
      'identity_resolution',
      'data_broker',
      'payments',
      'cdn',
      'other',
    ]) {
      expect(categoriesPresent.has(requiredCat)).toBe(true);
    }
  });

  it('classifies 10 realistic sample URLs (.co.uk, subdomains, affiliated CDN/API, known trackers, unknown third parties, IP host)', () => {
    const options = {
      firstPartyUrl: 'https://www.shop.example.co.uk/checkout',
      affiliatedDomains: ['cdn.brand-assets.com', 'https://api.merchant-edge.io/v2'],
    };

    const samples = [
      {
        url: 'https://www.shop.example.co.uk/api/profile',
        expectedDomain: 'example.co.uk',
        expectedParty: 'first',
        expectedCategory: 'first_party',
      },
      {
        url: 'https://checkout.shop.example.co.uk/submit',
        expectedDomain: 'example.co.uk',
        expectedParty: 'first',
        expectedCategory: 'first_party',
      },
      {
        url: 'https://img.cdn.brand-assets.com/collect',
        expectedDomain: 'brand-assets.com',
        expectedParty: 'affiliated',
        expectedCategory: 'affiliated',
      },
      {
        url: 'https://api.merchant-edge.io/events',
        expectedDomain: 'merchant-edge.io',
        expectedParty: 'affiliated',
        expectedCategory: 'affiliated',
      },
      {
        url: 'https://stats.g.doubleclick.net/r',
        expectedDomain: 'doubleclick.net',
        expectedParty: 'third',
        expectedCategory: 'advertising',
        expectedCompany: 'Google',
      },
      {
        url: 'https://connect.facebook.net/en_US/fbevents.js',
        expectedDomain: 'facebook.net',
        expectedParty: 'third',
        expectedCategory: 'social',
        expectedCompany: 'Meta',
      },
      {
        url: 'https://region1.google-analytics.com/g/collect',
        expectedDomain: 'google-analytics.com',
        expectedParty: 'third',
        expectedCategory: 'analytics',
      },
      {
        url: 'https://script.hotjar.com/modules.js',
        expectedDomain: 'hotjar.com',
        expectedParty: 'third',
        expectedCategory: 'session_replay',
      },
      {
        url: 'https://api.rlcdn.com/api/identity/envelope',
        expectedDomain: 'rlcdn.com',
        expectedParty: 'third',
        expectedCategory: 'identity_resolution',
      },
      {
        url: 'https://telemetry.mystery-vendor.io/ingest',
        expectedDomain: 'mystery-vendor.io',
        expectedParty: 'third',
        expectedCategory: 'unknown',
        expectedCompany: 'unknown third party',
      },
    ];

    expect(samples).toHaveLength(10);

    for (const s of samples) {
      expect(extractRegistrableDomain(s.url)).toBe(s.expectedDomain);
      const res = classifyFinding(
        { url: s.url, matchedVariant: { kind: 'hash', label: 'sha256 hex' }, phase: 'after_submit' },
        options
      );
      expect(res.domain).toBe(s.expectedDomain);
      expect(res.party).toBe(s.expectedParty);
      expect(res.category).toBe(s.expectedCategory);
      if (s.expectedCompany) {
        expect(res.company).toBe(s.expectedCompany);
      }
    }

    // Raw IP address fallback
    const ipParsed = parseRegistrableDomain('http://192.168.1.50:8080/log');
    expect(ipParsed.isIp).toBe(true);
    expect(ipParsed.domain).toBe('192.168.1.50');
    const ipClassified = classifyFinding(
      { url: 'http://192.168.1.50:8080/log', matchedVariant: { kind: 'raw' } },
      options
    );
    expect(ipClassified.party).toBe('third');
    expect(ipClassified.company).toBe('unknown third party');
    expect(ipClassified.severity).toBe('critical');
  });

  it('assigns all five severity tiers strictly by rule', () => {
    const opts = {
      firstPartyUrl: 'https://shop.example.com',
      affiliatedDomains: ['cdn.example-cdn.net'],
    };

    // Critical: raw or reversibly encoded email to a third party
    expect(
      classifyFinding(
        { url: 'https://google-analytics.com/g/collect', matchedVariant: { kind: 'raw' }, phase: 'after_submit' },
        opts
      ).severity
    ).toBe('critical');
    expect(
      classifyFinding(
        { url: 'https://mystery.io/hit', matchedVariant: { kind: 'encoded' }, phase: 'after_submit' },
        opts
      ).severity
    ).toBe('critical');

    // High: hashed email to advertising, data_broker, identity_resolution, OR before submit, OR keystroke
    expect(
      classifyFinding(
        { url: 'https://doubleclick.net/pixel', matchedVariant: { kind: 'hash' }, phase: 'after_submit' },
        opts
      ).severity
    ).toBe('high');
    expect(
      classifyFinding(
        { url: 'https://acxiom.com/match', matchedVariant: { kind: 'hashEncoded' }, phase: 'after_submit' },
        opts
      ).severity
    ).toBe('high');
    expect(
      classifyFinding(
        { url: 'https://rlcdn.com/id', matchedVariant: { kind: 'hash' }, phase: 'after_submit' },
        opts
      ).severity
    ).toBe('high');
    expect(
      classifyFinding(
        { url: 'https://segment.io/v1/t', matchedVariant: { kind: 'hash' }, phase: 'while_typing' },
        opts
      ).severity
    ).toBe('high');
    expect(
      classifyFinding(
        { url: 'https://hotjar.com/r', matchedVariant: { kind: 'keystroke_capture' }, phase: 'while_typing' },
        opts
      ).severity
    ).toBe('high');

    // Medium: hashed email to analytics after Submit, or after Submit to known processor
    expect(
      classifyFinding(
        { url: 'https://segment.io/v1/t', matchedVariant: { kind: 'hash' }, phase: 'after_submit' },
        opts
      ).severity
    ).toBe('medium');
    expect(
      classifyFinding(
        { url: 'https://stripe.com/v1/tokens', matchedVariant: { kind: 'hashEncoded' }, phase: 'after_submit' },
        opts
      ).severity
    ).toBe('medium');

    // Low: partial identifier only
    expect(
      classifyFinding(
        { url: 'https://doubleclick.net/p', matchedVariant: { kind: 'partial_identifier' }, phase: 'before_submit' },
        opts
      ).severity
    ).toBe('low');

    // Info: first-party or affiliated domain (even if raw!)
    expect(
      classifyFinding(
        { url: 'https://api.example.com/signup', matchedVariant: { kind: 'raw' }, phase: 'after_submit' },
        opts
      ).severity
    ).toBe('info');
    expect(
      classifyFinding(
        { url: 'https://assets.cdn.example-cdn.net/edge', matchedVariant: { kind: 'raw' }, phase: 'while_typing' },
        opts
      ).severity
    ).toBe('info');

    // Direct assignSeverity guard
    expect(assignSeverity({ form: 'raw' }, { party: 'third', category: 'other' })).toBe('critical');
  });

  it('produces tailored rule-based remediation for every situation and category', () => {
    const preSubmitAd = classifyFinding(
      {
        url: 'https://connect.facebook.net/tr',
        matchedVariant: { kind: 'hash' },
        phase: 'while_typing',
      },
      { firstPartyUrl: 'https://store.example.com' }
    );
    const rem = getRemediationForFinding(preSubmitAd, remediationCatalog);
    expect(rem.title).toBeTruthy();
    expect(rem.situation).toBe('before_submit');
    expect(rem.category).toBe('social');
    expect(rem.whyItMatters.length).toBeGreaterThan(20);
    expect(rem.whatToCheck.length).toBeGreaterThan(20);
    expect(rem.suggestedFix.length).toBeGreaterThan(20);

    const replayRem = getRemediationForFinding(
      classifyFinding(
        {
          url: 'https://cdn.fullstory.com/s/fs.js',
          matchedVariant: { kind: 'keystroke_capture' },
          phase: 'while_typing',
        },
        { firstPartyUrl: 'https://store.example.com' }
      )
    );
    expect(replayRem.situation).toBe('session_replay_keystrokes');
    expect(replayRem.suggestedFix.toLowerCase()).toMatch(/mask|fs-exclude|exclude/);

    expect(getRemediation('advertising')?.suggestedFix).toBeTruthy();
  });

  it('formats zero, singular, plural, hashed, raw, both, before, after, and mixed headlines accurately', () => {
    expect(buildSummary({ findings: [] }).headline).toBe(
      'No leaks of the test email were detected in this trace.'
    );

    expect(
      formatHeadline({
        distinctThirdPartyDomainCount: 1,
        hasRaw: false,
        hasHashed: true,
        hasBeforeSubmit: true,
        hasAfterSubmit: false,
      })
    ).toBe("Your site sent the customer's email, hashed, to 1 third-party domain before Submit.");

    expect(
      formatHeadline({
        distinctThirdPartyDomainCount: 6,
        hasRaw: false,
        hasHashed: true,
        hasBeforeSubmit: true,
        hasAfterSubmit: false,
      })
    ).toBe("Your site sent the customer's email, hashed, to 6 third-party domains before Submit.");

    expect(
      formatHeadline({
        distinctThirdPartyDomainCount: 2,
        hasRaw: true,
        hasHashed: false,
        hasBeforeSubmit: false,
        hasAfterSubmit: true,
      })
    ).toBe("Your site sent the customer's email, raw, to 2 third-party domains after Submit.");

    expect(
      formatHeadline({
        distinctThirdPartyDomainCount: 3,
        hasRaw: true,
        hasHashed: true,
        hasBeforeSubmit: true,
        hasAfterSubmit: true,
      })
    ).toBe(
      "Your site sent the customer's email, raw and hashed, to 3 third-party domains before and after Submit."
    );

    // End-to-end summary with 6 domains hashed before Submit via timeline marker timestamps
    const sixTrackers = [
      'https://connect.facebook.net/tr',
      'https://stats.g.doubleclick.net/r',
      'https://analytics.tiktok.com/i18n/pixel',
      'https://px.ads.linkedin.com/collect',
      'https://tr.snapchat.com/p',
      'https://ct.pinterest.com/v3/',
    ].map((url, idx) => ({
      requestId: `req-${idx}`,
      time: 1000 + idx * 100,
      url,
      matchedVariant: { kind: 'hash', label: 'sha256 hex' },
    }));

    const summary = buildSummary(
      {
        markers: [
          { name: 'typing_started', time: 900 },
          { name: 'submit_clicked', time: 5000 },
        ],
        findings: [
          ...sixTrackers,
          // Also include a first-party raw submission after Submit -> info, not counted as 3rd party
          {
            requestId: 'req-first',
            time: 5100,
            url: 'https://checkout.mysite.com/api/register',
            matchedVariant: { kind: 'raw', label: 'raw / plain' },
          },
        ],
      },
      { firstPartyUrl: 'https://www.mysite.com/signup' }
    );

    expect(summary.headline).toBe(
      "Your site sent the customer's email, hashed, to 6 third-party domains before Submit."
    );
    expect(summary.distinctThirdPartyDomainCount).toBe(6);
    expect(summary.severityCounts.high).toBe(6);
    expect(summary.severityCounts.info).toBe(1);
    expect(summary.severityRules).toEqual(SEVERITY_RULES);
    expect(summary.disclaimers.zeroFindings).toBe(HONEST_ZERO_FINDINGS_NOTE);
    expect(summary.disclaimers.hashedEmailsArePersonalData).toBe(HASHED_EMAIL_PII_NOTE);
    for (const f of summary.findings) {
      expect(f.company).toBeTruthy();
      expect(f.category).toBeTruthy();
      expect(f.severity).toBeTruthy();
      expect(f.remediation).toBeTruthy();
      expect(f.remediation.suggestedFix).toBeTruthy();
    }
  });

  it('converts Disconnect, EasyPrivacy, and DuckDuckGo Tracker Radar formats cleanly', () => {
    const out = {};
    convertDisconnectJson(
      {
        categories: {
          Advertising: [{ AdVendor: { 'https://advendor.example': ['sub.advendor.example'] } }],
          Analytics: [{ MetricsCo: { 'https://metrics.example': ['metrics.example'] } }],
        },
      },
      out
    );
    expect(out['advendor.example']).toEqual({ company: 'AdVendor', category: 'advertising' });
    expect(out['metrics.example']).toEqual({ company: 'MetricsCo', category: 'analytics' });

    convertEasyPrivacyText('! Comment line\n||tracker.easyprivacy.example^\n||bad rule', out);
    expect(out['easyprivacy.example']).toEqual({
      company: 'EasyPrivacy listed tracker',
      category: 'analytics',
    });

    convertDdgTrackerRadarEntry(
      {
        domain: 'beacon.radar-vendor.net',
        owner: { displayName: 'Radar Corp' },
        categories: ['Session Replay'],
      },
      out
    );
    expect(out['radar-vendor.net']).toEqual({
      company: 'Radar Corp',
      category: 'session_replay',
    });
  });
});
