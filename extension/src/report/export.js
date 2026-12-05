/**
 * Company-ready audit report generator for LEAKLENS (`HTML`, `JSON`, and printable A4 `PDF` view).
 * Pure JavaScript (no Chrome APIs) so reports can be generated in the Side Panel, unit-tested
 * with Vitest, or reused in a CLI.
 */

import { HASHED_EMAIL_PII_NOTE, HONEST_ZERO_FINDINGS_NOTE } from '../engine/summary.js';
import {
  buildTimelineTicks,
  escapeHtml,
  formatCaseDate,
  formatFormatChip,
  formatPhaseLabel,
  formatTimeOffset,
  formatVariantDescription,
  splitHeadlineCountSegment,
  splitTextForHighlight,
} from '../sidepanel/render-helpers.js';

/**
 * Middle-redacts long hex, base64, or base64url strings (>= 20 chars) so printed A4
 * evidence stays readable and does not dump full 64/128-character hashes into PDF/HTML files.
 */
export function redactLongHashes(text = '') {
  return String(text ?? '').replace(/[A-Za-z0-9+_-][A-Za-z0-9+/_-]{18,}={0,2}/g, (token) => {
    if (/^[a-z]+-[a-z-]+$/i.test(token)) return token;
    return `${token.slice(0, 8)}...${token.slice(-6)}`;
  });
}

/**
 * Produces standardized filenames like `leaklens-shop.example.com-2026-12-05.html`.
 */
export function buildExportFilename(originOrHost = '', startedAt = Date.now(), ext = 'html') {
  let host = String(originOrHost || 'site');
  try {
    if (host.includes('://')) {
      host = new URL(host).hostname || host;
    }
  } catch {
    // Fallback to raw string cleanup below
  }
  const safeHost = host
    .toLowerCase()
    .replace(/^https?:\/\//i, '')
    .replace(/:\d+$/, '')
    .replace(/[^a-z0-9.-]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'site';

  const d = new Date(typeof startedAt === 'number' && Number.isFinite(startedAt) ? startedAt : Date.now());
  const yyyyMmDd = d.toISOString().slice(0, 10);
  const cleanExt = String(ext || 'html').replace(/[^a-z0-9]/gi, '').toLowerCase() || 'html';
  return `leaklens-${safeHost}-${yyyyMmDd}.${cleanExt}`;
}

/**
 * Writes a plain-English 3-sentence executive summary for non-technical stakeholders.
 */
export function buildExecutiveSummarySentences(scan = {}, diff = null, consentComparison = null) {
  const siteHost = (() => {
    try {
      return scan.origin && scan.origin !== '(unknown)' ? new URL(scan.origin).hostname : scan.origin || 'this site';
    } catch {
      return scan.origin || 'this site';
    }
  })();

  const thirdCount = scan.distinctThirdPartyDomainCount ?? 0;
  const findings = Array.isArray(scan.findings) ? scan.findings.filter((f) => f.party === 'third') : [];
  const hasCritical = findings.some((f) => f.severity === 'critical');
  const hasPreSubmit = findings.some((f) => f.beforeSubmit === true);

  let s1;
  if (thirdCount === 0) {
    s1 = `During this interactive audit of ${siteHost}, LEAKLENS detected no transmissions of the synthetic customer email to external third-party domains.`;
  } else {
    const noun = thirdCount === 1 ? 'third-party domain' : 'third-party domains';
    const timing = hasPreSubmit ? ', including before the user submitted the form' : '';
    s1 = `During this interactive audit of ${siteHost}, the website transmitted customer email data to ${thirdCount} external ${noun}${timing}.`;
  }

  let s2;
  if (thirdCount === 0) {
    s2 = `Cookie consent was labeled "${scan.consentChoice || 'unknown'}" and ${scan.submitUsed ? 'the form was submitted' : 'testing stopped before form submission'}, resulting in an overall case grade of ${scan.gradeOrScore || 'A'}.`;
  } else if (hasCritical) {
    s2 = `At least one third party received the email address in raw or reversibly encoded form (Critical severity), meaning external vendors can read the customer address immediately.`;
  } else {
    s2 = `Even when hashed before leaving the browser, email digests remain personal data because third parties can match them against precomputed email lists.`;
  }

  let s3;
  if (consentComparison && consentComparison.stillSentCount > 0) {
    s3 = `Comparing cookie settings showed that rejecting cookies still sent data to ${consentComparison.stillSentCount} ${consentComparison.stillSentCount === 1 ? 'domain' : 'domains'}, which should be prioritized for engineering and privacy review.`;
  } else if (diff && (diff.newDestinations?.length || 0) > 0) {
    s3 = `Compared with the previous baseline scan, ${new Set(diff.newDestinations.map((d) => d.domain)).size} new third-party destination(s) appeared and should be reviewed using the remediation steps below.`;
  } else if (thirdCount > 0) {
    s3 = `Engineering teams should apply the per-vendor remediation steps in this report—gating marketing tags behind consent and delaying integrations until explicit form submission.`;
  } else {
    s3 = `Re-run this trace after tag manager updates or consent banner changes, keeping in mind that one trace only verifies the specific path tested here.`;
  }

  return [s1, s2, s3];
}

function computeBreakdownCounts(scan = {}) {
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const categoryCounts = {};
  for (const f of scan.findings || []) {
    const sev = String(f?.severity || 'info').toLowerCase();
    severityCounts[sev] = (severityCounts[sev] || 0) + 1;
    const cat = String(f?.category || 'unknown');
    categoryCounts[cat] = (categoryCounts[cat] || 0) + 1;
  }
  return { severityCounts, categoryCounts };
}

function renderEscapedHighlighted(fullText, sliceToHighlight) {
  const redactedFull = redactLongHashes(fullText);
  const redactedNeedle = sliceToHighlight ? redactLongHashes(sliceToHighlight) : '';
  const segments = splitTextForHighlight(redactedFull, redactedNeedle);
  return segments
    .map((seg) =>
      seg.highlight
        ? `<mark class="match-highlight">${escapeHtml(seg.text)}</mark>`
        : escapeHtml(seg.text)
    )
    .join('');
}

/**
 * Generates a completely self-contained HTML Case File audit report (inline CSS, zero external requests,
 * A4 `@media print` stylesheet, escaped untrusted strings, middle-redacted hashes).
 */
export function buildAuditHtmlReport(reportInput = {}) {
  const scan = reportInput.scan || reportInput || {};
  const diff = reportInput.diffWithPrevious ?? reportInput.diff ?? null;
  const consentComparison = reportInput.consentComparison ?? null;
  const browserVersion =
    reportInput.metadata?.browserVersion ||
    reportInput.browserVersion ||
    (typeof navigator !== 'undefined' ? navigator.userAgent : 'Chrome (version not recorded)');
  const testEmail =
    reportInput.metadata?.testEmail ||
    reportInput.testEmail ||
    scan.testEmail ||
    'synthetic trace probe';
  const exportedAt = reportInput.exportedAt || new Date().toISOString();

  const thirdCount = scan.distinctThirdPartyDomainCount ?? 0;
  const headlineRaw = scan.headline || 'No leaks of the test email were detected in this trace.';
  const { before, countSegment, after } = splitHeadlineCountSegment(headlineRaw);
  const headlineHtml = countSegment
    ? `${escapeHtml(before)}<span class="leak-count-underline">${escapeHtml(countSegment)}</span>${escapeHtml(after)}`
    : escapeHtml(headlineRaw);

  const execSentences = buildExecutiveSummarySentences(scan, diff, consentComparison);
  const { severityCounts, categoryCounts } = computeBreakdownCounts(scan);
  const timeline = buildTimelineTicks(scan);
  const findings = Array.isArray(scan.findings) ? scan.findings : [];
  const thirdPartyFindings = findings.filter((f) => f.party === 'third');
  const displayFindings = thirdPartyFindings.length > 0 ? thirdPartyFindings : findings;

  const destinationRowsHtml =
    findings.length === 0
      ? `<tr><td colspan="7" class="empty-cell">No customer email matches detected in captured requests.</td></tr>`
      : findings
          .map((f, idx) => {
            const sev = String(f.severity || 'medium').toLowerCase();
            const fmt = formatFormatChip(f);
            const offset = formatTimeOffset(f.time, scan.startedAt);
            return `<tr>
              <td>${String(idx + 1).padStart(2, '0')}</td>
              <td><strong>${escapeHtml(f.domain || '(unknown)')}</strong><br><span class="muted">${escapeHtml(f.party === 'first' ? 'first party' : f.party === 'affiliated' ? 'affiliated' : 'third party')}</span></td>
              <td>${escapeHtml(f.company || 'unknown third party')}</td>
              <td>${escapeHtml(f.category || 'unknown')}</td>
              <td><span class="chip sev-${escapeHtml(sev)}">${escapeHtml(sev.toUpperCase())}</span></td>
              <td><span class="chip${f.party === 'third' ? ' is-leak' : ''}">${escapeHtml(fmt)}</span></td>
              <td>${escapeHtml(formatPhaseLabel(f.phase))} <span class="muted">(${escapeHtml(offset)})</span></td>
            </tr>`;
          })
          .join('\n');

  const evidenceCardsHtml =
    displayFindings.length === 0
      ? `<p class="muted">No matched requests require individual forensic breakdown.</p>`
      : displayFindings
          .map((f, idx) => {
            const matchedSlice = (() => {
              const m = /\[\[([^\]]+)\]\]/.exec(String(f.evidenceSnippet || ''));
              return m ? m[1] : '';
            })();
            const urlHtml = renderEscapedHighlighted(
              f.url || `https://${f.domain || 'unknown'}/`,
              matchedSlice
            );
            const snippetHtml = renderEscapedHighlighted(
              f.evidenceSnippet || '(redacted)',
              matchedSlice
            );
            const rem = f.remediation || {};
            const sev = String(f.severity || 'medium').toLowerCase();
            return `<article class="evidence-card">
              <div class="evidence-head">
                <span><strong>#${String(idx + 1).padStart(2, '0')} ${escapeHtml(f.domain || '(unknown)')}</strong> — ${escapeHtml(f.company || 'unknown third party')}</span>
                <span>
                  <span class="chip sev-${escapeHtml(sev)}">${escapeHtml(sev.toUpperCase())}</span>
                  <span class="chip${f.party === 'third' ? ' is-leak' : ''}">${escapeHtml(formatFormatChip(f))}</span>
                </span>
              </div>
              <div class="kv-grid">
                <div><span class="label">REQUEST URL:</span> <code>${urlHtml}</code></div>
                <div><span class="label">FIELD / LOCATION:</span> <code>${escapeHtml(f.fieldName || '(unknown)')} [${escapeHtml(f.location || 'request')}]</code></div>
                <div><span class="label">VARIANT:</span> ${escapeHtml(formatVariantDescription(f.matchedVariant))}</div>
                <div><span class="label">PHASE:</span> ${escapeHtml(formatPhaseLabel(f.phase))} (${escapeHtml(formatTimeOffset(f.time, scan.startedAt))})</div>
                <div><span class="label">EVIDENCE SNIPPET:</span> <code>${snippetHtml}</code></div>
              </div>
              <div class="remediation-box">
                <div class="label">REMEDIATION: ${escapeHtml(rem.title || 'Review integration')}</div>
                <p>${escapeHtml(rem.whyItMatters || '')}</p>
                ${rem.whatToCheck ? `<p><strong>Check:</strong> ${escapeHtml(rem.whatToCheck)}</p>` : ''}
                ${rem.suggestedFix ? `<p><strong>Fix:</strong> ${escapeHtml(rem.suggestedFix)}</p>` : ''}
              </div>
            </article>`;
          })
          .join('\n');

  const diffHtml = diff
    ? `<section class="section">
        <h2>Comparison with Previous Scan</h2>
        <div class="verdict-banner">${escapeHtml(diff.headline || 'No changes detected.')}</div>
        ${
          diff.newDestinations?.length
            ? `<div class="diff-box is-leak"><div class="label">NEW DESTINATIONS</div><p>${diff.newDestinations.map((d) => escapeHtml(`${d.domain} (${d.kind})`)).join(', ')}</p></div>`
            : ''
        }
        ${
          diff.changedFormats?.length
            ? `<div class="diff-box"><div class="label">CHANGED FORMATS</div><p>${diff.changedFormats.map((c) => escapeHtml(c.description)).join(' | ')}</p></div>`
            : ''
        }
        ${
          diff.removedDestinations?.length
            ? `<div class="diff-box"><div class="label">REMOVED DESTINATIONS</div><p>${diff.removedDestinations.map((d) => escapeHtml(`${d.domain} (${d.kind})`)).join(', ')}</p></div>`
            : ''
        }
      </section>`
    : '';

  const consentHtml = consentComparison
    ? `<section class="section">
        <h2>Consent Choice Comparison</h2>
        <div class="verdict-banner${consentComparison.stillSentCount > 0 ? ' is-leak' : ''}">${escapeHtml(consentComparison.headline)}</div>
        ${
          consentComparison.rejectedDomains?.length
            ? `<p class="muted">Third-party domains seen while cookies were rejected: ${consentComparison.rejectedDomains.map((d) => escapeHtml(d)).join(', ')}</p>`
            : ''
        }
      </section>`
    : '';

  const timelineMarksHtml = [
    ...timeline.markerTicks.map(
      (m) =>
        `<div class="tl-marker" style="left:${m.pct}%" title="${escapeHtml(`${m.label} (${m.offset})`)}" >${escapeHtml(m.shortCode)}</div>`
    ),
    ...timeline.leakTicks.map(
      (l) =>
        `<div class="tl-leak" style="left:${l.pct}%" title="${escapeHtml(`${l.domain} (${l.form}) at ${l.offset}`)}"></div>`
    ),
  ].join('');

  const severityListHtml = Object.entries(severityCounts)
    .map(
      ([sev, count]) =>
        `<span class="chip sev-${escapeHtml(sev)}">${escapeHtml(sev.toUpperCase())}: ${count}</span>`
    )
    .join(' ');

  const categoryListHtml = Object.entries(categoryCounts)
    .map(
      ([cat, count]) =>
        `<span class="chip">${escapeHtml(cat)}: ${count}</span>`
    )
    .join(' ');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>LEAKLENS Audit Report — ${escapeHtml(scan.origin || 'Site')}</title>
  <style>
    :root {
      --paper: #F3EFE6;
      --paper-alt: #EAE4D7;
      --ink: #1A1814;
      --muted: #575248;
      --leak: #C8321E;
      --leak-bg: rgba(200, 50, 30, 0.08);
    }
    * { box-sizing: border-box; border-radius: 0; }
    body {
      margin: 0;
      padding: 24px;
      background: var(--paper);
      color: var(--ink);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      line-height: 1.48;
    }
    .sheet {
      max-width: 900px;
      margin: 0 auto;
      background: var(--paper);
      border: 1.5px solid var(--ink);
      padding: 24px;
    }
    .topbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding-bottom: 10px;
      border-bottom: 1.5px solid var(--ink);
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.06em;
    }
    .hero {
      padding: 16px 0;
      border-bottom: 1px dashed var(--ink);
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
    }
    h1 {
      margin: 0;
      font-family: Georgia, "Times New Roman", serif;
      font-size: 26px;
      line-height: 1.22;
    }
    .leak-count-underline { border-bottom: 3px solid var(--leak); }
    .stamp {
      border: 2px solid var(--ink);
      padding: 4px 10px;
      font-weight: 700;
      letter-spacing: 0.12em;
      transform: rotate(-3deg);
      white-space: nowrap;
    }
    .stamp.leaked { border-color: var(--leak); color: var(--leak); }
    .section {
      padding: 16px 0;
      border-bottom: 1px dashed var(--ink);
    }
    .section:last-child { border-bottom: none; }
    h2 {
      margin: 0 0 10px;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
    }
    .meta-grid {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 8px;
    }
    .meta-cell {
      border: 1.5px solid var(--ink);
      background: var(--paper-alt);
      padding: 7px 9px;
      word-break: break-word;
    }
    .label {
      display: block;
      font-size: 10px;
      font-weight: 700;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.05em;
      margin-bottom: 2px;
    }
    .exec-box, .verdict-banner, .diff-box, .limits-box {
      border: 1.5px solid var(--ink);
      background: var(--paper-alt);
      padding: 10px 12px;
      margin-bottom: 8px;
    }
    .diff-box.is-leak, .verdict-banner.is-leak {
      border-color: var(--leak);
      color: var(--leak);
      background: var(--leak-bg);
    }
    .chip-row { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 8px; }
    .chip {
      display: inline-block;
      border: 1.5px solid var(--ink);
      background: var(--paper-alt);
      padding: 2px 7px;
      font-size: 10.5px;
      font-weight: 700;
    }
    .chip.is-leak, .sev-critical, .sev-high {
      border-color: var(--leak);
      color: var(--leak);
      background: var(--leak-bg);
    }
    .timeline-track {
      position: relative;
      height: 46px;
      border: 1.5px solid var(--ink);
      background: var(--paper-alt);
      margin-bottom: 6px;
    }
    .tl-axis {
      position: absolute;
      left: 8px;
      right: 8px;
      top: 50%;
      height: 1.5px;
      background: var(--ink);
    }
    .tl-marker {
      position: absolute;
      top: 4px;
      transform: translateX(-50%);
      border: 1px solid var(--ink);
      background: var(--paper);
      font-size: 10px;
      font-weight: 700;
      padding: 0 4px;
    }
    .tl-leak {
      position: absolute;
      bottom: 4px;
      width: 4px;
      height: 18px;
      background: var(--leak);
      transform: translateX(-50%);
    }
    table {
      width: 100%;
      border-collapse: collapse;
      border: 1.5px solid var(--ink);
      font-size: 11px;
    }
    th, td {
      border-bottom: 1px dashed var(--ink);
      border-right: 1px solid var(--ink);
      padding: 6px 8px;
      text-align: left;
      vertical-align: top;
    }
    th {
      background: var(--paper-alt);
      border-bottom: 1.5px solid var(--ink);
      font-size: 10px;
      text-transform: uppercase;
    }
    .evidence-card {
      border: 1.5px solid var(--ink);
      padding: 10px 12px;
      margin-bottom: 10px;
      background: var(--paper);
      break-inside: avoid;
    }
    .evidence-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding-bottom: 6px;
      margin-bottom: 6px;
      border-bottom: 1px dashed var(--ink);
    }
    .kv-grid { display: flex; flex-direction: column; gap: 4px; word-break: break-all; }
    .remediation-box {
      margin-top: 8px;
      padding: 8px;
      border: 1.5px solid var(--ink);
      background: var(--paper-alt);
    }
    .remediation-box p { margin: 4px 0 0; }
    mark.match-highlight {
      background: var(--leak-bg);
      color: var(--leak);
      border-bottom: 2px solid var(--leak);
      font-weight: 700;
    }
    .muted { color: var(--muted); font-size: 11px; }
    .empty-cell { text-align: center; color: var(--muted); padding: 12px; }
    @page { size: A4; margin: 12mm; }
    @media print {
      body { padding: 0; background: #fff; }
      .sheet { border: none; max-width: none; padding: 0; background: #fff; }
      thead { display: table-header-group; }
      .evidence-card, .meta-cell, .exec-box, .limits-box { break-inside: avoid; }
    }
  </style>
</head>
<body>
  <main class="sheet">
    <header class="topbar">
      <span>LEAKLENS FORENSIC AUDIT REPORT</span>
      <span>GRADE ${escapeHtml(scan.gradeOrScore || 'A')} · ${escapeHtml(formatCaseDate(scan.startedAt))}</span>
    </header>

    <section class="hero">
      <h1>${headlineHtml}</h1>
      <div class="stamp${thirdCount > 0 ? ' leaked' : ''}">${thirdCount > 0 ? 'LEAKED' : 'CLEAR'}</div>
    </section>

    <section class="section">
      <h2>Scan Metadata</h2>
      <div class="meta-grid">
        <div class="meta-cell"><span class="label">SITE / ORIGIN</span>${escapeHtml(scan.pageUrl || scan.origin || '(unknown)')}</div>
        <div class="meta-cell"><span class="label">SCAN DATE</span>${escapeHtml(new Date(scan.startedAt || Date.now()).toISOString())}</div>
        <div class="meta-cell"><span class="label">BROWSER VERSION</span>${escapeHtml(browserVersion)}</div>
        <div class="meta-cell"><span class="label">CONSENT CHOICE</span>${escapeHtml(scan.consentChoice || 'unknown')}</div>
        <div class="meta-cell"><span class="label">SUBMIT USED</span>${scan.submitUsed ? 'Yes' : 'No'}</div>
        <div class="meta-cell"><span class="label">SYNTHETIC TEST EMAIL</span>${escapeHtml(testEmail)}</div>
      </div>
    </section>

    <section class="section">
      <h2>Executive Summary</h2>
      <div class="exec-box">
        <p>${execSentences.map((s) => escapeHtml(s)).join(' ')}</p>
      </div>
    </section>

    <section class="section">
      <h2>Counts by Severity &amp; Category</h2>
      <div class="chip-row">${severityListHtml}</div>
      <div class="chip-row">${categoryListHtml || '<span class="muted">No categorized findings.</span>'}</div>
    </section>

    <section class="section">
      <h2>Trace Timeline (0.0s to ${escapeHtml(timeline.durationLabel)})</h2>
      <div class="timeline-track">
        <div class="tl-axis"></div>
        ${timelineMarksHtml}
      </div>
      <p class="muted">Markers: T = Typing started, B = Field blur, S = Submit clicked. Red bars indicate third-party transmissions.</p>
    </section>

    <section class="section">
      <h2>Destination Table</h2>
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>Domain</th>
            <th>Company</th>
            <th>Category</th>
            <th>Severity</th>
            <th>Format</th>
            <th>Phase &amp; Offset</th>
          </tr>
        </thead>
        <tbody>
          ${destinationRowsHtml}
        </tbody>
      </table>
    </section>

    <section class="section">
      <h2>Forensic Evidence &amp; Remediation</h2>
      ${evidenceCardsHtml}
    </section>

    ${diffHtml}
    ${consentHtml}

    <section class="section">
      <h2>Audit Scope &amp; Limitations</h2>
      <div class="limits-box">
        <p><strong>1. Only tested variants are detected:</strong> LEAKLENS checks raw, URL/Base64/hex/JSON-encoded, compressed, and standard cryptographic hashes (MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, RIPEMD-160, plus chained hashes). Custom proprietary encryption or uninspected binary protocols will not match.</p>
        <p><strong>2. Single-trace snapshot:</strong> Results reflect what happened during one interactive browser session on this page and consent state; other pages or A/B cohorts may load different third-party tags.</p>
        <p><strong>3. Zero findings &amp; hashed emails:</strong> ${escapeHtml(HONEST_ZERO_FINDINGS_NOTE)} ${escapeHtml(HASHED_EMAIL_PII_NOTE)}</p>
      </div>
      <p class="muted">Exported ${escapeHtml(exportedAt)} locally by LEAKLENS with zero network calls.</p>
    </section>
  </main>
</body>
</html>
`;
}

/**
 * Builds a structured JSON audit export for ticketing systems (Jira, Linear, GitHub Issues),
 * redacting long hashes cleanly while keeping remediation and diff metadata intact.
 */
export function buildExportableReport(scan = {}, diff = null, consentComparison = null, meta = {}) {
  const { severityCounts, categoryCounts } = computeBreakdownCounts(scan);
  const redactedFindings = (Array.isArray(scan.findings) ? scan.findings : []).map((f) => ({
    ...f,
    url: f.url ? redactLongHashes(f.url) : f.url,
    evidenceSnippet: f.evidenceSnippet ? redactLongHashes(f.evidenceSnippet) : f.evidenceSnippet,
  }));

  return {
    tool: 'LEAKLENS',
    exportedAt: new Date().toISOString(),
    metadata: {
      origin: scan.origin || '',
      pageUrl: scan.pageUrl || '',
      startedAt: scan.startedAt || null,
      browserVersion:
        meta.browserVersion ||
        (typeof navigator !== 'undefined' ? navigator.userAgent : 'Unknown'),
      consentChoice: scan.consentChoice || 'unknown',
      submitUsed: Boolean(scan.submitUsed),
      testEmail: meta.testEmail || scan.testEmail || '',
      grade: scan.gradeOrScore || 'A',
    },
    executiveSummary: buildExecutiveSummarySentences(scan, diff, consentComparison),
    severityCounts,
    categoryCounts,
    scan: {
      ...scan,
      findings: redactedFindings,
    },
    diffWithPrevious: diff,
    consentComparison,
    limitations: [
      'Only raw, standard encodings, and supported cryptographic/chained hash variants are matched.',
      'Results reflect one interactive browser trace under the recorded consent choice.',
      HONEST_ZERO_FINDINGS_NOTE,
      HASHED_EMAIL_PII_NOTE,
    ],
  };
}

export function serializeAuditJson(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}
