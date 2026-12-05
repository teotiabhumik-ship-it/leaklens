import { buildTimelineTicks, extractMatchedSlice, formatCaseDate, formatFormatChip, formatPhaseLabel, formatTimeOffset, formatVariantDescription, splitHeadlineCountSegment, splitTextForHighlight } from '../sidepanel/render-helpers.js';
import { buildExecutiveSummarySentences, redactLongHashes } from './export.js';

export const PRINT_STORAGE_KEY = 'leaklensPrintReport';

function el(tag, attrs = {}, text = '') {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'className') node.className = v;
    else node.setAttribute(k, v);
  }
  if (text) node.textContent = text;
  return node;
}

function appendHighlighted(container, fullText, slice) {
  const cleanFull = redactLongHashes(fullText);
  const cleanSlice = slice ? redactLongHashes(slice) : '';
  for (const seg of splitTextForHighlight(cleanFull, cleanSlice)) {
    if (seg.highlight) {
      container.appendChild(el('mark', { className: 'match-highlight' }, seg.text));
    } else {
      container.appendChild(document.createTextNode(seg.text));
    }
  }
}

function renderReportInto(sheet, payload) {
  sheet.replaceChildren();
  const scan = payload?.scan || payload || {};
  const diff = payload?.diffWithPrevious ?? payload?.diff ?? null;
  const consentComparison = payload?.consentComparison ?? null;
  const meta = payload?.metadata || {};

  const thirdCount = scan.distinctThirdPartyDomainCount ?? 0;

  // Top bar
  const topbar = el('header', { className: 'topbar' });
  topbar.appendChild(el('span', {}, 'LEAKLENS FORENSIC AUDIT REPORT'));
  topbar.appendChild(
    el('span', {}, `GRADE ${scan.gradeOrScore || 'A'} · ${formatCaseDate(scan.startedAt)}`)
  );
  sheet.appendChild(topbar);

  // Hero headline + stamp
  const hero = el('section', { className: 'hero' });
  const h1 = el('h1');
  const { before, countSegment, after } = splitHeadlineCountSegment(
    scan.headline || 'No leaks of the test email were detected in this trace.'
  );
  h1.appendChild(document.createTextNode(before));
  if (countSegment) {
    h1.appendChild(el('span', { className: 'leak-count-underline' }, countSegment));
  }
  h1.appendChild(document.createTextNode(after));
  hero.appendChild(h1);
  hero.appendChild(
    el(
      'div',
      { className: `stamp${thirdCount > 0 ? ' leaked' : ''}` },
      thirdCount > 0 ? 'LEAKED' : 'CLEAR'
    )
  );
  sheet.appendChild(hero);

  // Metadata
  const metaSec = el('section', { className: 'section' });
  metaSec.appendChild(el('h2', {}, 'Scan Metadata'));
  const grid = el('div', { className: 'meta-grid' });
  const cells = [
    ['SITE / ORIGIN', scan.pageUrl || scan.origin || '(unknown)'],
    ['SCAN DATE', new Date(scan.startedAt || Date.now()).toISOString()],
    ['BROWSER VERSION', meta.browserVersion || navigator.userAgent],
    ['CONSENT CHOICE', scan.consentChoice || 'unknown'],
    ['SUBMIT USED', scan.submitUsed ? 'Yes' : 'No'],
    ['SYNTHETIC TEST EMAIL', meta.testEmail || scan.testEmail || 'synthetic trace probe'],
  ];
  for (const [label, value] of cells) {
    const cell = el('div', { className: 'meta-cell' });
    cell.appendChild(el('span', { className: 'label' }, label));
    cell.appendChild(document.createTextNode(String(value)));
    grid.appendChild(cell);
  }
  metaSec.appendChild(grid);
  sheet.appendChild(metaSec);

  // Executive Summary
  const execSec = el('section', { className: 'section' });
  execSec.appendChild(el('h2', {}, 'Executive Summary'));
  const execBox = el('div', { className: 'box' });
  const sentences = payload?.executiveSummary || buildExecutiveSummarySentences(scan, diff, consentComparison);
  execBox.appendChild(el('p', {}, sentences.join(' ')));
  execSec.appendChild(execBox);
  sheet.appendChild(execSec);

  // Counts by severity & category
  const countSec = el('section', { className: 'section' });
  countSec.appendChild(el('h2', {}, 'Counts by Severity & Category'));
  const sevCounts = payload?.severityCounts || {};
  const sevRow = el('div', { className: 'chip-row' });
  for (const [k, v] of Object.entries(sevCounts)) {
    sevRow.appendChild(el('span', { className: `chip sev-${k}` }, `${k.toUpperCase()}: ${v}`));
  }
  const catCounts = payload?.categoryCounts || {};
  const catRow = el('div', { className: 'chip-row' });
  for (const [k, v] of Object.entries(catCounts)) {
    catRow.appendChild(el('span', { className: 'chip' }, `${k}: ${v}`));
  }
  countSec.appendChild(sevRow);
  countSec.appendChild(catRow);
  sheet.appendChild(countSec);

  // Timeline
  const timeline = buildTimelineTicks(scan);
  const tlSec = el('section', { className: 'section' });
  tlSec.appendChild(el('h2', {}, `Trace Timeline (0.0s to ${timeline.durationLabel})`));
  const track = el('div', { className: 'timeline-track' });
  track.appendChild(el('div', { className: 'tl-axis' }));
  for (const m of timeline.markerTicks) {
    const marker = el('div', { className: 'tl-marker', style: `left:${m.pct}%` }, m.shortCode);
    track.appendChild(marker);
  }
  for (const l of timeline.leakTicks) {
    track.appendChild(el('div', { className: 'tl-leak', style: `left:${l.pct}%` }));
  }
  tlSec.appendChild(track);
  sheet.appendChild(tlSec);

  // Destination Table
  const findings = Array.isArray(scan.findings) ? scan.findings : [];
  const tableSec = el('section', { className: 'section' });
  tableSec.appendChild(el('h2', {}, 'Destination Table'));
  const table = el('table');
  const thead = el('thead');
  const headTr = el('tr');
  for (const h of ['#', 'Domain', 'Company', 'Category', 'Severity', 'Format', 'Phase']) {
    headTr.appendChild(el('th', {}, h));
  }
  thead.appendChild(headTr);
  table.appendChild(thead);

  const tbody = el('tbody');
  if (findings.length === 0) {
    const tr = el('tr');
    const td = el('td', { colspan: '7', className: 'muted' }, 'No customer email matches detected.');
    tr.appendChild(td);
    tbody.appendChild(tr);
  } else {
    findings.forEach((f, idx) => {
      const tr = el('tr');
      const sev = String(f.severity || 'medium').toLowerCase();
      tr.appendChild(el('td', {}, String(idx + 1).padStart(2, '0')));
      tr.appendChild(el('td', {}, `${f.domain || '(unknown)'} (${f.party || 'third'})`));
      tr.appendChild(el('td', {}, f.company || 'unknown third party'));
      tr.appendChild(el('td', {}, f.category || 'unknown'));
      tr.appendChild(el('td', {}, sev.toUpperCase()));
      tr.appendChild(el('td', {}, formatFormatChip(f)));
      tr.appendChild(
        el('td', {}, `${formatPhaseLabel(f.phase)} (${formatTimeOffset(f.time, scan.startedAt)})`)
      );
      tbody.appendChild(tr);
    });
  }
  table.appendChild(tbody);
  tableSec.appendChild(table);
  sheet.appendChild(tableSec);

  // Evidence + Remediation
  const displayFindings = findings.filter((f) => f.party === 'third');
  const evSec = el('section', { className: 'section' });
  evSec.appendChild(el('h2', {}, 'Forensic Evidence & Remediation'));
  if (displayFindings.length === 0) {
    evSec.appendChild(el('p', { className: 'muted' }, 'No third-party findings recorded.'));
  } else {
    displayFindings.forEach((f, idx) => {
      const card = el('article', { className: 'evidence-card' });
      const head = el('div', { className: 'evidence-head' });
      head.appendChild(
        el('strong', {}, `#${String(idx + 1).padStart(2, '0')} ${f.domain} — ${f.company || 'unknown third party'}`)
      );
      head.appendChild(
        el('span', { className: 'chip is-leak' }, `${String(f.severity || 'medium').toUpperCase()} · ${formatFormatChip(f)}`)
      );
      card.appendChild(head);

      const urlRow = el('div');
      urlRow.appendChild(el('span', { className: 'label' }, 'REQUEST URL'));
      const slice = extractMatchedSlice(f.evidenceSnippet);
      appendHighlighted(urlRow, f.url || `https://${f.domain}/`, slice);
      card.appendChild(urlRow);

      const rem = f.remediation || {};
      const remBox = el('div', { className: 'box' });
      remBox.appendChild(el('strong', {}, rem.title || 'Review third-party transmission'));
      if (rem.suggestedFix) remBox.appendChild(el('p', {}, `Fix: ${rem.suggestedFix}`));
      card.appendChild(remBox);
      evSec.appendChild(card);
    });
  }
  sheet.appendChild(evSec);

  // Limitations
  const limSec = el('section', { className: 'section' });
  limSec.appendChild(el('h2', {}, 'Audit Scope & Limitations'));
  const limBox = el('div', { className: 'box' });
  for (const line of payload?.limitations || []) {
    limBox.appendChild(el('p', {}, line));
  }
  limSec.appendChild(limBox);
  sheet.appendChild(limSec);
}

document.getElementById('print-now-btn')?.addEventListener('click', () => {
  window.print();
});

(async function initPrintPage() {
  const sheet = document.getElementById('print-sheet');
  try {
    const data = await chrome.storage?.session?.get([PRINT_STORAGE_KEY]);
    const payload = data?.[PRINT_STORAGE_KEY];
    if (!payload) {
      sheet.textContent = 'No audit report queued for printing. Export PDF from the LEAKLENS Side Panel.';
      return;
    }
    renderReportInto(sheet, payload);
    setTimeout(() => window.print(), 150);
  } catch (err) {
    sheet.textContent = `Could not load report for printing: ${err.message || String(err)}`;
  }
})();
