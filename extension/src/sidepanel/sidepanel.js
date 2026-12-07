import { DEFAULT_PROBE_DOMAIN, generateTestEmail } from '../engine/variants.js';
import { listFeatures } from '../config/features.js';
import { compareScans, compareConsentChoices } from '../engine/diff.js';
import { HASHED_EMAIL_PII_NOTE, HONEST_ZERO_FINDINGS_NOTE } from '../engine/summary.js';
import {
  buildAuditHtmlReport,
  buildExportFilename,
  buildExportableReport,
  serializeAuditJson,
} from '../report/export.js';
import {
  buildCurlCommand,
  buildTimelineTicks,
  computeCaseNumber,
  extractMatchedSlice,
  formatCaseDate,
  formatFormatChip,
  formatPhaseLabel,
  formatTimeOffset,
  formatVariantDescription,
  redactHashPreview,
  splitHeadlineCountSegment,
  splitTextForHighlight,
} from './render-helpers.js';

const DOMAIN_SETTING_KEY = 'leaklensProbeDomain';
const AFFILIATED_SETTING_KEY = 'leaklensAffiliatedDomains';

// Header & navigation elements
const caseNumberEl = document.getElementById('case-number');
const hostnameEl = document.getElementById('tab-hostname');
const caseDateEl = document.getElementById('case-date');
const navTabs = Array.from(document.querySelectorAll('.nav-tab'));
const screens = Array.from(document.querySelectorAll('.screen'));
const errorBoxEl = document.getElementById('error-box');

// Screen 1: Start
const stampEl = document.getElementById('capture-stamp');
const permissionCheckboxEl = document.getElementById('permission-checkbox');
const emailPillEl = document.getElementById('test-email-pill');
const copyEmailBtn = document.getElementById('copy-email-btn');
const regenEmailBtn = document.getElementById('regen-email-btn');
const consentSelectEl = document.getElementById('consent-choice-select');
const startBtn = document.getElementById('start-btn');
const startHintEl = document.getElementById('start-hint');

// Screen 2: Live trace
const liveStatusChipEl = document.getElementById('live-status-chip');
const totalCountEl = document.getElementById('total-count-label');
const blurCountdownEl = document.getElementById('blur-countdown');
const phaseEls = Array.from(document.querySelectorAll('#phases-list .phase-item'));
const typeEmailBtn = document.getElementById('type-email-btn');
const stopBtn = document.getElementById('stop-btn');
const statusLogEl = document.getElementById('status-log');
const liveLeakCountEl = document.getElementById('live-leak-count');
const liveLeakTbodyEl = document.getElementById('live-leak-tbody');
const markerCountEl = document.getElementById('marker-count-label');
const eventLogEl = document.getElementById('event-log');
const domainTbodyEl = document.getElementById('domain-tbody');

// Screen 3: Report
const verdictStampEl = document.getElementById('verdict-stamp');
const auditHeadlineEl = document.getElementById('audit-headline');
const auditDisclaimerEl = document.getElementById('audit-disclaimer');
const timelineEndLabelEl = document.getElementById('timeline-end-label');
const timelineStripEl = document.getElementById('timeline-strip');
const reportGradeBadgeEl = document.getElementById('report-grade-badge');
const reportLedgerListEl = document.getElementById('report-ledger-list');
const detectorSuiteSectionEl = document.getElementById('detector-suite-section');
const detectorsBadgeEl = document.getElementById('detectors-badge');
const detectorSuiteListEl = document.getElementById('detector-suite-list');
const openEvidenceBtn = document.getElementById('open-evidence-btn');
const exportHtmlBtn = document.getElementById('export-html-btn');
const exportJsonBtn = document.getElementById('export-json-btn');
const exportPdfBtn = document.getElementById('export-pdf-btn');

// Screen 4: Evidence
const prevEvidenceBtn = document.getElementById('prev-evidence-btn');
const nextEvidenceBtn = document.getElementById('next-evidence-btn');
const evidenceEmptyEl = document.getElementById('evidence-empty');
const evidenceContentEl = document.getElementById('evidence-content');
const evidenceDomainEl = document.getElementById('evidence-domain');
const evidenceSeverityEl = document.getElementById('evidence-severity');
const evidenceFormatEl = document.getElementById('evidence-format');
const evidenceUrlEl = document.getElementById('evidence-url');
const evidenceFieldEl = document.getElementById('evidence-field');
const evidencePhaseEl = document.getElementById('evidence-phase');
const evidenceVariantEl = document.getElementById('evidence-variant');
const evidenceSnippetEl = document.getElementById('evidence-snippet');
const evidenceRemTitleEl = document.getElementById('evidence-rem-title');
const evidenceRemWhyEl = document.getElementById('evidence-rem-why');
const evidenceRemCheckEl = document.getElementById('evidence-rem-check');
const evidenceRemFixEl = document.getElementById('evidence-rem-fix');
const copyCurlBtn = document.getElementById('copy-curl-btn');
const backReportBtn = document.getElementById('back-report-btn');
const hashedEmailExplainerEl = document.getElementById('hashed-email-explainer');

// Screen 5: History & compare
const historyCountEl = document.getElementById('history-count-label');
const diffSectionEl = document.getElementById('diff-section');
const diffBadgeEl = document.getElementById('diff-badge');
const diffHeadlineEl = document.getElementById('diff-headline');
const diffDetailsEl = document.getElementById('diff-details');
const consentSectionEl = document.getElementById('consent-section');
const consentHeadlineEl = document.getElementById('consent-headline');
const consentDomainsEl = document.getElementById('consent-domains');
const historyTbodyEl = document.getElementById('history-tbody');

// Screen 6: Settings
const probeDomainInput = document.getElementById('probe-domain-input');
const affiliatedDomainsInput = document.getElementById('affiliated-domains-input');
const weeklyReminderToggleEl = document.getElementById('weekly-reminder-toggle');
const confirmedOriginsListEl = document.getElementById('confirmed-origins-list');
const featureFlagsListEl = document.getElementById('feature-flags-list');
const clearAllBtn = document.getElementById('clear-all-btn');

let keepAlivePort = null;
let pollTimerId = null;
let blurIntervalId = null;
let activeTabId = null;
let activeOrigin = '';
let activePageUrl = '';
let cachedScans = [];
let activeReportScan = null;
let activeReportDiff = null;
let activeConsentComparison = null;
let selectedFindingIndex = 0;
let currentTestEmail = generateTestEmail(DEFAULT_PROBE_DOMAIN);
let isTyping = false;
let blurWaitStartedAt = null;

/**
 * Switches between the 6 case-file screens cleanly and keeps aria state synced.
 */
function showScreen(screenName) {
  for (const s of screens) {
    s.hidden = s.dataset.screen !== screenName;
  }
  for (const tab of navTabs) {
    const active = tab.dataset.nav === screenName;
    tab.classList.toggle('is-active', active);
    if (active) {
      tab.setAttribute('aria-current', 'page');
    } else {
      tab.removeAttribute('aria-current');
    }
  }
}

for (const tab of navTabs) {
  tab.addEventListener('click', () => {
    showScreen(tab.dataset.nav);
  });
}

function showError(msg) {
  if (!msg) {
    errorBoxEl.hidden = true;
    errorBoxEl.textContent = '';
    return;
  }
  errorBoxEl.hidden = false;
  errorBoxEl.textContent = msg;
}

function openKeepAlivePort() {
  if (keepAlivePort) return;
  keepAlivePort = chrome.runtime.connect({ name: 'leaklens-keepalive' });
  keepAlivePort.onMessage.addListener((msg) => {
    if (msg?.status) applyStatus(msg.status);
  });
  keepAlivePort.onDisconnect.addListener(() => {
    keepAlivePort = null;
  });
}

function closeKeepAlivePort() {
  if (keepAlivePort) {
    keepAlivePort.disconnect();
    keepAlivePort = null;
  }
}

function syncStartButtonState() {
  const checked = Boolean(permissionCheckboxEl?.checked);
  const capturing = !stopBtn.disabled;
  startBtn.disabled = !checked || capturing;
  if (startHintEl) {
    if (capturing) {
      startHintEl.textContent = 'Tracing is active on the Live tab.';
    } else if (!checked) {
      startHintEl.textContent = 'Step 1: Tick the permission box above to unlock Start trace.';
    } else {
      startHintEl.textContent = 'Ready — click Start trace, then focus an email input and press Type test email.';
    }
  }
}

permissionCheckboxEl?.addEventListener('change', syncStartButtonState);

function renderHighlightedText(container, fullText, needle) {
  container.replaceChildren();
  const segments = splitTextForHighlight(fullText, needle);
  for (const seg of segments) {
    if (seg.highlight) {
      const mark = document.createElement('mark');
      mark.className = 'match-highlight';
      mark.textContent = seg.text;
      container.appendChild(mark);
    } else {
      container.appendChild(document.createTextNode(seg.text));
    }
  }
}

function formatClockMs(epochMs) {
  if (typeof epochMs !== 'number' || !Number.isFinite(epochMs)) return '--:--:--';
  return new Date(epochMs).toISOString().slice(11, 23);
}

function syncBlurCountdown(hasBlur, active) {
  if (!hasBlur || !active) {
    blurWaitStartedAt = null;
    if (blurIntervalId !== null) {
      clearInterval(blurIntervalId);
      blurIntervalId = null;
    }
    if (!hasBlur) blurCountdownEl.textContent = '';
    return;
  }

  if (blurWaitStartedAt === null) {
    blurWaitStartedAt = Date.now();
  }

  const update = () => {
    const elapsed = Date.now() - blurWaitStartedAt;
    const remaining = Math.max(0, Math.ceil((5000 - elapsed) / 1000));
    blurCountdownEl.textContent = remaining > 0 ? `Wait ${remaining}s` : '5s wait complete';
    if (remaining === 0 && blurIntervalId !== null) {
      clearInterval(blurIntervalId);
      blurIntervalId = null;
    }
  };
  update();
  if (blurIntervalId === null) {
    blurIntervalId = setInterval(update, 250);
  }
}

function updateLiveChecklist(status) {
  const markers = status?.markers || [];
  const names = new Set(markers.map((m) => m.name));
  const active = Boolean(status?.active);
  const stoppedAfterRun = Boolean(!active && status?.detachReason);

  const doneStates = {
    1: names.has('field_focus'),
    2: names.has('typing_finished'),
    3: names.has('field_blur'),
    4: names.has('submit_clicked'),
    5: stoppedAfterRun,
  };

  let currentStep = active ? 1 : 0;
  if (active) {
    if (!doneStates[1]) currentStep = 1;
    else if (!doneStates[2]) currentStep = 2;
    else if (!doneStates[3]) currentStep = 3;
    else if (!doneStates[4]) currentStep = 4;
    else currentStep = 5;
  }

  for (const el of phaseEls) {
    const num = Number(el.dataset.phase);
    const isDone = Boolean(doneStates[num]);
    const isCurrent = num === currentStep;
    el.classList.toggle('done', isDone);
    el.classList.toggle('current', isCurrent);
    const badge = el.querySelector('.phase-badge');
    if (badge) {
      badge.textContent = isCurrent ? 'CURRENT' : isDone ? 'DONE' : '';
    }
  }

  syncBlurCountdown(names.has('field_blur'), active);
}

function renderEventLog(markers = []) {
  markerCountEl.textContent = `${markers.length} marker${markers.length === 1 ? '' : 's'}`;
  eventLogEl.replaceChildren();

  if (!Array.isArray(markers) || markers.length === 0) {
    const empty = document.createElement('li');
    empty.className = 'event-empty';
    empty.textContent = 'No user events recorded yet.';
    eventLogEl.appendChild(empty);
    return;
  }

  for (const m of markers) {
    const li = document.createElement('li');
    li.className = 'event-row';
    const left = document.createElement('span');
    left.textContent = m.name;
    const right = document.createElement('span');
    right.textContent = formatClockMs(m.time);
    li.appendChild(left);
    li.appendChild(right);
    eventLogEl.appendChild(li);
  }
}

function renderDomainTable(domainCounts = [], totalCount = 0) {
  totalCountEl.textContent = `${totalCount} request${totalCount === 1 ? '' : 's'}`;
  domainTbodyEl.replaceChildren();

  if (!Array.isArray(domainCounts) || domainCounts.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 5;
    td.className = 'empty-cell';
    td.textContent = 'No outbound requests recorded yet.';
    tr.appendChild(td);
    domainTbodyEl.appendChild(tr);
    return;
  }

  for (const row of domainCounts) {
    const tr = document.createElement('tr');
    const cells = [
      row.domain,
      String(row.totalRequests),
      String(row.postCount),
      String(row.withBodyCount),
      String(row.iframeCount),
    ];
    for (const val of cells) {
      const td = document.createElement('td');
      td.textContent = val;
      tr.appendChild(td);
    }
    domainTbodyEl.appendChild(tr);
  }
}

function renderLiveLeaks(leaks = []) {
  liveLeakCountEl.textContent = `${leaks.length} leak${leaks.length === 1 ? '' : 's'}`;
  liveLeakTbodyEl.replaceChildren();

  if (!Array.isArray(leaks) || leaks.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 3;
    td.className = 'empty-cell';
    td.textContent = 'No test-email leaks spotted yet.';
    tr.appendChild(td);
    liveLeakTbodyEl.appendChild(tr);
    return;
  }

  for (const leak of leaks) {
    const tr = document.createElement('tr');

    const domTd = document.createElement('td');
    domTd.textContent = leak.domain || '(unknown)';

    const prevTd = document.createElement('td');
    prevTd.textContent = redactHashPreview(leak.evidenceSnippet);

    const fmtTd = document.createElement('td');
    const chip = document.createElement('span');
    chip.className = 'chip is-leak';
    chip.textContent = formatFormatChip(leak);
    fmtTd.appendChild(chip);

    tr.appendChild(domTd);
    tr.appendChild(prevTd);
    tr.appendChild(fmtTd);
    liveLeakTbodyEl.appendChild(tr);
  }
}

function renderTimeline(scan) {
  timelineStripEl.replaceChildren();
  const axis = document.createElement('div');
  axis.className = 'timeline-axis';
  timelineStripEl.appendChild(axis);

  if (!scan) {
    timelineEndLabelEl.textContent = '0.0s';
    return;
  }

  const timeline = buildTimelineTicks(scan);
  timelineEndLabelEl.textContent = timeline.durationLabel;

  for (const m of timeline.markerTicks) {
    const tick = document.createElement('div');
    tick.className = 'timeline-marker-tick';
    tick.style.left = `${m.pct}%`;
    tick.title = `${m.label} (${m.offset})`;
    tick.textContent = m.shortCode;
    timelineStripEl.appendChild(tick);
  }

  for (const l of timeline.leakTicks) {
    const bar = document.createElement('div');
    bar.className = 'timeline-leak-bar';
    bar.style.left = `${l.pct}%`;
    bar.title = `Leak to ${l.domain} (${l.form}) at ${l.offset}`;
    bar.setAttribute('aria-label', bar.title);
    timelineStripEl.appendChild(bar);
  }
}

function getReportFindings(scan) {
  if (!scan?.findings) return [];
  const third = scan.findings.filter((f) => f.party === 'third');
  return third.length > 0 ? third : scan.findings;
}

function renderDetectorSuite(detectorReport) {
  if (!detectorSuiteSectionEl || !detectorSuiteListEl) return;
  if (!detectorReport) {
    detectorSuiteSectionEl.hidden = true;
    return;
  }

  detectorSuiteSectionEl.hidden = false;
  detectorSuiteListEl.replaceChildren();

  const cards = [];
  if (detectorReport.canary) {
    cards.push({
      title: '1. Canary Multi-Field Flow',
      badge: `${detectorReport.canary.findingsCount} hits`,
      detail: detectorReport.canary.summaryText,
      isAlert: detectorReport.canary.findingsCount > 0,
    });
  }
  if (detectorReport.fingerprinting) {
    const fp = detectorReport.fingerprinting;
    cards.push({
      title: '2. Fingerprinting Scripts (3+ APIs)',
      badge: `${fp.flaggedCount} flagged`,
      detail:
        fp.flaggedCount > 0
          ? fp.findings.map((f) => f.evidence).join(' ')
          : 'No third-party script called 3+ fingerprinting APIs.',
      isAlert: fp.flaggedCount > 0,
    });
  }
  if (detectorReport.replay) {
    const rp = detectorReport.replay;
    cards.push({
      title: '3. Keystroke & Session Replay',
      badge: `${rp.flaggedCount} flagged`,
      detail:
        rp.flaggedCount > 0
          ? rp.findings.map((f) => f.evidence).join(' ')
          : 'No third-party input listeners or replay streams detected.',
      isAlert: rp.flaggedCount > 0,
    });
  }
  if (detectorReport.identitySync) {
    const id = detectorReport.identitySync;
    cards.push({
      title: '4. Identity Syncing & Pixels',
      badge: `${id.flaggedCount} flagged`,
      detail:
        id.flaggedCount > 0
          ? id.findings.map((f) => f.evidence).join(' ')
          : 'No cross-site cookie/storage ID syncing, 1x1 pixels, or CNAME cloaking detected.',
      isAlert: id.flaggedCount > 0,
    });
  }

  const totalAlerts = cards.filter((c) => c.isAlert).length;
  if (detectorsBadgeEl) {
    detectorsBadgeEl.textContent = `${totalAlerts}/${cards.length} triggered`;
  }

  for (const c of cards) {
    const box = document.createElement('div');
    box.className = 'diff-group';
    if (c.isAlert) box.classList.add('diff-new');

    const head = document.createElement('div');
    head.className = 'section-head';
    const title = document.createElement('strong');
    title.textContent = c.title;
    const badge = document.createElement('span');
    badge.className = `chip${c.isAlert ? ' is-leak' : ''}`;
    badge.textContent = c.badge;
    head.appendChild(title);
    head.appendChild(badge);

    const body = document.createElement('div');
    body.className = 'hint-text';
    body.textContent = c.detail;

    box.appendChild(head);
    box.appendChild(body);
    detectorSuiteListEl.appendChild(box);
  }
}

function renderReportScreen(scan) {
  activeReportScan = scan || null;
  caseNumberEl.textContent = computeCaseNumber(cachedScans.length, scan);

  if (!scan) {
    caseDateEl.textContent = formatCaseDate();
    verdictStampEl.textContent = 'CLEAR';
    verdictStampEl.classList.remove('stamp-leaked');
    auditHeadlineEl.textContent = 'No trace analyzed yet.';
    auditDisclaimerEl.textContent = '';
    reportGradeBadgeEl.textContent = 'GRADE A';
    renderTimeline(null);
    reportLedgerListEl.replaceChildren();
    const empty = document.createElement('div');
    empty.className = 'empty-cell boxed';
    empty.textContent = 'Run a trace or open a scan from History to view findings.';
    reportLedgerListEl.appendChild(empty);
    openEvidenceBtn.disabled = true;
    exportHtmlBtn.disabled = true;
    exportJsonBtn.disabled = true;
    exportPdfBtn.disabled = true;
    renderDetectorSuite(null);
    renderEvidenceScreen();
    return;
  }

  caseDateEl.textContent = formatCaseDate(scan.startedAt);
  const thirdCount = scan.distinctThirdPartyDomainCount || 0;
  verdictStampEl.textContent = thirdCount > 0 ? 'LEAKED' : 'CLEAR';
  verdictStampEl.classList.toggle('stamp-leaked', thirdCount > 0);
  reportGradeBadgeEl.textContent = `GRADE ${scan.gradeOrScore || 'A'}`;

  // Render serif headline with red underline safely via text nodes (no innerHTML)
  auditHeadlineEl.replaceChildren();
  const { before, countSegment, after } = splitHeadlineCountSegment(
    scan.headline || 'No leaks of the test email were detected in this trace.'
  );
  auditHeadlineEl.appendChild(document.createTextNode(before));
  if (countSegment) {
    const ul = document.createElement('span');
    ul.className = 'leak-count-underline';
    ul.textContent = countSegment;
    auditHeadlineEl.appendChild(ul);
  }
  auditHeadlineEl.appendChild(document.createTextNode(after));

  auditDisclaimerEl.textContent =
    thirdCount > 0 ? HASHED_EMAIL_PII_NOTE : HONEST_ZERO_FINDINGS_NOTE;

  renderTimeline(scan);

  const findings = getReportFindings(scan);
  reportLedgerListEl.replaceChildren();

  if (findings.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-cell boxed';
    empty.textContent = 'No matching customer data transmissions detected.';
    reportLedgerListEl.appendChild(empty);
    openEvidenceBtn.disabled = true;
    exportHtmlBtn.disabled = false;
    exportJsonBtn.disabled = false;
    exportPdfBtn.disabled = false;
    selectedFindingIndex = 0;
    renderEvidenceScreen();
    return;
  }

  selectedFindingIndex = Math.min(selectedFindingIndex, findings.length - 1);
  openEvidenceBtn.disabled = false;
  exportHtmlBtn.disabled = false;
  exportJsonBtn.disabled = false;
  exportPdfBtn.disabled = false;

  findings.forEach((f, idx) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `ledger-row${idx === selectedFindingIndex ? ' is-selected' : ''}`;

    const top = document.createElement('div');
    top.className = 'ledger-row-top';

    const dom = document.createElement('span');
    dom.className = 'ledger-domain';
    dom.textContent = `${String(idx + 1).padStart(2, '0')}. ${f.domain || '(unknown)'}`;

    const sev = document.createElement('span');
    const sevVal = String(f.severity || 'medium').toLowerCase();
    sev.className = `chip sev-${sevVal}`;
    sev.textContent = sevVal.toUpperCase();

    top.appendChild(dom);
    top.appendChild(sev);

    const bottom = document.createElement('div');
    bottom.className = 'ledger-row-bottom';

    const meta = document.createElement('span');
    meta.textContent = `${f.company || 'unknown third party'} · ${f.category || 'unknown'}`;

    const right = document.createElement('span');
    const chip = document.createElement('span');
    chip.className = `chip${f.party === 'third' ? ' is-leak' : ''}`;
    chip.textContent = formatFormatChip(f);

    const offset = document.createTextNode(` ${formatTimeOffset(f.time, scan.startedAt)}`);
    right.appendChild(chip);
    right.appendChild(offset);

    bottom.appendChild(meta);
    bottom.appendChild(right);

    btn.appendChild(top);
    btn.appendChild(bottom);

    btn.addEventListener('click', () => {
      selectedFindingIndex = idx;
      renderReportScreen(scan);
      renderEvidenceScreen();
      showScreen('evidence');
    });

    reportLedgerListEl.appendChild(btn);
  });

  renderDetectorSuite(scan.detectorReport || null);
  renderEvidenceScreen();
}

function renderEvidenceScreen() {
  const findings = getReportFindings(activeReportScan);
  const finding = findings[selectedFindingIndex] || null;

  if (!finding) {
    evidenceEmptyEl.hidden = false;
    evidenceContentEl.hidden = true;
    prevEvidenceBtn.disabled = true;
    nextEvidenceBtn.disabled = true;
    return;
  }

  evidenceEmptyEl.hidden = true;
  evidenceContentEl.hidden = false;
  prevEvidenceBtn.disabled = selectedFindingIndex <= 0;
  nextEvidenceBtn.disabled = selectedFindingIndex >= findings.length - 1;

  evidenceDomainEl.textContent = finding.domain || '(unknown)';
  const sevVal = String(finding.severity || 'medium').toLowerCase();
  evidenceSeverityEl.className = `chip sev-${sevVal}`;
  evidenceSeverityEl.textContent = sevVal.toUpperCase();
  evidenceFormatEl.className = `chip${finding.party === 'third' ? ' is-leak' : ''}`;
  evidenceFormatEl.textContent = formatFormatChip(finding);

  const matchedSlice = extractMatchedSlice(finding.evidenceSnippet);
  renderHighlightedText(evidenceUrlEl, finding.url || `https://${finding.domain}/`, matchedSlice);
  renderHighlightedText(evidenceSnippetEl, finding.evidenceSnippet || '(no snippet)', matchedSlice);

  evidenceFieldEl.textContent = `${finding.fieldName || '(unknown)'} [${finding.location || 'request'}]`;
  evidencePhaseEl.textContent = formatPhaseLabel(finding.phase);
  evidenceVariantEl.textContent = formatVariantDescription(finding.matchedVariant);

  const rem = finding.remediation || {};
  evidenceRemTitleEl.textContent = rem.title || 'Review third-party transmission';
  evidenceRemWhyEl.textContent = rem.whyItMatters || '';
  evidenceRemCheckEl.textContent = rem.whatToCheck ? `Check: ${rem.whatToCheck}` : '';
  evidenceRemFixEl.textContent = rem.suggestedFix ? `Fix: ${rem.suggestedFix}` : '';

  hashedEmailExplainerEl.textContent = HASHED_EMAIL_PII_NOTE;
}

prevEvidenceBtn?.addEventListener('click', () => {
  if (selectedFindingIndex > 0) {
    selectedFindingIndex -= 1;
    renderEvidenceScreen();
  }
});

nextEvidenceBtn?.addEventListener('click', () => {
  const findings = getReportFindings(activeReportScan);
  if (selectedFindingIndex < findings.length - 1) {
    selectedFindingIndex += 1;
    renderEvidenceScreen();
  }
});

openEvidenceBtn?.addEventListener('click', () => {
  renderEvidenceScreen();
  showScreen('evidence');
});

backReportBtn?.addEventListener('click', () => {
  showScreen('report');
});

copyCurlBtn?.addEventListener('click', async () => {
  const findings = getReportFindings(activeReportScan);
  const finding = findings[selectedFindingIndex];
  if (!finding) return;
  try {
    await navigator.clipboard.writeText(buildCurlCommand(finding));
    copyCurlBtn.textContent = 'Copied curl';
    setTimeout(() => {
      copyCurlBtn.textContent = 'Copy as curl';
    }, 1200);
  } catch {
    copyCurlBtn.textContent = 'Clipboard denied';
  }
});

function triggerBlobDownload(content, mimeType, filename) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function buildCurrentReportEnvelope() {
  return buildExportableReport(activeReportScan, activeReportDiff, activeConsentComparison, {
    browserVersion: navigator.userAgent,
    testEmail: currentTestEmail,
  });
}

exportHtmlBtn?.addEventListener('click', () => {
  if (!activeReportScan) return;
  const html = buildAuditHtmlReport(buildCurrentReportEnvelope());
  const filename = buildExportFilename(
    activeReportScan.origin || hostnameEl.textContent,
    activeReportScan.startedAt,
    'html'
  );
  triggerBlobDownload(html, 'text/html;charset=utf-8', filename);
});

exportJsonBtn?.addEventListener('click', () => {
  if (!activeReportScan) return;
  const json = serializeAuditJson(buildCurrentReportEnvelope());
  const filename = buildExportFilename(
    activeReportScan.origin || hostnameEl.textContent,
    activeReportScan.startedAt,
    'json'
  );
  triggerBlobDownload(json, 'application/json', filename);
});

exportPdfBtn?.addEventListener('click', async () => {
  if (!activeReportScan) return;
  const report = buildCurrentReportEnvelope();
  await chrome.storage?.session?.set({ leaklensPrintReport: report }).catch(() => {});
  const printUrl = chrome.runtime.getURL('src/report/print.html');
  await chrome.tabs.create({ url: printUrl });
});

function renderDiffView(diff) {
  activeReportDiff = diff || null;
  if (!diff) {
    diffSectionEl.hidden = true;
    return;
  }

  diffSectionEl.hidden = false;
  diffHeadlineEl.textContent = diff.headline || 'No changes detected.';
  const newCount = new Set((diff.newDestinations || []).map((d) => d.domain)).size;
  const remCount = new Set((diff.removedDestinations || []).map((d) => d.domain)).size;
  diffBadgeEl.textContent = `${newCount} new · ${(diff.changedFormats || []).length} changed · ${remCount} removed`;

  diffDetailsEl.replaceChildren();

  if ((diff.newDestinations || []).length > 0) {
    const group = document.createElement('div');
    group.className = 'diff-group diff-new';
    const title = document.createElement('div');
    title.className = 'diff-group-title';
    title.textContent = 'New destinations (highlighted)';
    const body = document.createElement('div');
    body.textContent = diff.newDestinations
      .map((d) => `${d.domain} (${d.kind}${d.company && d.company !== 'unknown third party' ? ` · ${d.company}` : ''})`)
      .join(', ');
    group.appendChild(title);
    group.appendChild(body);
    diffDetailsEl.appendChild(group);
  }

  if ((diff.changedFormats || []).length > 0) {
    const group = document.createElement('div');
    group.className = 'diff-group';
    const title = document.createElement('div');
    title.className = 'diff-group-title';
    title.textContent = 'Changed data formats';
    const body = document.createElement('div');
    body.textContent = diff.changedFormats.map((c) => c.description).join(' | ');
    group.appendChild(title);
    group.appendChild(body);
    diffDetailsEl.appendChild(group);
  }

  if ((diff.removedDestinations || []).length > 0) {
    const group = document.createElement('div');
    group.className = 'diff-group';
    const title = document.createElement('div');
    title.className = 'diff-group-title';
    title.textContent = 'Removed destinations';
    const body = document.createElement('div');
    body.textContent = diff.removedDestinations.map((d) => `${d.domain} (${d.kind})`).join(', ');
    group.appendChild(title);
    group.appendChild(body);
    diffDetailsEl.appendChild(group);
  }
}

function renderConsentComparison(consentComparison) {
  activeConsentComparison = consentComparison || null;
  if (!consentComparison) {
    consentSectionEl.hidden = true;
    return;
  }

  consentSectionEl.hidden = false;
  consentHeadlineEl.textContent = consentComparison.headline;
  consentHeadlineEl.classList.toggle('has-leaks', consentComparison.stillSentCount > 0);
  consentDomainsEl.textContent =
    consentComparison.rejectedDomains?.length > 0
      ? `Observed under Rejected: ${consentComparison.rejectedDomains.join(', ')}`
      : 'Zero third-party domains received customer email under Rejected consent.';
}

function formatShortTimestamp(epochMs) {
  if (typeof epochMs !== 'number' || !Number.isFinite(epochMs)) return '--';
  try {
    return new Intl.DateTimeFormat('en-US', {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }).format(new Date(epochMs));
  } catch {
    return new Date(epochMs).toISOString().slice(0, 16);
  }
}

function renderHistory(scans = [], consentComparison = null) {
  cachedScans = Array.isArray(scans) ? scans : [];
  historyCountEl.textContent = `${cachedScans.length} scan${cachedScans.length === 1 ? '' : 's'}`;
  historyTbodyEl.replaceChildren();

  if (cachedScans.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 5;
    td.className = 'empty-cell';
    td.textContent = 'No saved scans for this origin yet.';
    tr.appendChild(td);
    historyTbodyEl.appendChild(tr);
    renderConsentComparison(null);
    return;
  }

  for (let i = 0; i < cachedScans.length; i++) {
    const scan = cachedScans[i];
    const prev = cachedScans[i + 1] || null;
    const tr = document.createElement('tr');

    const dateTd = document.createElement('td');
    dateTd.textContent = formatShortTimestamp(scan.startedAt);

    const consentTd = document.createElement('td');
    consentTd.textContent = scan.consentChoice || 'unknown';

    const countTd = document.createElement('td');
    countTd.textContent = String(scan.distinctThirdPartyDomainCount ?? 0);

    const gradeTd = document.createElement('td');
    gradeTd.textContent = scan.gradeOrScore || 'A';

    const actionTd = document.createElement('td');
    const wrap = document.createElement('div');
    wrap.className = 'history-actions';

    const openBtn = document.createElement('button');
    openBtn.type = 'button';
    openBtn.className = 'btn-mini';
    openBtn.textContent = 'Open';
    openBtn.addEventListener('click', () => {
      selectedFindingIndex = 0;
      renderReportScreen(scan);
      showScreen('report');
    });
    wrap.appendChild(openBtn);

    if (prev) {
      const cmpBtn = document.createElement('button');
      cmpBtn.type = 'button';
      cmpBtn.className = 'btn-mini';
      cmpBtn.textContent = 'Compare';
      cmpBtn.addEventListener('click', () => {
        selectedFindingIndex = 0;
        renderReportScreen(scan);
        renderDiffView(compareScans(prev, scan));
      });
      wrap.appendChild(cmpBtn);
    }

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn-mini btn-danger';
    delBtn.textContent = 'Del';
    delBtn.addEventListener('click', async () => {
      const res = await chrome.runtime.sendMessage({
        type: 'history:deleteScan',
        id: scan.id,
        origin: activeOrigin,
      });
      if (res?.ok) {
        applyHistoryData(res.scans, res.consentComparison);
      }
    });
    wrap.appendChild(delBtn);

    actionTd.appendChild(wrap);
    tr.appendChild(dateTd);
    tr.appendChild(consentTd);
    tr.appendChild(countTd);
    tr.appendChild(gradeTd);
    tr.appendChild(actionTd);
    historyTbodyEl.appendChild(tr);
  }

  renderConsentComparison(
    consentComparison ||
      (() => {
        const accepted = cachedScans.find((s) => s.consentChoice === 'accepted');
        const rejected = cachedScans.find((s) => s.consentChoice === 'rejected');
        return accepted && rejected ? compareConsentChoices(accepted, rejected) : null;
      })()
  );
}

function applyHistoryData(scans = [], consentComparison = null, explicitDiff = null) {
  renderHistory(scans, consentComparison);
  if (scans.length > 0) {
    renderReportScreen(scans[0]);
    if (explicitDiff) {
      renderDiffView(explicitDiff);
    } else if (scans.length >= 2) {
      renderDiffView(compareScans(scans[1], scans[0]));
    } else {
      renderDiffView(null);
    }
  } else {
    renderReportScreen(null);
    renderDiffView(null);
  }
}

function formatDetachReasonMessage(reason, recordCount = 0) {
  switch (reason) {
    case 'canceled_by_user':
      return `Trace stopped: Chrome debugging bar was closed or detached by user (${recordCount} requests).`;
    case 'target_closed':
      return `Trace stopped: Audited tab was closed (${recordCount} requests).`;
    case 'service_worker_restarted':
      return 'Trace interrupted: Extension background worker restarted—start a fresh trace.';
    case 'navigated_to_other_origin':
    case 'navigated_away':
      return `Trace stopped: Tab navigated away to another origin (${recordCount} requests).`;
    default:
      return `Trace finished (${reason}). Captured ${recordCount} requests.`;
  }
}

function renderConfirmedOrigins(confirmedOrigins = []) {
  if (!confirmedOriginsListEl) return;
  confirmedOriginsListEl.replaceChildren();
  const list = Array.isArray(confirmedOrigins) ? confirmedOrigins : [];

  if (list.length === 0) {
    const li = document.createElement('li');
    li.className = 'empty-cell';
    li.textContent = 'No confirmed origins stored yet.';
    confirmedOriginsListEl.appendChild(li);
    return;
  }

  for (const origin of list) {
    const li = document.createElement('li');
    li.className = 'confirmed-origin-row';

    const span = document.createElement('span');
    span.textContent = origin;

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn-mini btn-danger';
    btn.textContent = 'Revoke';
    btn.addEventListener('click', async () => {
      const res = await chrome.runtime
        .sendMessage({ type: 'settings:revokeOrigin', origin })
        .catch(() => null);
      if (res?.ok) {
        renderConfirmedOrigins(res.confirmedOrigins || []);
        if (origin === activeOrigin && permissionCheckboxEl) {
          permissionCheckboxEl.checked = false;
          syncStartButtonState();
        }
      }
    });

    li.appendChild(span);
    li.appendChild(btn);
    confirmedOriginsListEl.appendChild(li);
  }
}

function renderFeatureFlags(currentFlags = {}) {
  if (!featureFlagsListEl) return;
  featureFlagsListEl.replaceChildren();
  const flagsState = { ...currentFlags };
  const items = listFeatures(flagsState);

  for (const item of items) {
    const label = document.createElement('label');
    label.className = 'permission-row';

    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.checked = item.enabled;
    cb.addEventListener('change', async () => {
      flagsState[item.id] = cb.checked;
      await chrome.runtime
        .sendMessage({ type: 'settings:saveFeatureFlags', featureFlags: flagsState })
        .catch(() => {});
    });

    const text = document.createElement('span');
    text.textContent = `${item.label} [${item.id}]`;
    label.appendChild(cb);
    label.appendChild(text);
    featureFlagsListEl.appendChild(label);
  }
}

function applyStatus(status, opts = {}) {
  if (!status) return;
  const active = Boolean(status.active);
  isTyping = Boolean(status.typing);

  typeEmailBtn.disabled = !active || isTyping;
  typeEmailBtn.textContent = isTyping ? 'Typing...' : 'Type test email';
  stopBtn.disabled = !active;
  syncStartButtonState();

  stampEl.textContent = active ? 'TRACING' : status.detachReason ? 'STOPPED' : 'READY';
  liveStatusChipEl.textContent = active ? 'Tracing · Live' : status.detachReason ? 'Stopped' : 'Idle';

  if (status.testEmail) {
    currentTestEmail = status.testEmail;
    emailPillEl.textContent = currentTestEmail;
  }

  if (!opts.preserveError) {
    if (status.error) {
      showError(status.error);
    } else {
      showError('');
    }
  }

  const markerNames = new Set((status.markers || []).map((m) => m.name));
  if (active) {
    if (isTyping) {
      statusLogEl.textContent = 'Typing synthetic test email keystroke-by-keystroke...';
    } else if (markerNames.has('field_blur')) {
      statusLogEl.textContent = `Active (${status.recordCount || 0} requests recorded). Wait a moment, then press "Stop and see results".`;
    } else if (markerNames.has('typing_finished') || markerNames.has('typing_started')) {
      statusLogEl.textContent = `Typed! Click outside the email box on the page and wait 3–5s (${status.recordCount || 0} requests).`;
    } else {
      statusLogEl.textContent = `Tracing active (${status.recordCount || 0} requests). Click an email box on the page, then press "Type test email".`;
    }
    if (status.scriptingWarning && !markerNames.has('field_focus')) {
      statusLogEl.textContent += ' (CDP active; focus field directly to type.)';
    }
    openKeepAlivePort();
    startPolling();
  } else {
    stopPolling();
    closeKeepAlivePort();
    if (status.detachReason) {
      statusLogEl.textContent = formatDetachReasonMessage(status.detachReason, status.recordCount || 0);
    }
  }

  if (Array.isArray(status.domainCounts)) {
    renderDomainTable(status.domainCounts, status.recordCount || 0);
  }
  if (Array.isArray(status.markers)) {
    renderEventLog(status.markers);
  }
  updateLiveChecklist(status);
}

async function refreshCounts(opts = {}) {
  try {
    const [countRes, liveRes, statusRes] = await Promise.all([
      chrome.runtime.sendMessage({ type: 'capture:getRecordCount' }),
      chrome.runtime.sendMessage({ type: 'capture:getLiveLeaks' }),
      chrome.runtime.sendMessage({ type: 'capture:getStatus' }),
    ]);

    if (countRes?.ok) {
      renderDomainTable(countRes.domainCounts, countRes.recordCount);
      if (Array.isArray(countRes.markers)) {
        renderEventLog(countRes.markers);
      }
    }
    if (liveRes?.ok) {
      renderLiveLeaks(liveRes.leaks || []);
    }
    if (statusRes?.status) {
      applyStatus(statusRes.status, opts);
    }
  } catch {
    // Ignore transient wakeup latency.
  }
}

function startPolling() {
  if (pollTimerId !== null) return;
  pollTimerId = setInterval(() => {
    refreshCounts({ preserveError: true });
    keepAlivePort?.postMessage({ type: 'ping' });
  }, 500);
}

function stopPolling() {
  if (pollTimerId !== null) {
    clearInterval(pollTimerId);
    pollTimerId = null;
  }
}

async function loadOriginContext() {
  showError('');
  caseDateEl.textContent = formatCaseDate();
  try {
    const info = await chrome.runtime.sendMessage({ type: 'GET_ACTIVE_HOST' });
    activeTabId = info?.tabId ?? null;
    activeOrigin =
      info?.origin ||
      (info?.hostname && !info.hostname.startsWith('(') ? `https://${info.hostname}` : '');
    activePageUrl = info?.url || '';
    hostnameEl.textContent = info?.hostname || '(unknown)';
  } catch {
    hostnameEl.textContent = '(unavailable)';
  }

  if (activeOrigin) {
    try {
      const [histRes, settingsRes] = await Promise.all([
        chrome.runtime.sendMessage({ type: 'history:list', origin: activeOrigin }),
        chrome.runtime.sendMessage({ type: 'settings:get', origin: activeOrigin }),
      ]);
      if (settingsRes?.ok) {
        if (affiliatedDomainsInput) {
          affiliatedDomainsInput.value = (settingsRes.affiliatedDomains || []).join(', ');
        }
        if (weeklyReminderToggleEl) {
          weeklyReminderToggleEl.checked = Boolean(settingsRes.reminderEnabled);
        }
        if (permissionCheckboxEl) {
          permissionCheckboxEl.checked = Boolean(settingsRes.originConfirmed);
          syncStartButtonState();
        }
        renderConfirmedOrigins(settingsRes.confirmedOrigins || []);
        renderFeatureFlags(settingsRes.featureFlags || {});
      }
      if (histRes?.ok) {
        applyHistoryData(histRes.scans, histRes.consentComparison);
      }
    } catch {
      // Worker initializes lazily.
    }
  }
}

async function loadSettings() {
  try {
    const stored = await chrome.storage?.local?.get([DOMAIN_SETTING_KEY, AFFILIATED_SETTING_KEY]);
    const savedDomain = stored?.[DOMAIN_SETTING_KEY] || DEFAULT_PROBE_DOMAIN;
    probeDomainInput.value = savedDomain;
    if (affiliatedDomainsInput && stored?.[AFFILIATED_SETTING_KEY]) {
      affiliatedDomainsInput.value = stored[AFFILIATED_SETTING_KEY];
    }
    currentTestEmail = generateTestEmail(savedDomain);
    emailPillEl.textContent = currentTestEmail;
  } catch {
    emailPillEl.textContent = currentTestEmail;
  }
}

async function copyCurrentTestEmailToClipboard() {
  try {
    await navigator.clipboard.writeText(currentTestEmail);
    copyEmailBtn.textContent = 'Copied!';
    setTimeout(() => {
      copyEmailBtn.textContent = 'Copy';
    }, 1200);
  } catch {
    showError('Could not copy automatically—select the email text directly.');
  }
}

copyEmailBtn.addEventListener('click', copyCurrentTestEmailToClipboard);
emailPillEl?.addEventListener('click', copyCurrentTestEmailToClipboard);

regenEmailBtn.addEventListener('click', async () => {
  const domain = probeDomainInput.value.trim() || DEFAULT_PROBE_DOMAIN;
  currentTestEmail = generateTestEmail(domain);
  emailPillEl.textContent = currentTestEmail;
  await chrome.runtime.sendMessage({ type: 'capture:setTestEmail', email: currentTestEmail }).catch(() => {});
});

probeDomainInput.addEventListener('change', async () => {
  const domain = probeDomainInput.value.trim() || DEFAULT_PROBE_DOMAIN;
  probeDomainInput.value = domain;
  await chrome.storage?.local?.set({ [DOMAIN_SETTING_KEY]: domain }).catch(() => {});
  await chrome.runtime.sendMessage({ type: 'settings:saveTestEmailDomain', domain }).catch(() => {});
  currentTestEmail = generateTestEmail(domain);
  emailPillEl.textContent = currentTestEmail;
});

affiliatedDomainsInput?.addEventListener('change', async () => {
  const raw = affiliatedDomainsInput.value.trim();
  affiliatedDomainsInput.value = raw;
  await chrome.storage?.local?.set({ [AFFILIATED_SETTING_KEY]: raw }).catch(() => {});
  if (activeOrigin) {
    await chrome.runtime
      .sendMessage({
        type: 'settings:saveAffiliated',
        origin: activeOrigin,
        affiliatedDomains: raw,
      })
      .catch(() => {});
  }
});

weeklyReminderToggleEl?.addEventListener('change', async () => {
  if (!activeOrigin) return;
  const enabled = Boolean(weeklyReminderToggleEl.checked);
  const res = await chrome.runtime
    .sendMessage({ type: 'reminder:set', origin: activeOrigin, enabled })
    .catch(() => null);
  if (res?.ok) {
    statusLogEl.textContent = enabled
      ? `Weekly reminder scheduled for ${hostnameEl.textContent}.`
      : `Weekly reminder cleared for ${hostnameEl.textContent}.`;
  }
});

clearAllBtn?.addEventListener('click', async () => {
  const res = await chrome.runtime.sendMessage({ type: 'history:clearAll' }).catch(() => null);
  if (res?.ok) {
    if (weeklyReminderToggleEl) weeklyReminderToggleEl.checked = false;
    if (affiliatedDomainsInput) affiliatedDomainsInput.value = '';
    if (permissionCheckboxEl) permissionCheckboxEl.checked = false;
    syncStartButtonState();
    renderConfirmedOrigins([]);
    selectedFindingIndex = 0;
    applyHistoryData([], null, null);
    statusLogEl.textContent = 'All stored LEAKLENS scans, settings, confirmed origins, and weekly reminders deleted.';
  }
});

startBtn.addEventListener('click', async () => {
  if (!permissionCheckboxEl?.checked) return;
  showError('');
  openKeepAlivePort();
  renderLiveLeaks([]);
  statusLogEl.textContent = 'Starting capture...';

  try {
    const affiliatedDomains = (affiliatedDomainsInput?.value || '')
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    const res = await chrome.runtime.sendMessage({
      type: 'capture:start',
      tabId: activeTabId,
      origin: activeOrigin,
      pageUrl: activePageUrl,
      consentChoice: consentSelectEl?.value || 'unknown',
      permissionConfirmed: true,
      affiliatedDomains,
      testEmail: currentTestEmail,
      domain: probeDomainInput.value.trim() || DEFAULT_PROBE_DOMAIN,
    });
    if (!res?.ok) {
      throw new Error(res?.error || 'Could not start capture');
    }
    applyStatus(res.status);
    showScreen('live');
    await refreshCounts();
  } catch (error) {
    closeKeepAlivePort();
    stopPolling();
    applyStatus({ active: false, error: error.message || String(error) });
    statusLogEl.textContent = 'Capture did not start.';
  }
});

typeEmailBtn.addEventListener('click', async () => {
  showError('');
  typeEmailBtn.disabled = true;
  typeEmailBtn.textContent = 'Typing...';
  let hadError = false;
  try {
    const res = await chrome.runtime.sendMessage({
      type: 'capture:typeTestEmail',
      email: currentTestEmail,
    });
    if (!res?.ok) {
      throw new Error(res?.error || 'Failed to type test email');
    }
    statusLogEl.textContent = `Typed ${res.typedLength} characters! Click away from the box and wait 3–5s.`;
  } catch (error) {
    hadError = true;
    showError(error.message || String(error));
  } finally {
    await refreshCounts({ preserveError: hadError });
  }
});

stopBtn.addEventListener('click', async () => {
  showError('');
  stopPolling();
  try {
    const affiliatedDomains = (affiliatedDomainsInput?.value || '')
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const res = await chrome.runtime.sendMessage({
      type: 'capture:stop',
      consentChoice: consentSelectEl?.value || 'unknown',
      affiliatedDomains,
    });
    if (res?.status) applyStatus(res.status);
    selectedFindingIndex = 0;
    if (Array.isArray(res?.scans)) {
      applyHistoryData(res.scans, res.consentComparison || null, res.diff || null);
      showScreen('report');
    }
  } finally {
    closeKeepAlivePort();
  }
});

chrome.tabs?.onActivated?.addListener(() => {
  loadOriginContext();
});

chrome.tabs?.onUpdated?.addListener((_tabId, changeInfo, tab) => {
  if (tab?.active && (changeInfo.status === 'complete' || changeInfo.url)) {
    loadOriginContext();
  }
});

(async function init() {
  showScreen('start');
  syncStartButtonState();
  await loadSettings();
  await loadOriginContext();
  try {
    const res = await chrome.runtime.sendMessage({ type: 'capture:getStatus' });
    if (res?.status) {
      applyStatus(res.status);
      if (res.status.active) {
        showScreen('live');
      }
    }
  } catch {
    // Worker ready on next interaction.
  }
})();
