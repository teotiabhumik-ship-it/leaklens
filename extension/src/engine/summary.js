/**
 * Audit report summary builder for LEAKLENS.
 * Produces clear, accurate headlines for developers and security teams, attaches
 * classification + rule-based remediation to findings, and states honest limits.
 */

import defaultTrackers from '../data/trackers.json' with { type: 'json' };
import defaultRemediation from '../data/remediation.json' with { type: 'json' };
import {
  SEVERITY_RULES,
  classifyFinding,
  getFindingForm,
  isPreSubmitFinding,
} from './classify.js';
import { getRemediationForFinding } from './remediation.js';

export const HONEST_ZERO_FINDINGS_NOTE =
  'A trace with zero findings does not prove no data left the browser: payloads using custom encryption, WebAssembly obfuscation, native sendBeacon binaries outside inspected streams, or uncaptured flows could still transmit customer data.';

export const HASHED_EMAIL_PII_NOTE =
  'Hashed emails (even SHA-256) remain personal data: because email addresses have low entropy, ad-tech vendors and data brokers match incoming hashes against precomputed rainbow tables of customer email lists.';

/**
 * Formats the main headline sentence from third-party finding facts:
 * - Zero leaks: "No leaks of the test email were detected in this trace."
 * - With leaks: "Your site sent the customer's email, <raw|hashed|raw and hashed>, to <N> third-party <domain|domains> <before Submit|after Submit|before and after Submit>."
 */
export function formatHeadline({
  distinctThirdPartyDomainCount,
  hasRaw,
  hasHashed,
  hasBeforeSubmit,
  hasAfterSubmit,
}) {
  if (!distinctThirdPartyDomainCount || distinctThirdPartyDomainCount <= 0) {
    return 'No leaks of the test email were detected in this trace.';
  }

  let formPhrase = '';
  if (hasRaw && hasHashed) {
    formPhrase = ', raw and hashed,';
  } else if (hasRaw) {
    formPhrase = ', raw,';
  } else if (hasHashed) {
    formPhrase = ', hashed,';
  }

  const domainNoun =
    distinctThirdPartyDomainCount === 1 ? 'third-party domain' : 'third-party domains';

  let timingPhrase = '';
  if (hasBeforeSubmit && hasAfterSubmit) {
    timingPhrase = ' before and after Submit';
  } else if (hasBeforeSubmit) {
    timingPhrase = ' before Submit';
  } else if (hasAfterSubmit) {
    timingPhrase = ' after Submit';
  }

  return `Your site sent the customer's email${formPhrase} to ${distinctThirdPartyDomainCount} ${domainNoun}${timingPhrase}.`;
}

function extractMarkerContext(markers = []) {
  if (!Array.isArray(markers) || markers.length === 0) {
    return { submitTime: null, hasSubmitMarker: null, hasInteractionMarkers: false };
  }
  const submitMarker = markers.find((m) => m?.name === 'submit_clicked' && typeof m.time === 'number');
  const hasInteractionMarkers = markers.some(
    (m) => m?.name === 'field_focus' || m?.name === 'typing_started' || m?.name === 'field_blur'
  );
  return {
    submitTime: submitMarker ? submitMarker.time : null,
    hasSubmitMarker: Boolean(submitMarker),
    hasInteractionMarkers,
  };
}

/**
 * Enriches an array of findings with domain classification, severity, and remediation guidance.
 */
export function enrichFindings(findings = [], options = {}) {
  const trackers = options.trackers || defaultTrackers;
  const remediationCatalog = options.remediationCatalog || defaultRemediation;

  return (Array.isArray(findings) ? findings : []).map((rawFinding) => {
    const classified = classifyFinding(rawFinding, {
      ...options,
      trackers,
    });
    const remediation = getRemediationForFinding(classified, remediationCatalog);
    return {
      ...classified,
      remediation,
    };
  });
}

/**
 * Builds the complete audit summary for a timeline `{ markers, findings }` or findings array.
 */
export function buildSummary(timelineOrFindings = {}, options = {}) {
  const isArray = Array.isArray(timelineOrFindings);
  const rawFindings = isArray ? timelineOrFindings : timelineOrFindings?.findings || [];
  const markers = isArray ? options.markers || [] : timelineOrFindings?.markers || options.markers || [];
  const markerContext = extractMarkerContext(markers);

  const enrichOptions = {
    ...options,
    submitTime: options.submitTime ?? markerContext.submitTime,
    hasSubmitMarker: options.hasSubmitMarker ?? markerContext.hasSubmitMarker,
    hasInteractionMarkers: options.hasInteractionMarkers ?? markerContext.hasInteractionMarkers,
  };

  const findings = enrichFindings(rawFindings, enrichOptions);

  // Note: partial_identifier and first_party/affiliated are included in `findings` for transparency,
  // while the top-level third-party leak headline focuses on third-party transmissions.
  const thirdPartyFindings = findings.filter((f) => f.party === 'third');
  const thirdPartyLeakFindings = thirdPartyFindings.filter(
    (f) => getFindingForm(f) !== 'partial'
  );

  // If callers only had partial findings or un-detailed third-party stubs, fall back cleanly
  const headlineSet =
    thirdPartyLeakFindings.length > 0 ? thirdPartyLeakFindings : thirdPartyFindings;

  const thirdPartyDomains = new Set(
    headlineSet.map((f) => f.domain).filter((d) => Boolean(d) && d !== '(unknown)')
  );

  let hasRaw = false;
  let hasHashed = false;
  let hasBeforeSubmit = false;
  let hasAfterSubmit = false;

  for (const f of headlineSet) {
    const form = f.form || getFindingForm(f);
    if (form === 'raw' || form === 'keystroke') {
      hasRaw = true;
    } else if (form === 'hashed') {
      hasHashed = true;
    }

    const pre = typeof f.beforeSubmit === 'boolean' ? f.beforeSubmit : isPreSubmitFinding(f, enrichOptions);
    if (pre === true) {
      hasBeforeSubmit = true;
    } else if (pre === false) {
      hasAfterSubmit = true;
    }
  }

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const categoryCounts = {};
  for (const f of findings) {
    const sev = f.severity || 'info';
    severityCounts[sev] = (severityCounts[sev] || 0) + 1;
    const cat = f.category || 'unknown';
    categoryCounts[cat] = (categoryCounts[cat] || 0) + 1;
  }

  const headline = formatHeadline({
    distinctThirdPartyDomainCount: thirdPartyDomains.size,
    hasRaw,
    hasHashed,
    hasBeforeSubmit,
    hasAfterSubmit,
  });

  return {
    headline,
    totalFindings: findings.length,
    thirdPartyFindingCount: thirdPartyFindings.length,
    distinctThirdPartyDomainCount: thirdPartyDomains.size,
    thirdPartyDomains: [...thirdPartyDomains],
    hasRaw,
    hasHashed,
    hasBeforeSubmit,
    hasAfterSubmit,
    severityCounts,
    categoryCounts,
    severityRules: SEVERITY_RULES,
    disclaimers: {
      zeroFindings: HONEST_ZERO_FINDINGS_NOTE,
      hashedEmailsArePersonalData: HASHED_EMAIL_PII_NOTE,
    },
    findings,
  };
}
