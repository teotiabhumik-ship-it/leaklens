/**
 * Rule-based developer remediation engine for LEAKLENS.
 * No AI calls: maps each finding's observed behavior (raw leak, hashed leak, pre-submit leak,
 * keystroke capture, partial identifier, first-party context) plus tracker category
 * (`advertising`, `analytics`, `session_replay`, `social`, `identity_resolution`, `data_broker`,
 * `payments`, `cdn`, `other`, `unknown`) to clear explanations and concrete engineering fixes.
 */

import defaultCatalog from '../data/remediation.json' with { type: 'json' };
import { getFindingForm, isPreSubmitFinding } from './classify.js';

/**
 * Selects the primary situation key matching why this finding matters most.
 */
export function resolveRemediationSituation(finding) {
  const party = finding?.party || 'third';
  if (party === 'first' || party === 'affiliated') {
    return 'first_party';
  }

  const form = finding?.form || getFindingForm(finding);
  const preSubmit = typeof finding?.beforeSubmit === 'boolean'
    ? finding.beforeSubmit
    : isPreSubmitFinding(finding);
  const category = finding?.category || 'unknown';

  // Raw email to a third party is always the highest-priority leak situation
  if (form === 'raw') {
    return 'raw_email';
  }

  // Live typing / session replay keystroke capture
  if (form === 'keystroke' || (category === 'session_replay' && preSubmit === true)) {
    return 'session_replay_keystrokes';
  }

  if (form === 'partial') {
    return 'partial_identifier';
  }

  // Sending hashes or identifiers before the user ever clicked Submit
  if (preSubmit === true) {
    return 'before_submit';
  }

  if (form === 'hashed') {
    return 'hashed_email';
  }

  return 'hashed_email';
}

/**
 * Returns structured remediation guidance for a classified finding:
 * `{ title, situation, category, whyItMatters, whatToCheck, suggestedFix }`.
 */
export function getRemediationForFinding(finding, catalog = defaultCatalog) {
  const safeCatalog = catalog && typeof catalog === 'object' ? catalog : defaultCatalog;
  const situations = safeCatalog.situations || {};
  const categories = safeCatalog.categories || {};

  const situation = resolveRemediationSituation(finding);
  const category = finding?.category || 'unknown';

  const sitEntry = situations[situation] || situations.hashed_email || {
    title: 'Customer identifier shared with third party',
    whyItMatters: 'A third-party endpoint received customer identifier data.',
    whatToCheck: 'Inspect the initiating script and network request payload.',
    suggestedFix: 'Move partner integrations server-side behind explicit user consent.',
  };

  const catEntry = categories[category] || null;

  // For first-party / affiliated traffic, keep guidance scoped to informational verification
  if (situation === 'first_party') {
    return {
      title: sitEntry.title,
      situation,
      category,
      whyItMatters: sitEntry.whyItMatters,
      whatToCheck: sitEntry.whatToCheck,
      suggestedFix: sitEntry.suggestedFix,
    };
  }

  // Combine situation-specific fix with category-specific context when they add distinct advice
  const whyParts = [sitEntry.whyItMatters];
  if (catEntry?.whyItMatters && catEntry.whyItMatters !== sitEntry.whyItMatters) {
    whyParts.push(catEntry.whyItMatters);
  }

  const checkParts = [sitEntry.whatToCheck];
  if (catEntry?.whatToCheck && catEntry.whatToCheck !== sitEntry.whatToCheck) {
    checkParts.push(catEntry.whatToCheck);
  }

  const fixParts = [sitEntry.suggestedFix];
  if (catEntry?.suggestedFix && catEntry.suggestedFix !== sitEntry.suggestedFix) {
    fixParts.push(catEntry.suggestedFix);
  }

  return {
    title: sitEntry.title,
    situation,
    category,
    whyItMatters: whyParts.join(' '),
    whatToCheck: checkParts.join(' '),
    suggestedFix: fixParts.join(' '),
  };
}

/**
 * Backwards-compatible category lookup returning raw category or situation guidance.
 */
export function getRemediation(categoryOrFinding, catalog = defaultCatalog) {
  if (categoryOrFinding && typeof categoryOrFinding === 'object') {
    return getRemediationForFinding(categoryOrFinding, catalog);
  }
  const safeCatalog = catalog && typeof catalog === 'object' ? catalog : defaultCatalog;
  return (
    safeCatalog.categories?.[categoryOrFinding] ||
    safeCatalog.situations?.[categoryOrFinding] ||
    safeCatalog.categories?.other ||
    null
  );
}
