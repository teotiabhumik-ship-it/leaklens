/**
 * Detector 3: Keystroke & Session-Replay Detector (`KEYSTROKE_REPLAY_DETECTOR`).
 *
 * Rules:
 *   1. Third-party `input` / `keydown` event listeners attached to form fields.
 *   2. Known `session_replay` vendor domains receiving outbound requests.
 *   3. DOM-mutation streaming (`MutationObserver` activity correlated with external POSTs).
 *   4. Proof: canary text (or keystroke prefix) appearing in a replay vendor's request
 *      while the user was still typing (`while_typing`), before any Submit.
 *
 * Pure JavaScript (zero Chrome APIs).
 */

import { extractRegistrableDomain, lookupTrackerEntry } from '../engine/classify.js';
import defaultTrackers from '../data/trackers.json' with { type: 'json' };

/**
 * Analyzes listener attachments, DOM-mutation streaming events, outbound records,
 * and canary findings to detect keystroke & session-replay exfiltration.
 */
export function analyzeKeystrokeAndReplay(input = {}, options = {}) {
  const {
    listenerEvents = [],
    mutationEvents = [],
    records = [],
    canaryFindings = [],
    markers = [],
  } = input;

  const firstPartyDomain = options.firstPartyUrl
    ? extractRegistrableDomain(options.firstPartyUrl)
    : options.firstPartyDomain
      ? extractRegistrableDomain(options.firstPartyDomain)
      : null;
  const trackers = options.trackers || defaultTrackers;

  const submitTime =
    markers.find((m) => m?.name === 'submit_clicked' && typeof m.time === 'number')?.time ?? null;
  const typingStart =
    markers.find((m) => m?.name === 'typing_started' && typeof m.time === 'number')?.time ?? null;

  const findings = [];

  // Rule 1: Third-party `input` / `keydown` listeners attached to form fields
  const seenListeners = new Set();
  for (const evt of listenerEvents) {
    const eventType = String(evt?.eventType || '').toLowerCase();
    if (eventType !== 'input' && eventType !== 'keydown') continue;
    const scriptUrl = String(evt?.scriptUrl || '').trim();
    if (!scriptUrl) continue;
    const domain = extractRegistrableDomain(scriptUrl);
    if (!domain || domain === '(unknown)' || (firstPartyDomain && domain === firstPartyDomain)) {
      continue;
    }

    const key = `${domain}::${scriptUrl}::${eventType}`;
    if (seenListeners.has(key)) continue;
    seenListeners.add(key);

    const tracker = lookupTrackerEntry(domain, trackers);
    findings.push({
      detector: 'keystroke_replay',
      rule: 'third_party_input_listener',
      severity: 'high',
      domain,
      company: tracker?.company || 'unknown third party',
      category: tracker?.category || 'session_replay',
      scriptUrl,
      eventType,
      targetTag: evt.targetTag || 'input',
      proofConfirmed: false,
      evidence: `Third-party script ${scriptUrl} attached a "${eventType}" listener on <${evt.targetTag || 'input'}>.`,
    });
  }

  // Rule 2: Known `session_replay` vendor domains contacted during the trace
  const replayVendorDomains = new Map();
  for (const rec of records) {
    const domain = extractRegistrableDomain(rec?.url);
    if (!domain || domain === '(unknown)' || (firstPartyDomain && domain === firstPartyDomain)) {
      continue;
    }
    const tracker = lookupTrackerEntry(domain, trackers);
    if (tracker?.category === 'session_replay') {
      if (!replayVendorDomains.has(domain)) {
        replayVendorDomains.set(domain, { domain, company: tracker.company, requests: [] });
      }
      replayVendorDomains.get(domain).requests.push(rec);
    }
  }

  // Rule 3: DOM-mutation streaming (MutationObserver activity followed by external POSTs)
  const hasMutationActivity = Array.isArray(mutationEvents) && mutationEvents.length > 0;
  const externalMutationPosts = new Map();
  if (hasMutationActivity) {
    const earliestMutation = Math.min(
      ...mutationEvents.map((m) => (typeof m?.time === 'number' ? m.time : Infinity))
    );
    for (const rec of records) {
      if ((rec?.method || '').toUpperCase() !== 'POST') continue;
      const domain = extractRegistrableDomain(rec?.url);
      if (!domain || domain === '(unknown)' || (firstPartyDomain && domain === firstPartyDomain)) {
        continue;
      }
      if (typeof rec.time === 'number' && rec.time >= earliestMutation) {
        externalMutationPosts.set(domain, (externalMutationPosts.get(domain) || 0) + 1);
      }
    }
  }

  // Rule 4: Proof — canary text appeared in a replay vendor's request while still typing, before Submit
  const provenReplayDomains = new Set();
  for (const f of canaryFindings) {
    if (f?.party === 'first' || f?.party === 'affiliated') continue;
    const domain = f.domain;
    const isReplayVendor =
      f.category === 'session_replay' ||
      replayVendorDomains.has(domain) ||
      f.matchedVariant?.kind === 'keystroke_capture';

    const whileTypingBeforeSubmit =
      f.phase === 'while_typing' ||
      (typeof f.time === 'number' &&
        typingStart !== null &&
        f.time >= typingStart &&
        (submitTime === null || f.time < submitTime));

    if (isReplayVendor && whileTypingBeforeSubmit) {
      provenReplayDomains.add(domain);
      findings.push({
        detector: 'keystroke_replay',
        rule: 'canary_captured_while_typing',
        severity: 'critical',
        domain,
        company: f.company || replayVendorDomains.get(domain)?.company || 'unknown third party',
        category: 'session_replay',
        proofConfirmed: true,
        canaryType: f.canaryType || 'email',
        phase: f.phase || 'while_typing',
        evidence: `PROOF: Canary text (${f.canaryType || 'email'}) appeared in outbound request to ${domain} while typing, before Submit.`,
      });
    }
  }

  // Emit replay vendor / mutation streaming findings for vendors not already proven above
  for (const [domain, info] of replayVendorDomains.entries()) {
    if (provenReplayDomains.has(domain)) continue;
    const mutationPostCount = externalMutationPosts.get(domain) || 0;
    findings.push({
      detector: 'keystroke_replay',
      rule: mutationPostCount > 0 ? 'dom_mutation_streaming' : 'known_replay_vendor',
      severity: mutationPostCount > 0 ? 'high' : 'medium',
      domain,
      company: info.company,
      category: 'session_replay',
      proofConfirmed: false,
      requestCount: info.requests.length,
      mutationStreaming: mutationPostCount > 0,
      evidence:
        mutationPostCount > 0
          ? `Session-replay vendor ${domain} (${info.company}) received ${mutationPostCount} POST stream(s) during DOM mutations.`
          : `Known session-replay vendor ${domain} (${info.company}) received ${info.requests.length} request(s).`,
    });
  }

  // Also flag non-replay external hosts receiving repeated DOM-mutation POST streams (>= 2 POSTs)
  for (const [domain, count] of externalMutationPosts.entries()) {
    if (replayVendorDomains.has(domain) || provenReplayDomains.has(domain) || count < 2) continue;
    const tracker = lookupTrackerEntry(domain, trackers);
    findings.push({
      detector: 'keystroke_replay',
      rule: 'dom_mutation_streaming',
      severity: 'medium',
      domain,
      company: tracker?.company || 'unknown third party',
      category: tracker?.category || 'session_replay',
      proofConfirmed: false,
      mutationStreaming: true,
      requestCount: count,
      evidence: `External domain ${domain} received ${count} POST requests correlated with live DOM mutations.`,
    });
  }

  return {
    detector: 'keystroke_replay',
    flaggedCount: findings.length,
    hasProvenKeystrokeLeak: provenReplayDomains.size > 0,
    findings,
  };
}
