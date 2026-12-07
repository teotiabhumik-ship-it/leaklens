/**
 * Detector 2: Browser Fingerprinting Detector (`FINGERPRINTING_DETECTOR`).
 *
 * Monitored APIs:
 *   1. `canvas_toDataURL`   - HTMLCanvasElement.prototype.toDataURL
 *   2. `webgl_renderer`     - WebGLRenderingContext / WebGL2RenderingContext renderer/vendor params
 *   3. `audio_context`      - AudioContext / OfflineAudioContext oscillator/analyser creation
 *   4. `font_enumeration`   - document.fonts / FontFace enumeration probes
 *   5. `navigator_props`    - navigator.hardwareConcurrency / deviceMemory / plugins / languages
 *   6. `battery_api`        - navigator.getBattery()
 *   7. `screen_size`        - screen.width / height / colorDepth / pixelDepth
 *
 * Rule: If a third-party script reads **3 or more** distinct fingerprinting APIs in one
 * session, flag it as `fingerprinting` with the script URL and API list as evidence.
 *
 * Pure JavaScript (zero Chrome APIs).
 */

import { extractRegistrableDomain, lookupTrackerEntry } from '../engine/classify.js';
import defaultTrackers from '../data/trackers.json' with { type: 'json' };

export const FINGERPRINT_THRESHOLD = 3;

export const FINGERPRINT_API_LABELS = Object.freeze({
  canvas_toDataURL: 'Canvas toDataURL',
  webgl_renderer: 'WebGL renderer info',
  audio_context: 'AudioContext',
  font_enumeration: 'Font enumeration',
  navigator_props: 'Navigator properties',
  battery_api: 'Battery API',
  screen_size: 'Screen size',
});

/**
 * Analyzes captured browser API telemetry `{ api, scriptUrl, time }` and flags any
 * third-party script calling `>= 3` distinct fingerprinting APIs in one session.
 */
export function analyzeFingerprinting(apiEvents = [], options = {}) {
  const firstPartyDomain = options.firstPartyUrl
    ? extractRegistrableDomain(options.firstPartyUrl)
    : options.firstPartyDomain
      ? extractRegistrableDomain(options.firstPartyDomain)
      : null;
  const trackers = options.trackers || defaultTrackers;
  const threshold = options.threshold ?? FINGERPRINT_THRESHOLD;

  const byScript = new Map();

  for (const evt of Array.isArray(apiEvents) ? apiEvents : []) {
    const api = String(evt?.api || '').trim();
    const scriptUrl = String(evt?.scriptUrl || '').trim();
    if (!api || !scriptUrl) continue;

    const domain = extractRegistrableDomain(scriptUrl);
    if (!domain || domain === '(unknown)') continue;
    if (firstPartyDomain && domain === firstPartyDomain) continue;

    if (!byScript.has(scriptUrl)) {
      const tracker = lookupTrackerEntry(domain, trackers);
      byScript.set(scriptUrl, {
        scriptUrl,
        domain,
        company: tracker?.company || 'unknown third party',
        category: tracker?.category || 'fingerprinting',
        apis: new Set(),
        callCount: 0,
        firstSeenAt: evt.time || null,
      });
    }

    const bucket = byScript.get(scriptUrl);
    bucket.apis.add(api);
    bucket.callCount += 1;
  }

  const findings = [];
  for (const entry of byScript.values()) {
    const apiList = [...entry.apis].sort();
    if (apiList.length < threshold) continue;

    findings.push({
      detector: 'fingerprinting',
      severity: apiList.length >= 5 ? 'high' : 'medium',
      domain: entry.domain,
      company: entry.company,
      category: entry.category,
      scriptUrl: entry.scriptUrl,
      apisUsed: apiList,
      apiLabels: apiList.map((id) => FINGERPRINT_API_LABELS[id] || id),
      distinctApiCount: apiList.length,
      callCount: entry.callCount,
      evidence: `Third-party script ${entry.scriptUrl} read ${apiList.length} fingerprinting surfaces (${apiList.map((id) => FINGERPRINT_API_LABELS[id] || id).join(', ')}).`,
    });
  }

  findings.sort((a, b) => b.distinctApiCount - a.distinctApiCount || a.domain.localeCompare(b.domain));
  return {
    detector: 'fingerprinting',
    flaggedCount: findings.length,
    findings,
  };
}
