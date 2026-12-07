/**
 * Detector 4: Identity-Syncing Detector (`IDENTITY_SYNC_DETECTOR`).
 *
 * Rules:
 *   1. Cookie / storage syncing: the same non-trivial tracking ID (>= 10 chars) appears in
 *      cookies or localStorage and then in outbound requests to 2+ unrelated third-party domains.
 *   2. 1x1 pixels: third-party image/pixel requests used for cross-site ID matching (`1x1`, `.gif`,
 *      `/pixel`, or sync ID query parameters).
 *   3. CNAME cloaking: first-party subdomains that CNAME to an external tracker domain
 *      (checked against `options.cnameMap`, zero outbound network calls).
 *
 * Pure JavaScript (zero Chrome APIs).
 */

import { extractRegistrableDomain, lookupTrackerEntry } from '../engine/classify.js';
import defaultTrackers from '../data/trackers.json' with { type: 'json' };

const MIN_ID_LENGTH = 10;
const TRIVIAL_VALUE_RE = /^(true|false|null|undefined|accept|accepted|reject|rejected|unknown|\d{1,9})$/i;
const PIXEL_PATH_OR_NAME_RE = /(?:1x1|pixel\.gif|\/pixel\b|\/sync\b|\/match\b|\/usermatch\b|\.gif(?:$|\?))/i;
const SYNC_QUERY_KEYS = new Set(['uid', 'cid', 'pid', 'sync', 'userid', 'user_id', 'partner_uid', 'google_gid', 'id']);

/**
 * Extracts candidate tracking IDs from a string value (cookies, localStorage entries).
 */
export function extractCandidateIds(rawValue) {
  if (typeof rawValue !== 'string') return [];
  const trimmed = rawValue.trim();
  if (trimmed.length < MIN_ID_LENGTH || TRIVIAL_VALUE_RE.test(trimmed)) {
    return [];
  }

  const out = new Set();
  if (/^[A-Za-z0-9._:-]{10,128}$/.test(trimmed) && /[a-zA-Z]/.test(trimmed) && /\d/.test(trimmed)) {
    out.add(trimmed);
  }
  // Also extract embedded UUIDs or long ID tokens inside JSON-encoded storage values
  const matches = trimmed.match(/[A-Za-z0-9_-]{12,64}/g) || [];
  for (const m of matches) {
    if (!TRIVIAL_VALUE_RE.test(m) && /[a-zA-Z]/.test(m) && /\d/.test(m)) {
      out.add(m);
    }
  }
  return [...out];
}

function requestContainsId(rec, idValue) {
  if (!rec || !idValue) return false;
  if (typeof rec.url === 'string' && rec.url.includes(idValue)) return true;
  if (typeof rec.bodyText === 'string' && rec.bodyText.includes(idValue)) return true;
  return false;
}

/**
 * Runs all 3 rule-based identity-syncing checks on captured traffic, storage IDs, and CNAME map.
 */
export function analyzeIdentitySync(input = {}, options = {}) {
  const {
    records = [],
    storageItems = [], // [{ key, value }] from localStorage / document.cookie
    cnameMap = {}, // { 'metrics.shop.com': 'shop.omtrdc.net' }
  } = input;

  const firstPartyDomain = options.firstPartyUrl
    ? extractRegistrableDomain(options.firstPartyUrl)
    : options.firstPartyDomain
      ? extractRegistrableDomain(options.firstPartyDomain)
      : null;
  const trackers = options.trackers || defaultTrackers;
  const findings = [];

  // 1. Gather candidate IDs from cookies in captured requests + localStorage items
  const idSources = new Map(); // idValue -> Set<sourceLabel>
  for (const rec of records) {
    if (rec?.cookies && typeof rec.cookies === 'object') {
      for (const [k, v] of Object.entries(rec.cookies)) {
        for (const id of extractCandidateIds(String(v ?? ''))) {
          if (!idSources.has(id)) idSources.set(id, new Set());
          idSources.get(id).add(`cookie:${k}`);
        }
      }
    }
  }
  for (const item of Array.isArray(storageItems) ? storageItems : []) {
    for (const id of extractCandidateIds(String(item?.value ?? ''))) {
      if (!idSources.has(id)) idSources.set(id, new Set());
      idSources.get(id).add(`storage:${item?.key || 'unknown'}`);
    }
  }

  // Check each candidate ID against outbound third-party requests
  for (const [idValue, sources] of idSources.entries()) {
    const domainsHit = new Set();
    for (const rec of records) {
      const domain = extractRegistrableDomain(rec?.url);
      if (!domain || domain === '(unknown)' || (firstPartyDomain && domain === firstPartyDomain)) {
        continue;
      }
      if (requestContainsId(rec, idValue)) {
        domainsHit.add(domain);
      }
    }

    if (domainsHit.size >= 2) {
      const domainList = [...domainsHit].sort();
      const preview = idValue.length > 14 ? `${idValue.slice(0, 6)}...${idValue.slice(-4)}` : idValue;
      findings.push({
        detector: 'identity_sync',
        rule: 'cookie_storage_sync',
        severity: 'high',
        idPreview: preview,
        sources: [...sources],
        domains: domainList,
        domain: domainList[0],
        evidence: `Tracking ID ${preview} (from ${[...sources][0]}) was synced to ${domainList.length} unrelated third-party domains: ${domainList.join(', ')}.`,
      });
    }
  }

  // 2. 1x1 pixels / sync beacons
  const seenPixels = new Set();
  for (const rec of records) {
    const domain = extractRegistrableDomain(rec?.url);
    if (!domain || domain === '(unknown)' || (firstPartyDomain && domain === firstPartyDomain)) {
      continue;
    }

    const urlStr = String(rec?.url || '');
    const isImageType = String(rec?.resourceType || '').toLowerCase() === 'image';
    let hasSyncParam = false;
    try {
      const u = new URL(urlStr);
      for (const k of u.searchParams.keys()) {
        if (SYNC_QUERY_KEYS.has(k.toLowerCase())) {
          hasSyncParam = true;
          break;
        }
      }
    } catch {
      // ignore non-URL
    }

    if (PIXEL_PATH_OR_NAME_RE.test(urlStr) || (isImageType && hasSyncParam)) {
      if (seenPixels.has(domain)) continue;
      seenPixels.add(domain);
      const tracker = lookupTrackerEntry(domain, trackers);
      findings.push({
        detector: 'identity_sync',
        rule: 'tracking_pixel_1x1',
        severity: 'medium',
        domain,
        company: tracker?.company || 'unknown third party',
        category: tracker?.category || 'advertising',
        url: urlStr.split('?')[0],
        evidence: `1x1 / identity-sync pixel fired to ${domain} (${tracker?.company || 'unknown third party'}).`,
      });
    }
  }

  // 3. CNAME cloaking check (first-party subdomains CNAME'd to external tracker domains)
  const seenCnames = new Set();
  for (const [subdomain, targetHost] of Object.entries(cnameMap || {})) {
    const subDomainReg = extractRegistrableDomain(subdomain);
    const targetReg = extractRegistrableDomain(targetHost);
    if (!targetReg || targetReg === '(unknown)') continue;
    if (firstPartyDomain && subDomainReg !== firstPartyDomain) continue;
    if (targetReg === subDomainReg) continue; // Same organization, not cloaked

    const dedup = `${subdomain}->${targetReg}`;
    if (seenCnames.has(dedup)) continue;
    seenCnames.add(dedup);

    const tracker = lookupTrackerEntry(targetReg, trackers);
    findings.push({
      detector: 'identity_sync',
      rule: 'cname_cloaking',
      severity: 'high',
      domain: targetReg,
      cloakedSubdomain: subdomain,
      cnameTarget: targetHost,
      company: tracker?.company || 'unknown third party',
      category: tracker?.category || 'analytics',
      evidence: `CNAME cloaking: first-party subdomain ${subdomain} resolves via CNAME to third-party ${targetHost} (${targetReg}).`,
    });
  }

  return {
    detector: 'identity_sync',
    flaggedCount: findings.length,
    findings,
  };
}
