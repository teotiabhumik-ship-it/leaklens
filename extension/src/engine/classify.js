/**
 * Domain classification and severity rating for LEAKLENS findings.
 * Pure JavaScript (no Chrome APIs) so it works identically in the extension worker,
 * Vitest unit tests, and any future Node CLI.
 *
 * WHY `tldts` REGISTRABLE DOMAINS ARE THE RIGHT UNIT:
 * A site's hostnames often look like `checkout.shop.example.co.uk` and `api.example.co.uk`.
 * Naive code splitting on the last two dot-segments (`example.co.uk` -> `co.uk`) fails on
 * multi-part public suffixes such as `.co.uk`, `.com.au`, `.co.jp`, and `.github.io`, treating
 * unrelated companies on `.co.uk` as the same site!
 * `tldts` uses the Public Suffix List (PSL) to extract the registrable domain (eTLD+1):
 * everything one label above the public suffix (e.g., `example.co.uk` or `doubleclick.net`).
 * That matches the real organizational / privacy boundary: subdomains under the same registrable
 * domain belong to the same owner, while a different registrable domain is another entity.
 */

import { parse } from 'tldts';
import defaultTrackers from '../data/trackers.json' with { type: 'json' };

/**
 * Variant kinds classified by how customer data left the browser.
 * Matches the `kind` values emitted by `variants.js` and `matcher.js`.
 */
export const RAW_VARIANT_KINDS = new Set(['raw', 'encoded']);
export const HASHED_VARIANT_KINDS = new Set(['hash', 'hashEncoded', 'chained_hash']);
export const PARTIAL_VARIANT_KINDS = new Set(['partial_identifier', 'partial']);
export const KEYSTROKE_VARIANT_KINDS = new Set(['keystroke_capture']);

export const PRE_SUBMIT_PHASES = new Set([
  'before_typing',
  'while_typing',
  'after_leaving_field_before_submit',
  'before_submit',
]);

export const POST_SUBMIT_PHASES = new Set(['after_submit', 'post_submit']);

/**
 * Categories considered higher-risk tracking / profiling destinations when receiving hashes.
 */
export const HIGH_RISK_HASH_CATEGORIES = new Set([
  'advertising',
  'data_broker',
  'identity_resolution',
]);

/**
 * Plain-English severity rules included in code comments and audit reports so developers
 * and security reviewers know exactly why each finding received its rating.
 */
export const SEVERITY_RULES = [
  {
    severity: 'critical',
    label: 'Critical',
    rule: 'Raw or reversibly encoded email (plain, URL-encoded, Base64, hex) sent to a third-party domain.',
  },
  {
    severity: 'high',
    label: 'High',
    rule: 'Hashed email sent to advertising, data_broker, or identity_resolution domains; any email/keystroke capture sent before Submit.',
  },
  {
    severity: 'medium',
    label: 'Medium',
    rule: 'Hashed email sent to analytics, or sent after Submit to a known third-party processor or other third party.',
  },
  {
    severity: 'low',
    label: 'Low',
    rule: 'Partial identifiers only (such as the email local-part or domain on its own).',
  },
  {
    severity: 'info',
    label: 'Info',
    rule: 'Data sent to a first-party or user-configured affiliated domain (CDN, API, checkout subdomain).',
  },
];

/**
 * Returns the number of tracker domain entries in a tracker catalog (ignoring `_meta`/`_sources`).
 */
export function countTrackerDomains(trackers = defaultTrackers) {
  if (!trackers || typeof trackers !== 'object') return 0;
  return Object.keys(trackers).filter((key) => !key.startsWith('_')).length;
}

/**
 * Normalizes a URL, origin, hostname, or bare domain into `{ domain, hostname, isIp, publicSuffix }`.
 * Handles full URLs, bare hostnames, IPv4 addresses, bracketed IPv6 literals, and ports.
 */
export function parseRegistrableDomain(rawUrlOrHost) {
  if (!rawUrlOrHost || typeof rawUrlOrHost !== 'string') {
    return { domain: '(unknown)', hostname: '(unknown)', isIp: false, publicSuffix: null };
  }

  const trimmed = rawUrlOrHost.trim();
  if (!trimmed) {
    return { domain: '(unknown)', hostname: '(unknown)', isIp: false, publicSuffix: null };
  }

  // Extract hostname cleanly whether caller passed a full URL or a bare domain/IP[:port]
  let hostname = '';
  try {
    const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    hostname = new URL(candidate).hostname.toLowerCase();
  } catch {
    hostname = trimmed.split('/')[0].toLowerCase();
  }

  // Strip IPv6 brackets if present
  const cleanHost = hostname.replace(/^\[|\]$/g, '');

  const parsed = parse(cleanHost, {
    allowPrivateDomains: true,
    detectIp: true,
  });

  if (parsed.isIp) {
    const ipHost = cleanHost || parsed.hostname || '(unknown)';
    return {
      domain: ipHost,
      hostname: ipHost,
      isIp: true,
      publicSuffix: null,
    };
  }

  const resolvedHostname = (parsed.hostname || cleanHost || '(unknown)').toLowerCase();
  const domain = (parsed.domain || resolvedHostname || '(unknown)').toLowerCase();

  return {
    domain,
    hostname: resolvedHostname,
    isIp: false,
    publicSuffix: parsed.publicSuffix || null,
  };
}

/**
 * Returns just the registrable domain string (e.g. `doubleclick.net`, `example.co.uk`, `127.0.0.1`).
 * Used across capture, matcher, and classification modules.
 */
export function extractRegistrableDomain(rawUrlOrHost) {
  return parseRegistrableDomain(rawUrlOrHost).domain;
}

/**
 * Converts user-supplied affiliated domains (array or comma/newline-separated string) into
 * a normalized Set of lowercase registrable domains.
 */
export function normalizeAffiliatedDomains(affiliatedDomains) {
  const result = new Set();
  if (!affiliatedDomains) return result;

  const items = Array.isArray(affiliatedDomains)
    ? affiliatedDomains
    : String(affiliatedDomains).split(/[\s,;]+/);

  for (const raw of items) {
    const cleaned = String(raw || '').trim();
    if (!cleaned) continue;
    const dom = extractRegistrableDomain(cleaned);
    if (dom && dom !== '(unknown)') {
      result.add(dom);
    }
  }
  return result;
}

/**
 * Classifies how the matched token represents the email:
 * `'raw' | 'hashed' | 'partial' | 'keystroke' | 'unknown'`.
 */
export function getFindingForm(finding) {
  const kind = String(finding?.matchedVariant?.kind || finding?.variantKind || '').trim();
  if (KEYSTROKE_VARIANT_KINDS.has(kind)) return 'keystroke';
  if (PARTIAL_VARIANT_KINDS.has(kind)) return 'partial';
  if (RAW_VARIANT_KINDS.has(kind)) return 'raw';
  if (HASHED_VARIANT_KINDS.has(kind)) return 'hashed';

  // Fallback inspection if a caller constructed a mock finding with only `form` or `label`
  const explicitForm = String(finding?.form || '').toLowerCase();
  if (explicitForm === 'raw' || explicitForm === 'hashed' || explicitForm === 'partial' || explicitForm === 'keystroke') {
    return explicitForm;
  }
  const label = String(finding?.matchedVariant?.label || '').toLowerCase();
  if (label.includes('partial')) return 'partial';
  if (label.includes('keystroke') || label.includes('prefix')) return 'keystroke';
  if (/(md5|sha1|sha224|sha256|sha384|sha512|sha3|ripemd)/.test(label)) return 'hashed';
  if (label.startsWith('raw') || label.startsWith('enc')) return 'raw';
  return 'unknown';
}

/**
 * Determines whether a finding occurred before the form was submitted (`true`), after (`false`),
 * or cannot be determined from the available timing signals (`null`).
 */
export function isPreSubmitFinding(finding, options = {}) {
  if (typeof finding?.beforeSubmit === 'boolean') {
    return finding.beforeSubmit;
  }

  const phase = String(finding?.phase || '').trim();
  if (PRE_SUBMIT_PHASES.has(phase)) return true;
  if (POST_SUBMIT_PHASES.has(phase)) return false;

  if (typeof options.submitTime === 'number' && typeof finding?.time === 'number') {
    return finding.time < options.submitTime;
  }

  // If markers were tracked for this trace, user typed/focused, and Submit was never pressed,
  // anything captured during the trace happened before Submit.
  if (options.hasSubmitMarker === false && options.hasInteractionMarkers === true) {
    return true;
  }

  return null;
}

/**
 * Looks up a domain entry inside a tracker database, ignoring metadata keys like `_meta`.
 */
export function lookupTrackerEntry(domain, trackers = defaultTrackers) {
  if (!domain || domain === '(unknown)' || domain.startsWith('_') || !trackers) return null;
  const entry = Object.prototype.hasOwnProperty.call(trackers, domain) ? trackers[domain] : null;
  if (!entry || typeof entry !== 'object' || !entry.category) return null;
  return {
    company: entry.company || 'Unknown vendor',
    category: entry.category,
  };
}

/**
 * Assigns LEAKLENS severity (`critical`, `high`, `medium`, `low`, `info`) using documented rules:
 *  - info: first-party or affiliated destination.
 *  - low: partial identifiers only (local-part or domain fragment).
 *  - critical: raw (or reversibly encoded) email sent to a third party.
 *  - high: hashed email sent to advertising/data_broker/identity_resolution,
 *          keystroke prefix capture sent to a third party,
 *          or any third-party email match sent before Submit.
 *  - medium: hashed email sent to analytics (after Submit), or hashed/unknown match sent
 *            after Submit to another known processor or uncategorized third party.
 */
export function assignSeverity(finding, classification, options = {}) {
  const party = classification?.party || finding?.party || 'unknown';
  const category = classification?.category || finding?.category || 'unknown';
  const form = getFindingForm(finding);
  const preSubmit = isPreSubmitFinding(finding, options);

  // Rule 5: First-party and user-approved affiliated endpoints are informational
  if (party === 'first' || party === 'affiliated') {
    return 'info';
  }

  // Rule 4: Partial identifiers (local part alone or email domain alone) carry low uniqueness
  if (form === 'partial') {
    return 'low';
  }

  // Rule 1: Raw or reversibly encoded email transmitted to any third party
  if (form === 'raw') {
    return 'critical';
  }

  // Rule 2: Keystroke captures or hashes sent to profiling/ad/broker vendors or sent before Submit
  if (form === 'keystroke') {
    return 'high';
  }

  if (form === 'hashed') {
    if (HIGH_RISK_HASH_CATEGORIES.has(category)) {
      return 'high';
    }
    if (preSubmit === true) {
      return 'high';
    }
    // Rule 3: Hashed email to analytics (not before Submit) or after Submit to other processors
    return 'medium';
  }

  // Fallback for findings lacking explicit matchedVariant metadata (e.g., partial summary test stubs)
  if (preSubmit === true || HIGH_RISK_HASH_CATEGORIES.has(category)) {
    return 'high';
  }
  return 'medium';
}

/**
 * Classifies a single finding with registrable domain, party status, tracker company/category,
 * pre/post-submit flag, and rule-based severity.
 */
export function classifyFinding(finding, options = {}) {
  const trackers = options.trackers || defaultTrackers;
  const parsed = parseRegistrableDomain(finding?.url || finding?.domain);
  const domain = parsed.domain;

  const firstPartyDomain = options.firstPartyDomain
    ? extractRegistrableDomain(options.firstPartyDomain)
    : options.firstPartyUrl
      ? extractRegistrableDomain(options.firstPartyUrl)
      : null;

  const affiliatedSet = normalizeAffiliatedDomains(options.affiliatedDomains);

  // Respect an explicit `party` only if caller didn't supply first-party/affiliated context to compute from,
  // OR compute cleanly when domain & site info are present.
  let party = finding?.party || 'third';
  if (domain === '(unknown)') {
    party = finding?.party || 'unknown';
  } else if (firstPartyDomain && firstPartyDomain !== '(unknown)' && domain === firstPartyDomain) {
    party = 'first';
  } else if (affiliatedSet.has(domain)) {
    party = 'affiliated';
  } else if (firstPartyDomain || affiliatedSet.size > 0 || !finding?.party) {
    party = 'third';
  }

  const trackerEntry = lookupTrackerEntry(domain, trackers);

  let company;
  let category;
  if (party === 'first') {
    company = trackerEntry?.company || 'First party';
    category = trackerEntry?.category || 'first_party';
  } else if (party === 'affiliated') {
    company = trackerEntry?.company || 'Affiliated domain';
    category = trackerEntry?.category || 'affiliated';
  } else if (trackerEntry) {
    company = trackerEntry.company;
    category = trackerEntry.category;
  } else {
    company = 'unknown third party';
    category = 'unknown';
  }

  const beforeSubmit = isPreSubmitFinding(finding, options);
  const form = getFindingForm(finding);

  const classification = {
    domain,
    hostname: parsed.hostname,
    isIp: parsed.isIp,
    party,
    company,
    category,
    knownTracker: Boolean(trackerEntry),
    form,
    beforeSubmit,
  };

  classification.severity = assignSeverity(finding, classification, options);

  return {
    ...finding,
    ...classification,
  };
}

/**
 * Convenience helper to classify an entire array of findings with shared options.
 */
export function classifyFindings(findings = [], options = {}) {
  return (Array.isArray(findings) ? findings : []).map((f) => classifyFinding(f, options));
}
