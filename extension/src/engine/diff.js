/**
 * Scan comparison engine (`compareScans` and consent comparison) for LEAKLENS.
 * Pure JavaScript with no Chrome APIs.
 *
 * HOW DIFFING WORKS (SIMPLE EXPLANATION):
 * 1. In each scan, we ignore first-party and affiliated destinations unless asked otherwise,
 *    and group every third-party finding into a destination key: `(registrable domain, data kind)`
 *    where `kind` is `raw`, `hashed`, `keystroke`, `partial`, or `unknown`.
 * 2. Comparing `previous` against `current` by domain:
 *    - Domain only in `current` -> `newDestinations` (new third party started receiving data).
 *    - Domain only in `previous` -> `removedDestinations` (previous destination stopped receiving).
 *    - Domain in both scans, but its set of formats changed (e.g. `hashed` -> `raw`) -> `changedFormats`.
 *    - Domain in both scans with identical formats -> `unchanged`.
 */

import { extractRegistrableDomain, getFindingForm } from './classify.js';

const FORM_RISK_RANK = {
  partial: 1,
  unknown: 2,
  hashed: 3,
  keystroke: 4,
  raw: 5,
};

function resolveDestinationKind(finding) {
  if (!finding || typeof finding !== 'object') return 'unknown';
  if (typeof finding.form === 'string' && finding.form && finding.form !== 'unknown') {
    return finding.form;
  }
  const detected = getFindingForm(finding);
  if (detected !== 'unknown') return detected;
  if (typeof finding.kind === 'string' && finding.kind) return finding.kind;
  return 'unknown';
}

function formatShortDate(epochMs) {
  if (typeof epochMs !== 'number' || !Number.isFinite(epochMs)) return null;
  try {
    return new Intl.DateTimeFormat('en-US', {
      month: 'short',
      day: 'numeric',
    }).format(new Date(epochMs));
  } catch {
    return null;
  }
}

/**
 * Extracts normalized unique `(domain, kind)` entries grouped by registrable domain from a scan.
 */
function indexScanDestinations(scanOrFindings, options = {}) {
  const includeFirstParty = Boolean(options.includeFirstParty);
  const rawFindings = Array.isArray(scanOrFindings)
    ? scanOrFindings
    : Array.isArray(scanOrFindings?.findings)
      ? scanOrFindings.findings
      : [];

  const byDomain = new Map();

  for (const item of rawFindings) {
    // Allow simple string domain arrays for backwards compatibility
    if (typeof item === 'string') {
      const domain = extractRegistrableDomain(item);
      if (!domain || domain === '(unknown)') continue;
      if (!byDomain.has(domain)) byDomain.set(domain, new Map());
      byDomain.get(domain).set('unknown', {
        key: `${domain}::unknown`,
        domain,
        kind: 'unknown',
        company: 'unknown third party',
        category: 'unknown',
        severity: 'medium',
      });
      continue;
    }

    if (!item || typeof item !== 'object') continue;
    if (!includeFirstParty && (item.party === 'first' || item.party === 'affiliated')) {
      continue;
    }

    const domain =
      item.domain && item.domain !== '(unknown)'
        ? item.domain
        : extractRegistrableDomain(item.url || item.domain);

    if (!domain || domain === '(unknown)') continue;

    const kind = resolveDestinationKind(item);
    if (!byDomain.has(domain)) {
      byDomain.set(domain, new Map());
    }

    const kindsMap = byDomain.get(domain);
    if (!kindsMap.has(kind)) {
      kindsMap.set(kind, {
        key: `${domain}::${kind}`,
        domain,
        kind,
        company: item.company || 'unknown third party',
        category: item.category || 'unknown',
        severity: item.severity || 'medium',
      });
    }
  }

  return byDomain;
}

function maxRiskRank(kinds = []) {
  let max = 0;
  for (const k of kinds) {
    max = Math.max(max, FORM_RISK_RANK[k] || 0);
  }
  return max;
}

/**
 * Formats a human-readable diff headline like:
 * `"2 new destinations since Dec 1: pixelbook.com, idgraph.net."`
 */
export function formatDiffHeadline(diff, previousScan = {}) {
  const newDests = diff?.newDestinations || [];
  const removedDests = diff?.removedDestinations || [];
  const changed = diff?.changedFormats || [];

  const uniqueNewDomains = [...new Set(newDests.map((d) => d.domain))];
  const dateLabel = formatShortDate(previousScan?.startedAt);
  const sinceClause = dateLabel ? ` since ${dateLabel}` : '';

  if (uniqueNewDomains.length > 0) {
    const noun = uniqueNewDomains.length === 1 ? 'new destination' : 'new destinations';
    const preview = uniqueNewDomains.slice(0, 3).join(', ');
    const more = uniqueNewDomains.length > 3 ? ` (+${uniqueNewDomains.length - 3} more)` : '';
    return `${uniqueNewDomains.length} ${noun}${sinceClause}: ${preview}${more}.`;
  }

  if (changed.length > 0) {
    const noun = changed.length === 1 ? 'format change' : 'format changes';
    const domains = changed.map((c) => c.domain).slice(0, 3).join(', ');
    return `0 new destinations, ${changed.length} ${noun}${sinceClause}: ${domains}.`;
  }

  if (removedDests.length > 0) {
    const uniqueRemoved = [...new Set(removedDests.map((d) => d.domain))];
    const noun = uniqueRemoved.length === 1 ? 'destination removed' : 'destinations removed';
    return `0 new destinations, ${uniqueRemoved.length} ${noun}${sinceClause}.`;
  }

  return `No changes${sinceClause}.`;
}

/**
 * Compares `previous` and `current` scans by `(registrable domain, data kind)`.
 * Returns `{ newDestinations, removedDestinations, changedFormats, unchanged, headline }`.
 */
export function compareScans(previous = {}, current = {}, options = {}) {
  const prevByDomain = indexScanDestinations(previous, options);
  const currByDomain = indexScanDestinations(current, options);

  const allDomains = [...new Set([...prevByDomain.keys(), ...currByDomain.keys()])].sort();

  const newDestinations = [];
  const removedDestinations = [];
  const changedFormats = [];
  const unchanged = [];

  for (const domain of allDomains) {
    const prevKindsMap = prevByDomain.get(domain);
    const currKindsMap = currByDomain.get(domain);

    if (!prevKindsMap && currKindsMap) {
      for (const entry of currKindsMap.values()) {
        newDestinations.push(entry);
      }
      continue;
    }

    if (prevKindsMap && !currKindsMap) {
      for (const entry of prevKindsMap.values()) {
        removedDestinations.push(entry);
      }
      continue;
    }

    const prevKinds = [...prevKindsMap.keys()].sort();
    const currKinds = [...currKindsMap.keys()].sort();
    const sameSet =
      prevKinds.length === currKinds.length &&
      prevKinds.every((k, idx) => k === currKinds[idx]);

    if (sameSet) {
      for (const entry of currKindsMap.values()) {
        unchanged.push(entry);
      }
      continue;
    }

    const prevSet = new Set(prevKinds);
    const currSet = new Set(currKinds);
    const addedKinds = currKinds.filter((k) => !prevSet.has(k));
    const removedKinds = prevKinds.filter((k) => !currSet.has(k));

    const prevRank = maxRiskRank(prevKinds);
    const currRank = maxRiskRank(currKinds);
    const direction =
      currRank > prevRank ? 'escalated' : currRank < prevRank ? 'improved' : 'changed';

    const sampleEntry = [...currKindsMap.values()][0] || [...prevKindsMap.values()][0];
    changedFormats.push({
      domain,
      company: sampleEntry?.company || 'unknown third party',
      category: sampleEntry?.category || 'unknown',
      previousKinds: prevKinds,
      currentKinds: currKinds,
      addedKinds,
      removedKinds,
      direction,
      description: `${domain}: ${prevKinds.join(', ')} -> ${currKinds.join(', ')}`,
    });
  }

  const result = {
    newDestinations,
    removedDestinations,
    changedFormats,
    unchanged,
  };

  result.headline = formatDiffHeadline(result, previous);
  return result;
}

/**
 * Compares scans made with cookies accepted vs rejected for the same site.
 */
export function compareConsentChoices(acceptedScan = {}, rejectedScan = {}, options = {}) {
  const acceptedMap = indexScanDestinations(acceptedScan, options);
  const rejectedMap = indexScanDestinations(rejectedScan, options);

  const acceptedDomains = [...acceptedMap.keys()].sort();
  const rejectedDomains = [...rejectedMap.keys()].sort();
  const acceptedSet = new Set(acceptedDomains);
  const rejectedSet = new Set(rejectedDomains);

  const sharedDomains = rejectedDomains.filter((d) => acceptedSet.has(d));
  const acceptedOnlyDomains = acceptedDomains.filter((d) => !rejectedSet.has(d));
  const rejectedOnlyDomains = rejectedDomains.filter((d) => !acceptedSet.has(d));

  const stillSentCount = rejectedDomains.length;
  const domainNoun = stillSentCount === 1 ? 'domain' : 'domains';
  const headline =
    stillSentCount > 0
      ? `Rejecting cookies still sent data to ${stillSentCount} ${domainNoun}.`
      : 'Rejecting cookies stopped data sharing to all third-party domains.';

  return {
    origin: acceptedScan?.origin || rejectedScan?.origin || '',
    acceptedDomains,
    rejectedDomains,
    sharedDomains,
    acceptedOnlyDomains,
    rejectedOnlyDomains,
    stillSentCount,
    headline,
  };
}

/**
 * Backwards-compatible domain list diff used by early smoke tests.
 */
export function diffScans(previousDomains = [], currentDomains = []) {
  const prevSet = new Set(previousDomains);
  const currSet = new Set(currentDomains);
  return {
    added: [...currSet].filter((d) => !prevSet.has(d)),
    removed: [...prevSet].filter((d) => !currSet.has(d)),
  };
}
