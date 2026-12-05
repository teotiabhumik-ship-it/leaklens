import { extractRegistrableDomain } from './classify.js';
import { extractSearchableFields } from './decoders.js';

const GENERIC_CONTAINER_FIELDS = new Set([
  '(body)',
  '(body)(hex)',
  '(body:gzip)',
  '(body:deflate)',
  '(body:br)',
  '(path)',
]);

const DEFAULT_MIN_PREFIX_LENGTH = 6;

function isCaseSensitiveVariant(variant) {
  const chain = Array.isArray(variant.chain) ? variant.chain : [];
  if (chain.includes('base64') || chain.includes('base64url')) return true;
  const label = (variant.label || '').toLowerCase();
  return label.includes('base64');
}

function redactContextSlice(slice) {
  return slice.replace(/\s+/g, ' ').replace(/[A-Za-z0-9+/_=-]{4,}/g, '***');
}

export function buildEvidenceSnippet(text, startIndex, matchLength, contextChars = 14) {
  if (typeof text !== 'string') return '';
  const endIndex = startIndex + matchLength;
  const matchedSlice = text.slice(startIndex, endIndex);
  const beforeStart = Math.max(0, startIndex - contextChars);
  const afterEnd = Math.min(text.length, endIndex + contextChars);

  const beforeText = redactContextSlice(text.slice(beforeStart, startIndex));
  const afterText = redactContextSlice(text.slice(endIndex, afterEnd));
  const prefix = beforeStart > 0 ? '[redacted]...' : '';
  const suffix = afterEnd < text.length ? '...[redacted]' : '';
  return `${prefix}${beforeText}[[${matchedSlice}]]${afterText}${suffix}`;
}

function resolveConfidence(variant) {
  if (variant.kind === 'partial_identifier') return 'low';
  if (variant.kind === 'keystroke_capture') return 'medium';
  return 'high';
}

function findLongestPrefixMatch(text, email, minPrefixLength) {
  if (!text || !email || email.length <= minPrefixLength) return null;
  const lowerText = text.toLowerCase();
  const lowerEmail = email.toLowerCase();
  const seed = lowerEmail.slice(0, minPrefixLength);

  let pos = 0;
  let best = null;
  while (true) {
    const idx = lowerText.indexOf(seed, pos);
    if (idx === -1) break;
    let len = minPrefixLength;
    while (
      len < lowerEmail.length - 1 &&
      idx + len < lowerText.length &&
      lowerText[idx + len] === lowerEmail[len]
    ) {
      len++;
    }
    if (!best || len > best.length) {
      best = { index: idx, length: len, slice: text.slice(idx, idx + len) };
    }
    pos = idx + 1;
  }
  return best;
}

/**
 * Compiles O(1) exact token Sets plus substring-scan lists partitioned by case sensitivity.
 * Hex & raw email lookups ignore case; Base64/Base64URL stay case-sensitive.
 */
function buildLookupIndex(variants = []) {
  const exactSensitiveSet = new Set();
  const exactSensitiveMap = new Map();
  const exactInsensitiveSet = new Set();
  const exactInsensitiveMap = new Map();

  const sensitiveList = [];
  const insensitiveList = [];
  let inferredRawEmail = '';

  for (const variant of variants) {
    if (!variant || typeof variant.value !== 'string' || variant.value.length < 4) {
      continue;
    }
    if (!inferredRawEmail && variant.kind === 'raw' && variant.value.includes('@')) {
      inferredRawEmail = variant.value;
    }

    if (isCaseSensitiveVariant(variant)) {
      if (!exactSensitiveSet.has(variant.value)) {
        exactSensitiveSet.add(variant.value);
        exactSensitiveMap.set(variant.value, variant);
        sensitiveList.push(variant);
      }
    } else {
      const lowerVal = variant.value.toLowerCase();
      if (!exactInsensitiveSet.has(lowerVal)) {
        exactInsensitiveSet.add(lowerVal);
        exactInsensitiveMap.set(lowerVal, variant);
        insensitiveList.push({ ...variant, _lower: lowerVal });
      }
    }
  }

  return {
    inferredRawEmail,
    exactSensitiveSet,
    exactSensitiveMap,
    exactInsensitiveSet,
    exactInsensitiveMap,
    sensitiveList,
    insensitiveList,
  };
}

/**
 * Scans a decoded field value using:
 * 1) O(1) Set checks on the whole field & whitespace/delimiter tokens.
 * 2) Substring indexOf scans for variants embedded inside longer serialized payloads.
 */
function scanTextWithIndex(text, index) {
  if (!text || text.length < 4) return [];
  const lowerText = text.toLowerCase();
  const hits = [];
  const seenVariants = new Set();

  const recordHit = (variant, startIdx, length) => {
    const key = isCaseSensitiveVariant(variant) ? variant.value : variant.value.toLowerCase();
    if (seenVariants.has(key)) return;
    seenVariants.add(key);
    hits.push({ variant, index: startIdx, length });
  };

  // Fast-path: O(1) Set lookup for the entire string value.
  if (index.exactSensitiveSet.has(text)) {
    const v = index.exactSensitiveMap.get(text);
    recordHit(v, 0, text.length);
  }
  if (index.exactInsensitiveSet.has(lowerText)) {
    const v = index.exactInsensitiveMap.get(lowerText);
    recordHit(v, 0, text.length);
  }

  // Fast-path: O(1) Set lookup per whitespace/delimiter token when string is short/medium.
  const tokens = text.split(/[\s,;&"'=]+/).filter((t) => t.length >= 4);
  for (const tok of tokens) {
    if (index.exactSensitiveSet.has(tok)) {
      const v = index.exactSensitiveMap.get(tok);
      const pos = text.indexOf(tok);
      if (pos !== -1) recordHit(v, pos, tok.length);
    }
    const lowerTok = tok.toLowerCase();
    if (index.exactInsensitiveSet.has(lowerTok)) {
      const v = index.exactInsensitiveMap.get(lowerTok);
      const pos = lowerText.indexOf(lowerTok);
      if (pos !== -1) recordHit(v, pos, tok.length);
    }
  }

  // Substring scan catches values embedded inside larger structures without delimiters.
  for (const v of index.sensitiveList) {
    if (v.value.length > text.length || seenVariants.has(v.value)) continue;
    const pos = text.indexOf(v.value);
    if (pos !== -1) recordHit(v, pos, v.value.length);
  }
  for (const v of index.insensitiveList) {
    if (v._lower.length > lowerText.length || seenVariants.has(v._lower)) continue;
    const pos = lowerText.indexOf(v._lower);
    if (pos !== -1) recordHit(v, pos, v._lower.length);
  }

  // Drop subsumed shorter matches inside longer matches on the same span.
  hits.sort((a, b) => b.length - a.length || a.index - b.index);
  const kept = [];
  for (const hit of hits) {
    const end = hit.index + hit.length;
    const subsumed = kept.some(
      (k) => hit.index >= k.index && end <= k.index + k.length && hit.length < k.length
    );
    if (!subsumed) kept.push(hit);
  }
  return kept;
}

/**
 * Matches captured network request records against generated variants.
 * Returns normalized, deduplicated findings with redacted snippets.
 */
export async function matchRequests(records = [], variants = [], options = {}) {
  const minPrefixLength = options.minPrefixLength ?? DEFAULT_MIN_PREFIX_LENGTH;
  const detectPrefixes = Boolean(options.detectPrefixes ?? (options.email || false));
  const index = buildLookupIndex(variants);
  const rawEmail = (options.email || index.inferredRawEmail || '').trim();

  const findings = [];
  const prefixProgressionTracker = new Set();

  for (const req of records) {
    if (!req) continue;
    const fields = await extractSearchableFields(req, options);
    const domain = extractRegistrableDomain(req.url);

    const requestMatches = [];
    const seenInReq = new Set();

    for (const field of fields) {
      const hits = scanTextWithIndex(field.text, index);

      for (const hit of hits) {
        const v = hit.variant;
        const normVal = isCaseSensitiveVariant(v) ? v.value : v.value.toLowerCase();
        const dedupKey = `${req.id}::${field.location}::${field.fieldName}::${normVal}`;
        if (seenInReq.has(dedupKey)) continue;
        seenInReq.add(dedupKey);

        requestMatches.push({
          requestId: req.id,
          time: req.time,
          method: req.method || 'GET',
          url: req.url,
          domain,
          location: field.location,
          fieldName: field.fieldName,
          matchedVariant: {
            label: v.label,
            value: v.value,
            kind: v.kind,
            chain: v.chain,
          },
          _dedupVal: normVal,
          confidence: resolveConfidence(v),
          evidenceSnippet: buildEvidenceSnippet(field.text, hit.index, hit.length),
        });
      }

      if (detectPrefixes && rawEmail) {
        const hasFullHere = requestMatches.some(
          (m) =>
            m.location === field.location &&
            m.fieldName === field.fieldName &&
            (m.matchedVariant.kind === 'raw' || m.matchedVariant.kind === 'encoded')
        );
        if (!hasFullHere) {
          const prefixHit = findLongestPrefixMatch(field.text, rawEmail, minPrefixLength);
          if (prefixHit) {
            const lowerSlice = prefixHit.slice.toLowerCase();
            prefixProgressionTracker.add(`${req.id}:${lowerSlice}`);
            const dedupKey = `${req.id}::${field.location}::${field.fieldName}::prefix::${lowerSlice}`;
            if (!seenInReq.has(dedupKey)) {
              seenInReq.add(dedupKey);
              requestMatches.push({
                requestId: req.id,
                time: req.time,
                method: req.method || 'GET',
                url: req.url,
                domain,
                location: field.location,
                fieldName: field.fieldName,
                matchedVariant: {
                  label: `keystroke_prefix (${prefixHit.length} chars)`,
                  value: prefixHit.slice,
                  kind: 'keystroke_capture',
                  chain: ['prefix'],
                },
                _dedupVal: `prefix:${lowerSlice}`,
                confidence: 'medium',
                evidenceSnippet: buildEvidenceSnippet(field.text, prefixHit.index, prefixHit.length),
              });
            }
          }
        }
      }
    }

    // Prefer exact raw hits over derived encoded hits in the same field,
    // and prefer specific named fields over generic container fields.
    const rawFields = new Set(
      requestMatches
        .filter((m) => m.matchedVariant.kind === 'raw')
        .map((m) => `${m.location}::${m.fieldName}`)
    );
    const specificKeys = new Set(
      requestMatches
        .filter((m) => !GENERIC_CONTAINER_FIELDS.has(m.fieldName))
        .map((m) => `${m.location}::${m._dedupVal}`)
    );

    for (const match of requestMatches) {
      const fieldKey = `${match.location}::${match.fieldName}`;
      if (match.matchedVariant.kind === 'encoded' && rawFields.has(fieldKey)) {
        continue;
      }
      if (
        GENERIC_CONTAINER_FIELDS.has(match.fieldName) &&
        specificKeys.has(`${match.location}::${match._dedupVal}`)
      ) {
        continue;
      }
      const { _dedupVal: _omit, ...finding } = match;
      findings.push(finding);
    }
  }

  return findings;
}
