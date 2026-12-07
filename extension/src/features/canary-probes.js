/**
 * Detector 1: Widened Canary Data Flow (`CANARY_MULTI_FIELD`).
 * Generates realistic fake values across 6 PII types:
 *   - email (`trace-xxxxxxxx@probe.invalid`)
 *   - phone (`+1-555-019-XXXX`)
 *   - name (`Trace CanaryXXXX`)
 *   - dob (`1992-07-14`)
 *   - address (`742 Probe Terrace`)
 *   - cardNumber (clearly fake test-only 4111-1111-XXXX-XXXX)
 *
 * Traces every canary through raw encodings, hashes (`buildVariants`), and requests,
 * then builds clear per-field output such as:
 *   `"Your phone number reached 3 domains, your DOB reached 1."`
 *
 * Pure JavaScript (zero Chrome APIs).
 */

import { buildVariants, generateTestEmail, DEFAULT_PROBE_DOMAIN } from '../engine/variants.js';
import { matchRequests } from '../engine/matcher.js';

export const CANARY_FIELD_LABELS = Object.freeze({
  email: 'email',
  phone: 'phone number',
  name: 'full name',
  dob: 'DOB',
  address: 'address',
  cardNumber: 'card-like number',
});

function randomDigits(len) {
  const arr = new Uint8Array(len);
  if (globalThis.crypto?.getRandomValues) {
    globalThis.crypto.getRandomValues(arr);
  } else {
    for (let i = 0; i < len; i++) arr[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(arr, (b) => String(b % 10)).join('');
}

/**
 * Generates a complete synthetic canary persona for one audit trace.
 */
export function generateCanaryPersona(options = {}) {
  const domain = options.domain || DEFAULT_PROBE_DOMAIN;
  const email = options.email || generateTestEmail(domain);
  const suffix = randomDigits(4);
  const cardMid = randomDigits(4);
  const cardLast = randomDigits(4);

  return {
    email,
    phone: options.phone || `+1555019${suffix}`,
    name: options.name || `Trace Canary${suffix}`,
    dob: options.dob || '1992-07-14',
    address: options.address || `${100 + (Number(suffix) % 800)} Probe Terrace`,
    cardNumber: options.cardNumber || `411111${cardMid.slice(0, 2)}${cardMid.slice(2)}${cardLast}`,
  };
}

/**
 * Expands formatting synonyms for non-email fields (e.g. phone digits vs dashed vs E.164,
 * DOB ISO vs US slash format, card digits with/without spaces/dashes) and passes each
 * through `buildVariants` for hashing & encoding coverage.
 */
export function buildCanaryVariants(persona = {}) {
  const all = [];
  const seen = new Set();

  function pushSeed(canaryType, seedValue) {
    if (!seedValue || typeof seedValue !== 'string') return;
    const variants = buildVariants(seedValue, { includePartials: false });
    for (const v of variants) {
      const dedupKey = `${canaryType}::${v.value}`;
      if (seen.has(dedupKey)) continue;
      seen.add(dedupKey);
      all.push({
        ...v,
        canaryType,
        label: `[${canaryType}] ${v.label}`,
      });
    }
  }

  if (persona.email) {
    pushSeed('email', persona.email);
  }

  if (persona.phone) {
    const digits = persona.phone.replace(/\D/g, '');
    const national10 = digits.length === 11 && digits.startsWith('1') ? digits.slice(1) : digits;
    pushSeed('phone', persona.phone);
    if (digits && digits !== persona.phone) pushSeed('phone', digits);
    if (national10.length === 10) {
      pushSeed('phone', national10);
      pushSeed('phone', `${national10.slice(0, 3)}-${national10.slice(3, 6)}-${national10.slice(6)}`);
      pushSeed('phone', `(${national10.slice(0, 3)}) ${national10.slice(3, 6)}-${national10.slice(6)}`);
    }
  }

  if (persona.name) {
    pushSeed('name', persona.name);
    const parts = persona.name.trim().split(/\s+/);
    if (parts.length >= 2) {
      pushSeed('name', parts[parts.length - 1]); // Unique surname token e.g. Canary1234
    }
  }

  if (persona.dob) {
    pushSeed('dob', persona.dob);
    const iso = /^(\d{4})-(\d{2})-(\d{2})$/.exec(persona.dob.trim());
    if (iso) {
      pushSeed('dob', `${iso[2]}/${iso[3]}/${iso[1]}`);
      pushSeed('dob', `${iso[3]}/${iso[2]}/${iso[1]}`);
    }
  }

  if (persona.address) {
    pushSeed('address', persona.address);
  }

  if (persona.cardNumber) {
    const digits = persona.cardNumber.replace(/\D/g, '');
    pushSeed('cardNumber', digits);
    if (digits.length === 16) {
      pushSeed(
        'cardNumber',
        `${digits.slice(0, 4)}-${digits.slice(4, 8)}-${digits.slice(8, 12)}-${digits.slice(12)}`
      );
      pushSeed(
        'cardNumber',
        `${digits.slice(0, 4)} ${digits.slice(4, 8)} ${digits.slice(8, 12)} ${digits.slice(12)}`
      );
    }
  }

  return all;
}

/**
 * Matches captured requests against all canary fields and summarizes per-field reach.
 */
export async function analyzeCanaryFlow(records = [], persona = {}, options = {}) {
  const variants = buildCanaryVariants(persona);
  const variantTypeMap = new Map(variants.map((v) => [`${v.label}::${v.value}`, v.canaryType]));

  // Use matcher with all canary variants
  const rawFindings = await matchRequests(records, variants, {
    email: persona.email || '',
    detectPrefixes: Boolean(persona.email),
    ...options,
  });

  const findings = rawFindings.map((f) => {
    const key = `${f.matchedVariant?.label || ''}::${f.matchedVariant?.value || ''}`;
    let canaryType = variantTypeMap.get(key);
    if (!canaryType) {
      const m = /^\[([a-zA-Z]+)\]/.exec(f.matchedVariant?.label || '');
      canaryType = m ? m[1] : 'email';
    }
    return {
      ...f,
      canaryType,
    };
  });

  return {
    persona,
    findings,
    summaryText: formatCanaryReachHeadline(findings, options),
  };
}

/**
 * Formats output like: `"Your phone number reached 3 domains, your DOB reached 1."`
 */
export function formatCanaryReachHeadline(findings = [], options = {}) {
  const domainsByField = new Map();
  const ignoreFirstParty = options.ignoreFirstParty !== false;

  for (const f of findings) {
    if (ignoreFirstParty && (f.party === 'first' || f.party === 'affiliated')) continue;
    const field = f.canaryType || 'email';
    const dom = f.domain;
    if (!dom || dom === '(unknown)') continue;
    if (!domainsByField.has(field)) domainsByField.set(field, new Set());
    domainsByField.get(field).add(dom);
  }

  if (domainsByField.size === 0) {
    return 'No canary data fields reached third-party domains.';
  }

  const order = ['email', 'phone', 'name', 'dob', 'address', 'cardNumber'];
  const parts = [];
  for (const key of order) {
    const set = domainsByField.get(key);
    if (!set || set.size === 0) continue;
    const label = CANARY_FIELD_LABELS[key] || key;
    const domainNoun = parts.length === 0 ? (set.size === 1 ? 'domain' : 'domains') : '';
    parts.push(
      domainNoun
        ? `Your ${label} reached ${set.size} ${domainNoun}`
        : `your ${label} reached ${set.size}`
    );
  }

  return `${parts.join(', ')}.`;
}
