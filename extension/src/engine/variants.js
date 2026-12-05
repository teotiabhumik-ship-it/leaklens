import { md5, ripemd160, sha1 } from '@noble/hashes/legacy.js';
import { sha224, sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';

const TOKEN_ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789';
export const DEFAULT_PROBE_DOMAIN = 'probe.invalid';

export const HASH_FNS = {
  md5,
  sha1,
  sha224,
  sha256,
  sha384,
  sha512,
  'sha3-256': sha3_256,
  ripemd160,
};

export const CHAINED_HASH_SPECS = [
  { outer: 'md5', inner: 'sha256' },
  { outer: 'sha256', inner: 'md5' },
  { outer: 'sha256', inner: 'sha256' },
  { outer: 'sha1', inner: 'md5' },
];

/**
 * Generates a unique synthetic email per scan:
 * trace-<8 random lowercase letters and digits>@<domain> (default: probe.invalid).
 */
export function generateTestEmail(domain = DEFAULT_PROBE_DOMAIN) {
  const cleanDomain =
    String(domain || DEFAULT_PROBE_DOMAIN)
      .trim()
      .replace(/^@+/, '')
      .toLowerCase() || DEFAULT_PROBE_DOMAIN;

  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);

  let token = '';
  let idx = 0;
  while (token.length < 8) {
    if (idx >= bytes.length) {
      crypto.getRandomValues(bytes);
      idx = 0;
    }
    const val = bytes[idx++];
    if (val < 252) {
      token += TOKEN_ALPHABET[val % TOKEN_ALPHABET.length];
    }
  }

  return `trace-${token}@${cleanDomain}`;
}

function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function toBase64Url(base64) {
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/**
 * Computes a raw Uint8Array digest for any supported algorithm using @noble/hashes.
 */
export function hashBytes(algorithm, inputBytes) {
  const fn = HASH_FNS[algorithm];
  if (!fn) {
    throw new Error(`Unsupported hash algorithm: ${algorithm}`);
  }
  return fn(inputBytes);
}

/**
 * Computes lowercase hex digests using @noble/hashes (zero Chrome APIs).
 */
export function hashString(algorithm, text) {
  return bytesToHex(hashBytes(algorithm, utf8ToBytes(String(text ?? ''))));
}

function buildNormalizations(email) {
  const candidates = [
    { name: 'as-typed', value: email },
    { name: 'trimmed', value: email.trim() },
    { name: 'lowercase', value: email.trim().toLowerCase() },
  ];

  const lowered = email.trim().toLowerCase();
  const atIdx = lowered.lastIndexOf('@');
  if (atIdx > 0) {
    const local = lowered.slice(0, atIdx);
    const domain = lowered.slice(atIdx + 1);
    const canonicalDomain = domain === 'googlemail.com' ? 'gmail.com' : domain;
    const noPlusLocal = local.split('+')[0];
    const noDotsLocal = local.replace(/\./g, '');
    const canonicalLocal = noPlusLocal.replace(/\./g, '');

    candidates.push({ name: 'no-plus', value: `${noPlusLocal}@${domain}` });
    candidates.push({ name: 'no-dots', value: `${noDotsLocal}@${domain}` });
    candidates.push({ name: 'gmail-canonical', value: `${canonicalLocal}@${canonicalDomain}` });
  }

  const grouped = new Map();
  for (const item of candidates) {
    if (!item.value) continue;
    const existing = grouped.get(item.value);
    if (existing) {
      if (!existing.names.includes(item.name)) existing.names.push(item.name);
    } else {
      grouped.set(item.value, { value: item.value, names: [item.name] });
    }
  }
  return [...grouped.values()];
}

function getRawEncodings(text) {
  const bytes = utf8ToBytes(text);
  const urlOnce = encodeURIComponent(text);
  const urlTwice = encodeURIComponent(urlOnce);
  const b64 = bytesToBase64(bytes);
  const hexLower = bytesToHex(bytes);
  const jsonEscaped = JSON.stringify(text).slice(1, -1);
  const jsonUnicode = jsonEscaped.replace(/@/g, '\\u0040').replace(/\+/g, '\\u002b');

  return [
    { name: 'plain', value: text, kind: 'raw', steps: [] },
    { name: 'url', value: urlOnce, kind: 'encoded', steps: ['url'] },
    { name: 'double-url', value: urlTwice, kind: 'encoded', steps: ['url', 'url'] },
    { name: 'base64', value: b64, kind: 'encoded', steps: ['base64'] },
    { name: 'base64url', value: toBase64Url(b64), kind: 'encoded', steps: ['base64url'] },
    { name: 'hex', value: hexLower, kind: 'encoded', steps: ['hex'] },
    { name: 'json-escaped', value: jsonEscaped, kind: 'encoded', steps: ['json-escaped'] },
    { name: 'json-unicode-escaped', value: jsonUnicode, kind: 'encoded', steps: ['json-unicode-escaped'] },
  ];
}

function getDigestEncodings(digest) {
  const hexLower = bytesToHex(digest);
  const hexUpper = hexLower.toUpperCase();
  const base64 = bytesToBase64(digest);
  const base64url = toBase64Url(base64);

  return [
    { name: 'hex', value: hexLower, kind: 'hash', steps: ['hex'] },
    { name: 'HEX', value: hexUpper, kind: 'hashEncoded', steps: ['HEX'] },
    { name: 'base64', value: base64, kind: 'hashEncoded', steps: ['base64'] },
    { name: 'base64url', value: base64url, kind: 'hashEncoded', steps: ['base64url'] },
    { name: 'url(hex)', value: encodeURIComponent(hexLower), kind: 'hashEncoded', steps: ['hex', 'url'] },
    { name: 'url(HEX)', value: encodeURIComponent(hexUpper), kind: 'hashEncoded', steps: ['HEX', 'url'] },
    { name: 'url(base64)', value: encodeURIComponent(base64), kind: 'hashEncoded', steps: ['base64', 'url'] },
    { name: 'url(base64url)', value: encodeURIComponent(base64url), kind: 'hashEncoded', steps: ['base64url', 'url'] },
  ];
}

/**
 * Generates all normalized, raw-encoded, hashed, hash-encoded, depth-2 chained,
 * and optional partial email variants. Deduplicates identical values while
 * preserving all producing labels in `labels`.
 */
export function buildVariants(email, options = {}) {
  if (typeof email !== 'string' || !email.trim()) {
    throw new Error('buildVariants(email) requires a non-empty email string');
  }

  const algorithms = (options.algorithms || Object.keys(HASH_FNS)).map((a) =>
    String(a).toLowerCase()
  );
  const byValue = new Map();

  function addVariant({ label, value, kind, chain }) {
    if (!value) return;
    const existing = byValue.get(value);
    if (existing) {
      if (!existing.labels.includes(label)) {
        existing.labels.push(label);
      }
      // Prefer canonical raw/hash over derived encodings when exact strings collide (e.g. hex vs url(hex)).
      if (
        (kind === 'raw' || kind === 'hash') &&
        existing.kind !== 'raw' &&
        existing.kind !== 'hash'
      ) {
        existing.kind = kind;
        existing.label = label;
        existing.chain = chain;
      }
      return;
    }

    byValue.set(value, {
      label,
      labels: [label],
      value,
      kind,
      chain,
    });
  }

  const normalizations = buildNormalizations(email);
  for (const norm of normalizations) {
    const primaryName = norm.names[0];

    for (const rawEnc of getRawEncodings(norm.value)) {
      addVariant({
        label: `${rawEnc.kind === 'raw' ? 'raw' : 'enc'} / ${primaryName} / ${rawEnc.name}`,
        value: rawEnc.value,
        kind: rawEnc.kind,
        chain: rawEnc.steps,
      });
    }

    const inputBytes = utf8ToBytes(norm.value);
    const singleDigests = new Map();

    for (const alg of algorithms) {
      if (!HASH_FNS[alg]) continue;
      const digest = hashBytes(alg, inputBytes);
      singleDigests.set(alg, digest);
      for (const enc of getDigestEncodings(digest)) {
        addVariant({
          label: `${alg} / ${primaryName} / ${enc.name}`,
          value: enc.value,
          kind: enc.kind,
          chain: [alg, ...enc.steps],
        });
      }
    }

    for (const spec of CHAINED_HASH_SPECS) {
      const innerDigest = singleDigests.get(spec.inner);
      if (!innerDigest) continue;
      const innerHex = bytesToHex(innerDigest);
      const outerDigest = hashBytes(spec.outer, utf8ToBytes(innerHex));
      for (const enc of getDigestEncodings(outerDigest)) {
        addVariant({
          label: `${spec.outer}(${spec.inner}) / ${primaryName} / ${enc.name}`,
          value: enc.value,
          kind: enc.kind,
          chain: [spec.inner, 'hex', spec.outer, ...enc.steps],
        });
      }
    }
  }

  if (options.includePartials) {
    const trimmed = email.trim();
    const atIdx = trimmed.lastIndexOf('@');
    if (atIdx > 0) {
      const local = trimmed.slice(0, atIdx);
      const domain = trimmed.slice(atIdx + 1);
      if (local.length >= 4) {
        addVariant({
          label: 'partial:local / plain',
          value: local,
          kind: 'partial_identifier',
          chain: ['partial:local'],
        });
      }
      if (domain.length >= 4) {
        addVariant({
          label: 'partial:domain / plain',
          value: domain,
          kind: 'partial_identifier',
          chain: ['partial:domain'],
        });
      }
    }
  }

  return [...byValue.values()];
}
