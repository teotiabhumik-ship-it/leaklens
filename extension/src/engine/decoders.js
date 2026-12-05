const DEFAULT_MAX_DEPTH = 3;
const MAX_DECOMPRESSED_BYTES = 10 * 1024 * 1024;
const MAX_EMBEDDED_TOKENS = 50;

const utf8Decoder = new TextDecoder('utf-8', { fatal: false });
const utf8Encoder = new TextEncoder();

export function decodePercentSafe(text) {
  if (typeof text !== 'string' || !text.includes('%')) {
    return text ?? '';
  }
  try {
    return decodeURIComponent(text);
  } catch {
    return text.replace(/(?:%[0-9a-fA-F]{2})+/g, (seq) => {
      try {
        return decodeURIComponent(seq);
      } catch {
        return seq;
      }
    });
  }
}

function decodeFormComponent(text) {
  if (typeof text !== 'string') return '';
  return decodePercentSafe(text.replace(/\+/g, ' '));
}

function getHeaderIgnoreCase(headers, targetName) {
  if (!headers || typeof headers !== 'object') return '';
  const lowerTarget = targetName.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lowerTarget && typeof value === 'string') {
      return value;
    }
  }
  return '';
}

function base64ToBytes(b64) {
  const clean = b64.replace(/-/g, '+').replace(/_/g, '/');
  const pad = (4 - (clean.length % 4)) % 4;
  const bin = atob(clean + '='.repeat(pad));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hexStr) {
  const bytes = new Uint8Array(hexStr.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hexStr.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function isReadableText(str) {
  if (!str || str.includes('\uFFFD')) return false;
  let printable = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (
      (code >= 0x20 && code <= 0x7e) ||
      code === 0x09 ||
      code === 0x0a ||
      code === 0x0d ||
      code >= 0x80
    ) {
      printable++;
    }
  }
  return printable / str.length >= 0.85;
}

async function runWebDecompressionStream(bytes, format) {
  if (typeof DecompressionStream !== 'function') {
    return null;
  }
  try {
    const ds = new DecompressionStream(format);
    const writer = ds.writable.getWriter();
    await writer.write(bytes);
    await writer.close();

    const reader = ds.readable.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_DECOMPRESSED_BYTES) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }

    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return out;
  } catch {
    return null;
  }
}

/**
 * Decompresses gzip, deflate, or brotli payloads safely.
 * Uses browser-native DecompressionStream for gzip/deflate; for brotli (`br`),
 * browsers do not yet expose DecompressionStream('brotli'), so we try an optional
 * hook or Node built-in zlib when running outside the browser (Vitest/CLI).
 */
export async function tryDecompressBytes(bytes, contentEncoding = '', options = {}) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 2) {
    return null;
  }

  const enc = String(contentEncoding || '').toLowerCase();
  const hasGzipMagic = bytes[0] === 0x1f && bytes[1] === 0x8b;
  const hasZlibMagic = bytes[0] === 0x78 && ((bytes[0] * 256 + bytes[1]) % 31 === 0);

  if (enc.includes('gzip') || hasGzipMagic) {
    const out = await runWebDecompressionStream(bytes, 'gzip');
    if (out) return { encoding: 'gzip', bytes: out };
  }

  if (enc.includes('deflate') || hasZlibMagic) {
    const out =
      (await runWebDecompressionStream(bytes, 'deflate')) ||
      (await runWebDecompressionStream(bytes, 'deflate-raw'));
    if (out) return { encoding: 'deflate', bytes: out };
  }

  if (enc.includes('br')) {
    if (typeof options.decompressBrotli === 'function') {
      const out = await options.decompressBrotli(bytes);
      if (out) return { encoding: 'br', bytes: out };
    }
    const nodeZlib = globalThis.process?.getBuiltinModule?.('node:zlib');
    if (nodeZlib?.brotliDecompressSync) {
      try {
        const out = nodeZlib.brotliDecompressSync(bytes, { maxOutputLength: MAX_DECOMPRESSED_BYTES });
        return { encoding: 'br', bytes: new Uint8Array(out) };
      } catch {
        return null;
      }
    }
  }

  return null;
}

function tryParseJson(str) {
  if (typeof str !== 'string') return null;
  const trimmed = str.trim();
  if (!(trimmed.startsWith('{') || trimmed.startsWith('[') || trimmed.startsWith('"'))) {
    return null;
  }
  try {
    return JSON.parse(trimmed);
  } catch {
    return null;
  }
}

function tryDecodeBase64Text(str) {
  if (typeof str !== 'string') return null;
  const trimmed = str.trim();
  if (trimmed.length < 8 || trimmed.length % 4 === 1) return null;
  if (!/^[A-Za-z0-9+/_=-]+$/.test(trimmed)) return null;
  try {
    const bytes = base64ToBytes(trimmed);
    if (bytes.length === 0) return null;
    const text = utf8Decoder.decode(bytes);
    return isReadableText(text) ? text : null;
  } catch {
    return null;
  }
}

function tryDecodeHexText(str) {
  if (typeof str !== 'string') return null;
  const trimmed = str.trim();
  if (trimmed.length < 16 || trimmed.length % 2 !== 0) return null;
  if (!/^[0-9a-fA-F]+$/.test(trimmed)) return null;
  try {
    const bytes = hexToBytes(trimmed);
    const text = utf8Decoder.decode(bytes);
    return isReadableText(text) ? text : null;
  } catch {
    return null;
  }
}

function looksFormEncoded(str) {
  if (typeof str !== 'string') return false;
  const trimmed = str.trim();
  if (!trimmed || trimmed.startsWith('{') || trimmed.startsWith('[')) return false;
  return trimmed.includes('=') && !/\s/.test(trimmed.slice(0, 60));
}

function parseFormPairs(raw) {
  const cleaned = raw.startsWith('?') ? raw.slice(1) : raw;
  const pairs = [];
  for (const part of cleaned.split('&')) {
    if (!part) continue;
    const eqIdx = part.indexOf('=');
    const rawKey = eqIdx === -1 ? part : part.slice(0, eqIdx);
    const rawVal = eqIdx === -1 ? '' : part.slice(eqIdx + 1);
    pairs.push({
      key: decodeFormComponent(rawKey) || '(param)',
      value: decodeFormComponent(rawVal),
      rawValue: rawVal,
    });
  }
  return pairs;
}

function parseMultipartBody(bodyText, contentType) {
  const boundaryMatch = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(contentType || '');
  if (!boundaryMatch) return [];
  const boundary = boundaryMatch[1] || boundaryMatch[2];
  const sections = bodyText.split(`--${boundary}`);
  const parts = [];

  for (const rawSection of sections) {
    const trimmed = rawSection.trim();
    if (!trimmed || trimmed === '--') continue;

    const splitIdx = rawSection.indexOf('\r\n\r\n') !== -1
      ? rawSection.indexOf('\r\n\r\n')
      : rawSection.indexOf('\n\n');
    if (splitIdx === -1) continue;

    const headerBlock = rawSection.slice(0, splitIdx);
    const sepLen = rawSection.indexOf('\r\n\r\n') !== -1 ? 4 : 2;
    const partValue = rawSection.slice(splitIdx + sepLen).replace(/\r?\n$/, '');
    const nameMatch = /name="([^"]+)"/i.exec(headerBlock);
    parts.push({
      fieldName: nameMatch ? nameMatch[1] : '(part)',
      value: partValue,
    });
  }

  return parts;
}

function parseCookieHeader(cookieHeader) {
  const result = {};
  if (typeof cookieHeader !== 'string' || !cookieHeader) return result;
  for (const part of cookieHeader.split(';')) {
    const trimmed = part.trim();
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx > 0) {
      result[trimmed.slice(0, eqIdx).trim()] = trimmed.slice(eqIdx + 1).trim();
    }
  }
  return result;
}

function emitDecodedStrings(text, baseField, baseLocation, maxDepth, fields, seen) {
  const walk = (str, fieldName, location, depth) => {
    if (typeof str !== 'string' || !str) return;
    const visitKey = `${location}::${fieldName}::${str.slice(0, 200)}::${str.length}`;
    if (seen.has(visitKey)) return;
    seen.add(visitKey);

    fields.push({ location, fieldName, text: str });
    if (depth >= maxDepth) return;

    const percentDecoded = decodePercentSafe(str);
    if (percentDecoded !== str) {
      walk(percentDecoded, fieldName, location, depth + 1);
    }

    const parsedJson = tryParseJson(str);
    if (parsedJson !== null) {
      if (typeof parsedJson === 'string') {
        walk(parsedJson, fieldName, location, depth + 1);
      } else if (typeof parsedJson === 'object') {
        walkJsonObject(parsedJson, fieldName, location, depth + 1);
      }
      return;
    }

    if (looksFormEncoded(str) && (str.includes('&') || depth > 0 || fieldName.startsWith('('))) {
      for (const pair of parseFormPairs(str)) {
        const nextField =
          fieldName.startsWith('(') || fieldName === 'body' ? pair.key : `${fieldName}.${pair.key}`;
        if (pair.rawValue !== pair.value) {
          walk(pair.rawValue, nextField, location, depth + 1);
        }
        walk(pair.value, nextField, location, depth + 1);
      }
    }

    const b64Decoded = tryDecodeBase64Text(str);
    if (b64Decoded && b64Decoded !== str) {
      walk(b64Decoded, fieldName, location, depth + 1);
    }

    const hexDecoded = tryDecodeHexText(str);
    if (hexDecoded && hexDecoded !== str) {
      walk(hexDecoded, fieldName, location, depth + 1);
    }

    if (depth === 0 && (str.includes('=') || str.includes(' ') || str.includes('"'))) {
      const tokens = str.match(/[A-Za-z0-9+/_%=-]{12,}/g) || [];
      for (const tok of tokens.slice(0, MAX_EMBEDDED_TOKENS)) {
        const innerB64 = tryDecodeBase64Text(tok);
        if (innerB64) walk(innerB64, fieldName, location, depth + 1);
        const innerHex = tryDecodeHexText(tok);
        if (innerHex) walk(innerHex, fieldName, location, depth + 1);
      }
    }
  };

  const walkJsonObject = (node, prefix, location, depth) => {
    if (node === null || node === undefined) return;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        walkJsonObject(node[i], `${prefix}[${i}]`, location, depth);
      }
      return;
    }
    if (typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) {
        const nextPath =
          prefix && !prefix.startsWith('(') && prefix !== 'body' ? `${prefix}.${k}` : k;
        // Emit keys too in case sensitive data is placed into a JSON property name.
        walk(String(k), nextPath, location, depth);
        walkJsonObject(v, nextPath, location, depth);
      }
      return;
    }
    walk(String(node), prefix || '(json)', location, depth);
  };

  walk(text, baseField, baseLocation, 0);
}

/**
 * Expands a normalized HTTP or WebSocket request record into searchable pieces
 * up to nesting depth 3 (URL query/path, headers, cookies, bodies, and compressed payloads).
 */
export async function extractSearchableFields(record = {}, options = {}) {
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const fields = [];
  const seen = new Set();

  if (record.url) {
    try {
      const parsed = new URL(record.url);
      if (parsed.pathname && parsed.pathname !== '/') {
        const segments = parsed.pathname.split('/').filter(Boolean);
        emitDecodedStrings(parsed.pathname, '(path)', 'url_path', maxDepth, fields, seen);
        segments.forEach((seg, idx) => {
          emitDecodedStrings(seg, `segment[${idx}]`, 'url_path', maxDepth, fields, seen);
        });
      }
      if (parsed.search) {
        for (const pair of parseFormPairs(parsed.search)) {
          if (pair.rawValue !== pair.value) {
            emitDecodedStrings(pair.rawValue, pair.key, 'url_query', maxDepth, fields, seen);
          }
          emitDecodedStrings(pair.value, pair.key, 'url_query', maxDepth, fields, seen);
        }
      }
    } catch {
      emitDecodedStrings(record.url, '(url)', 'url_query', maxDepth, fields, seen);
    }
  }

  // Headers as name/value pairs (skipping Cookie header here when emitted under cookie location).
  if (record.headers && typeof record.headers === 'object') {
    for (const [name, value] of Object.entries(record.headers)) {
      if (typeof value !== 'string' || !value) continue;
      if (name.toLowerCase() === 'cookie') {
        const parsedCookies = parseCookieHeader(value);
        for (const [cName, cVal] of Object.entries(parsedCookies)) {
          emitDecodedStrings(cVal, cName, 'cookie', maxDepth, fields, seen);
        }
      } else {
        emitDecodedStrings(value, name, 'header', maxDepth, fields, seen);
      }
    }
  }

  // Explicitly captured cookies object (e.g. from CDP Network.requestWillBeSentExtraInfo).
  if (record.cookies && typeof record.cookies === 'object') {
    for (const [cName, cVal] of Object.entries(record.cookies)) {
      if (typeof cVal === 'string' && cVal) {
        emitDecodedStrings(cVal, cName, 'cookie', maxDepth, fields, seen);
      }
    }
  }

  let rawBytes = null;
  if (typeof record.bodyBase64 === 'string' && record.bodyBase64.length > 0) {
    try {
      rawBytes = base64ToBytes(record.bodyBase64);
    } catch {
      rawBytes = null;
    }
  } else if (typeof record.bodyText === 'string' && record.bodyText.length > 0) {
    rawBytes = utf8Encoder.encode(record.bodyText);
  }

  if (rawBytes && rawBytes.length > 0) {
    const contentEncoding = getHeaderIgnoreCase(record.headers, 'content-encoding');
    const contentType = getHeaderIgnoreCase(record.headers, 'content-type');
    const bodyLocation =
      record.resourceType === 'WebSocket' || record.method === 'WS' ? 'websocket' : 'body';

    const decompressed = await tryDecompressBytes(rawBytes, contentEncoding, options);
    if (decompressed) {
      const decompressedText = utf8Decoder.decode(decompressed.bytes);
      if (contentType.toLowerCase().includes('multipart/form-data')) {
        for (const part of parseMultipartBody(decompressedText, contentType)) {
          emitDecodedStrings(part.value, part.fieldName, bodyLocation, maxDepth, fields, seen);
        }
      }
      emitDecodedStrings(decompressedText, `(body:${decompressed.encoding})`, bodyLocation, maxDepth, fields, seen);
    }

    const bodyText =
      typeof record.bodyText === 'string' && record.bodyText
        ? record.bodyText
        : utf8Decoder.decode(rawBytes);

    if (contentType.toLowerCase().includes('multipart/form-data')) {
      for (const part of parseMultipartBody(bodyText, contentType)) {
        emitDecodedStrings(part.value, part.fieldName, bodyLocation, maxDepth, fields, seen);
      }
    }

    emitDecodedStrings(bodyText, '(body)', bodyLocation, maxDepth, fields, seen);

    if (rawBytes.length >= 8) {
      emitDecodedStrings(bytesToHex(rawBytes), '(body)(hex)', bodyLocation, 1, fields, seen);
    }
  }

  return fields;
}
