/**
 * Pure rendering, formatting, escaping, and evidence helpers for the LEAKLENS Side Panel.
 * Zero Chrome APIs so every helper can be tested cleanly in Vitest.
 *
 * SECURITY RULE (HTML ESCAPING & `textContent`):
 * Any string coming from a traced webpage—hostname, full URL, query parameters, field
 * names (`input[name=...]`), headers, or form values—is untrusted input. A malicious site
 * could embed `<img src=x onerror=alert(1)>` or `<script>` inside a tracking pixel URL or
 * input `name` attribute trying to inject HTML into the extension Side Panel.
 * Therefore:
 *  - Every helper here treats strings strictly as plain data, never HTML markup.
 *  - `sidepanel.js` uses `textContent` and `document.createTextNode` everywhere instead of `innerHTML`.
 *  - `escapeHtml()` is also provided for any serialized/exported HTML contexts.
 */

/**
 * Escapes HTML special characters (`&`, `<`, `>`, `"`, `'`, `` ` ``) so untrusted strings
 * can never break out of text context.
 */
export function escapeHtml(raw) {
  return String(raw ?? '').replace(/[&<>"'`]/g, (ch) => {
    switch (ch) {
      case '&':
        return '&amp;';
      case '<':
        return '&lt;';
      case '>':
        return '&gt;';
      case '"':
        return '&quot;';
      case "'":
        return '&#39;';
      case '`':
        return '&#96;';
      default:
        return ch;
    }
  });
}

export function formatCaseDate(epochMs = Date.now()) {
  try {
    return new Intl.DateTimeFormat('en-US', {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
    }).format(new Date(epochMs));
  } catch {
    return new Date(epochMs).toISOString().slice(0, 10);
  }
}

export function computeCaseNumber(scansCount = 0, activeScan = null) {
  const num = activeScan ? Math.max(1, scansCount) : scansCount + 1;
  return `CASE #LL-${String(num).padStart(3, '0')}`;
}

/**
 * Splits a Report headline so the Side Panel can apply a red underline strictly beneath
 * the third-party domain count phrase without using `innerHTML`.
 */
export function splitHeadlineCountSegment(headline = '') {
  const text = String(headline || '');
  const m = /^(.*?\bto\s+)(\d+\s+third-party domains?)(.*)$/i.exec(text);
  if (!m) {
    return { before: text, countSegment: '', after: '' };
  }
  return {
    before: m[1],
    countSegment: m[2],
    after: m[3],
  };
}

export function formatFormatChip(finding) {
  const form = String(finding?.form || '').toLowerCase();
  const kind = String(finding?.matchedVariant?.kind || '').toLowerCase();
  if (form === 'keystroke' || kind === 'keystroke_capture') return 'KEYSTROKE';
  if (form === 'raw' || kind === 'raw' || kind === 'encoded') return 'RAW';
  if (form === 'hashed' || kind === 'hash' || kind === 'hashencoded' || kind === 'chained_hash') {
    return 'HASH';
  }
  if (form === 'partial' || kind === 'partial_identifier' || kind === 'partial') return 'PARTIAL';
  return 'MATCH';
}

const ALG_DISPLAY = {
  md5: 'MD5',
  sha1: 'SHA-1',
  sha224: 'SHA-224',
  sha256: 'SHA-256',
  sha384: 'SHA-384',
  sha512: 'SHA-512',
  'sha3-256': 'SHA3-256',
  ripemd160: 'RIPEMD-160',
};

/**
 * Translates internal variant labels like `"hash / lowercase / sha256 / hex"` into
 * developer-readable text like `"SHA-256 of lowercase email, hex"`.
 */
export function formatVariantDescription(matchedVariant) {
  if (!matchedVariant) return 'Unknown match format';
  const label = String(matchedVariant.label || '').trim();
  if (!label) return 'Unknown match format';

  const parts = label.split('/').map((s) => s.trim());
  if (parts[0] === 'hash' && parts.length >= 4) {
    const norm = parts[1];
    const algKey = parts[2].toLowerCase();
    const alg = ALG_DISPLAY[algKey] || parts[2].toUpperCase();
    const enc = parts[3];
    if (parts.length >= 5) {
      // e.g. chained hash: hash / lowercase / md5(sha256) / hex
      return `${alg} of ${norm} email, ${enc}`;
    }
    return `${alg} of ${norm} email, ${enc}`;
  }

  if (parts[0] === 'raw' || parts[0] === 'enc') {
    const norm = parts[1] || 'as typed';
    const enc = parts[2] || 'plain';
    return enc === 'plain'
      ? `Raw ${norm} email, plain text`
      : `${enc.toUpperCase()} encoded ${norm} email`;
  }

  return label;
}

export function formatPhaseLabel(phase) {
  switch (phase) {
    case 'before_typing':
      return 'Before typing';
    case 'while_typing':
      return 'While typing';
    case 'after_leaving_field_before_submit':
      return 'After leaving field, before Submit';
    case 'before_submit':
      return 'Before Submit';
    case 'after_submit':
      return 'After Submit';
    default:
      return 'Timing unknown';
  }
}

export function formatTimeOffset(eventTime, startTime) {
  if (typeof eventTime !== 'number' || typeof startTime !== 'number') return '--';
  const deltaSec = Math.max(0, (eventTime - startTime) / 1000);
  return `+${deltaSec.toFixed(1)}s`;
}

export function extractMatchedSlice(snippet = '') {
  const m = /\[\[([^\]]+)\]\]/.exec(String(snippet || ''));
  return m ? m[1] : '';
}

export function redactHashPreview(snippet = '') {
  const slice = extractMatchedSlice(snippet);
  if (!slice) return String(snippet || '').slice(0, 28) || 'match';
  if (slice.length <= 12) return `${slice.slice(0, 4)}***`;
  return `${slice.slice(0, 6)}...${slice.slice(-4)}`;
}

/**
 * Splits `text` into plain/highlighted segments for safe DOM rendering without `innerHTML`.
 */
export function splitTextForHighlight(text = '', highlight = '') {
  const full = String(text ?? '');
  const needle = String(highlight ?? '');
  if (!needle) return [{ text: full, highlight: false }];

  const lowerFull = full.toLowerCase();
  const lowerNeedle = needle.toLowerCase();
  const segments = [];
  let cursor = 0;

  while (cursor < full.length) {
    const idx = lowerFull.indexOf(lowerNeedle, cursor);
    if (idx === -1) {
      segments.push({ text: full.slice(cursor), highlight: false });
      break;
    }
    if (idx > cursor) {
      segments.push({ text: full.slice(cursor, idx), highlight: false });
    }
    segments.push({
      text: full.slice(idx, idx + needle.length),
      highlight: true,
    });
    cursor = idx + needle.length;
  }

  return segments.length > 0 ? segments : [{ text: full, highlight: false }];
}

/**
 * Computes normalized `[0..100]` tick-mark timeline events from scan start to last event.
 */
export function buildTimelineTicks(scan = {}) {
  const start = typeof scan.startedAt === 'number' ? scan.startedAt : 0;
  const thirdLeaks = (scan.findings || []).filter((f) => f.party === 'third');
  const markers = Array.isArray(scan.markers) ? scan.markers : [];

  let end = typeof scan.endedAt === 'number' ? scan.endedAt : start;
  for (const m of markers) {
    if (typeof m?.time === 'number' && m.time > end) end = m.time;
  }
  for (const f of thirdLeaks) {
    if (typeof f?.time === 'number' && f.time > end) end = f.time;
  }

  const duration = Math.max(100, end - start);
  const toPct = (t) => Math.max(0, Math.min(100, ((t - start) / duration) * 100));

  const markerTicks = markers
    .filter((m) => ['typing_started', 'field_blur', 'submit_clicked'].includes(m.name))
    .map((m) => ({
      kind: 'marker',
      name: m.name,
      shortCode: m.name === 'typing_started' ? 'T' : m.name === 'field_blur' ? 'B' : 'S',
      label:
        m.name === 'typing_started'
          ? 'Typing started'
          : m.name === 'field_blur'
            ? 'Field blur'
            : 'Submit clicked',
      time: m.time,
      offset: formatTimeOffset(m.time, start),
      pct: toPct(m.time),
    }));

  const leakTicks = thirdLeaks
    .filter((f) => typeof f.time === 'number')
    .map((f) => ({
      kind: 'leak',
      domain: f.domain,
      form: formatFormatChip(f),
      severity: f.severity || 'medium',
      time: f.time,
      offset: formatTimeOffset(f.time, start),
      pct: toPct(f.time),
    }));

  return {
    start,
    end,
    durationLabel: formatTimeOffset(end, start),
    markerTicks,
    leakTicks,
  };
}

function shellSingleQuote(str) {
  return `'${String(str ?? '').replace(/'/g, `'\\''`)}'`;
}

/**
 * Generates a safe, reproducible `curl` command for investigating a finding without
 * re-exposing private session cookies or discarded request bodies.
 */
export function buildCurlCommand(finding = {}) {
  const method = String(finding.method || (finding.location === 'url' ? 'GET' : 'POST')).toUpperCase();
  const url = finding.url || (finding.domain ? `https://${finding.domain}/` : 'https://example.com/');

  const lines = [`curl -i -X ${method} ${shellSingleQuote(url)}`];
  if (method !== 'GET' && method !== 'HEAD') {
    const fieldNote = finding.fieldName
      ? `${finding.fieldName}=<REDACTED_TEST_EMAIL_OR_HASH>`
      : '<REDACTED_BODY_STRIPPED_FOR_PRIVACY>';
    lines.push(`  -H 'Content-Type: application/json'`);
    lines.push(`  --data-raw ${shellSingleQuote(fieldNote)}`);
  }
  return lines.join(' \\\n');
}
