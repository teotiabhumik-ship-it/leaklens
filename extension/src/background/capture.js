import { extractRegistrableDomain } from '../engine/classify.js';
import { createMarkerDeriver } from '../engine/timeline.js';
import { DEFAULT_PROBE_DOMAIN, generateTestEmail } from '../engine/variants.js';

export const MAX_RECORDS = 3000;
export const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB cap per request body
const MAX_PAGE_EVENTS = 500;
const SYNTHETIC_EMAIL_PATTERN = /^trace-[a-z0-9]{8}@[a-z0-9.-]+$/i;
const STORAGE_STATE_KEY = 'leaklensCaptureState';
const STORAGE_SUMMARY_KEY = 'leaklensCaptureSummary';
const DETACH_FLUSH_TIMEOUT_MS = 500;

/**
 * Merges header maps case-insensitively so later ExtraInfo headers (like Cookie)
 * replace earlier placeholders cleanly without duplicate keys.
 */
export function mergeHeadersCaseInsensitive(baseHeaders = {}, extraHeaders = {}) {
  const merged = {};
  const lowerToKey = new Map();

  for (const source of [baseHeaders, extraHeaders]) {
    if (!source || typeof source !== 'object') continue;
    for (const [key, value] of Object.entries(source)) {
      if (value === undefined || value === null) continue;
      const lower = key.toLowerCase();
      if (lowerToKey.has(lower)) {
        delete merged[lowerToKey.get(lower)];
      }
      lowerToKey.set(lower, key);
      merged[key] = String(value);
    }
  }
  return merged;
}

/**
 * Extracts outbound cookies as { name: value } from CDP associatedCookies and Cookie headers.
 */
export function extractCookies(headers = {}, associatedCookies = []) {
  const cookies = {};

  if (Array.isArray(associatedCookies)) {
    for (const entry of associatedCookies) {
      const blocked = Array.isArray(entry?.blockedReasons) && entry.blockedReasons.length > 0;
      if (!blocked && entry?.cookie?.name) {
        cookies[entry.cookie.name] = entry.cookie.value ?? '';
      }
    }
  }

  for (const [key, value] of Object.entries(headers || {})) {
    if (key.toLowerCase() !== 'cookie' || typeof value !== 'string') continue;
    for (const part of value.split(';')) {
      const trimmed = part.trim();
      const eqIdx = trimmed.indexOf('=');
      if (eqIdx > 0) {
        const name = trimmed.slice(0, eqIdx).trim();
        const val = trimmed.slice(eqIdx + 1).trim();
        cookies[name] = val;
      }
    }
  }

  return cookies;
}

function utf8ByteLength(str) {
  return new TextEncoder().encode(str).byteLength;
}

/**
 * Truncates UTF-8 text cleanly so it never exceeds MAX_BODY_BYTES.
 */
export function clampBodyText(text, maxBytes = MAX_BODY_BYTES) {
  if (typeof text !== 'string' || text.length === 0) return null;
  if (text.length * 3 <= maxBytes) return text;
  const bytes = new TextEncoder().encode(text);
  if (bytes.byteLength <= maxBytes) return text;
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, maxBytes));
}

/**
 * Decodes concatenated base64 chunks into readable UTF-8 if printable, or keeps as base64 if binary.
 * Enforces the 2 MB MAX_BODY_BYTES cap.
 */
export function normalizePostDataEntries(entries = [], maxBytes = MAX_BODY_BYTES) {
  if (!Array.isArray(entries) || entries.length === 0) {
    return { bodyText: null, bodyBase64: null };
  }

  const byteChunks = [];
  let totalBytes = 0;

  for (const entry of entries) {
    if (!entry?.bytes) continue;
    try {
      const bin = atob(entry.bytes);
      const take = Math.min(bin.length, maxBytes - totalBytes);
      if (take <= 0) break;
      const arr = new Uint8Array(take);
      for (let i = 0; i < take; i++) {
        arr[i] = bin.charCodeAt(i);
      }
      byteChunks.push(arr);
      totalBytes += take;
      if (totalBytes >= maxBytes) break;
    } catch {
      // Skip malformed chunk.
    }
  }

  if (totalBytes === 0) {
    return { bodyText: null, bodyBase64: null };
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of byteChunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const decoded = new TextDecoder('utf-8', { fatal: false }).decode(combined);
  if (!decoded.includes('\uFFFD')) {
    let printable = 0;
    for (let i = 0; i < decoded.length; i++) {
      const code = decoded.charCodeAt(i);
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
    if (decoded.length > 0 && printable / decoded.length >= 0.85) {
      return { bodyText: decoded, bodyBase64: null };
    }
  }

  let binOut = '';
  for (let i = 0; i < combined.length; i++) {
    binOut += String.fromCharCode(combined[i]);
  }
  return { bodyText: null, bodyBase64: btoa(binOut) };
}

/**
 * Checks whether raw CDP string postData looks binary (NUL bytes / replacement chars)
 * and converts binary strings safely to base64 if needed.
 */
export function normalizeStringBody(rawString, maxBytes = MAX_BODY_BYTES) {
  if (typeof rawString !== 'string' || rawString.length === 0) {
    return { bodyText: null, bodyBase64: null };
  }

  const hasControlOrNull = /[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(rawString.slice(0, 512));
  if (hasControlOrNull) {
    const bytes = new TextEncoder().encode(rawString).subarray(0, maxBytes);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return { bodyText: null, bodyBase64: btoa(bin) };
  }

  return { bodyText: clampBodyText(rawString, maxBytes), bodyBase64: null };
}

/**
 * Formats CDP errors into beginner-friendly explanations for the Side Panel.
 */
export function formatAttachError(err) {
  const raw = String(err?.message || err || '');
  const lower = raw.toLowerCase();

  if (lower.includes('already attached') || lower.includes('same target') || lower.includes('another debugger')) {
    return 'Cannot attach: Chrome DevTools or another debugger is already attached to this tab. Close DevTools and try again.';
  }
  if (
    lower.includes('cannot attach') ||
    lower.includes('cannot access') ||
    lower.includes('chrome://') ||
    lower.includes('chrome-extension://') ||
    lower.includes('restricted') ||
    lower.includes('web store')
  ) {
    return 'Cannot attach: LEAKLENS cannot trace internal Chrome pages (chrome://), extension pages, or the Chrome Web Store. Switch to a regular http:// or https:// site tab.';
  }
  return `Debugger attach failed: ${raw || 'Unknown error'}`;
}

function resolveEpochMs(wallTimeSeconds) {
  if (typeof wallTimeSeconds === 'number' && Number.isFinite(wallTimeSeconds)) {
    return Math.round(wallTimeSeconds * 1000);
  }
  return Date.now();
}

function formatInitiator(initiator) {
  if (!initiator || typeof initiator !== 'object') return '';
  if (initiator.url) return initiator.url;
  const frame = initiator.stack?.callFrames?.[0] || initiator.stack?.parent?.callFrames?.[0];
  return frame?.url || initiator.type || '';
}

/**
 * Builds an aggregated domain-count summary from captured records for UI display without copying bodies.
 */
export function summarizeDomains(records = []) {
  const counts = {};
  for (const rec of records) {
    const domain = extractRegistrableDomain(rec?.url);
    if (!counts[domain]) {
      counts[domain] = {
        domain,
        totalRequests: 0,
        postCount: 0,
        withBodyCount: 0,
        iframeCount: 0,
      };
    }
    const row = counts[domain];
    row.totalRequests += 1;
    if ((rec.method || '').toUpperCase() === 'POST') row.postCount += 1;
    if (rec.bodyText || rec.bodyBase64) row.withBodyCount += 1;
    if (rec.sessionId) row.iframeCount += 1;
  }

  return Object.values(counts).sort(
    (a, b) => b.totalRequests - a.totalRequests || a.domain.localeCompare(b.domain)
  );
}

/**
 * Creates a self-contained CDP network capture manager backed by Chrome APIs
 * (injectable in unit tests).
 */
export function createCaptureController(chromeApi = globalThis.chrome, controllerOpts = {}) {
  const sleepFn =
    controllerOpts.sleep ||
    ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  const onStoppedFn =
    typeof controllerOpts.onStopped === 'function' ? controllerOpts.onStopped : () => {};

  let state = {
    active: false,
    tabId: null,
    hostname: null,
    testEmail: generateTestEmail(DEFAULT_PROBE_DOMAIN),
    startedAt: null,
    stoppedAt: null,
    error: null,
    detachReason: null,
    truncated: false,
    typing: false,
    focusedField: false,
  };

  let focusedFieldActive = false;

  const records = [];
  const rawPageEvents = [];
  const recordsByKey = new Map();
  const pendingExtraInfoByKey = new Map();
  const wsMetaByKey = new Map();
  const frameUrlBySessionAndFrame = new Map();
  const pendingBodyFetches = new Set();
  const childSessionIds = new Set();
  const listenersBound = { value: false };
  const statusSubscribers = new Set();
  let markerDeriver = null;

  function randomTypingDelayMs() {
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    return 40 + (arr[0] % 81); // Uniformly 40..120 ms per keystroke
  }

  function sanitizeFieldHint(hint) {
    if (!hint || typeof hint !== 'object') return null;
    return {
      tag: String(hint.tag || ''),
      type: String(hint.type || ''),
      name: String(hint.name || ''),
      id: String(hint.id || ''),
      autocomplete: String(hint.autocomplete || ''),
      isContentEditable: Boolean(hint.isContentEditable),
    };
  }

  function initMarkerDeriver() {
    markerDeriver?.stop();
    markerDeriver = createMarkerDeriver({
      onMarker: () => {
        persistSessionState();
        notifySubscribers();
      },
    });
  }

  async function persistSessionState() {
    if (!chromeApi?.storage?.session) return;
    try {
      await chromeApi.storage.session.set({
        [STORAGE_STATE_KEY]: { ...state, recordCount: records.length },
        [STORAGE_SUMMARY_KEY]: {
          recordCount: records.length,
          domainCounts: summarizeDomains(records),
        },
      });
    } catch {
      // Ignore transient storage errors during service worker teardown.
    }
  }

  function notifySubscribers() {
    const snapshot = getStatusSnapshot();
    for (const port of statusSubscribers) {
      try {
        port.postMessage({ type: 'capture:statusUpdate', status: snapshot });
      } catch {
        statusSubscribers.delete(port);
      }
    }
  }

  function makeCompositeKey(sessionId, cdpRequestId) {
    return `${sessionId || 'root'}:${cdpRequestId}`;
  }

  function makeFrameKey(sessionId, frameId) {
    return `${sessionId || 'root'}:${frameId || ''}`;
  }

  function appendRecord(record) {
    if (records.length >= MAX_RECORDS) {
      state.truncated = true;
      return false;
    }
    records.push(record);
    recordsByKey.set(record.id, record);
    return true;
  }

  function fetchDeferredPostData(source, cdpRequestId, recordKey) {
    const cmdTarget = source.sessionId
      ? { tabId: source.tabId, sessionId: source.sessionId }
      : { tabId: source.tabId };

    const task = chromeApi.debugger
      .sendCommand(cmdTarget, 'Network.getRequestPostData', { requestId: cdpRequestId })
      .then((res) => {
        const rec = recordsByKey.get(recordKey);
        if (!rec || !res?.postData) return;
        const normalized = normalizeStringBody(res.postData, MAX_BODY_BYTES);
        if (normalized.bodyText !== null) rec.bodyText = normalized.bodyText;
        if (normalized.bodyBase64 !== null) rec.bodyBase64 = normalized.bodyBase64;
      })
      .catch(() => {
        // Request may have canceled before CDP read postData.
      })
      .finally(() => {
        pendingBodyFetches.delete(task);
      });

    pendingBodyFetches.add(task);
  }

  function enableSessionDomains(cmdTarget, enableSubTargets = true) {
    chromeApi.debugger
      .sendCommand(cmdTarget, 'Network.enable', { maxPostDataSize: MAX_BODY_BYTES })
      .catch(() => {});
    chromeApi.debugger.sendCommand(cmdTarget, 'Page.enable').catch(() => {});
    if (enableSubTargets) {
      chromeApi.debugger
        .sendCommand(cmdTarget, 'Target.setAutoAttach', {
          autoAttach: true,
          waitForDebuggerOnStart: false,
          flatten: true,
        })
        .catch(() => {});
    }
  }

  function handleDebuggerEvent(source, method, params = {}) {
    if (!state.active || source?.tabId !== state.tabId) {
      return;
    }

    const sessionId = source.sessionId || null;

    // Attach Network/Page capture automatically for out-of-process iframes & workers.
    if (method === 'Target.attachedToTarget') {
      const childSessionId = params?.sessionId;
      if (childSessionId) {
        const type = params?.targetInfo?.type;
        if (type === 'iframe' || type === 'page') {
          childSessionIds.add(childSessionId);
        }
        const childTarget = { tabId: source.tabId, sessionId: childSessionId };
        const shouldRecurse = type === 'iframe' || type === 'page';
        enableSessionDomains(childTarget, shouldRecurse);
      }
      return;
    }

    if (method === 'Target.detachedFromTarget' && params?.sessionId) {
      childSessionIds.delete(params.sessionId);
      return;
    }

    if (method === 'Page.frameNavigated' && params?.frame?.id) {
      frameUrlBySessionAndFrame.set(
        makeFrameKey(sessionId, params.frame.id),
        params.frame.url || ''
      );
      return;
    }

    if (method === 'Network.requestWillBeSent') {
      const reqId = params.requestId;
      const req = params.request || {};
      if (!reqId || !req.url) return;

      const key = makeCompositeKey(sessionId, reqId);
      const existingExtra = pendingExtraInfoByKey.get(key);
      if (existingExtra) pendingExtraInfoByKey.delete(key);

      const mergedHeaders = mergeHeadersCaseInsensitive(req.headers || {}, existingExtra?.headers || {});
      const cookies = extractCookies(mergedHeaders, existingExtra?.associatedCookies || []);

      let bodyText = null;
      let bodyBase64 = null;
      if (typeof req.postData === 'string' && req.postData.length > 0) {
        ({ bodyText, bodyBase64 } = normalizeStringBody(req.postData, MAX_BODY_BYTES));
      } else if (Array.isArray(req.postDataEntries) && req.postDataEntries.length > 0) {
        ({ bodyText, bodyBase64 } = normalizePostDataEntries(req.postDataEntries, MAX_BODY_BYTES));
      }

      const frameUrl =
        frameUrlBySessionAndFrame.get(makeFrameKey(sessionId, params.frameId)) ||
        params.documentURL ||
        '';

      let record = recordsByKey.get(key);
      if (!record) {
        record = {
          id: key,
          time: resolveEpochMs(params.wallTime),
          method: req.method || 'GET',
          url: req.url,
          headers: mergedHeaders,
          cookies,
          bodyBase64,
          bodyText,
          resourceType: params.type || 'Other',
          frameUrl,
          initiator: formatInitiator(params.initiator),
          sessionId,
        };
        if (!appendRecord(record)) return;
      } else {
        record.headers = mergeHeadersCaseInsensitive(record.headers, mergedHeaders);
        record.cookies = { ...record.cookies, ...cookies };
        if (bodyText !== null) record.bodyText = bodyText;
        if (bodyBase64 !== null) record.bodyBase64 = bodyBase64;
      }

      if (req.hasPostData && record.bodyText === null && record.bodyBase64 === null) {
        fetchDeferredPostData(source, reqId, key);
      }
      return;
    }

    if (method === 'Network.requestWillBeSentExtraInfo') {
      const reqId = params.requestId;
      if (!reqId) return;
      const key = makeCompositeKey(sessionId, reqId);
      const record = recordsByKey.get(key);

      if (record) {
        record.headers = mergeHeadersCaseInsensitive(record.headers, params.headers || {});
        const extraCookies = extractCookies(record.headers, params.associatedCookies || []);
        record.cookies = { ...record.cookies, ...extraCookies };
      } else {
        const prev = pendingExtraInfoByKey.get(key) || { headers: {}, associatedCookies: [] };
        pendingExtraInfoByKey.set(key, {
          headers: mergeHeadersCaseInsensitive(prev.headers, params.headers || {}),
          associatedCookies: [...prev.associatedCookies, ...(params.associatedCookies || [])],
        });
      }
      return;
    }

    if (method === 'Network.webSocketCreated') {
      const reqId = params.requestId;
      if (!reqId || !params.url) return;
      wsMetaByKey.set(makeCompositeKey(sessionId, reqId), {
        url: params.url,
        initiator: formatInitiator(params.initiator),
      });
      return;
    }

    if (method === 'Network.webSocketFrameSent') {
      const reqId = params.requestId;
      const payloadData = params.response?.payloadData;
      const meta = wsMetaByKey.get(makeCompositeKey(sessionId, reqId));
      if (!meta || typeof payloadData !== 'string') return;

      const { bodyText, bodyBase64 } = normalizeStringBody(payloadData, MAX_BODY_BYTES);
      appendRecord({
        id: `ws:${sessionId || 'root'}:${reqId}:${records.length}`,
        time: Date.now(),
        method: 'WS',
        url: meta.url,
        headers: {},
        cookies: {},
        bodyBase64,
        bodyText,
        resourceType: 'WebSocket',
        frameUrl: '',
        initiator: meta.initiator,
        sessionId,
      });
    }
  }

  async function finalizeStop(reason = 'stopped') {
    if (!state.active && !state.tabId) return getStatusSnapshot();

    const targetTabId = state.tabId;
    state.active = false;
    state.typing = false;
    state.scriptingWarning = null;
    focusedFieldActive = false;
    state.focusedField = false;
    state.stoppedAt = Date.now();
    state.detachReason = reason;
    markerDeriver?.stop();

    if (pendingBodyFetches.size > 0) {
      await Promise.race([
        Promise.allSettled([...pendingBodyFetches]),
        new Promise((r) => setTimeout(r, DETACH_FLUSH_TIMEOUT_MS)),
      ]);
    }

    if (targetTabId !== null && reason !== 'target_closed') {
      try {
        await chromeApi.tabs?.sendMessage?.(targetTabId, {
          type: 'page:setEnabled',
          enabled: false,
        });
      } catch {
        // Tab may not have content script or is closing.
      }
    }

    if (targetTabId !== null && reason !== 'target_closed' && reason !== 'canceled_by_user') {
      await chromeApi.debugger.detach({ tabId: targetTabId }).catch(() => {});
    }

    pendingExtraInfoByKey.clear();
    await persistSessionState();
    onStoppedFn(reason, targetTabId);
    notifySubscribers();
    return getStatusSnapshot();
  }

  function handleDebuggerDetach(source, reason) {
    if (state.active && source?.tabId === state.tabId) {
      finalizeStop(reason || 'detached');
    }
  }

  function handleTabRemoved(removedTabId) {
    if (state.active && removedTabId === state.tabId) {
      finalizeStop('target_closed');
    }
  }

  function bindGlobalListeners() {
    if (listenersBound.value) return;
    listenersBound.value = true;

    chromeApi?.debugger?.onEvent?.addListener(handleDebuggerEvent);
    chromeApi?.debugger?.onDetach?.addListener(handleDebuggerDetach);
    chromeApi?.tabs?.onRemoved?.addListener(handleTabRemoved);
  }

  async function restoreStateOnStartup() {
    bindGlobalListeners();
    if (!chromeApi?.storage?.session) return;
    try {
      const stored = await chromeApi.storage.session.get([STORAGE_STATE_KEY]);
      const saved = stored?.[STORAGE_STATE_KEY];
      if (!saved) return;

      if (saved.active && saved.tabId !== null) {
        // In-memory request buffers cannot survive an MV3 service worker restart mid-trace,
        // so detach any lingering debugger cleanly and ask the developer to run a fresh trace.
        await chromeApi.debugger?.detach?.({ tabId: saved.tabId }).catch(() => {});
        state = {
          ...state,
          ...saved,
          active: false,
          typing: false,
          focusedField: false,
          stoppedAt: Date.now(),
          detachReason: 'service_worker_restarted',
        };
        await persistSessionState();
        onStoppedFn('service_worker_restarted', saved.tabId);
      } else {
        state = { ...state, ...saved, active: false, typing: false, focusedField: false };
      }
    } catch {
      // Ignore startup storage errors.
    }
  }

  async function startCapture(tabId, hostname = '', options = {}) {
    bindGlobalListeners();

    if (state.active) {
      if (state.tabId === tabId) {
        throw new Error('Capture is already active on this tab.');
      }
      await stopCapture(state.tabId);
    }

    // Reset memory buffers cleanly before attaching.
    records.length = 0;
    rawPageEvents.length = 0;
    recordsByKey.clear();
    pendingExtraInfoByKey.clear();
    wsMetaByKey.clear();
    frameUrlBySessionAndFrame.clear();
    childSessionIds.clear();
    focusedFieldActive = false;
    initMarkerDeriver();

    const candidateEmail =
      typeof options.testEmail === 'string' && SYNTHETIC_EMAIL_PATTERN.test(options.testEmail)
        ? options.testEmail
        : generateTestEmail(options.domain || DEFAULT_PROBE_DOMAIN);

    state = {
      active: true,
      tabId,
      hostname: hostname || '',
      testEmail: candidateEmail,
      startedAt: Date.now(),
      stoppedAt: null,
      error: null,
      detachReason: null,
      truncated: false,
      typing: false,
      focusedField: false,
    };

    try {
      await chromeApi.debugger.attach({ tabId }, '1.3');
    } catch (err) {
      const friendly = formatAttachError(err);
      state.active = false;
      state.error = friendly;
      await persistSessionState();
      notifySubscribers();
      throw new Error(friendly);
    }

    try {
      const rootTarget = { tabId };
      await chromeApi.debugger.sendCommand(rootTarget, 'Network.enable', {
        maxPostDataSize: MAX_BODY_BYTES,
      });
      await chromeApi.debugger.sendCommand(rootTarget, 'Page.enable');
      await chromeApi.debugger.sendCommand(rootTarget, 'Target.setAutoAttach', {
        autoAttach: true,
        waitForDebuggerOnStart: false,
        flatten: true,
      });

      const treeRes = await chromeApi.debugger
        .sendCommand(rootTarget, 'Page.getFrameTree')
        .catch(() => null);
      const topFrameUrl = treeRes?.frameTree?.frame?.url || '';
      if (topFrameUrl) {
        state.pageUrl = topFrameUrl;
        try {
          const parsedTop = new URL(topFrameUrl);
          if (parsedTop.origin && parsedTop.origin !== 'null') {
            state.origin = parsedTop.origin;
          }
          if ((!state.hostname || state.hostname.startsWith('(')) && parsedTop.hostname) {
            state.hostname = parsedTop.hostname;
          }
        } catch {
          // Ignore malformed top frame URL.
        }
      }
      const indexFrames = (node) => {
        if (!node?.frame) return;
        if (node.frame.id) {
          frameUrlBySessionAndFrame.set(makeFrameKey(null, node.frame.id), node.frame.url || '');
        }
        for (const child of node.childFrames || []) {
          indexFrames(child);
        }
      };
      indexFrames(treeRes?.frameTree);

      // Inject page-events helper into all frames on demand using activeTab.
      state.scriptingWarning = null;
      if (chromeApi?.scripting?.executeScript) {
        try {
          await chromeApi.scripting.executeScript({
            target: { tabId, allFrames: true },
            files: ['src/content/page-events.js'],
          });
        } catch (err) {
          const msg = String(err?.message || err || '');
          if (msg.toLowerCase().includes('permission') || msg.toLowerCase().includes('cannot access')) {
            state.scriptingWarning =
              'Click the LEAKLENS toolbar icon on this tab once to enable User Action Log events (activeTab).';
          }
        }
      }

      await persistSessionState();
      notifySubscribers();
      return getStatusSnapshot();
    } catch (err) {
      await chromeApi.debugger.detach({ tabId }).catch(() => {});
      state.active = false;
      state.error = err?.message || String(err);
      await persistSessionState();
      notifySubscribers();
      throw err;
    }
  }

  function isEditableFieldHint(hint) {
    if (!hint || typeof hint !== 'object') return false;
    if (hint.tag === 'textarea' || hint.isContentEditable) return true;
    if (hint.tag === 'input') {
      const t = String(hint.type || 'text').toLowerCase();
      return !['button', 'submit', 'reset', 'checkbox', 'radio', 'file', 'image', 'hidden'].includes(t);
    }
    return false;
  }

  function recordPageEvent(rawEvt) {
    if (!state.active || !rawEvt || typeof rawEvt.name !== 'string') {
      return null;
    }
    const cleanEvt = {
      name: String(rawEvt.name),
      time: typeof rawEvt.time === 'number' ? rawEvt.time : Date.now(),
      frameUrl: String(rawEvt.frameUrl || ''),
      fieldHint: sanitizeFieldHint(rawEvt.fieldHint),
    };
    if (cleanEvt.name === 'focusin' && isEditableFieldHint(cleanEvt.fieldHint)) {
      focusedFieldActive = true;
      state.focusedField = true;
    } else if (cleanEvt.name === 'focusout') {
      focusedFieldActive = false;
      state.focusedField = false;
    }
    if (rawPageEvents.length < MAX_PAGE_EVENTS) {
      rawPageEvents.push(cleanEvt);
    }
    markerDeriver?.pushEvent(cleanEvt);
    notifySubscribers();
    return cleanEvt;
  }

  function setTestEmail(nextEmail) {
    if (typeof nextEmail !== 'string' || !SYNTHETIC_EMAIL_PATTERN.test(nextEmail)) {
      throw new Error('Only generated synthetic trace emails may be used.');
    }
    state.testEmail = nextEmail;
    persistSessionState();
    return state.testEmail;
  }

  async function checkActiveElementEditableViaCdp(tabId) {
    const targets = [{ tabId }];
    for (const sid of childSessionIds) {
      targets.push({ tabId, sessionId: sid });
    }
    const expr =
      '(() => { const el = document.activeElement; if (!el) return null; const hint = { tag: (el.tagName || "").toLowerCase(), type: (el.type || "").toLowerCase(), name: el.name || "", id: el.id || "", isContentEditable: Boolean(el.isContentEditable) }; if (hint.tag === "input" || hint.tag === "textarea" || hint.isContentEditable) { try { el.focus(); } catch {} } return hint; })()';

    for (const cmdTarget of targets) {
      try {
        const res = await chromeApi.debugger.sendCommand(cmdTarget, 'Runtime.evaluate', {
          expression: expr,
          returnByValue: true,
        });
        const hint = res?.result?.value;
        if (hint && isEditableFieldHint(hint)) {
          return hint;
        }
      } catch {
        // Ignore detached child targets.
      }
    }
    return null;
  }

  /**
   * Simulates realistic human keystrokes using CDP Input.dispatchKeyEvent
   * exclusively for the active generated test email (never arbitrary text).
   */
  async function typeTestEmail(options = {}) {
    if (!state.active || state.tabId === null) {
      throw new Error('Start tracing first, click the email field on the page, then press Type test email.');
    }

    let cdpFocusedHint = null;
    if (!focusedFieldActive && !options.skipFocusCheck) {
      cdpFocusedHint = await checkActiveElementEditableViaCdp(state.tabId);
      if (!cdpFocusedHint) {
        throw new Error('Click inside the target email field on the page first before pressing Type test email.');
      }
      // Record synthetic focus/typing markers if page-events.js wasn't injected (e.g. switched tabs without re-clicking toolbar icon)
      recordPageEvent({ name: 'focusin', time: Date.now(), frameUrl: state.pageUrl || '', fieldHint: cdpFocusedHint });
    }
    if (state.typing) {
      throw new Error('Already typing the test email.');
    }

    const email = state.testEmail;
    if (!SYNTHETIC_EMAIL_PATTERN.test(email) || /[\r\n]/.test(email)) {
      throw new Error('Invalid synthetic test email state.');
    }
    if (options.expectedEmail && options.expectedEmail !== email) {
      setTestEmail(options.expectedEmail);
    }

    const targetEmail = state.testEmail;
    const tabId = state.tabId;
    state.typing = true;
    notifySubscribers();

    try {
      // Return focus to the inspected tab so Side Panel button click never drops key events
      await chromeApi.debugger.sendCommand({ tabId }, 'Page.bringToFront').catch(() => {});
      for (let i = 0; i < targetEmail.length; i++) {
        if (!state.active || state.tabId !== tabId) {
          throw new Error('Capture stopped before typing finished.');
        }
        const ch = targetEmail[i];
        await chromeApi.debugger.sendCommand({ tabId }, 'Input.dispatchKeyEvent', {
          type: 'keyDown',
          text: ch,
          unmodifiedText: ch,
          key: ch,
        });
        await chromeApi.debugger.sendCommand({ tabId }, 'Input.dispatchKeyEvent', {
          type: 'keyUp',
          key: ch,
        });
        if (i < targetEmail.length - 1) {
          await sleepFn(randomTypingDelayMs());
        }
      }
      if (cdpFocusedHint) {
        recordPageEvent({ name: 'input', time: Date.now(), frameUrl: state.pageUrl || '', fieldHint: cdpFocusedHint });
        markerDeriver?.flushTypingFinished?.();
      }
      return { ok: true, email: targetEmail, typedLength: targetEmail.length };
    } finally {
      state.typing = false;
      notifySubscribers();
    }
  }

  async function stopCapture(tabId, reason = 'stopped') {
    if (tabId !== undefined && tabId !== null && state.tabId !== null && tabId !== state.tabId) {
      return getStatusSnapshot();
    }
    return finalizeStop(reason);
  }

  /**
   * Privacy safeguard: strips raw request/response bodies from captured records in memory
   * once variant matching finishes so sensitive payloads are never retained.
   */
  function discardBodiesAfterMatching() {
    for (const rec of records) {
      rec.bodyText = null;
      rec.bodyBase64 = null;
    }
    pendingExtraInfoByKey.clear();
  }

  function getStatusSnapshot() {
    return {
      ...state,
      recordCount: records.length,
      domainCounts: summarizeDomains(records),
      markers: markerDeriver ? markerDeriver.getMarkers() : [],
      pageEvents: [...rawPageEvents],
    };
  }

  function getRecords() {
    return [...records];
  }

  function registerKeepAlivePort(port) {
    statusSubscribers.add(port);
    port.onDisconnect.addListener(() => {
      statusSubscribers.delete(port);
    });
  }

  return {
    bindGlobalListeners,
    restoreStateOnStartup,
    startCapture,
    stopCapture,
    recordPageEvent,
    setTestEmail,
    typeTestEmail,
    discardBodiesAfterMatching,
    getStatus: getStatusSnapshot,
    getEvents: () => ({
      markers: markerDeriver ? markerDeriver.getMarkers() : [],
      pageEvents: [...rawPageEvents],
    }),
    getRecordCount: () => ({
      recordCount: records.length,
      truncated: state.truncated,
      domainCounts: summarizeDomains(records),
      markers: markerDeriver ? markerDeriver.getMarkers() : [],
      pageEvents: [...rawPageEvents],
    }),
    getRecords,
    registerKeepAlivePort,
  };
}
