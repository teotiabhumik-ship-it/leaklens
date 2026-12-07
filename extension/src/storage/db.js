/**
 * Local IndexedDB persistence layer for LEAKLENS using `idb`.
 *
 * WHY WE STORE SO LITTLE (DATA MINIMIZATION & SECURITY):
 * LEAKLENS inspects live traffic on a company's own staging or production site, where
 * requests routinely carry real session cookies, Authorization/CSRF headers, and form inputs.
 * Storing raw request bodies, headers, or cookies on disk would create a sensitive local archive
 * of corporate credentials and user PII. Instead, `db.js` explicitly strips request/response
 * bodies, headers, cookies, and full request objects before saving—keeping only minimal audit
 * facts (domain, encoding kind, redacted snippet, classification, remediation, and scan metadata)
 * needed to render history tables and diff leaks across scans.
 */

import { openDB } from 'idb';

export const DB_NAME = 'leaklens-db';
export const DB_VERSION = 2;
export const SCANS_STORE = 'scans';
export const SETTINGS_STORE = 'settings';
export const GLOBAL_SETTINGS_KEY = 'global';

const SENSITIVE_REQUEST_FIELDS = [
  'bodyText',
  'bodyBase64',
  'rawBody',
  'postData',
  'headers',
  'cookies',
  'request',
  'responseBody',
];

export const DEFAULT_SETTINGS = {
  key: GLOBAL_SETTINGS_KEY,
  affiliatedDomainsByOrigin: {},
  testEmailDomain: 'probe.invalid',
  confirmedOrigins: [],
  weeklyReminders: {},
  featureFlags: {},
};

/**
 * Computes a simple letter grade (`A`..`F`) from a scan's findings when not pre-supplied.
 */
export function computeAuditGrade(findings = []) {
  const list = Array.isArray(findings) ? findings : [];
  let hasHigh = false;
  let hasMedium = false;
  let hasLow = false;

  for (const f of list) {
    if (f?.party === 'first' || f?.party === 'affiliated') continue;
    const sev = String(f?.severity || '').toLowerCase();
    if (sev === 'critical') return 'F';
    if (sev === 'high') hasHigh = true;
    else if (sev === 'medium') hasMedium = true;
    else if (sev === 'low') hasLow = true;
  }

  if (hasHigh) return 'D';
  if (hasMedium) return 'C';
  if (hasLow) return 'B';
  return 'A';
}

/**
 * Strips raw request bodies, headers, cookies, and raw matched payloads from a single finding.
 */
export function sanitizeFindingForStorage(finding = {}) {
  const clone = { ...finding };
  for (const key of SENSITIVE_REQUEST_FIELDS) {
    delete clone[key];
  }

  // Strip matched secret values while retaining label, kind, and encoding chain for diffing
  if (clone.matchedVariant && typeof clone.matchedVariant === 'object') {
    clone.matchedVariant = {
      label: clone.matchedVariant.label || '',
      kind: clone.matchedVariant.kind || 'unknown',
      chain: Array.isArray(clone.matchedVariant.chain) ? [...clone.matchedVariant.chain] : [],
    };
  }

  // Strip URL query strings so sensitive query parameter tokens are never stored
  if (typeof clone.url === 'string' && clone.url) {
    try {
      const u = new URL(clone.url);
      clone.url = `${u.origin}${u.pathname}`;
    } catch {
      clone.url = clone.url.split('?')[0];
    }
  }

  return clone;
}

/**
 * Normalizes and minimizes a scan record before persisting it into IndexedDB.
 */
export function sanitizeScanRecord(scan = {}) {
  const safeFindings = (Array.isArray(scan.findings) ? scan.findings : []).map(
    sanitizeFindingForStorage
  );

  let origin = scan.origin || '';
  if (!origin && scan.pageUrl) {
    try {
      origin = new URL(scan.pageUrl).origin;
    } catch {
      origin = '';
    }
  }

  const consentChoice =
    scan.consentChoice === 'accepted' || scan.consentChoice === 'rejected'
      ? scan.consentChoice
      : 'unknown';

  const startedAt = typeof scan.startedAt === 'number' ? scan.startedAt : Date.now();
  const endedAt = typeof scan.endedAt === 'number' ? scan.endedAt : startedAt;
  const safeMarkers = Array.isArray(scan.markers)
    ? scan.markers.map((m) => ({
        name: String(m?.name || ''),
        time: typeof m?.time === 'number' ? m.time : startedAt,
      }))
    : [];
  const id =
    scan.id ||
    `scan-${startedAt}-${Math.random().toString(36).slice(2, 8)}`;

  return {
    id,
    origin: origin || '(unknown)',
    pageUrl: scan.pageUrl || origin || '',
    startedAt,
    endedAt,
    consentChoice,
    submitUsed: Boolean(scan.submitUsed),
    headline: scan.headline || '',
    gradeOrScore: scan.gradeOrScore || computeAuditGrade(safeFindings),
    markers: safeMarkers,
    detectorReport: scan.detectorReport || null,
    distinctThirdPartyDomainCount:
      typeof scan.distinctThirdPartyDomainCount === 'number'
        ? scan.distinctThirdPartyDomainCount
        : new Set(
            safeFindings
              .filter((f) => f.party === 'third' && f.domain && f.domain !== '(unknown)')
              .map((f) => f.domain)
          ).size,
    findings: safeFindings,
  };
}

/**
 * Schema upgrade handler creating both `scans` and `settings` IndexedDB object stores.
 */
export function upgradeSchema(db) {
  if (!db.objectStoreNames.contains(SCANS_STORE)) {
    const scans = db.createObjectStore(SCANS_STORE, { keyPath: 'id' });
    scans.createIndex('by_origin', 'origin', { unique: false });
    scans.createIndex('by_startedAt', 'startedAt', { unique: false });
  } else {
    // Support smooth migration if an older v1 `scans` store exists without `by_origin`
    // (In v1 `upgrade` transaction, `openDB` handles schema transitions automatically.)
  }

  if (!db.objectStoreNames.contains(SETTINGS_STORE)) {
    db.createObjectStore(SETTINGS_STORE, { keyPath: 'key' });
  }
}

/**
 * Factory creating a storage client backed by `idb`'s `openDB` (or an injected fake in tests).
 */
export function createStorage(openDbImpl = openDB) {
  let dbPromise = null;

  async function getDb() {
    if (!dbPromise) {
      dbPromise = Promise.resolve(
        openDbImpl(DB_NAME, DB_VERSION, {
          upgrade(db, _oldVersion, _newVersion, transaction) {
            if (!db.objectStoreNames.contains(SCANS_STORE)) {
              const scans = db.createObjectStore(SCANS_STORE, { keyPath: 'id' });
              scans.createIndex('by_origin', 'origin', { unique: false });
              scans.createIndex('by_startedAt', 'startedAt', { unique: false });
            } else if (transaction) {
              const scans = transaction.objectStore(SCANS_STORE);
              if (!scans.indexNames.contains('by_origin')) {
                scans.createIndex('by_origin', 'origin', { unique: false });
              }
              if (!scans.indexNames.contains('by_startedAt')) {
                scans.createIndex('by_startedAt', 'startedAt', { unique: false });
              }
            }

            if (!db.objectStoreNames.contains(SETTINGS_STORE)) {
              db.createObjectStore(SETTINGS_STORE, { keyPath: 'key' });
            }
          },
        })
      );
    }
    return dbPromise;
  }

  async function closeDb() {
    if (!dbPromise) return;
    try {
      const db = await dbPromise;
      db?.close?.();
    } finally {
      dbPromise = null;
    }
  }

  async function saveScan(scan) {
    const clean = sanitizeScanRecord(scan);
    const db = await getDb();
    await db.put(SCANS_STORE, clean);
    return clean;
  }

  async function getScan(id) {
    if (!id) return null;
    const db = await getDb();
    return (await db.get(SCANS_STORE, id)) || null;
  }

  async function listScansForOrigin(origin) {
    const db = await getDb();
    const list = origin
      ? await db.getAllFromIndex(SCANS_STORE, 'by_origin', origin)
      : await db.getAll(SCANS_STORE);
    return [...(list || [])].sort((a, b) => (b.startedAt || 0) - (a.startedAt || 0));
  }

  async function listAllScans() {
    const db = await getDb();
    const list = await db.getAll(SCANS_STORE);
    return [...(list || [])].sort((a, b) => (b.startedAt || 0) - (a.startedAt || 0));
  }

  async function deleteScan(id) {
    if (!id) return false;
    const db = await getDb();
    await db.delete(SCANS_STORE, id);
    return true;
  }

  async function getSettings() {
    const db = await getDb();
    const stored = await db.get(SETTINGS_STORE, GLOBAL_SETTINGS_KEY);
    return {
      ...DEFAULT_SETTINGS,
      ...(stored || {}),
      key: GLOBAL_SETTINGS_KEY,
      affiliatedDomainsByOrigin: {
        ...(stored?.affiliatedDomainsByOrigin || {}),
      },
      confirmedOrigins: Array.isArray(stored?.confirmedOrigins)
        ? [...stored.confirmedOrigins]
        : [],
      weeklyReminders: {
        ...(stored?.weeklyReminders || {}),
      },
    };
  }

  async function saveSettings(partial = {}) {
    const db = await getDb();
    const current = await getSettings();
    const next = {
      ...current,
      ...partial,
      key: GLOBAL_SETTINGS_KEY,
      affiliatedDomainsByOrigin: {
        ...current.affiliatedDomainsByOrigin,
        ...(partial.affiliatedDomainsByOrigin || {}),
      },
      confirmedOrigins: Array.isArray(partial.confirmedOrigins)
        ? [...new Set(partial.confirmedOrigins)]
        : current.confirmedOrigins,
      weeklyReminders: {
        ...current.weeklyReminders,
        ...(partial.weeklyReminders || {}),
      },
    };
    await db.put(SETTINGS_STORE, next);
    return next;
  }

  async function getAffiliatedDomains(origin) {
    const settings = await getSettings();
    return origin ? settings.affiliatedDomainsByOrigin[origin] || [] : [];
  }

  async function setAffiliatedDomains(origin, domains) {
    if (!origin) return [];
    const list = Array.isArray(domains)
      ? domains.map((d) => String(d).trim()).filter(Boolean)
      : String(domains || '')
          .split(/[\s,;]+/)
          .map((d) => d.trim())
          .filter(Boolean);
    const current = await getSettings();
    await saveSettings({
      affiliatedDomainsByOrigin: {
        ...current.affiliatedDomainsByOrigin,
        [origin]: [...new Set(list)],
      },
    });
    return list;
  }

  async function confirmOrigin(origin) {
    if (!origin) return [];
    const current = await getSettings();
    const next = [...new Set([...current.confirmedOrigins, origin])];
    await saveSettings({ confirmedOrigins: next });
    return next;
  }

  async function isOriginConfirmed(origin) {
    if (!origin) return false;
    const current = await getSettings();
    return current.confirmedOrigins.includes(origin);
  }

  async function revokeConfirmedOrigin(origin) {
    if (!origin) return [];
    const current = await getSettings();
    const next = current.confirmedOrigins.filter((item) => item !== origin);
    await saveSettings({ confirmedOrigins: next });
    return next;
  }

  async function setWeeklyReminderSetting(origin, enabled) {
    if (!origin) return {};
    const current = await getSettings();
    const weeklyReminders = { ...current.weeklyReminders };
    if (enabled) {
      weeklyReminders[origin] = {
        enabled: true,
        updatedAt: Date.now(),
      };
    } else {
      delete weeklyReminders[origin];
    }
    const updated = await saveSettings({ weeklyReminders });
    return updated.weeklyReminders;
  }

  async function clearAllData() {
    const db = await getDb();
    await db.clear(SCANS_STORE);
    await db.clear(SETTINGS_STORE);
  }

  return {
    getDb,
    closeDb,
    saveScan,
    saveScanRecord: saveScan,
    getScan,
    listScansForOrigin,
    listScansForDomain: listScansForOrigin,
    listAllScans,
    deleteScan,
    getSettings,
    saveSettings,
    getAffiliatedDomains,
    setAffiliatedDomains,
    confirmOrigin,
    isOriginConfirmed,
    revokeConfirmedOrigin,
    setWeeklyReminderSetting,
    clearAllData,
  };
}

// Default singleton used by the extension service worker and side panel
const defaultStorage = createStorage(openDB);

export const getDb = defaultStorage.getDb;
export const closeDb = defaultStorage.closeDb;
export const saveScan = defaultStorage.saveScan;
export const saveScanRecord = defaultStorage.saveScanRecord;
export const getScan = defaultStorage.getScan;
export const listScansForOrigin = defaultStorage.listScansForOrigin;
export const listScansForDomain = defaultStorage.listScansForDomain;
export const listAllScans = defaultStorage.listAllScans;
export const deleteScan = defaultStorage.deleteScan;
export const getSettings = defaultStorage.getSettings;
export const saveSettings = defaultStorage.saveSettings;
export const getAffiliatedDomains = defaultStorage.getAffiliatedDomains;
export const setAffiliatedDomains = defaultStorage.setAffiliatedDomains;
export const confirmOrigin = defaultStorage.confirmOrigin;
export const isOriginConfirmed = defaultStorage.isOriginConfirmed;
export const revokeConfirmedOrigin = defaultStorage.revokeConfirmedOrigin;
export const setWeeklyReminderSetting = defaultStorage.setWeeklyReminderSetting;
export const clearAllData = defaultStorage.clearAllData;
