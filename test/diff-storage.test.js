import { describe, it, expect, vi } from 'vitest';
import { compareScans, compareConsentChoices, formatDiffHeadline } from '../extension/src/engine/diff.js';
import {
  SCANS_STORE,
  SETTINGS_STORE,
  createStorage,
  sanitizeFindingForStorage,
  sanitizeScanRecord,
} from '../extension/src/storage/db.js';
import {
  WEEKLY_ALARM_PREFIX,
  WEEKLY_PERIOD_MINUTES,
  createReminderManager,
  formatReminderMessage,
} from '../extension/src/background/reminders.js';

/**
 * Lightweight persistent in-memory IndexedDB simulator supporting object stores,
 * indexes, put/get/getAll/getAllFromIndex/delete/clear, and closing/reopening
 * against the same backing store to test browser-restart persistence.
 */
function createFakeOpenDB(backingStores = new Map()) {
  const schemaStores = new Map();
  const storeIndexes = new Map();

  function ensureStore(name) {
    if (!backingStores.has(name)) backingStores.set(name, new Map());
    schemaStores.set(name, backingStores.get(name));
    if (!storeIndexes.has(name)) storeIndexes.set(name, new Map());
  }

  return async function fakeOpenDB(_name, _version, { upgrade } = {}) {
    const fakeUpgradeDb = {
      objectStoreNames: {
        contains: (n) => backingStores.has(n),
      },
      createObjectStore: (name) => {
        ensureStore(name);
        return {
          createIndex: (idxName, keyPath) => {
            storeIndexes.get(name).set(idxName, keyPath);
          },
        };
      },
    };

    if (typeof upgrade === 'function') {
      upgrade(fakeUpgradeDb, 0, 2, null);
    }
    for (const key of backingStores.keys()) {
      ensureStore(key);
    }

    return {
      close() {},
      async put(storeName, value) {
        ensureStore(storeName);
        const key = storeName === SETTINGS_STORE ? value.key : value.id;
        backingStores.get(storeName).set(key, structuredClone(value));
      },
      async get(storeName, key) {
        ensureStore(storeName);
        const val = backingStores.get(storeName).get(key);
        return val ? structuredClone(val) : undefined;
      },
      async getAll(storeName) {
        ensureStore(storeName);
        return [...backingStores.get(storeName).values()].map((v) => structuredClone(v));
      },
      async getAllFromIndex(storeName, idxName, queryValue) {
        ensureStore(storeName);
        const keyPath = storeIndexes.get(storeName)?.get(idxName) || (idxName === 'by_origin' ? 'origin' : 'startedAt');
        return [...backingStores.get(storeName).values()]
          .filter((v) => v?.[keyPath] === queryValue)
          .map((v) => structuredClone(v));
      },
      async delete(storeName, key) {
        ensureStore(storeName);
        backingStores.get(storeName).delete(key);
      },
      async clear(storeName) {
        ensureStore(storeName);
        backingStores.get(storeName).clear();
      },
    };
  };
}

describe('LEAKLENS diff engine, IndexedDB persistence, and weekly reminders', () => {
  it('identifies new, removed, changed-format, and unchanged destinations between two demo scans', () => {
    const dec1 = new Date('2026-12-01T12:00:00Z').getTime();

    const scan1 = {
      id: 'scan-1',
      origin: 'https://demo.shop.test',
      startedAt: dec1,
      findings: [
        { domain: 'shop.test', party: 'first', form: 'raw' },
        { domain: 'oldtracker.net', party: 'third', form: 'hashed', company: 'Old Tracker', category: 'analytics' },
        { domain: 'ads.example', party: 'third', form: 'hashed', company: 'Ads Ex', category: 'advertising' },
        { domain: 'metrics.example', party: 'third', form: 'hashed', company: 'Metrics Ex', category: 'analytics' },
      ],
    };

    const scan2 = {
      id: 'scan-2',
      origin: 'https://demo.shop.test',
      startedAt: dec1 + 86400_000,
      findings: [
        { domain: 'shop.test', party: 'first', form: 'raw' },
        { domain: 'ads.example', party: 'third', form: 'raw', company: 'Ads Ex', category: 'advertising' }, // hashed -> raw!
        { domain: 'metrics.example', party: 'third', form: 'hashed', company: 'Metrics Ex', category: 'analytics' }, // unchanged
        { domain: 'pixelbook.com', party: 'third', form: 'hashed', company: 'Pixelbook', category: 'advertising' }, // new
        { domain: 'idgraph.net', party: 'third', form: 'raw', company: 'ID Graph', category: 'identity_resolution' }, // new
      ],
    };

    const diff = compareScans(scan1, scan2);

    expect(diff.newDestinations.map((d) => d.domain)).toEqual(['idgraph.net', 'pixelbook.com']);
    expect(diff.removedDestinations.map((d) => d.domain)).toEqual(['oldtracker.net']);
    expect(diff.changedFormats).toEqual([
      expect.objectContaining({
        domain: 'ads.example',
        previousKinds: ['hashed'],
        currentKinds: ['raw'],
        direction: 'escalated',
      }),
    ]);
    expect(diff.unchanged.map((d) => d.domain)).toEqual(['metrics.example']);

    expect(diff.headline).toBe('2 new destinations since Dec 1: idgraph.net, pixelbook.com.');

    expect(
      formatDiffHeadline(
        {
          newDestinations: [{ domain: 'pixelbook.com' }, { domain: 'idgraph.net' }],
          removedDestinations: [],
          changedFormats: [],
        },
        { startedAt: dec1 }
      )
    ).toBe('2 new destinations since Dec 1: pixelbook.com, idgraph.net.');
  });

  it('compares cookies accepted vs rejected scans for the same origin', () => {
    const acceptedScan = {
      origin: 'https://shop.example.com',
      consentChoice: 'accepted',
      findings: [
        { domain: 'doubleclick.net', party: 'third', form: 'hashed' },
        { domain: 'facebook.net', party: 'third', form: 'hashed' },
        { domain: 'hotjar.com', party: 'third', form: 'keystroke' },
        { domain: 'klaviyo.com', party: 'third', form: 'hashed' },
      ],
    };

    const rejectedScan = {
      origin: 'https://shop.example.com',
      consentChoice: 'rejected',
      findings: [
        { domain: 'doubleclick.net', party: 'third', form: 'hashed' },
        { domain: 'klaviyo.com', party: 'third', form: 'hashed' },
        { domain: 'rlcdn.com', party: 'third', form: 'hashed' },
      ],
    };

    const cmp = compareConsentChoices(acceptedScan, rejectedScan);
    expect(cmp.stillSentCount).toBe(3);
    expect(cmp.rejectedDomains).toEqual(['doubleclick.net', 'klaviyo.com', 'rlcdn.com']);
    expect(cmp.headline).toBe('Rejecting cookies still sent data to 3 domains.');

    const cleanCmp = compareConsentChoices(acceptedScan, {
      origin: 'https://shop.example.com',
      consentChoice: 'rejected',
      findings: [{ domain: 'example.com', party: 'first', form: 'raw' }],
    });
    expect(cleanCmp.stillSentCount).toBe(0);
    expect(cleanCmp.headline).toBe('Rejecting cookies stopped data sharing to all third-party domains.');
  });

  it('strips request bodies/headers/cookies and persists scan history & settings across simulated browser restarts', async () => {
    const diskBacking = new Map();
    const session1 = createStorage(createFakeOpenDB(diskBacking));

    const dirtyFinding = {
      requestId: 'r-1',
      url: 'https://tracker.test/collect?token=secret-auth&email=trace-abc12345@probe.invalid',
      domain: 'tracker.test',
      party: 'third',
      form: 'raw',
      severity: 'critical',
      bodyText: '{"password":"hunter2","email":"trace-abc12345@probe.invalid"}',
      bodyBase64: 'c2VjcmV0',
      headers: { Authorization: 'Bearer super-secret', Cookie: 'sid=topsecret' },
      cookies: 'sid=topsecret',
      matchedVariant: {
        label: 'raw / plain',
        value: 'trace-abc12345@probe.invalid',
        kind: 'raw',
        chain: [],
      },
    };

    const cleanFinding = sanitizeFindingForStorage(dirtyFinding);
    expect(cleanFinding.bodyText).toBeUndefined();
    expect(cleanFinding.bodyBase64).toBeUndefined();
    expect(cleanFinding.headers).toBeUndefined();
    expect(cleanFinding.cookies).toBeUndefined();
    expect(cleanFinding.matchedVariant.value).toBeUndefined();
    expect(cleanFinding.matchedVariant.kind).toBe('raw');
    expect(cleanFinding.url).toBe('https://tracker.test/collect');

    const saved = await session1.saveScan({
      id: 'scan-persist-1',
      origin: 'https://shop.example.com',
      pageUrl: 'https://shop.example.com/signup',
      startedAt: 1700000000000,
      consentChoice: 'rejected',
      submitUsed: false,
      headline: "Your site sent the customer's email, raw, to 1 third-party domain before Submit.",
      findings: [dirtyFinding],
    });
    expect(saved.findings[0].bodyText).toBeUndefined();
    expect(saved.gradeOrScore).toBe('F');

    await session1.setAffiliatedDomains('https://shop.example.com', ['cdn.shop-assets.com']);
    await session1.confirmOrigin('https://shop.example.com');
    await session1.setWeeklyReminderSetting('https://shop.example.com', true);
    await session1.closeDb();

    // Simulate closing and re-opening the browser with a brand new storage instance over the same disk backing
    const session2 = createStorage(createFakeOpenDB(diskBacking));
    const history = await session2.listScansForOrigin('https://shop.example.com');
    expect(history).toHaveLength(1);
    expect(history[0].id).toBe('scan-persist-1');
    expect(history[0].consentChoice).toBe('rejected');
    expect(history[0].findings[0].bodyText).toBeUndefined();

    const settings = await session2.getSettings();
    expect(settings.affiliatedDomainsByOrigin['https://shop.example.com']).toEqual(['cdn.shop-assets.com']);
    expect(settings.confirmedOrigins).toEqual(['https://shop.example.com']);
    expect(settings.weeklyReminders['https://shop.example.com'].enabled).toBe(true);

    // Verify sanitizeScanRecord directly too
    expect(sanitizeScanRecord({ origin: 'https://x.test', findings: [] }).origin).toBe('https://x.test');

    // Delete individual scan & clear all data
    await session2.deleteScan('scan-persist-1');
    expect(await session2.listScansForOrigin('https://shop.example.com')).toEqual([]);

    await session2.saveScan({ id: 'scan-persist-2', origin: 'https://shop.example.com', findings: [] });
    expect(await session2.listAllScans()).toHaveLength(1);
    await session2.clearAllData();
    expect(await session2.listAllScans()).toEqual([]);
    expect((await session2.getSettings()).confirmedOrigins).toEqual([]);
  });

  it('schedules weekly chrome.alarms and creates a reminder notification when fired', async () => {
    const alarmsMap = new Map();
    const alarmListeners = [];
    const createdNotifications = [];

    const mockChrome = {
      alarms: {
        create: vi.fn(async (name, info) => {
          alarmsMap.set(name, info);
        }),
        clear: vi.fn(async (name) => alarmsMap.delete(name)),
        getAll: vi.fn(async () => [...alarmsMap.keys()].map((name) => ({ name }))),
        onAlarm: {
          addListener: (fn) => alarmListeners.push(fn),
        },
      },
      notifications: {
        create: vi.fn(async (id, opts) => {
          createdNotifications.push({ id, opts });
        }),
      },
    };

    const mgr = createReminderManager(mockChrome);
    mgr.bindAlarmListener();

    const origin = 'https://shop.example.com';
    const scheduled = await mgr.setWeeklyReminder(origin, true);
    expect(scheduled.enabled).toBe(true);
    expect(scheduled.periodInMinutes).toBe(WEEKLY_PERIOD_MINUTES);
    expect(mockChrome.alarms.create).toHaveBeenCalledWith(
      `${WEEKLY_ALARM_PREFIX}${origin}`,
      { delayInMinutes: WEEKLY_PERIOD_MINUTES, periodInMinutes: WEEKLY_PERIOD_MINUTES }
    );

    // Trigger alarm callback
    await alarmListeners[0]({ name: `${WEEKLY_ALARM_PREFIX}${origin}` });
    expect(createdNotifications).toHaveLength(1);
    expect(createdNotifications[0].opts.message).toBe('Time to re-run LEAKLENS on shop.example.com');
    expect(formatReminderMessage('https://shop.example.com')).toBe(
      'Time to re-run LEAKLENS on shop.example.com'
    );

    await mgr.clearAllWeeklyReminders();
    expect(alarmsMap.size).toBe(0);
  });
});
