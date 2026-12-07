import { createCaptureController } from './capture.js';
import { createReminderManager } from './reminders.js';
import { buildVariants } from '../engine/variants.js';
import { matchRequests } from '../engine/matcher.js';
import { buildTimeline } from '../engine/timeline.js';
import { buildSummary } from '../engine/summary.js';
import { compareScans, compareConsentChoices } from '../engine/diff.js';
import { getDefaultFeatureFlags, isFeatureEnabled, runWithFeature } from '../config/features.js';
import { analyzeCanaryFlow, generateCanaryPersona } from '../features/canary-probes.js';
import { analyzeFingerprinting } from '../features/fingerprinting.js';
import { analyzeKeystrokeAndReplay } from '../features/replay-detector.js';
import { analyzeIdentitySync } from '../features/identity-sync.js';
import {
  saveScan,
  listScansForOrigin,
  listAllScans,
  deleteScan,
  clearAllData,
  getSettings,
  saveSettings,
  getAffiliatedDomains,
  setAffiliatedDomains,
  confirmOrigin,
  isOriginConfirmed,
  revokeConfirmedOrigin,
  setWeeklyReminderSetting,
} from '../storage/db.js';

/**
 * LEAKLENS Manifest V3 Service Worker.
 * Owns the CDP capture lifecycle, keeps state in chrome.storage.session across
 * worker restarts, runs local matching & IndexedDB persistence on Stop, manages
 * weekly chrome.alarms reminders, and exposes the messaging API to the Side Panel.
 */

export const capture = createCaptureController(chrome, {
  onStopped: () => {
    syncBadge(false);
  },
});
export const reminders = createReminderManager(chrome);

// Tracks lightweight context of the active trace for IndexedDB scan metadata.
let activeTraceMeta = {
  origin: '',
  pageUrl: '',
  consentChoice: 'unknown',
  canaryPersona: null,
};

let activeProbeTelemetry = {
  apiEvents: [],
  listenerEvents: [],
  mutationEvents: [],
  storageItems: [],
};

function resetProbeTelemetry() {
  activeProbeTelemetry = {
    apiEvents: [],
    listenerEvents: [],
    mutationEvents: [],
    storageItems: [],
  };
}

// Register debugger, tab, and alarm listeners synchronously at startup so MV3 restarts
// never drop incoming events.
capture.bindGlobalListeners();
capture.restoreStateOnStartup();
reminders.bindAlarmListener();

async function enableSidePanelOnActionClick() {
  try {
    await chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });
  } catch (error) {
    console.error('[LEAKLENS SW] Failed to set side panel behavior:', error);
  }
}

chrome.runtime.onInstalled.addListener(() => {
  enableSidePanelOnActionClick();
});

enableSidePanelOnActionClick();

// Keep service worker awake while the Side Panel holds an open keep-alive port.
chrome.runtime.onConnect.addListener((port) => {
  if (port.name === 'leaklens-keepalive') {
    capture.registerKeepAlivePort(port);
    port.onMessage.addListener((msg) => {
      if (msg?.type === 'ping') {
        port.postMessage({ type: 'pong', status: capture.getStatus() });
      }
    });
  }
});

/**
 * Injects the page action helper into all frames of the active tab on demand.
 */
export async function injectPageEventsScript(tabId, featureFlags = null) {
  const tasks = [
    chrome.scripting.executeScript({
      target: { tabId, allFrames: true },
      files: ['src/content/page-events.js'],
    }),
  ];
  const needsMainProbes =
    isFeatureEnabled('FINGERPRINTING_DETECTOR', featureFlags) ||
    isFeatureEnabled('KEYSTROKE_REPLAY_DETECTOR', featureFlags) ||
    isFeatureEnabled('IDENTITY_SYNC_DETECTOR', featureFlags);
  if (needsMainProbes) {
    tasks.push(
      chrome.scripting
        .executeScript({
          target: { tabId, allFrames: true },
          world: 'MAIN',
          files: ['src/content/main-probes.js'],
        })
        .catch(() => {})
    );
  }
  return Promise.all(tasks);
}

async function resolveActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) {
    return { tabId: null, hostname: '(no active tab)', origin: '', url: null };
  }
  if (!tab.url) {
    return {
      tabId: tab.id ?? null,
      hostname: '(click toolbar icon on this tab to grant activeTab)',
      origin: '',
      url: null,
    };
  }
  try {
    const parsed = new URL(tab.url);
    return {
      tabId: tab.id ?? null,
      hostname: parsed.hostname || parsed.protocol,
      origin: parsed.origin && parsed.origin !== 'null' ? parsed.origin : '',
      url: parsed.href,
    };
  } catch {
    return { tabId: tab.id ?? null, hostname: '(unsupported URL)', origin: '', url: null };
  }
}

async function syncBadge(active) {
  try {
    await chrome.action.setBadgeText({ text: active ? 'REC' : '' });
    if (active) {
      await chrome.action.setBadgeBackgroundColor({ color: '#1A1814' });
    }
  } catch {
    // Ignore badge errors during teardown.
  }
}

/**
 * Computes matched/classified findings, strips raw request bodies, saves minimal audit scan
 * metadata into IndexedDB, and builds the diff against the previous scan for the same origin.
 */
async function analyzeAndPersistScan(snapshot, records, meta) {
  const pageUrl = meta.pageUrl || '';
  let origin = meta.origin || '';
  if (!origin && snapshot?.hostname) {
    origin = snapshot.hostname.startsWith('http')
      ? snapshot.hostname
      : `https://${snapshot.hostname}`;
  }

  const savedAffiliated = origin ? await getAffiliatedDomains(origin) : [];
  const mergedAffiliated = [...new Set([...savedAffiliated, ...(meta.affiliatedDomains || [])])];
  const currentSettings = await getSettings().catch(() => ({}));
  const featureOverrides = {
    ...getDefaultFeatureFlags(),
    ...(currentSettings.featureFlags || {}),
    ...(meta.featureFlags || {}),
  };

  const testEmail = snapshot?.testEmail || '';
  const variants = testEmail ? buildVariants(testEmail) : [];
  const matches = testEmail
    ? await matchRequests(records, variants, { email: testEmail })
    : [];

  // Run body/cookie-dependent modular detectors BEFORE discarding request bodies.
  const persona = meta.canaryPersona || (testEmail ? generateCanaryPersona({ email: testEmail }) : {});
  const canaryResult = await runWithFeature(
    'CANARY_MULTI_FIELD',
    () => analyzeCanaryFlow(records, persona, { firstPartyUrl: pageUrl || origin }),
    { overrides: featureOverrides, fallback: null }
  );
  const identitySyncResult = runWithFeature(
    'IDENTITY_SYNC_DETECTOR',
    () =>
      analyzeIdentitySync(
        {
          records,
          storageItems: activeProbeTelemetry.storageItems,
          cnameMap: meta.cnameMap || {},
        },
        { firstPartyUrl: pageUrl || origin }
      ),
    { overrides: featureOverrides, fallback: null }
  );

  // Immediately strip raw bodies/headers/cookies from captured records in memory.
  capture.discardBodiesAfterMatching();

  const markers = snapshot?.markers || [];
  const timeline = buildTimeline(matches, markers);
  const summary = buildSummary(timeline, {
    firstPartyUrl: pageUrl || origin,
    affiliatedDomains: mergedAffiliated,
  });

  const fingerprintingResult = runWithFeature(
    'FINGERPRINTING_DETECTOR',
    () =>
      analyzeFingerprinting(activeProbeTelemetry.apiEvents, {
        firstPartyUrl: pageUrl || origin,
      }),
    { overrides: featureOverrides, fallback: null }
  );
  const replayResult = runWithFeature(
    'KEYSTROKE_REPLAY_DETECTOR',
    () =>
      analyzeKeystrokeAndReplay(
        {
          listenerEvents: activeProbeTelemetry.listenerEvents,
          mutationEvents: activeProbeTelemetry.mutationEvents,
          records,
          canaryFindings: summary.findings,
          markers,
        },
        { firstPartyUrl: pageUrl || origin }
      ),
    { overrides: featureOverrides, fallback: null }
  );

  const detectorReport = {
    featureFlags: featureOverrides,
    canary: canaryResult
      ? { summaryText: canaryResult.summaryText, findingsCount: canaryResult.findings.length }
      : null,
    fingerprinting: fingerprintingResult,
    replay: replayResult,
    identitySync: identitySyncResult,
  };

  const submitUsed = markers.some((m) => m?.name === 'submit_clicked');
  const previousList = origin ? await listScansForOrigin(origin) : [];
  const previousScan = previousList[0] || null;

  const savedScan = await saveScan({
    origin: origin || '(unknown)',
    pageUrl,
    startedAt: snapshot?.startedAt || Date.now(),
    endedAt: snapshot?.stoppedAt || Date.now(),
    consentChoice: meta.consentChoice || 'unknown',
    submitUsed,
    headline: summary.headline,
    markers: timeline.markers,
    detectorReport,
    distinctThirdPartyDomainCount: summary.distinctThirdPartyDomainCount,
    findings: summary.findings,
  });

  const diff = previousScan ? compareScans(previousScan, savedScan) : null;
  const allForOrigin = origin ? await listScansForOrigin(origin) : [savedScan];

  return {
    scan: savedScan,
    summary,
    detectorReport,
    diff,
    scans: allForOrigin,
    consentComparison: buildLatestConsentComparison(allForOrigin),
  };
}

function buildLatestConsentComparison(scans = []) {
  const accepted = scans.find((s) => s.consentChoice === 'accepted');
  const rejected = scans.find((s) => s.consentChoice === 'rejected');
  if (!accepted || !rejected) return null;
  return compareConsentChoices(accepted, rejected);
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === 'GET_ACTIVE_HOST') {
    (async () => {
      const info = await resolveActiveTab();
      sendResponse(info);
    })();
    return true;
  }

  if (message?.type === 'START_CLICKED') {
    sendResponse({ ok: true });
    return false;
  }

  if (message?.type === 'capture:start') {
    (async () => {
      try {
        const active = await resolveActiveTab();
        const targetTabId = message.tabId ?? active.tabId;
        if (!targetTabId) {
          throw new Error('No active browser tab found to capture.');
        }
        const fallbackOrigin =
          active.origin ||
          (active.hostname && !active.hostname.startsWith('(') ? `https://${active.hostname}` : '');
        resetProbeTelemetry();
        activeTraceMeta = {
          origin: message.origin || fallbackOrigin,
          pageUrl: message.pageUrl || active.url || '',
          consentChoice: message.consentChoice || 'unknown',
          affiliatedDomains: Array.isArray(message.affiliatedDomains) ? message.affiliatedDomains : [],
          canaryPersona: message.canaryPersona || null,
        };

        const alreadyConfirmed = activeTraceMeta.origin
          ? await isOriginConfirmed(activeTraceMeta.origin).catch(() => false)
          : false;
        if (!message.permissionConfirmed && !alreadyConfirmed) {
          throw new Error(
            'Ownership confirmation required: tick the permission checkbox for this site before starting a trace.'
          );
        }
        const safeHostname =
          active.hostname && !active.hostname.startsWith('(') ? active.hostname : '';
        const status = await capture.startCapture(targetTabId, safeHostname, {
          testEmail: message.testEmail,
          domain: message.domain,
        });
        const settingsNow = await getSettings().catch(() => ({}));
        const activeFlags = { ...getDefaultFeatureFlags(), ...(settingsNow.featureFlags || {}) };
        if (
          isFeatureEnabled('FINGERPRINTING_DETECTOR', activeFlags) ||
          isFeatureEnabled('KEYSTROKE_REPLAY_DETECTOR', activeFlags) ||
          isFeatureEnabled('IDENTITY_SYNC_DETECTOR', activeFlags)
        ) {
          chrome.scripting
            ?.executeScript?.({
              target: { tabId: targetTabId, allFrames: true },
              world: 'MAIN',
              files: ['src/content/main-probes.js'],
            })
            .catch(() => {});
        }
        if (!activeTraceMeta.origin && status.origin) {
          activeTraceMeta.origin = status.origin;
        }
        if (!activeTraceMeta.pageUrl && status.pageUrl) {
          activeTraceMeta.pageUrl = status.pageUrl;
        }
        if (message.permissionConfirmed && activeTraceMeta.origin) {
          await confirmOrigin(activeTraceMeta.origin).catch(() => {});
        }
        await syncBadge(true);
        sendResponse({ ok: true, status });
      } catch (error) {
        await syncBadge(false);
        sendResponse({ ok: false, error: error.message || String(error) });
      }
    })();
    return true;
  }

  if (message?.type === 'capture:stop') {
    (async () => {
      try {
        const recordsBeforeStop = capture.getRecords();
        const status = await capture.stopCapture(message.tabId);
        await syncBadge(false);

        const meta = {
          ...activeTraceMeta,
          consentChoice: message.consentChoice || activeTraceMeta.consentChoice || 'unknown',
          affiliatedDomains: Array.isArray(message.affiliatedDomains)
            ? message.affiliatedDomains
            : activeTraceMeta.affiliatedDomains,
        };
        const analysis = await analyzeAndPersistScan(status, recordsBeforeStop, meta);
        sendResponse({ ok: true, status, ...analysis });
      } catch (error) {
        await syncBadge(false);
        sendResponse({ ok: false, error: error.message || String(error) });
      }
    })();
    return true;
  }

  if (message?.type === 'capture:getStatus') {
    sendResponse({ ok: true, status: capture.getStatus() });
    return false;
  }

  if (message?.type === 'capture:getRecordCount') {
    sendResponse({ ok: true, ...capture.getRecordCount() });
    return false;
  }

  if (message?.type === 'capture:getLiveLeaks') {
    (async () => {
      try {
        const snapshot = capture.getStatus();
        const records = capture.getRecords();
        const testEmail = snapshot?.testEmail || '';
        if (!testEmail || records.length === 0) {
          sendResponse({ ok: true, leaks: [], recordCount: records.length });
          return;
        }
        const variants = buildVariants(testEmail);
        const matches = await matchRequests(records, variants, { email: testEmail });
        const timeline = buildTimeline(matches, snapshot.markers || []);
        const summary = buildSummary(timeline, {
          firstPartyUrl: activeTraceMeta.pageUrl || activeTraceMeta.origin,
          affiliatedDomains: activeTraceMeta.affiliatedDomains || [],
        });
        const leaks = summary.findings.filter((f) => f.party === 'third');
        sendResponse({ ok: true, leaks, recordCount: records.length });
      } catch (error) {
        sendResponse({ ok: false, leaks: [], error: error.message || String(error) });
      }
    })();
    return true;
  }

  if (message?.type === 'page:event') {
    const recorded = capture.recordPageEvent(message.event);
    sendResponse({ ok: Boolean(recorded) });
    return false;
  }

  if (message?.type === 'capture:typeTestEmail') {
    (async () => {
      try {
        const result = await capture.typeTestEmail({ expectedEmail: message.email });
        sendResponse(result);
      } catch (error) {
        sendResponse({ ok: false, error: error.message || String(error) });
      }
    })();
    return true;
  }

  if (message?.type === 'capture:setTestEmail') {
    try {
      const email = capture.setTestEmail(message.email);
      sendResponse({ ok: true, email });
    } catch (error) {
      sendResponse({ ok: false, error: error.message || String(error) });
    }
    return false;
  }

  if (message?.type === 'capture:getEvents') {
    sendResponse({ ok: true, ...capture.getEvents() });
    return false;
  }

  if (message?.type === 'history:list') {
    (async () => {
      try {
        const origin = message.origin || '';
        const scans = origin ? await listScansForOrigin(origin) : await listAllScans();
        sendResponse({
          ok: true,
          scans,
          consentComparison: buildLatestConsentComparison(scans),
        });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || String(error) });
      }
    })();
    return true;
  }

  if (message?.type === 'history:deleteScan') {
    (async () => {
      try {
        await deleteScan(message.id);
        const scans = message.origin
          ? await listScansForOrigin(message.origin)
          : await listAllScans();
        sendResponse({
          ok: true,
          scans,
          consentComparison: buildLatestConsentComparison(scans),
        });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || String(error) });
      }
    })();
    return true;
  }

  if (message?.type === 'history:clearAll') {
    (async () => {
      try {
        await clearAllData();
        await reminders.clearAllWeeklyReminders();
        sendResponse({ ok: true });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || String(error) });
      }
    })();
    return true;
  }

  if (message?.type === 'settings:get') {
    (async () => {
      try {
        const settings = await getSettings();
        const origin = message.origin || '';
        sendResponse({
          ok: true,
          settings,
          affiliatedDomains: origin ? settings.affiliatedDomainsByOrigin?.[origin] || [] : [],
          reminderEnabled: Boolean(origin && settings.weeklyReminders?.[origin]?.enabled),
          originConfirmed: Boolean(origin && settings.confirmedOrigins?.includes(origin)),
          confirmedOrigins: settings.confirmedOrigins || [],
          featureFlags: { ...getDefaultFeatureFlags(), ...(settings.featureFlags || {}) },
        });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || String(error) });
      }
    })();
    return true;
  }

  if (message?.type === 'settings:saveFeatureFlags') {
    (async () => {
      try {
        const settings = await saveSettings({ featureFlags: message.featureFlags || {} });
        sendResponse({
          ok: true,
          featureFlags: { ...getDefaultFeatureFlags(), ...(settings.featureFlags || {}) },
        });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || String(error) });
      }
    })();
    return true;
  }

  if (message?.type === 'probe:event') {
    const evt = message.event;
    if (evt?.kind === 'fp_api' && activeProbeTelemetry.apiEvents.length < 500) {
      activeProbeTelemetry.apiEvents.push(evt);
    } else if (evt?.kind === 'listener_attach' && activeProbeTelemetry.listenerEvents.length < 500) {
      activeProbeTelemetry.listenerEvents.push(evt);
    } else if (evt?.kind === 'dom_mutation' && activeProbeTelemetry.mutationEvents.length < 500) {
      activeProbeTelemetry.mutationEvents.push(evt);
    } else if (evt?.kind === 'storage_snapshot' && Array.isArray(evt.items)) {
      for (const item of evt.items) {
        if (activeProbeTelemetry.storageItems.length < 100) {
          activeProbeTelemetry.storageItems.push(item);
        }
      }
    }
    sendResponse({ ok: true });
    return false;
  }

  if (message?.type === 'settings:revokeOrigin') {
    (async () => {
      try {
        const confirmedOrigins = await revokeConfirmedOrigin(message.origin);
        sendResponse({ ok: true, confirmedOrigins });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || String(error) });
      }
    })();
    return true;
  }

  if (message?.type === 'settings:saveAffiliated') {
    (async () => {
      try {
        const list = await setAffiliatedDomains(message.origin, message.affiliatedDomains);
        sendResponse({ ok: true, affiliatedDomains: list });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || String(error) });
      }
    })();
    return true;
  }

  if (message?.type === 'settings:saveTestEmailDomain') {
    (async () => {
      try {
        const settings = await saveSettings({ testEmailDomain: message.domain || 'probe.invalid' });
        sendResponse({ ok: true, settings });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || String(error) });
      }
    })();
    return true;
  }

  if (message?.type === 'reminder:set') {
    (async () => {
      try {
        const weeklyReminders = await setWeeklyReminderSetting(message.origin, Boolean(message.enabled));
        const alarmState = await reminders.setWeeklyReminder(message.origin, Boolean(message.enabled));
        sendResponse({ ok: true, weeklyReminders, alarmState });
      } catch (error) {
        sendResponse({ ok: false, error: error.message || String(error) });
      }
    })();
    return true;
  }

  return false;
});

// Handle tab navigations gracefully during an active trace:
//  - Cross-origin navigation detaches the debugger immediately so LEAKLENS never audits an unconfirmed origin.
//  - Same-origin navigation re-injects page-events.js so user action markers keep working.
chrome.tabs?.onUpdated?.addListener((tabId, changeInfo, tab) => {
  const status = capture.getStatus();
  if (!status?.active || tabId !== status.tabId) return;

  const candidateUrl = changeInfo.url || tab?.url || '';
  if (candidateUrl && activeTraceMeta.origin) {
    try {
      const nextOrigin = new URL(candidateUrl).origin;
      if (nextOrigin && nextOrigin !== 'null' && nextOrigin !== activeTraceMeta.origin) {
        capture.stopCapture(tabId, 'navigated_to_other_origin').then(() => syncBadge(false)).catch(() => {});
        return;
      }
    } catch {
      capture.stopCapture(tabId, 'navigated_away').then(() => syncBadge(false)).catch(() => {});
      return;
    }
  }

  if (changeInfo.status === 'complete') {
    injectPageEventsScript(tabId).catch(() => {});
  }
});
