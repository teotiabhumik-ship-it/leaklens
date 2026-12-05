/**
 * Weekly audit reminder scheduler for LEAKLENS using `chrome.alarms` and `chrome.notifications`.
 *
 * WHY THIS IS A REMINDER, NOT AN AUTOMATIC SCAN:
 * A Chrome extension cannot automatically re-scan a site silently in the background on a cron
 * schedule: attaching `chrome.debugger` requires an open, user-visible tab (with Chrome's
 * transparent debugging banner) and an interactive user flow clicking and typing a test email
 * into the site's form. Instead, users can opt in per origin to a weekly notification reminding
 * them to open their site and run LEAKLENS again.
 */

export const WEEKLY_ALARM_PREFIX = 'leaklens-weekly::';
export const WEEKLY_PERIOD_MINUTES = 7 * 24 * 60; // 10,080 minutes = 7 days

export function buildAlarmName(origin) {
  return `${WEEKLY_ALARM_PREFIX}${String(origin || '').trim()}`;
}

export function extractOriginFromAlarm(alarmName) {
  if (typeof alarmName !== 'string' || !alarmName.startsWith(WEEKLY_ALARM_PREFIX)) {
    return null;
  }
  return alarmName.slice(WEEKLY_ALARM_PREFIX.length) || null;
}

export function formatReminderMessage(origin) {
  let hostLabel = origin || 'your site';
  try {
    hostLabel = new URL(origin).hostname || hostLabel;
  } catch {
    hostLabel = String(origin || '').replace(/^https?:\/\//i, '').split('/')[0] || 'your site';
  }
  return `Time to re-run LEAKLENS on ${hostLabel}`;
}

export function createReminderManager(chromeApi = globalThis.chrome) {
  let listenerBound = false;

  async function setWeeklyReminder(origin, enabled) {
    if (!origin) return { enabled: false, alarmName: null };
    const alarmName = buildAlarmName(origin);

    if (enabled) {
      await chromeApi?.alarms?.create?.(alarmName, {
        delayInMinutes: WEEKLY_PERIOD_MINUTES,
        periodInMinutes: WEEKLY_PERIOD_MINUTES,
      });
      return { enabled: true, alarmName, periodInMinutes: WEEKLY_PERIOD_MINUTES };
    }

    await chromeApi?.alarms?.clear?.(alarmName);
    return { enabled: false, alarmName };
  }

  async function clearAllWeeklyReminders() {
    const all = (await chromeApi?.alarms?.getAll?.()) || [];
    for (const alarm of all) {
      if (alarm?.name?.startsWith(WEEKLY_ALARM_PREFIX)) {
        await chromeApi?.alarms?.clear?.(alarm.name);
      }
    }
  }

  async function handleAlarm(alarm) {
    const origin = extractOriginFromAlarm(alarm?.name);
    if (!origin) return false;

    const message = formatReminderMessage(origin);
    await chromeApi?.notifications?.create?.(`leaklens-notif::${origin}`, {
      type: 'basic',
      iconUrl: 'icons/icon-128.png',
      title: 'LEAKLENS Weekly Audit Reminder',
      message,
    });
    return { notified: true, origin, message };
  }

  function bindAlarmListener() {
    if (listenerBound || !chromeApi?.alarms?.onAlarm) return;
    listenerBound = true;
    chromeApi.alarms.onAlarm.addListener((alarm) => {
      handleAlarm(alarm).catch((err) => {
        console.warn('[LEAKLENS SW] Failed to show weekly reminder notification:', err);
      });
    });
  }

  return {
    setWeeklyReminder,
    clearAllWeeklyReminders,
    handleAlarm,
    bindAlarmListener,
  };
}
