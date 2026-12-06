import fs from 'node:fs';
import path from 'node:path';
import { describe, it, expect, vi } from 'vitest';
import { createCaptureController } from '../extension/src/background/capture.js';
import { createStorage, SETTINGS_STORE } from '../extension/src/storage/db.js';
import { generateTestEmail } from '../extension/src/engine/variants.js';

function createMemoryStorage() {
  const stores = new Map();
  return createStorage(async (_name, _version, { upgrade } = {}) => {
    const upDb = {
      objectStoreNames: { contains: (n) => stores.has(n) },
      createObjectStore: (n) => {
        if (!stores.has(n)) stores.set(n, new Map());
        return { createIndex: () => {} };
      },
    };
    if (upgrade) upgrade(upDb, 0, 2, null);
    return {
      close() {},
      async put(storeName, value) {
        if (!stores.has(storeName)) stores.set(storeName, new Map());
        stores.get(storeName).set(storeName === SETTINGS_STORE ? value.key : value.id, structuredClone(value));
      },
      async get(storeName, key) {
        return stores.get(storeName)?.get(key);
      },
      async getAll(storeName) {
        return [...(stores.get(storeName)?.values() || [])];
      },
      async getAllFromIndex(storeName) {
        return [...(stores.get(storeName)?.values() || [])];
      },
      async delete(storeName, key) {
        stores.get(storeName)?.delete(key);
      },
      async clear(storeName) {
        stores.get(storeName)?.clear();
      },
    };
  });
}

describe('LEAKLENS security hardening, confirmation gate, and failure recovery', () => {
  it('makes zero outbound network requests across extension source files', () => {
    const extDir = path.resolve('extension/src');
    const files = [];
    const walk = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (/\.(js|html|css)$/i.test(entry.name)) files.push(full);
      }
    };
    walk(extDir);

    for (const file of files) {
      const content = fs.readFileSync(file, 'utf8');
      const codeOnly = file.endsWith('.js')
        ? content.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '')
        : content;
      expect(codeOnly).not.toMatch(/\bfetch\s*\(|new\s+XMLHttpRequest|new\s+WebSocket|navigator\.sendBeacon\b/);
      expect(codeOnly).not.toMatch(/src="https?:|href="https?:/i);
    }
  });

  it('includes required device-only claim, UI warning, store justification, and 15-case test plan', () => {
    const readme = fs.readFileSync(path.resolve('README.md'), 'utf8');
    const store = fs.readFileSync(path.resolve('STORE_LISTING.md'), 'utf8');
    const testPlan = fs.readFileSync(path.resolve('MANUAL_TEST_PLAN.md'), 'utf8');
    const uiHtml = fs.readFileSync(path.resolve('extension/src/sidepanel/index.html'), 'utf8');

    expect(readme).toContain('Everything runs on your device.');
    expect(store).toContain('Everything runs on your device.');
    expect(store).toContain('Permission: `debugger`');
    expect(uiHtml).toContain(
      'Use only on sites you own or have permission to test. Never type real customer data while tracing.'
    );

    const caseNumbers = [...testPlan.matchAll(/^\|\s*\*\*(\d+)\*\*\s*\|/gm)].map((m) => Number(m[1]));
    expect(caseNumbers).toHaveLength(15);
  });

  it('supports confirming and revoking origins in settings', async () => {
    const storage = createMemoryStorage();
    const origin = 'https://app.company.test';

    expect(await storage.isOriginConfirmed(origin)).toBe(false);
    await storage.confirmOrigin(origin);
    expect(await storage.isOriginConfirmed(origin)).toBe(true);

    const remaining = await storage.revokeConfirmedOrigin(origin);
    expect(remaining).toEqual([]);
    expect(await storage.isOriginConfirmed(origin)).toBe(false);
  });

  it('refuses typing when unfocused or blurred, never presses Enter, and recovers cleanly from detach and SW restart', async () => {
    const detachListeners = [];
    const sessionStore = new Map();
    const dispatchedKeys = [];

    const makeMockChrome = () => ({
      debugger: {
        attach: vi.fn(async () => {}),
        detach: vi.fn(async () => {}),
        sendCommand: vi.fn(async (_t, method, params) => {
          if (method === 'Input.dispatchKeyEvent') dispatchedKeys.push(params);
          return {};
        }),
        getTargets: vi.fn(async () => [{ tabId: 42, attached: true }]),
        onEvent: { addListener: () => {} },
        onDetach: { addListener: (fn) => detachListeners.push(fn) },
      },
      tabs: { onRemoved: { addListener: () => {} }, sendMessage: vi.fn(async () => {}) },
      scripting: { executeScript: vi.fn(async () => []) },
      storage: {
        session: {
          get: vi.fn(async (keys) => {
            const out = {};
            for (const k of keys) out[k] = sessionStore.get(k);
            return out;
          }),
          set: vi.fn(async (obj) => {
            for (const [k, v] of Object.entries(obj)) sessionStore.set(k, v);
          }),
        },
      },
    });

    const onStopped = vi.fn();
    const mockChrome = makeMockChrome();
    const capture = createCaptureController(mockChrome, {
      sleep: async () => {},
      onStopped,
    });

    const email = generateTestEmail('probe.invalid');
    await capture.startCapture(42, 'shop.test', { testEmail: email });

    // Refuses non-editable focus (e.g. button) and unfocused state
    capture.recordPageEvent({
      name: 'focusin',
      time: 100,
      fieldHint: { tag: 'button', type: 'submit' },
    });
    await expect(capture.typeTestEmail()).rejects.toThrow(/click inside/i);

    // Focus editable input -> allowed, then focusout -> refused again
    capture.recordPageEvent({
      name: 'focusin',
      time: 110,
      fieldHint: { tag: 'input', type: 'email', name: 'email' },
    });
    const typed = await capture.typeTestEmail();
    expect(typed.ok).toBe(true);
    expect(dispatchedKeys.some((k) => k.key === 'Enter' || k.text === '\n' || k.text === '\r')).toBe(false);

    capture.recordPageEvent({
      name: 'focusout',
      time: 200,
      fieldHint: { tag: 'input', type: 'email', name: 'email' },
    });
    await expect(capture.typeTestEmail()).rejects.toThrow(/click inside/i);

    // Simulate user cancelling Chrome debugger bar
    detachListeners[0]({ tabId: 42 }, 'canceled_by_user');
    await new Promise((r) => setTimeout(r, 10));
    expect(capture.getStatus().active).toBe(false);
    expect(capture.getStatus().detachReason).toBe('canceled_by_user');
    expect(onStopped).toHaveBeenCalled();

    // Simulate service worker restarting mid-trace
    await capture.startCapture(42, 'shop.test', { testEmail: email });
    const swRestartChrome = makeMockChrome();
    const onStoppedRestart = vi.fn();
    const restartedCapture = createCaptureController(swRestartChrome, {
      onStopped: onStoppedRestart,
    });
    await restartedCapture.restoreStateOnStartup();

    expect(swRestartChrome.debugger.detach).toHaveBeenCalledWith({ tabId: 42 });
    expect(restartedCapture.getStatus().active).toBe(false);
    expect(restartedCapture.getStatus().detachReason).toBe('service_worker_restarted');
    expect(onStoppedRestart).toHaveBeenCalledWith('service_worker_restarted', 42);
  });

  it('uses CDP Runtime.evaluate focus fallback safely when scripting was blocked by activeTab and clears warnings on stop', async () => {
    const evalExpressions = [];
    let mockActiveElement = { tag: 'body', type: '', isContentEditable: false };

    const mockChrome = {
      debugger: {
        attach: vi.fn(async () => {}),
        detach: vi.fn(async () => {}),
        sendCommand: vi.fn(async (_t, method, params) => {
          if (method === 'Runtime.evaluate') {
            evalExpressions.push(params.expression);
            return { result: { value: mockActiveElement } };
          }
          return {};
        }),
        onEvent: { addListener: () => {} },
        onDetach: { addListener: () => {} },
      },
      tabs: { onRemoved: { addListener: () => {} }, sendMessage: vi.fn(async () => {}) },
      scripting: {
        executeScript: vi.fn(async () => {
          throw new Error('Cannot access contents of url: permission needed');
        }),
      },
      storage: { session: { get: vi.fn(async () => ({})), set: vi.fn(async () => {}) } },
    };

    const capture = createCaptureController(mockChrome, { sleep: async () => {} });
    const email = generateTestEmail('probe.invalid');
    const started = await capture.startCapture(7, 'site.test', { testEmail: email });
    expect(started.scriptingWarning).toBeTruthy();

    // Still refuses when activeElement is <body>
    await expect(capture.typeTestEmail()).rejects.toThrow(/click inside/i);

    // Succeeds cleanly when user focuses <input type="email"> even without page-events.js
    mockActiveElement = { tag: 'input', type: 'email', name: 'email', isContentEditable: false };
    const res = await capture.typeTestEmail();
    expect(res.ok).toBe(true);
    expect(evalExpressions.every((expr) => !expr.includes('.value'))).toBe(true);

    const stopped = await capture.stopCapture(7);
    expect(stopped.scriptingWarning).toBeNull();
  });
});
