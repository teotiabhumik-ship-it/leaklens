import { describe, expect, it, vi } from 'vitest';
import {
  createCaptureController,
  formatAttachError,
  MAX_RECORDS,
  normalizePostDataEntries,
  summarizeDomains,
} from '../extension/src/background/capture.js';

function createMockChrome() {
  const debuggerListeners = [];
  const detachListeners = [];
  const tabRemovedListeners = [];
  const sessionStore = {};
  const sendCommandCalls = [];
  const detachCalls = [];
  let attachImpl = async () => {};
  let sendCommandImpl = async () => ({});

  return {
    sendCommandCalls,
    detachCalls,
    sessionStore,
    setAttachImpl(fn) {
      attachImpl = fn;
    },
    setSendCommandImpl(fn) {
      sendCommandImpl = fn;
    },
    emitDebuggerEvent(source, method, params) {
      for (const fn of debuggerListeners) fn(source, method, params);
    },
    emitDetach(source, reason) {
      for (const fn of detachListeners) fn(source, reason);
    },
    emitTabRemoved(tabId) {
      for (const fn of tabRemovedListeners) fn(tabId);
    },
    debugger: {
      attach: vi.fn(async (target, version) => attachImpl(target, version)),
      detach: vi.fn(async (target) => {
        detachCalls.push(target);
      }),
      sendCommand: vi.fn(async (target, method, params) => {
        sendCommandCalls.push({ target, method, params });
        return sendCommandImpl(target, method, params);
      }),
      getTargets: vi.fn(async () => []),
      onEvent: { addListener: (fn) => debuggerListeners.push(fn) },
      onDetach: { addListener: (fn) => detachListeners.push(fn) },
    },
    tabs: {
      onRemoved: { addListener: (fn) => tabRemovedListeners.push(fn) },
    },
    storage: {
      session: {
        get: vi.fn(async (keys) => {
          const out = {};
          for (const k of keys) out[k] = sessionStore[k];
          return out;
        }),
        set: vi.fn(async (obj) => Object.assign(sessionStore, obj)),
      },
    },
  };
}

describe('LEAKLENS CDP capture controller', () => {
  it('attaches to tabId with 1.3, enables Network/Page/Target.setAutoAttach, and detaches on stop', async () => {
    const mockChrome = createMockChrome();
    const capture = createCaptureController(mockChrome);

    await capture.startCapture(42, 'news.example.com');
    expect(mockChrome.debugger.attach).toHaveBeenCalledWith({ tabId: 42 }, '1.3');
    expect(mockChrome.sendCommandCalls.map((c) => c.method)).toEqual([
      'Network.enable',
      'Page.enable',
      'Target.setAutoAttach',
      'Page.getFrameTree',
    ]);

    const autoAttachCall = mockChrome.sendCommandCalls.find((c) => c.method === 'Target.setAutoAttach');
    expect(autoAttachCall.params).toEqual({
      autoAttach: true,
      waitForDebuggerOnStart: false,
      flatten: true,
    });

    await capture.stopCapture(42);
    expect(mockChrome.detachCalls).toEqual([{ tabId: 42 }]);
    expect(capture.getStatus().active).toBe(false);
  });

  it('formats already-attached and restricted URL errors cleanly for the Side Panel', async () => {
    const mockChrome = createMockChrome();
    const capture = createCaptureController(mockChrome);

    mockChrome.setAttachImpl(async () => {
      throw new Error('Another debugger is already attached to the tab');
    });
    await expect(capture.startCapture(7)).rejects.toThrow(/already attached/i);

    mockChrome.setAttachImpl(async () => {
      throw new Error('Cannot access a chrome:// URL');
    });
    await expect(capture.startCapture(7)).rejects.toThrow(/internal chrome pages/i);
    expect(formatAttachError('Cannot attach to target')).toMatch(/internal Chrome pages/i);
  });

  it('normalizes records, merges ExtraInfo headers/cookies, captures WebSockets, child iframes, and deferred bodies', async () => {
    const mockChrome = createMockChrome();
    mockChrome.setSendCommandImpl(async (target, method, params) => {
      if (method === 'Network.getRequestPostData' && params.requestId === 'iframe-req-1') {
        return { postData: '{"email":"test@example.com"}' };
      }
      return {};
    });

    const capture = createCaptureController(mockChrome);
    await capture.startCapture(10, 'site.test');

    // Child iframe attached via Target.setAutoAttach
    mockChrome.emitDebuggerEvent({ tabId: 10 }, 'Target.attachedToTarget', {
      sessionId: 'CHILD_SESSION_1',
      targetInfo: { type: 'iframe', url: 'https://tracker-frame.example/embed' },
    });
    expect(
      mockChrome.sendCommandCalls.some(
        (c) => c.target.sessionId === 'CHILD_SESSION_1' && c.method === 'Network.enable'
      )
    ).toBe(true);

    // ExtraInfo arrives with Cookie header + associatedCookies, then requestWillBeSent
    mockChrome.emitDebuggerEvent(
      { tabId: 10, sessionId: 'CHILD_SESSION_1' },
      'Network.requestWillBeSentExtraInfo',
      {
        requestId: 'iframe-req-1',
        headers: { cookie: 'sid=abc', 'Content-Type': 'application/json' },
        associatedCookies: [{ cookie: { name: 'uid', value: '99' }, blockedReasons: [] }],
      }
    );

    mockChrome.emitDebuggerEvent(
      { tabId: 10, sessionId: 'CHILD_SESSION_1' },
      'Network.requestWillBeSent',
      {
        requestId: 'iframe-req-1',
        wallTime: 1700000000.123,
        type: 'XHR',
        documentURL: 'https://tracker-frame.example/embed',
        initiator: { url: 'https://tracker-frame.example/app.js' },
        request: {
          url: 'https://collector.example/collect',
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          hasPostData: true,
        },
      }
    );

    // WebSocket outbound frame
    mockChrome.emitDebuggerEvent({ tabId: 10 }, 'Network.webSocketCreated', {
      requestId: 'ws-1',
      url: 'wss://socket.example/live',
    });
    mockChrome.emitDebuggerEvent({ tabId: 10 }, 'Network.webSocketFrameSent', {
      requestId: 'ws-1',
      response: { payloadData: '{"hello":"world"}' },
    });

    await new Promise((r) => setTimeout(r, 20));

    const records = capture.getRecords();
    expect(records.length).toBe(2);

    const iframeRec = records[0];
    expect(iframeRec.time).toBe(1700000000123);
    expect(iframeRec.sessionId).toBe('CHILD_SESSION_1');
    expect(iframeRec.headers).toEqual({
      cookie: 'sid=abc',
      'Content-Type': 'application/json',
    });
    expect(iframeRec.cookies).toEqual({ sid: 'abc', uid: '99' });
    expect(iframeRec.bodyText).toBe('{"email":"test@example.com"}');
    expect(iframeRec.resourceType).toBe('XHR');

    // Child Network.getRequestPostData included sessionId
    const postFetchCall = mockChrome.sendCommandCalls.find(
      (c) => c.method === 'Network.getRequestPostData'
    );
    expect(postFetchCall.target).toEqual({ tabId: 10, sessionId: 'CHILD_SESSION_1' });

    expect(records[1].method).toBe('WS');
    expect(records[1].bodyText).toBe('{"hello":"world"}');

    const domains = summarizeDomains(records);
    expect(domains.length).toBe(2);

    capture.discardBodiesAfterMatching();
    expect(capture.getRecords().every((r) => r.bodyText === null && r.bodyBase64 === null)).toBe(true);
  });

  it('preserves binary bodies as base64, enforces 3000-record cap, and handles tab close / user detach', async () => {
    const gzipBase64 = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0x00, 0xff]).toString('base64');
    const binary = normalizePostDataEntries([{ bytes: gzipBase64 }]);
    expect(binary.bodyText).toBeNull();
    expect(binary.bodyBase64).toBe(gzipBase64);

    const mockChrome = createMockChrome();
    const capture = createCaptureController(mockChrome);
    await capture.startCapture(99, 'cap.test');

    for (let i = 0; i < MAX_RECORDS + 25; i++) {
      mockChrome.emitDebuggerEvent({ tabId: 99 }, 'Network.requestWillBeSent', {
        requestId: `r-${i}`,
        wallTime: 1700000000,
        request: { url: `https://cdn.example/a?i=${i}`, method: 'GET', headers: {} },
      });
    }

    expect(capture.getRecords().length).toBe(MAX_RECORDS);
    expect(capture.getStatus().truncated).toBe(true);

    // Tab removal stops capture automatically without throwing
    mockChrome.emitTabRemoved(99);
    await new Promise((r) => setTimeout(r, 15));
    expect(capture.getStatus().active).toBe(false);
    expect(capture.getStatus().detachReason).toBe('target_closed');

    // User clicking Cancel on debugger bar marks detached cleanly
    await capture.startCapture(101, 'cancel.test');
    mockChrome.emitDetach({ tabId: 101 }, 'canceled_by_user');
    await new Promise((r) => setTimeout(r, 15));
    expect(capture.getStatus().active).toBe(false);
    expect(capture.getStatus().detachReason).toBe('canceled_by_user');
  });
});
