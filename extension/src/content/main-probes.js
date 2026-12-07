/**
 * MAIN-world runtime instrumentation for LEAKLENS modular detectors:
 *  - Fingerprinting APIs: canvas.toDataURL, WebGL getParameter, AudioContext,
 *    font enumeration, navigator props, getBattery, screen size.
 *  - Keystroke/Replay listeners: EventTarget.prototype.addEventListener for `input`/`keydown`.
 *  - DOM-mutation streaming: lightweight MutationObserver activity signal.
 *  - Storage ID snapshot: candidate non-trivial IDs from localStorage (for cross-site ID sync detection).
 *
 * Strictly observes metadata and caller script URLs via Error().stack; never modifies page behavior
 * or reads form input values.
 */
(() => {
  if (globalThis.__leaklensMainProbesInstalled) {
    return;
  }
  globalThis.__leaklensMainProbesInstalled = true;

  const MESSAGE_SOURCE = 'leaklens-main-probe';
  const SENT_CACHE_MAX = 200;
  const sentDedup = new Set();

  function emit(payload) {
    try {
      window.postMessage({ source: MESSAGE_SOURCE, payload: { ...payload, time: Date.now() } }, '*');
    } catch {
      // Ignore cross-origin postMessage restrictions.
    }
  }

  function extractCallerScriptUrl() {
    try {
      const stack = String(new Error().stack || '');
      const lines = stack.split(/\r?\n/).slice(1);
      for (const line of lines) {
        const m = /(https?:\/\/[^\s):]+)/i.exec(line);
        if (m && !m[1].includes('chrome-extension://')) {
          return m[1];
        }
      }
    } catch {
      // Ignore stack inspection errors.
    }
    return '';
  }

  function recordApiCall(api) {
    const scriptUrl = extractCallerScriptUrl();
    if (!scriptUrl) return;
    const key = `${api}::${scriptUrl}`;
    if (sentDedup.has(key)) return;
    if (sentDedup.size < SENT_CACHE_MAX) sentDedup.add(key);
    emit({ kind: 'fp_api', api, scriptUrl });
  }

  // 1. Canvas toDataURL
  try {
    const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = function (...args) {
      recordApiCall('canvas_toDataURL');
      return origToDataURL.apply(this, args);
    };
  } catch {}

  // 2. WebGL renderer / vendor info (getParameter for debug renderer / vendor / version)
  try {
    const wrapWebGl = (Proto) => {
      if (!Proto?.prototype?.getParameter) return;
      const orig = Proto.prototype.getParameter;
      Proto.prototype.getParameter = function (param) {
        if (param === 0x9245 || param === 0x9246 || param === 0x1f00 || param === 0x1f01) {
          recordApiCall('webgl_renderer');
        }
        return orig.apply(this, arguments);
      };
    };
    wrapWebGl(globalThis.WebGLRenderingContext);
    wrapWebGl(globalThis.WebGL2RenderingContext);
  } catch {}

  // 3. AudioContext / OfflineAudioContext
  try {
    for (const CtorName of ['AudioContext', 'OfflineAudioContext', 'webkitAudioContext']) {
      const Orig = globalThis[CtorName];
      if (typeof Orig !== 'function') continue;
      globalThis[CtorName] = new Proxy(Orig, {
        construct(target, args, newTarget) {
          recordApiCall('audio_context');
          return Reflect.construct(target, args, newTarget);
        },
      });
    }
  } catch {}

  // 4. Font enumeration (document.fonts.check / FontFace)
  try {
    if (document.fonts && typeof document.fonts.check === 'function') {
      const origCheck = document.fonts.check.bind(document.fonts);
      document.fonts.check = function (...args) {
        recordApiCall('font_enumeration');
        return origCheck(...args);
      };
    }
    if (typeof globalThis.FontFace === 'function') {
      const OrigFF = globalThis.FontFace;
      globalThis.FontFace = new Proxy(OrigFF, {
        construct(target, args, newTarget) {
          recordApiCall('font_enumeration');
          return Reflect.construct(target, args, newTarget);
        },
      });
    }
  } catch {}

  // 5. Battery API
  try {
    if (navigator && typeof navigator.getBattery === 'function') {
      const origBattery = navigator.getBattery.bind(navigator);
      navigator.getBattery = function (...args) {
        recordApiCall('battery_api');
        return origBattery(...args);
      };
    }
  } catch {}

  // 6. Navigator hardware/plugin getters & Screen dimensions (only via external script calls)
  try {
    for (const prop of ['hardwareConcurrency', 'deviceMemory', 'plugins', 'languages']) {
      const desc = Object.getOwnPropertyDescriptor(Navigator.prototype, prop);
      if (desc && typeof desc.get === 'function') {
        const origGet = desc.get;
        Object.defineProperty(Navigator.prototype, prop, {
          configurable: true,
          enumerable: desc.enumerable,
          get() {
            recordApiCall('navigator_props');
            return origGet.apply(this);
          },
        });
      }
    }
    for (const prop of ['width', 'height', 'colorDepth', 'pixelDepth']) {
      const desc = Object.getOwnPropertyDescriptor(Screen.prototype, prop);
      if (desc && typeof desc.get === 'function') {
        const origGet = desc.get;
        Object.defineProperty(Screen.prototype, prop, {
          configurable: true,
          enumerable: desc.enumerable,
          get() {
            recordApiCall('screen_size');
            return origGet.apply(this);
          },
        });
      }
    }
  } catch {}

  // 7. Third-party input/keydown listener attachment
  try {
    const origAdd = EventTarget.prototype.addEventListener;
    EventTarget.prototype.addEventListener = function (type, listener, options) {
      if (type === 'input' || type === 'keydown') {
        const scriptUrl = extractCallerScriptUrl();
        if (scriptUrl) {
          const targetTag = this instanceof Element ? this.tagName.toLowerCase() : 'document';
          emit({ kind: 'listener_attach', eventType: type, targetTag, scriptUrl });
        }
      }
      return origAdd.apply(this, arguments);
    };
  } catch {}

  // 8. Lightweight DOM-mutation streaming signal (debounced at 600ms)
  try {
    let lastMutationEmit = 0;
    const obs = new MutationObserver(() => {
      const now = Date.now();
      if (now - lastMutationEmit >= 600) {
        lastMutationEmit = now;
        emit({ kind: 'dom_mutation' });
      }
    });
    if (document.documentElement) {
      obs.observe(document.documentElement, { childList: true, subtree: true, attributes: true });
    }
  } catch {}

  // 9. Candidate tracking IDs in localStorage (safe key/value snapshot on load)
  try {
    const items = [];
    for (let i = 0; i < Math.min(localStorage.length, 40); i++) {
      const key = localStorage.key(i);
      if (!key) continue;
      const val = localStorage.getItem(key);
      if (typeof val === 'string' && val.length >= 10 && val.length <= 256) {
        items.push({ key, value: val });
      }
    }
    if (items.length > 0) {
      emit({ kind: 'storage_snapshot', items });
    }
  } catch {}
})();
