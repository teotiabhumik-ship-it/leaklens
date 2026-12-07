/**
 * On-demand content script injected into all frames of the active tab via
 * chrome.scripting.executeScript when tracing starts.
 *
 * PRIVACY GUARANTEE: Reads ONLY field metadata attributes (tag, type, name, id,
 * autocomplete). Never reads input values, keystrokes, or typed text.
 */
(() => {
  globalThis.__leaklensEnabled = true;

  if (globalThis.__leaklensPageEventsInstalled) {
    return;
  }
  globalThis.__leaklensPageEventsInstalled = true;

  function getActualTarget(event) {
    if (typeof event.composedPath === 'function') {
      const path = event.composedPath();
      if (path && path.length > 0 && path[0] instanceof Element) {
        return path[0];
      }
    }
    return event.target instanceof Element ? event.target : null;
  }

  function buildFieldHint(target) {
    if (!target || typeof target.getAttribute !== 'function') {
      return null;
    }
    return {
      tag: (target.tagName || '').toLowerCase(),
      type: target.getAttribute('type') || '',
      name: target.getAttribute('name') || '',
      id: target.getAttribute('id') || '',
      autocomplete: target.getAttribute('autocomplete') || '',
      isContentEditable: Boolean(target.isContentEditable),
    };
  }

  function isFormControl(target) {
    if (!target || typeof target.tagName !== 'string') return false;
    const tag = target.tagName.toLowerCase();
    return tag === 'input' || tag === 'textarea' || tag === 'select' || Boolean(target.isContentEditable);
  }

  function findSubmitControl(target) {
    if (!target || typeof target.closest !== 'function') return null;
    const btn = target.closest('button, input[type="submit"], input[type="image"]');
    if (!btn) return null;
    const tag = btn.tagName.toLowerCase();
    const rawType = (btn.getAttribute('type') || '').toLowerCase();

    if (tag === 'input' && (rawType === 'submit' || rawType === 'image')) {
      return btn;
    }
    if (tag === 'button') {
      // A <button> without a type attribute defaults to type="submit" when inside a <form>.
      if (rawType === 'submit' || (!rawType && Boolean(btn.closest('form')))) {
        return btn;
      }
    }
    return null;
  }

  function sendPageEvent(name, target) {
    if (!globalThis.__leaklensEnabled) return;
    try {
      const payload = {
        type: 'page:event',
        event: {
          name,
          time: Date.now(),
          frameUrl: location.href,
          fieldHint: buildFieldHint(target),
        },
      };
      Promise.resolve(chrome.runtime.sendMessage(payload)).catch(() => {});
    } catch {
      // Ignore if extension context was invalidated or worker is asleep.
    }
  }

  window.addEventListener(
    'focusin',
    (event) => {
      const target = getActualTarget(event);
      if (isFormControl(target)) {
        sendPageEvent('focusin', target);
      }
    },
    true
  );

  window.addEventListener(
    'focusout',
    (event) => {
      const target = getActualTarget(event);
      if (isFormControl(target)) {
        sendPageEvent('focusout', target);
      }
    },
    true
  );

  window.addEventListener(
    'input',
    (event) => {
      const target = getActualTarget(event);
      if (isFormControl(target)) {
        sendPageEvent('input', target);
      }
    },
    true
  );

  window.addEventListener(
    'change',
    (event) => {
      const target = getActualTarget(event);
      if (isFormControl(target)) {
        sendPageEvent('change', target);
      }
    },
    true
  );

  window.addEventListener(
    'keydown',
    (event) => {
      // Record ONLY that a key was pressed; never inspect event.key or event.code.
      const target = getActualTarget(event);
      if (isFormControl(target)) {
        sendPageEvent('keydown', target);
      }
    },
    true
  );

  window.addEventListener(
    'submit',
    (event) => {
      const target = getActualTarget(event);
      sendPageEvent('submit', target);
    },
    true
  );

  window.addEventListener(
    'click',
    (event) => {
      const target = getActualTarget(event);
      const submitEl = findSubmitControl(target);
      if (submitEl) {
        sendPageEvent('submit_button_click', submitEl);
      }
    },
    true
  );

  window.addEventListener('message', (msgEvt) => {
    if (msgEvt.source !== window) return;
    const msgPayload = msgEvt.data;
    if (!msgPayload || msgPayload.source !== 'leaklens-main-probe' || !globalThis.__leaklensEnabled) {
      return;
    }
    try {
      chrome.runtime.sendMessage({ type: 'probe:event', event: msgPayload.payload });
    } catch {
      // Ignore worker teardown.
    }
  });

  chrome.runtime.onMessage?.addListener((msg) => {
    if (msg?.type === 'page:setEnabled') {
      globalThis.__leaklensEnabled = Boolean(msg.enabled);
    }
  });
})();
