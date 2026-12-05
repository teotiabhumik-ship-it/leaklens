const TYPING_IDLE_MS = 800;
const SUBMIT_DEDUPE_WINDOW_MS = 300;
const NON_TEXT_INPUT_TYPES = new Set([
  'button',
  'submit',
  'reset',
  'checkbox',
  'radio',
  'file',
  'image',
  'hidden',
]);

function isEditableHint(fieldHint) {
  if (!fieldHint || typeof fieldHint !== 'object') return false;
  if (fieldHint.tag === 'textarea' || fieldHint.isContentEditable) return true;
  if (fieldHint.tag === 'input') {
    const t = String(fieldHint.type || 'text').toLowerCase();
    return !NON_TEXT_INPUT_TYPES.has(t);
  }
  return false;
}

/**
 * Stateful tracker that turns raw DOM page events (focusin, keydown, input, focusout, submit, click)
 * into clean timeline markers: field_focus, typing_started, typing_finished (800 ms idle),
 * field_blur, and submit_clicked. Pure JS with no Chrome APIs.
 */
export function createMarkerDeriver(options = {}) {
  const typingIdleMs = options.typingIdleMs ?? TYPING_IDLE_MS;
  const onMarker = typeof options.onMarker === 'function' ? options.onMarker : () => {};

  const markers = [];
  let isTyping = false;
  let lastTypingEvt = null;
  let typingTimer = null;
  let lastSubmitTime = -Infinity;

  function emit(name, evt) {
    const marker = {
      name,
      time: typeof evt?.time === 'number' ? evt.time : Date.now(),
      frameUrl: evt?.frameUrl || '',
      fieldHint: evt?.fieldHint || null,
    };
    markers.push(marker);
    onMarker(marker);
    return marker;
  }

  function clearTypingTimer() {
    if (typingTimer !== null) {
      clearTimeout(typingTimer);
      typingTimer = null;
    }
  }

  function flushTypingFinished() {
    clearTypingTimer();
    if (isTyping && lastTypingEvt) {
      isTyping = false;
      const evt = lastTypingEvt;
      lastTypingEvt = null;
      emit('typing_finished', evt);
    }
  }

  function pushEvent(evt) {
    if (!evt || typeof evt.name !== 'string') return;
    const { name } = evt;

    if (name === 'focusin') {
      if (isEditableHint(evt.fieldHint)) {
        emit('field_focus', evt);
      }
      return;
    }

    if (name === 'keydown' || name === 'input') {
      if (evt.fieldHint && !isEditableHint(evt.fieldHint)) return;
      if (!isTyping) {
        isTyping = true;
        emit('typing_started', evt);
      }
      lastTypingEvt = evt;
      clearTypingTimer();
      typingTimer = setTimeout(() => {
        flushTypingFinished();
      }, typingIdleMs);
      return;
    }

    if (name === 'focusout') {
      if (!evt.fieldHint || isEditableHint(evt.fieldHint)) {
        flushTypingFinished();
        emit('field_blur', evt);
      }
      return;
    }

    if (name === 'submit' || name === 'submit_button_click') {
      flushTypingFinished();
      const t = typeof evt.time === 'number' ? evt.time : Date.now();
      if (t - lastSubmitTime >= SUBMIT_DEDUPE_WINDOW_MS) {
        lastSubmitTime = t;
        emit('submit_clicked', evt);
      }
    }
  }

  function stop() {
    flushTypingFinished();
  }

  return {
    pushEvent,
    flushTypingFinished,
    stop,
    getMarkers: () => [...markers],
  };
}

function resolvePhaseForFinding(finding, sortedMarkers) {
  if (finding?.phase) return finding.phase;
  const t = finding?.time;
  if (typeof t !== 'number' || !Number.isFinite(t) || sortedMarkers.length === 0) {
    return finding?.phase;
  }

  const typingStart = sortedMarkers.find((m) => m.name === 'typing_started')?.time ?? null;
  const blurTime = sortedMarkers.find((m) => m.name === 'field_blur')?.time ?? null;
  const submitTime = sortedMarkers.find((m) => m.name === 'submit_clicked')?.time ?? null;

  if (submitTime !== null && t >= submitTime) return 'after_submit';
  if (blurTime !== null && t >= blurTime) return 'after_leaving_field_before_submit';
  if (typingStart !== null && t >= typingStart) return 'while_typing';
  if (typingStart !== null && t < typingStart) return 'before_typing';
  return 'before_submit';
}

/**
 * Annotates findings against derived user action markers (focus, typing, blur, submit).
 */
export function buildTimeline(findings = [], markers = []) {
  const sortedMarkers = [...markers].sort((a, b) => (a.time ?? 0) - (b.time ?? 0));
  const sortedFindings = [...findings]
    .sort((a, b) => (a.time ?? 0) - (b.time ?? 0))
    .map((f) => {
      const phase = resolvePhaseForFinding(f, sortedMarkers);
      return phase ? { ...f, phase } : f;
    });

  return {
    markers: sortedMarkers,
    findings: sortedFindings,
  };
}
