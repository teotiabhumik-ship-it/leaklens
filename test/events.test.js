import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { createCaptureController } from '../extension/src/background/capture.js';
import { createMarkerDeriver } from '../extension/src/engine/timeline.js';
import { generateTestEmail } from '../extension/src/engine/variants.js';

describe('LEAKLENS test identity, marker derivation, and content privacy', () => {
  it('generates trace-<8 random chars>@probe.invalid and supports custom domains', () => {
    const email1 = generateTestEmail();
    const email2 = generateTestEmail();
    expect(email1).toMatch(/^trace-[a-z0-9]{8}@probe\.invalid$/);
    expect(email2).toMatch(/^trace-[a-z0-9]{8}@probe\.invalid$/);
    expect(email1).not.toBe(email2);

    expect(generateTestEmail('qa.company.com')).toMatch(/^trace-[a-z0-9]{8}@qa\.company\.com$/);
  });

  it('derives field_focus, typing_started, typing_finished after 800ms idle, field_blur, and submit_clicked', async () => {
    vi.useFakeTimers();
    try {
      const deriver = createMarkerDeriver({ typingIdleMs: 800 });
      const hint = { tag: 'input', type: 'email', name: 'email', id: 'em', autocomplete: 'email' };

      deriver.pushEvent({ name: 'focusin', time: 1000, frameUrl: 'https://site.test', fieldHint: hint });
      deriver.pushEvent({ name: 'keydown', time: 1100, frameUrl: 'https://site.test', fieldHint: hint });
      deriver.pushEvent({ name: 'input', time: 1105, frameUrl: 'https://site.test', fieldHint: hint });
      deriver.pushEvent({ name: 'keydown', time: 1200, frameUrl: 'https://site.test', fieldHint: hint });
      deriver.pushEvent({ name: 'input', time: 1205, frameUrl: 'https://site.test', fieldHint: hint });

      // Not finished before 800 ms idle
      vi.advanceTimersByTime(700);
      expect(deriver.getMarkers().map((m) => m.name)).toEqual(['field_focus', 'typing_started']);

      // Finishes after 800 ms without input
      vi.advanceTimersByTime(150);
      expect(deriver.getMarkers().map((m) => m.name)).toEqual([
        'field_focus',
        'typing_started',
        'typing_finished',
      ]);
      expect(deriver.getMarkers()[2].time).toBe(1205);

      deriver.pushEvent({ name: 'focusout', time: 2500, frameUrl: 'https://site.test', fieldHint: hint });
      deriver.pushEvent({ name: 'submit_button_click', time: 3000, frameUrl: 'https://site.test', fieldHint: { tag: 'button', type: 'submit' } });
      deriver.pushEvent({ name: 'submit', time: 3020, frameUrl: 'https://site.test', fieldHint: { tag: 'form' } });

      expect(deriver.getMarkers().map((m) => m.name)).toEqual([
        'field_focus',
        'typing_started',
        'typing_finished',
        'field_blur',
        'submit_clicked',
      ]);
    } finally {
      vi.useRealTimers();
    }
  });

  it('types only the generated test email via Input.dispatchKeyEvent and strips unknown properties from page events', async () => {
    const dispatched = [];
    const mockChrome = {
      debugger: {
        attach: vi.fn(async () => {}),
        detach: vi.fn(async () => {}),
        sendCommand: vi.fn(async (_t, method, params) => {
          if (method === 'Input.dispatchKeyEvent') dispatched.push(params);
          return {};
        }),
        onEvent: { addListener: () => {} },
        onDetach: { addListener: () => {} },
      },
      tabs: { onRemoved: { addListener: () => {} }, sendMessage: vi.fn(async () => {}) },
      scripting: { executeScript: vi.fn(async () => []) },
      storage: { session: { get: vi.fn(async () => ({})), set: vi.fn(async () => {}) } },
    };

    const sleepCalls = [];
    const capture = createCaptureController(mockChrome, {
      sleep: async (ms) => {
        sleepCalls.push(ms);
      },
    });

    const email = generateTestEmail('probe.invalid');
    await capture.startCapture(12, 'site.test', { testEmail: email });

    // Refuses non-synthetic strings
    expect(() => capture.setTestEmail('real.person@gmail.com')).toThrow(/synthetic/i);

    // Focus the editable email field first (typeTestEmail must refuse unfocused fields)
    await expect(capture.typeTestEmail({ expectedEmail: email })).rejects.toThrow(/focus|click inside/i);
    capture.recordPageEvent({
      name: 'focusin',
      time: 1000,
      frameUrl: 'https://site.test',
      fieldHint: { tag: 'input', type: 'email', name: 'email' },
    });

    const typed = await capture.typeTestEmail({ expectedEmail: email });
    expect(typed.email).toBe(email);
    expect(dispatched.length).toBe(email.length * 2);
    expect(dispatched[0]).toEqual({ type: 'keyDown', text: email[0], unmodifiedText: email[0], key: email[0] });
    expect(dispatched[1]).toEqual({ type: 'keyUp', key: email[0] });
    expect(sleepCalls.every((ms) => ms >= 40 && ms <= 120)).toBe(true);

    // Ensure recordPageEvent drops any unexpected .value property
    const clean = capture.recordPageEvent({
      name: 'input',
      time: 12345,
      frameUrl: 'https://site.test',
      value: 'MUST_NEVER_BE_KEPT',
      fieldHint: { tag: 'input', type: 'email', name: 'email', value: 'MUST_NEVER_BE_KEPT' },
    });
    expect(clean.value).toBeUndefined();
    expect(clean.fieldHint.value).toBeUndefined();
  });

  it('page-events.js never reads input values or key names', () => {
    const raw = fs.readFileSync(
      path.resolve('extension/src/content/page-events.js'),
      'utf8'
    );
    const codeOnly = raw.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    expect(codeOnly).not.toMatch(/\.value\b/);
    expect(codeOnly).not.toMatch(/event\.key\b|event\.code\b|event\.data\b/);
  });
});
