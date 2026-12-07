import { describe, it, expect, vi } from 'vitest';
import {
  FEATURE_TAGS,
  getDefaultFeatureFlags,
  isFeatureEnabled,
  listFeatures,
  runWithFeature,
} from '../extension/src/config/features.js';

describe('LEAKLENS modular feature tags', () => {
  it('defaults all experimental feature tags to disabled so core behavior stays untouched', () => {
    const defaults = getDefaultFeatureFlags();
    expect(Object.keys(defaults)).toEqual([
      'MULTI_FIELD_PROBES',
      'PASSIVE_TRACKER_AUDIT',
      'CLICK_TRAP_MONITOR',
      'AUTO_FIELD_DETECTOR',
    ]);
    for (const val of Object.values(defaults)) {
      expect(val).toBe(false);
    }
    expect(isFeatureEnabled('UNKNOWN_FEATURE')).toBe(false);
  });

  it('supports per-tag overrides and safely gates feature execution with runWithFeature', () => {
    const featureFn = vi.fn(() => ({ flagged: 3 }));
    const skipped = runWithFeature('PASSIVE_TRACKER_AUDIT', featureFn, {
      fallback: () => ({ flagged: 0 }),
    });
    expect(skipped).toEqual({ flagged: 0 });
    expect(featureFn).not.toHaveBeenCalled();

    const executed = runWithFeature('PASSIVE_TRACKER_AUDIT', featureFn, {
      overrides: { PASSIVE_TRACKER_AUDIT: true },
    });
    expect(executed).toEqual({ flagged: 3 });
    expect(featureFn).toHaveBeenCalledTimes(1);

    const listed = listFeatures({ MULTI_FIELD_PROBES: true });
    expect(listed.find((f) => f.id === 'MULTI_FIELD_PROBES')?.enabled).toBe(true);
    expect(listed.find((f) => f.id === 'CLICK_TRAP_MONITOR')?.enabled).toBe(false);
    expect(FEATURE_TAGS.CLICK_TRAP_MONITOR.modulePath).toContain('features/click-trap-monitor.js');
  });
});
