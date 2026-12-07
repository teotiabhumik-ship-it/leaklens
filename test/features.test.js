import { describe, it, expect, vi } from 'vitest';
import {
  FEATURE_TAGS,
  getDefaultFeatureFlags,
  isFeatureEnabled,
  listFeatures,
  runWithFeature,
} from '../extension/src/config/features.js';

describe('LEAKLENS modular feature tags', () => {
  it('registers all 4 modular detector feature tags with clean metadata and override support', () => {
    const defaults = getDefaultFeatureFlags();
    expect(Object.keys(defaults)).toEqual([
      'CANARY_MULTI_FIELD',
      'FINGERPRINTING_DETECTOR',
      'KEYSTROKE_REPLAY_DETECTOR',
      'IDENTITY_SYNC_DETECTOR',
    ]);
    expect(isFeatureEnabled('UNKNOWN_FEATURE')).toBe(false);
    expect(isFeatureEnabled('FINGERPRINTING_DETECTOR')).toBe(true);
    expect(isFeatureEnabled('FINGERPRINTING_DETECTOR', { FINGERPRINTING_DETECTOR: false })).toBe(false);
  });

  it('safely gates feature execution with runWithFeature when toggled off or on', () => {
    const featureFn = vi.fn(() => ({ flagged: 3 }));
    const skipped = runWithFeature('FINGERPRINTING_DETECTOR', featureFn, {
      overrides: { FINGERPRINTING_DETECTOR: false },
      fallback: () => ({ flagged: 0 }),
    });
    expect(skipped).toEqual({ flagged: 0 });
    expect(featureFn).not.toHaveBeenCalled();

    const executed = runWithFeature('FINGERPRINTING_DETECTOR', featureFn, {
      overrides: { FINGERPRINTING_DETECTOR: true },
    });
    expect(executed).toEqual({ flagged: 3 });
    expect(featureFn).toHaveBeenCalledTimes(1);

    const listed = listFeatures({ IDENTITY_SYNC_DETECTOR: false });
    expect(listed.find((f) => f.id === 'IDENTITY_SYNC_DETECTOR')?.enabled).toBe(false);
    expect(FEATURE_TAGS.CANARY_MULTI_FIELD.modulePath).toContain('features/canary-probes.js');
  });
});
