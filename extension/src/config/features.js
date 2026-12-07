/**
 * Modular Feature-Tag Registry for LEAKLENS (`feat/modular-extensions` branch).
 *
 * Every detector added on this branch is gated behind its explicit tag below so
 * any capability can be toggled off or removed without modifying `main` (`v0.1.0-baseline`).
 *
 * Pure JavaScript (zero Chrome APIs).
 */

export const FEATURE_TAGS = Object.freeze({
  CANARY_MULTI_FIELD: Object.freeze({
    id: 'CANARY_MULTI_FIELD',
    label: 'Canary Multi-Field Data Flow',
    description: 'Trace fake email, phone, name, DOB, address, and card-like values through encodings and hashes.',
    modulePath: 'extension/src/features/canary-probes.js',
    defaultEnabled: true,
  }),
  FINGERPRINTING_DETECTOR: Object.freeze({
    id: 'FINGERPRINTING_DETECTOR',
    label: 'Fingerprinting Detector',
    description: 'Flag third-party scripts calling 3+ browser fingerprinting APIs (Canvas, WebGL, Audio, Fonts, Navigator, Battery, Screen).',
    modulePath: 'extension/src/features/fingerprinting.js',
    defaultEnabled: true,
  }),
  KEYSTROKE_REPLAY_DETECTOR: Object.freeze({
    id: 'KEYSTROKE_REPLAY_DETECTOR',
    label: 'Keystroke & Session-Replay Detector',
    description: 'Detect third-party input/keydown listeners, DOM mutation streaming, and pre-submit replay captures.',
    modulePath: 'extension/src/features/replay-detector.js',
    defaultEnabled: true,
  }),
  IDENTITY_SYNC_DETECTOR: Object.freeze({
    id: 'IDENTITY_SYNC_DETECTOR',
    label: 'Identity-Syncing Detector',
    description: 'Detect cross-site cookie/storage ID syncing, 1x1 tracking pixels, and CNAME-cloaked subdomains.',
    modulePath: 'extension/src/features/identity-sync.js',
    defaultEnabled: true,
  }),
});

export function getDefaultFeatureFlags() {
  const flags = {};
  for (const [id, spec] of Object.entries(FEATURE_TAGS)) {
    flags[id] = Boolean(spec.defaultEnabled);
  }
  return flags;
}

export function isFeatureEnabled(tagId, overrides = null) {
  const spec = FEATURE_TAGS[tagId];
  if (!spec) return false;
  if (overrides && typeof overrides === 'object' && Object.prototype.hasOwnProperty.call(overrides, tagId)) {
    return Boolean(overrides[tagId]);
  }
  return Boolean(spec.defaultEnabled);
}

export function runWithFeature(tagId, fn, options = {}) {
  const { overrides = null, fallback = null } = options;
  if (!isFeatureEnabled(tagId, overrides)) {
    return typeof fallback === 'function' ? fallback() : fallback;
  }
  return fn();
}

export function listFeatures(overrides = null) {
  return Object.values(FEATURE_TAGS).map((spec) => ({
    ...spec,
    enabled: isFeatureEnabled(spec.id, overrides),
  }));
}
