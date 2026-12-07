/**
 * Modular Feature-Tag Registry for LEAKLENS (`feat/modular-extensions` branch).
 *
 * Every new capability added on this branch MUST be gated behind its explicit tag below
 * so individual features can be toggled off or removed without modifying the `main`
 * email-leak auditing core (`v0.1.0-baseline`).
 *
 * Pure JavaScript (zero Chrome APIs).
 */

export const FEATURE_TAGS = Object.freeze({
  MULTI_FIELD_PROBES: Object.freeze({
    id: 'MULTI_FIELD_PROBES',
    label: 'Multi-Field Customer Probes',
    description: 'Generate and match synthetic phone numbers, full names, and ZIP/postal codes alongside emails.',
    modulePath: 'extension/src/features/multi-field-probes.js',
    defaultEnabled: false,
  }),
  PASSIVE_TRACKER_AUDIT: Object.freeze({
    id: 'PASSIVE_TRACKER_AUDIT',
    label: 'Passive Tracker & Fingerprint Audit',
    description: 'Flag ad/data-broker beacons, tracking cookies, and canvas/WebGL fingerprinting even without typing.',
    modulePath: 'extension/src/features/passive-audit.js',
    defaultEnabled: false,
  }),
  CLICK_TRAP_MONITOR: Object.freeze({
    id: 'CLICK_TRAP_MONITOR',
    label: 'Click-Trap & Redirect Monitor',
    description: 'Detect invisible click overlays, window.open pop-unders, and cross-origin redirect chains.',
    modulePath: 'extension/src/features/click-trap-monitor.js',
    defaultEnabled: false,
  }),
  AUTO_FIELD_DETECTOR: Object.freeze({
    id: 'AUTO_FIELD_DETECTOR',
    label: 'Auto-Detect Form Fields',
    description: 'Automatically locate email, phone, and name inputs on the active page without manual clicking.',
    modulePath: 'extension/src/features/auto-field-detector.js',
    defaultEnabled: false,
  }),
});

/**
 * Returns a fresh `{ [tagId]: boolean }` map using each tag's default state.
 */
export function getDefaultFeatureFlags() {
  const flags = {};
  for (const [id, spec] of Object.entries(FEATURE_TAGS)) {
    flags[id] = Boolean(spec.defaultEnabled);
  }
  return flags;
}

/**
 * Checks whether a feature tag is enabled, honoring optional runtime overrides.
 * Unknown tags always return `false` safely.
 */
export function isFeatureEnabled(tagId, overrides = null) {
  const spec = FEATURE_TAGS[tagId];
  if (!spec) return false;
  if (overrides && typeof overrides === 'object' && Object.prototype.hasOwnProperty.call(overrides, tagId)) {
    return Boolean(overrides[tagId]);
  }
  return Boolean(spec.defaultEnabled);
}

/**
 * Runs `fn()` only when `tagId` is enabled; otherwise returns `fallback` (or `null`)
 * without touching the core extension flow.
 */
export function runWithFeature(tagId, fn, options = {}) {
  const { overrides = null, fallback = null } = options;
  if (!isFeatureEnabled(tagId, overrides)) {
    return typeof fallback === 'function' ? fallback() : fallback;
  }
  return fn();
}

/**
 * Returns metadata + active state for all registered feature tags.
 */
export function listFeatures(overrides = null) {
  return Object.values(FEATURE_TAGS).map((spec) => ({
    ...spec,
    enabled: isFeatureEnabled(spec.id, overrides),
  }));
}
