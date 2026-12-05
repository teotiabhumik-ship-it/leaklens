/**
 * Converts open tracker lists (Disconnect services.json, EasyPrivacy ABP rules,
 * or DuckDuckGo Tracker Radar entity/domain JSON) into LEAKLENS trackers.json format.
 *
 * Usage:
 *   node scripts/convert-trackers.mjs --disconnect path/to/services.json
 *   node scripts/convert-trackers.mjs --easyprivacy path/to/easyprivacy.txt
 *   node scripts/convert-trackers.mjs --ddg path/to/ddg-domains-dir
 */
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { getDomain } from 'tldts';

const VALID_CATEGORIES = new Set([
  'advertising',
  'analytics',
  'session_replay',
  'social',
  'identity_resolution',
  'data_broker',
  'payments',
  'cdn',
  'other',
]);

function mapExternalCategory(rawCategory = '') {
  const c = String(rawCategory).toLowerCase();
  if (c.includes('advertising') || c.includes('ad ') || c === 'ads') return 'advertising';
  if (c.includes('session replay')) return 'session_replay';
  if (c.includes('analytics') || c.includes('audience measurement')) return 'analytics';
  if (c.includes('social')) return 'social';
  if (c.includes('fingerprinting') || c.includes('identity') || c.includes('sso')) return 'identity_resolution';
  if (c.includes('broker') || c.includes('cryptomining')) return 'data_broker';
  if (c.includes('payment')) return 'payments';
  if (c.includes('cdn') || c.includes('content')) return 'cdn';
  return 'other';
}

export function convertDisconnectJson(rawJson, target = {}) {
  const categories = rawJson?.categories || {};
  for (const [catName, entries] of Object.entries(categories)) {
    const mappedCat = mapExternalCategory(catName);
    for (const group of entries || []) {
      for (const [company, sites] of Object.entries(group || {})) {
        for (const domains of Object.values(sites || {})) {
          if (!Array.isArray(domains)) continue;
          for (const host of domains) {
            const reg = getDomain(host);
            if (reg && !target[reg]) {
              target[reg] = { company, category: VALID_CATEGORIES.has(mappedCat) ? mappedCat : 'other' };
            }
          }
        }
      }
    }
  }
  return target;
}

export function convertEasyPrivacyText(text, target = {}) {
  for (const line of String(text || '').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('!') || trimmed.startsWith('[')) continue;
    // Match standard domain block rule syntax: ||tracker.example.com^
    const m = /^\|\|([a-z0-9.-]+)\^/i.exec(trimmed);
    if (!m) continue;
    const reg = getDomain(m[1]);
    if (reg && !target[reg]) {
      target[reg] = { company: 'EasyPrivacy listed tracker', category: 'analytics' };
    }
  }
  return target;
}

export function convertDdgTrackerRadarEntry(entry, target = {}) {
  const domain = getDomain(entry?.domain || '');
  if (!domain) return target;
  const company = entry?.owner?.displayName || entry?.owner?.name || 'unknown third party';
  const rawCats = Array.isArray(entry?.categories) ? entry.categories.join(' ') : '';
  const mappedCat = mapExternalCategory(rawCats);
  target[domain] = { company, category: mappedCat };
  return target;
}

function isMain() {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
}

if (isMain()) {
  const args = process.argv.slice(2);
  if (args.length === 0) {
    console.log('Usage: node scripts/convert-trackers.mjs [--disconnect file] [--easyprivacy file] [--ddg dir]');
    process.exit(0);
  }
  const outPath = path.resolve('extension/src/data/trackers.json');
  const existing = JSON.parse(fs.readFileSync(outPath, 'utf8'));

  for (let i = 0; i < args.length; i += 2) {
    const flag = args[i];
    const file = args[i + 1];
    if (!file) break;
    if (flag === '--disconnect') {
      convertDisconnectJson(JSON.parse(fs.readFileSync(file, 'utf8')), existing);
    } else if (flag === '--easyprivacy') {
      convertEasyPrivacyText(fs.readFileSync(file, 'utf8'), existing);
    } else if (flag === '--ddg') {
      for (const name of fs.readdirSync(file)) {
        if (name.endsWith('.json')) {
          convertDdgTrackerRadarEntry(
            JSON.parse(fs.readFileSync(path.join(file, name), 'utf8')),
            existing
          );
        }
      }
    }
  }

  fs.writeFileSync(outPath, `${JSON.stringify(existing, null, 2)}\n`, 'utf8');
  console.log(`Updated ${outPath} with ${Object.keys(existing).length} domains.`);
}
