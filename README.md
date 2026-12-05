# LEAKLENS

> **See where your site sends customer data.**  
> A local-first Chrome Manifest V3 extension for developers and security teams to audit their own websites for unconsented or pre-submit email leaks.

---

## Quick Install & Build

### Prerequisites
- Node.js 20+ (tested on Node v24)
- Google Chrome / Chromium 120+

### Steps
1. Install dependencies and run the test suite:
   ```bash
   npm install
   npm test
   ```
2. Build the unpacked Manifest V3 extension into `dist/`:
   ```bash
   npm run build
   ```
3. Load LEAKLENS in Chrome:
   - Open `chrome://extensions`
   - Turn on **Developer mode**
   - Click **Load unpacked** and select the `dist/` folder
4. Launch the safe local demo site (do not test sites you do not own):
   ```bash
   npm run demo
   ```
   Open `http://localhost:4100` (or `http://localhost:4100/?v=2` to test scan diffing).

---

## Privacy Statement

**Everything runs on your device.** LEAKLENS makes zero network requests from its background service worker or side panel and is built around strict local-only auditing and data minimization:
- **100% local processing:** All traffic inspection, hash/encoding expansion, decoding, classification, and reporting happen locally on your machine. Zero telemetry or captured data is ever sent to any external server.
- **Synthetic probe identity:** Traces use disposable generated addresses like `trace-a9k3m2p1@probe.invalid`, never real customer or employee emails.
- **No keystroke logging outside trace actions:** The page script records only structural focus/typing/blur/submit timestamps and element hints (`type`, `name`, `id`, `autocomplete`), never raw `.value` or `event.key` values.
- **Minimal local storage:** IndexedDB persists only scan metadata, domain classifications, redacted snippets, and remediation suggestions. Request bodies, headers, cookies, URL query values, and matched raw/hash tokens are discarded in memory after matching and stripped before saving.

---

## Usage Overview

1. Open the website you own or have permission to test, then click the **LEAKLENS** toolbar icon to open the Side Panel.
2. On **Start**, confirm ownership, choose the cookie banner state (`Accepted`, `Rejected`, or `Unknown`), and start tracing.
3. Click the email input on the page, click **Type test email**, click away and wait ~5 seconds, optionally submit, and click **Stop and see results**.
4. Inspect the **Report** (serif verdict, tick-mark timeline, severity & destination ledger), drill into **Evidence** (highlighted match, phase, `Copy as curl`, rule-based fix), compare runs in **History**, configure affiliated domains or weekly reminder alarms in **Settings**, or export standalone **HTML / JSON / A4 PDF** reports.

For full testing walkthroughs and Chrome Web Store docs, see:
- [demo-site/CHECKLIST.md](demo-site/CHECKLIST.md) — Quick demo checklist
- [demo-site/DEMO_SCRIPT.md](demo-site/DEMO_SCRIPT.md) — 2-minute live demo script
- [MANUAL_TEST_PLAN.md](MANUAL_TEST_PLAN.md) — 15-case QA & edge-case verification plan
- [STORE_LISTING.md](STORE_LISTING.md) — Chrome Web Store copy, privacy policy, and `debugger` justification

---

## Limitations

- **Chrome debugging banner:** Chrome always shows *"LEAKLENS started debugging this browser"* while `chrome.debugger` is attached. This cannot (and should not) be hidden—it provides explicit visual transparency.
- **Chromium only:** Built on Chrome's `chrome.debugger` (CDP) and `chrome.sidePanel` APIs, so Firefox and Safari are not supported in v0.1.0.
- **Detects tested variants only:** Checks raw, URL/Base64/hex/JSON-encoded, gzip/deflate/brotli-compressed, MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, RIPEMD-160, chained hashes, WebSocket frames, iframe requests, and keystroke prefixes. Custom encryption, WebAssembly obfuscation, or out-of-band server-side sharing will not be detected. Zero findings does not prove zero data left the browser.
- **Single-trace scope & no unattended scheduled scans:** Weekly reminders use `chrome.alarms` + `chrome.notifications` to remind engineers to re-audit. An extension cannot silently re-run CDP traces on a cron schedule because tracing requires an open tab and typing into a form field.

---

## Roadmap

- **Shared-engine CLI (`leaklens check`):** Reuse `src/engine/` directly from Node with Playwright/CDP in terminal workflows.
- **CI/CD regression gates:** Run automated pre-submit and consent-banner assertions in GitHub Actions against staging builds and fail PRs when new third-party destinations appear.
- **Firefox support:** Port capture adapters to Firefox WebExtension APIs where available.
- **More PII field probes:** Extend synthetic test identities and matchers beyond email to phone numbers, full names, and postal addresses.
