# LEAKLENS — Chrome Web Store Listing, Privacy Policy & Permission Justification

---

## 1. Chrome Web Store Listing

**Name:** LEAKLENS — Customer Data Leak Auditor  
**Summary (132 chars max):** Audit where your website sends customer email data—before Submit, inside iframes, and across third-party tags. Everything runs on your device.

### Full Description

LEAKLENS helps web developers, QA engineers, and security teams answer a critical question on their own websites: **"Where is our website sending customer data?"**

Third-party analytics, ad pixels, identity graphs, and session-replay scripts frequently read email inputs while a visitor is still typing or right after blur—before the form is ever submitted, or even after cookies are rejected. LEAKLENS uses a disposable synthetic probe address to catch both raw and hashed leaks locally in your browser.

**Everything runs on your device.** LEAKLENS has no backend server and makes zero external network calls.

#### Key Features
- **Local CDP Telemetry:** Captures URLs, headers, POST bodies, gzip/deflate/brotli payloads, WebSocket frames, and iframe requests on the active tab after you confirm ownership.
- **Safe Synthetic Input Simulation:** Generates a unique probe email (`trace-xxxxxxxx@probe.invalid`) and types it only into an editable form field you explicitly focused—never typing real customer emails and never pressing Submit automatically.
- **Multi-Variant Matching Engine:** Detects plain, URL-encoded, Base64, hex, compressed, MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, RIPEMD-160, chained hashes, and progressive keystroke prefixes.
- **Developer-Ready Forensic Report:** Classifies first-party, affiliated, and third-party tracker domains (106+ pre-seeded vendors), maps timing against user actions (`while typing`, `after leaving field`, `before Submit`, `after Submit`), and provides concrete remediation steps plus `Copy as curl`.
- **History, Regression Diffs & Consent Checks:** Compares scans over time (`"2 new destinations since baseline"`), compares Accepted vs. Rejected cookie choices, and exports offline HTML, JSON, and A4 printable PDF reports.

---

## 2. Short Privacy Policy

**Effective Date:** December 5, 2026  

1. **Zero Data Collection or Transmission:** **Everything runs on your device.** LEAKLENS does not operate any remote servers, analytics, crash reporters, or third-party SDKs. Zero browsing history, network payloads, or scan results ever leave your computer.
2. **Synthetic Test Identity Only:** LEAKLENS inspects traffic exclusively using disposable randomly generated probe email addresses (`trace-<id>@probe.invalid`) during user-initiated traces.
3. **Strict Data Minimization in Local Storage:** Raw request bodies, response bodies, auth headers, session cookies, URL query values, and matched secret values are discarded immediately after matching in memory and are **never saved** to IndexedDB or `chrome.storage`. Only domain names, redacted short snippets, timing phases, severity ratings, and settings are retained locally, and you can delete individual scans or all data at any time from the Settings tab.
4. **Explicit Origin Confirmation Gate:** LEAKLENS attaches inspection only after you explicitly tick *"I own this site or have permission to test it"* for the target origin, displays Chrome's built-in debugging banner throughout capture, and detaches automatically if the tab closes or navigates to another origin.

---

## 3. Why `debugger` Needs Careful Justification (and Exact Wording for Chrome Web Store Review)

### Why Chrome Web Store Reviewers Scrutinize `debugger`
`chrome.debugger` grants low-level access to the Chrome DevTools Protocol (`Network`, `Page`, `Target`, `Input`). Because an abusive extension could silently read cookies/bodies across all sites, Google requires extensions requesting `debugger` to prove:
1. It is a developer/security inspection tool (never silent background surveillance).
2. `host_permissions` is NOT broadly requested alongside it when `activeTab` or explicit per-origin user action suffices.
3. Access is clearly surfaced to the user (Chrome's mandatory infobar + explicit opt-in).
4. Data stays on-device or strictly scoped to user-triggered exports.

### Ready-to-Paste `debugger` Justification for Chrome Web Store Reviewer Notes

> **Permission: `debugger`**  
> LEAKLENS is a developer and security auditing tool designed for teams inspecting their own websites for unintended third-party leakage of customer email fields (including hashed variants and pre-submit scripts inside out-of-process iframes and WebSocket frames).  
> The `chrome.webRequest` API cannot inspect outbound request payloads inside compressed POST bodies, deferred POST streams, WebSocket frames, or cross-origin child frames the same way Chrome DevTools Protocol does, and `Input.dispatchKeyEvent` is required to trigger genuine browser keydown/input/blur event handlers without touching page DOM globals.  
> Guardrails enforced in code:  
> 1. `debugger` NEVER attaches automatically or in the background. Attachment happens strictly when the user clicks "Start trace" after checking an explicit per-origin ownership/permission confirmation box (`isOriginConfirmed` check enforced in the service worker).  
> 2. We request zero broad `host_permissions` in `manifest.json`. Tracing applies solely to the single user-selected `tabId` and automatically detaches if the tab closes, Chrome's debugging banner is dismissed, or the tab navigates to a different origin.  
> 3. Everything runs on your device. Zero network requests are made by the extension, and all request bodies, headers, and cookies are discarded immediately after local matching.

### Supporting Permissions Summary
- **`sidePanel`**: Displays the Case File audit UI alongside the inspected page without injecting UI into the webpage DOM.
- **`storage`**: Stores non-sensitive audit settings (probe domain, affiliated CDN/API domains, confirmed origins, opt-in reminder flags) and ephemeral session state across service worker sleep cycles.
- **`activeTab` & `scripting`**: Injects `page-events.js` on user Start strictly into the currently audited tab to record structural timestamps (`focusin`, `input`, `focusout`, `submit`) without reading `.value` or `event.key`.
- **`alarms` & `notifications`**: Powers optional weekly per-origin audit reminder notifications (never automatic background scans).
