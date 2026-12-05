# LEAKLENS End-to-End Manual Verification Checklist

Chrome extensions using `chrome.debugger` require manual end-to-end verification in a live Chrome window because Chrome restricts debugger attachment inside most headless automation harnesses.

## 1. Setup & Extension Load
- [ ] Run `npm install`, `npm run build`, and `npm run demo` inside `leaklens/`.
- [ ] Verify terminal lists `http://localhost:4100` and tracker hosts `tracker1.localhost`..`tracker6.localhost`, `control.localhost`, `pixelbook.localhost`, `idgraph.localhost`.
- [ ] Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `leaklens/dist`.
- [ ] Open `http://localhost:4100` in Chrome and click the LEAKLENS toolbar icon to open the Side Panel.

## 2. Baseline Trace (`v1`, Consent = Accepted)
- [ ] In the demo page Cookie Banner, keep **Accept Cookies** selected.
- [ ] In LEAKLENS **Start**: tick *"I own this site or have permission to test it."*, select **Accepted cookies**, and click **Start trace**.
- [ ] Verify Chrome displays *"LEAKLENS started debugging this browser"* banner and Side Panel switches to **Live trace**.
- [ ] Click the newsletter email field, then click **Type test email** in LEAKLENS.
- [ ] Wait until typing finishes, click outside the email field (`blur`) and wait **5 seconds**, then click **Subscribe to Dispatch** (`Submit`), then click **Stop and see results**.

### Expected Results (`v1`, Accepted):
- [ ] Report headline reads: `"Your site sent the customer's email, raw and hashed, to 6 third-party domains before and after Submit."` (count underlined in red, rotated **LEAKED** stamp; note `tracker1`–`tracker6` all fire before Submit while `localhost` first-party POST fires on Submit, so timing shows `before Submit` for third parties).
- [ ] Every planted leak appears in the **Destinations Ledger** with matching format & phase:
  1. `tracker1.localhost` — **RAW** (raw email in query string, `After leaving field, before Submit`, **Critical**).
  2. `tracker2.localhost` — **HASH** (`SHA-256 of lowercase email, hex`, `After leaving field, before Submit`).
  3. `tracker3.localhost` — **HASH** (`MD5` inside Base64 form field, `After leaving field, before Submit`).
  4. `tracker4.localhost` — **HASH** (`SHA-256` inside gzip-compressed body, `After leaving field, before Submit`).
  5. `tracker5.localhost` — **RAW** (WebSocket frame, `After leaving field, before Submit`).
  6. `tracker6.localhost` — **KEYSTROKE** (progressive partial capture, `While typing`).
- [ ] **False-positive control**: `control.localhost` is **NOT** listed in findings.

## 3. Consent Comparison Check (`Rejected`)
- [ ] Click **Reject Cookies** on the demo page (`http://localhost:4100`).
- [ ] Start a new trace labeled **Rejected cookies**, type the test email, blur, wait 5s, submit, stop.
- [ ] Open **History**: verify Consent Comparison displays **`"Rejecting cookies still sent data to 2 domains."`** (`tracker1.localhost`, `tracker2.localhost`).

## 4. Scan Diff Check (`?v=2`)
- [ ] Navigate to `http://localhost:4100/?v=2` and click **Accept Cookies**.
- [ ] Start a new trace labeled **Accepted cookies**, type the test email, blur, wait 5s, submit, stop.
- [ ] Open **History** and click **Compare** against the `v1` baseline Accepted scan (or review automatic diff if comparing back-to-back Accepted scans).
- [ ] Expect **exactly two new destinations**: `idgraph.localhost` and `pixelbook.localhost` highlighted under **New destinations**.

## 5. Offline Export & Persistence
- [ ] Click **Export HTML**, open the saved `.html` file offline, and verify Case File layout + redacted hashes.
- [ ] Click **Print / PDF** and confirm Chrome's Print Preview fits cleanly on A4 pages.
- [ ] Close and reopen Chrome, reopen LEAKLENS on `http://localhost:4100`, and confirm scan history persists without stored request bodies.
