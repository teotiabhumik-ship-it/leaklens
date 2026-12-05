# LEAKLENS — 2-Minute Demo Script for Judges

**Target runtime:** ~2:00 minutes  
**Pre-flight before walking up:** `npm run demo` is running and `http://localhost:4100` is open in Chrome with LEAKLENS loaded from `dist/`.

---

## 0:00 – 0:25 | Open & Start Trace
1. Point to the demo newsletter page (`http://localhost:4100`) and open the **LEAKLENS** Side Panel.
2. Explain the premise in one sentence:
   > *"Marketing tags and replay scripts often capture customer emails before a user ever clicks Submit—even in hashed form. LEAKLENS lets a company's engineers test their own site using local DevTools telemetry."*
3. Tick **"I own this site or have permission to test it."**, keep **Accepted cookies** selected, and click **Start trace**.
4. Note Chrome's transparent *"started debugging this browser"* banner.

## 0:25 – 0:55 | Live Keystroke Simulation & Capture
1. Click into the newsletter **Work Email Address** input, then press **Type test email** in LEAKLENS.
2. Watch the live checklist highlight **Click the email field -> Type test email**, and watch **Live Leak Ledger** start lighting up as `tracker6.localhost` captures keystrokes while typing!
3. Click outside the input (`blur`), wait a couple seconds (the remaining blur leaks fire), then press **Stop and see results**.

## 0:55 – 1:30 | Verdict Headline, Timeline & Evidence Remediation
1. Read the Case File **Report** headline aloud:
   > *"Your site sent the customer's email, raw and hashed, to 6 third-party domains before Submit."*
2. Point to the **Tick-mark Timeline** (`T` Typing, `B` Blur, red leak bars firing before Submit) and note that our benign `control.localhost` request was **not** flagged.
3. Click the `tracker2.localhost` (`HASH`) or `tracker1.localhost` (`RAW`) row to jump to **Evidence**:
   - Show the matched segment highlighted in red inside the URL/snippet, the human-readable variant (`"SHA-256 of lowercase email, hex"`), the phase (`"After leaving field, before Submit"`), the **Copy as curl** button, and the concrete **Remediation** fix.

## 1:30 – 2:00 | Regression Diff (`?v=2`) & Export
1. Switch the demo page tab to `http://localhost:4100/?v=2` (simulating an unreviewed tag-manager update), run one quick trace, and click **Stop**.
2. Open **History & Diff**: highlight the regression headline showing the **2 new destinations** (`pixelbook.localhost`, `idgraph.localhost`), and mention one-click **Export HTML / JSON / A4 PDF** + weekly reminder alarms for continuous hygiene.
