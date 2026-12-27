# OfferGuard

Check a job or internship message for scam warning signs before you reply or pay.

**Live demo:** https://offerguard-ndez.onrender.com

## The problem
Students receive fake offers that ask for money or personal details, and they can look convincing.

## What it does
- Gives a risk score from 0 to 100 (Low, Medium or High)
- Detects scam signs in **English**, **Hindi** (Devanagari), **Hinglish** (romanised Hindi), **Bengali** (native script) and **Banglish** (romanised Bengali): payment demands, OTP/Aadhaar/bank requests, urgency, no-interview selection and easy-money claims
- Highlights suspicious words, explains each warning, and shows which language patterns matched
- Filters out safety warnings across English, Hindi, Hinglish, Bengali and Banglish (such as "never share your OTP", "OTP kisi ko share na karein", or "ওটিপি কাউকে শেয়ার করবেন না") while still flagging scam demands that follow a contrast word like "but", "lekin", "लेकिन" or "কিন্তু"
- Flags suspicious links: raw IP addresses, punycode (`xn--`) domains, company lookalike domains with added words (such as `amazon-careers`), and `.xyz`, `.top`, `.click`, or `.buzz` domains
- Suggests a next step for each risk level (for High risk: do not reply or pay; if money was lost, call `1930` or report at `cybercrime.gov.in`)
- Includes a **Copy warning** button that copies the risk level, matched language patterns, reasons and next step (without copying the original message) so students can warn friends safely
- Includes sample buttons for fake English, genuine English, Hindi and Bengali messages
- Analyses messages in your browser without sending them to a server

## How it works
The rules in `src/analyzer.ts` check English messages for signs such as payment requests, requests for personal details and pressure to act fast. Each match adds points, up to 100. A score of 30 or more is Medium, and 60 or more is High.

`src/multilingual.ts` adds Unicode-safe rules and safety-warning filters for Hindi, Hinglish, Bengali and Banglish without relying on ASCII `\b` word boundaries (and normalising text to NFC for consistent Devanagari/Bengali matching).

`src/check.ts` wraps both analyzers with extra checks before showing the result:
- **Safety warning filtering:** removes safety warnings in English, Hindi, Hinglish, Bengali and Banglish before scoring, while keeping scam demands that follow contrast words in the same sentence.
- **Language pattern tracking:** deduplicates overlapping hits and reports which language patterns matched (`English`, `Hindi`, `Hinglish`, `Bengali`, `Banglish`).
- **Suspicious link detection:** flags raw IP addresses, punycode (`xn--`) domains, company lookalike domains with added words (such as `amazon-careers`), and `.xyz`, `.top`, `.click`, or `.buzz` domains.
- **Shareable warnings:** `formatWarning()` generates a plain-text warning containing the risk level, matched language patterns, reasons and next step — never the original message.
- **Risk levels and score cap:** caps scores at `100` (`30+` is Medium, `60+` is High) and returns a recommended next step for each level (for High risk, advising not to reply or pay and to call `1930` or report at `cybercrime.gov.in` if money was lost).

## Test
```bash
npm test
```

## Tech stack
TypeScript, Vite, HTML, CSS, deployed on Render

## Run locally
Requires Node.js 20 or higher.

```bash
git clone https://github.com/DRoy-005/offerguard.git
cd offerguard
npm install
npm test
npm run dev
```

## Project structure
```text
index.html          Page layout and sample buttons
src/main.ts         Buttons, copy warning, and results rendering
src/check.ts        Safety filtering, link checks, language tracking, warning formatter, next steps
src/analyzer.ts     English detection rules and scoring
src/multilingual.ts Hindi, Hinglish, Bengali, and Banglish rules and safety filters
src/check.test.ts   Unit tests
src/style.css       Design
```

## Limitations
- Main score is rule-based; the model is only a second opinion, trained on English job postings and not tested on chat messages
- Can miss scams or flag genuine messages
- A low score does not mean an offer is safe

## Future scope
- Improve model precision and test it on short messages
- Add support for more Indian languages


## Trained model
A Naive Bayes classifier trained on the EMSCAD job postings dataset (`scripts/train.ts`). On 3,199 held-out postings: 81% recall, 43% precision, F1 0.56. More than half of the postings it flagged were genuine, so it never changes the rule score.

## Disguised wording
Spaced or dotted letters, zero-width spaces and some zero-for-o swaps are normalised before checking.
