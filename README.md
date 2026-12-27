# OfferGuard

Check a job or internship message for scam warning signs before you reply or pay.

**Live demo:** https://offerguard-ndez.onrender.com

## The problem
Students receive fake offers that ask for money or personal details, and they can look convincing.

## What it does
- Gives a risk score from 0 to 100 (Low, Medium or High)
- Highlights suspicious words and explains each warning
- Filters out safety warnings (like "never share your OTP" or "we will never ask you to pay") while still flagging scam demands that follow "but" in the same sentence
- Flags suspicious links: raw IP addresses, punycode (`xn--`) domains, company lookalike domains with added words (such as `amazon-careers`), and `.xyz`, `.top`, `.click`, or `.buzz` domains
- Suggests a next step for each risk level (for High risk: do not reply or pay; if money was lost, call `1930` or report at `cybercrime.gov.in`)
- Includes a fake and a genuine sample for quick testing
- Analyses messages in your browser without sending them to a server

## How it works
The rules in `src/analyzer.ts` look for signs such as payment requests, requests for personal details and pressure to act fast. Each match adds points, up to 100. A score of 30 or more is Medium, and 60 or more is High.

`src/check.ts` wraps `analyze()` with extra checks before showing the result:
- **Safety warning filtering:** removes warnings like "never share your OTP" or "we will never ask you to pay" before scoring, while keeping any scam demand that follows "but" in the same sentence.
- **Suspicious link detection:** flags raw IP addresses, punycode (`xn--`) domains, company lookalike domains with added words (such as `amazon-careers`), and `.xyz`, `.top`, `.click`, or `.buzz` domains.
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
index.html        Page layout
src/main.ts       Buttons and results
src/check.ts      Safety filtering, link checks, next steps
src/analyzer.ts   Detection rules and scoring
src/check.test.ts Unit tests
src/style.css     Design
```

## Limitations
- Rule-based, not a trained machine learning model
- Works with English messages only
- Can miss scams or flag genuine messages
- A low score does not mean an offer is safe

## Future scope
- Train a classifier on a labelled dataset of job postings
- Support Hindi and Bengali
