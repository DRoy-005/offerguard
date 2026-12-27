# OfferGuard

Check a job or internship message for scam warning signs before you reply or pay.

**Live demo:** https://offerguard-ndez.onrender.com

## The problem
Students receive fake offers that ask for money or personal details, and they can look convincing.

## What it does
- Gives a risk score from 0 to 100 (Low, Medium or High)
- Highlights suspicious words and explains each warning
- Includes a fake and a genuine sample for quick testing
- Analyses messages in your browser without sending them to a server

## How it works
The rules in `src/analyzer.ts` look for signs such as payment requests, requests for personal details and pressure to act fast. Each match adds points, up to 100. A score of 30 or more is Medium, and 60 or more is High.

## Tech stack
TypeScript, Vite, HTML, CSS, deployed on Render

## Run locally
Requires Node.js 20 or higher.

```bash
git clone https://github.com/DRoy-005/offerguard.git
cd offerguard
npm install
npm run dev
```

## Project structure
```text
index.html        Page layout
src/main.ts       Buttons and results
src/analyzer.ts   Detection rules and scoring
src/style.css     Design
```

## Limitations
- Rule-based, not a trained machine learning model
- Works with English messages only
- Can miss scams or flag genuine messages
- A low score does not mean an offer is safe

## Future scope
- Train a classifier on a labelled dataset of job postings
- Check links and sender domains
- Support Hindi and Bengali
