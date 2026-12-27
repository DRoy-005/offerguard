# OfferGuard
Checks job and internship messages for scam warning signs and explains each one.

## Run
    npm install
    npm run dev

## How it works
Weighted pattern rules in `src/analyzer.ts` (TypeScript, runs fully in the browser).

## Limits
English only; keyword rules can miss scams or flag genuine messages (e.g. "do not share your OTP").
