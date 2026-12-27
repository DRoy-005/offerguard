import { readFileSync, writeFileSync, mkdirSync } from "node:fs";

function parseCsv(s: string): string[][] {
    const rows: string[][] = [];
    let row: string[] = [], cell = "", quoted = false;
    for (let i = 0; i < s.length; i++) {
        const c = s[i];
        if (quoted) {
            if (c !== '"') cell += c;
            else if (s[i + 1] === '"') { cell += '"'; i++; }
            else quoted = false;
        } else if (c === '"') quoted = true;
        else if (c === ",") { row.push(cell); cell = ""; }
        else if (c === "\n") { row.push(cell); rows.push(row); row = []; cell = ""; }
        else if (c !== "\r") cell += c;
    }
    if (cell || row.length) { row.push(cell); rows.push(row); }
    return rows;
}

const [head, ...rows] = parseCsv(readFileSync("data/fake_job_postings.csv", "utf8"));
const columns = ["title", "company_profile", "description", "requirements", "benefits"].map((c) => head.indexOf(c));
const label = head.indexOf("fraudulent");

const unique = new Map<string, number>();
for (const r of rows) {
    const text = columns.map((i) => r[i] ?? "").join(" ").toLowerCase().trim();
    if (text) unique.set(text, Number(r[label]));
}
const docs = [...unique].map(([text, y]) => ({ words: new Set(text.match(/[a-z]{3,}/g) ?? []), y }));

// Fixed-seed shuffle, so every run gives the same split.
let seed = 42;
for (let i = docs.length - 1; i > 0; i--) {
    seed = (seed * 16807) % 2147483647;
    const j = seed % (i + 1);
    [docs[i], docs[j]] = [docs[j], docs[i]];
}
const cut = Math.floor(docs.length * 0.8);
const train = docs.slice(0, cut), test = docs.slice(cut);

// Naive Bayes on word presence, with equal class priors because fake posts are rare.
const counts = [new Map<string, number>(), new Map<string, number>()];
const totals = [0, 0];
for (const d of train) for (const w of d.words) {
    counts[d.y].set(w, (counts[d.y].get(w) ?? 0) + 1);
    totals[d.y]++;
}
const vocab = [...new Set([...counts[0].keys(), ...counts[1].keys()])]
    .filter((w) => (counts[0].get(w) ?? 0) + (counts[1].get(w) ?? 0) >= 5);
const weights: Record<string, number> = {};
for (const w of vocab) {
    const p = (y: number) => ((counts[y].get(w) ?? 0) + 1) / (totals[y] + vocab.length);
    weights[w] = Number(Math.log(p(1) / p(0)).toFixed(3));
}

let tp = 0, fp = 0, fn = 0, tn = 0;
for (const d of test) {
    let sum = 0;
    for (const w of d.words) sum += weights[w] ?? 0;
    const guess = sum > 0 ? 1 : 0;
    if (guess && d.y) tp++; else if (guess) fp++; else if (d.y) fn++; else tn++;
}
const precision = tp / (tp + fp || 1), recall = tp / (tp + fn || 1);
const f1 = (2 * precision * recall) / (precision + recall || 1);
console.log({ train: train.length, test: test.length, precision, recall, f1, tp, fp, fn, tn });

mkdirSync("public", { recursive: true });
writeFileSync("public/model.json", JSON.stringify(weights));
console.log("Saved public/model.json");