import { normalize } from "./normalize";
import { analyze, type Result } from "./analyzer";
import {
  analyzeMultilingual,
  stripMultilingualSafetyWarnings,
  type LanguagePattern,
  type SignalCategory,
} from "./multilingual";

export type { LanguagePattern } from "./multilingual";

export interface CheckHit {
  text: string;
  reason: string;
  language: LanguagePattern;
}

export interface CheckResult extends Result {
  hits: CheckHit[];
  languages: LanguagePattern[];
  nextStep: string;
}

const LANGUAGE_ORDER: LanguagePattern[] = [
  "English",
  "Hindi",
  "Hinglish",
  "Bengali",
  "Banglish",
];

const ENGLISH_RULE_META: Record<string, { category: SignalCategory | null; weight: number }> = {
  "Asks you to pay. Genuine employers do not charge candidates.": { category: "payment", weight: 45 },
  "Asks for money.": { category: "payment", weight: 45 },
  "Asks for sensitive personal or bank information.": { category: "sensitive", weight: 30 },
  "Uses a free email address instead of a company domain.": { category: null, weight: 20 },
  "Offers selection without a real hiring process.": { category: "no_interview", weight: 20 },
  "Pressures you to act quickly.": { category: "urgency", weight: 15 },
  "Promises unusually easy money.": { category: "easy_money", weight: 20 },
  "Uses a shortened or chat link that hides where it leads.": { category: null, weight: 20 },
  "Looks like an easy-money task offer.": { category: "easy_money", weight: 30 },
  "Moves you to a chat app or link. Check where it really goes.": { category: null, weight: 15 },
  "Uses bait wording common in scam messages.": { category: null, weight: 15 },
};

export const nextSteps: Record<Result["level"], string> = {
  Low: "No major red flags found. Still verify the sender on the company's official website before sharing personal details.",
  Medium: "Pause and verify before replying or clicking links. Visit the company's official careers site directly and confirm the offer there.",
  High: "Do not reply or pay. If money was lost, call 1930 or report at cybercrime.gov.in.",
};

interface LinkRule {
  test: (host: string) => boolean;
  weight: number;
  reason: string;
}

const SENSITIVE_TERM =
  "(?:otp|aadhaar|pan\\s+card|bank\\s+(?:account\\s+)?details|cvv|upi\\s+pin|pin|passwords?|credentials)";
const FEE_TERM =
  "(?:(?:registration|security|processing|training|verification|joining|application|enrol?ment|course|kit|laptop|certificate|refundable)\\s+(?:fees?|deposits?|charges?|amount)|(?:fees?|deposits?|charges?|money|payments?))";
const SAFETY_TARGET = `(?:${SENSITIVE_TERM}|${FEE_TERM})`;
const SAFETY_LIST_TAIL = `(?:,\\s*(?:(?:or|and)\\s+)?(?:your\\s+|any\\s+|a\\s+)?${SAFETY_TARGET})*`;
const CLAUSE_END = "(?=[.!?;,\\n।॥]|\\b(?:but|however)\\b|$)";

const safetyWarningPatterns: RegExp[] = [
  new RegExp(
    `\\b(?:never|do\\s+not|don't|dont)\\s+(?:ever\\s+)?(?:(?:share|disclose|reveal)\\s+or\\s+)?(?:share|disclose|reveal|give(?:\\s+out)?|provide|send|forward|hand\\s+over|ask\\s+(?:you\\s+)?for)\\b[^.!?;,\\n]{0,30}?\\b${SAFETY_TARGET}\\b${SAFETY_LIST_TAIL}[^.!?;,\\n]*?${CLAUSE_END}`,
    "gi",
  ),
  new RegExp(
    `\\b(?:never|do\\s+not|don't|dont|does\\s+not|doesn't|doesnt|will\\s+not|won't|wont|would\\s+never|will\\s+never)\\s+(?:ever\\s+)?(?:ask|request|demand|require|charge|collect)(?:\\s+(?:you|candidates?|applicants?|anyone|students?))?(?:\\s+(?:to\\s+pay(?:\\s+for)?|for|any|a))?(?:\\s+[^.!?;,\\n]{0,25}?)?(?:\\b${SAFETY_TARGET}\\b|(?<=\\bto\\s+)pay\\b)${SAFETY_LIST_TAIL}[^.!?;,\\n]*?${CLAUSE_END}`,
    "gi",
  ),
  new RegExp(
    `\\b(?:never|do\\s+not|don't|dont)\\s+(?:ever\\s+)?(?:pay|send|transfer|deposit)\\b[^.!?;,\\n]{0,25}?\\b${SAFETY_TARGET}\\b${SAFETY_LIST_TAIL}[^.!?;,\\n]*?${CLAUSE_END}`,
    "gi",
  ),
];

const BRAND_NAMES = [
  "amazon", "google", "microsoft", "apple", "meta", "facebook", "netflix",
  "paypal", "linkedin", "ibm", "oracle", "adobe", "nvidia", "cisco", "intel",
  "accenture", "deloitte", "capgemini", "cognizant", "infosys", "tcs", "wipro",
  "hcl", "techmahindra", "flipkart", "meesho", "myntra", "swiggy", "zomato",
  "uber", "ola", "paytm", "phonepe", "razorpay", "hdfc", "icici", "sbi", "axis",
  "kotak", "jio", "airtel", "byjus", "zoho", "salesforce", "stripe", "shopify",
  "walmart", "tesla", "samsung", "sony", "siemens", "ey", "kpmg", "pwc",
];

const ADDED_WORDS =
  "(?:careers?|jobs?|hiring|hr|offers?|portal|login|verify|verification|recruit(?:ing|ment)?|onboarding|apply|internships?|support|help|india|global|payroll|talent|security|update|account|rewards?|tasks?|work)";

const BRAND_GROUP = BRAND_NAMES.join("|");
const BRAND_LOOKALIKE = new RegExp(
  `(?:^|\\.)(?:${BRAND_GROUP})-[a-z0-9-]+(?:\\.|$)|(?:^|\\.)[a-z0-9-]+-(?:${BRAND_GROUP})(?:\\.|$)|(?:^|\\.)(?:${BRAND_GROUP})${ADDED_WORDS}(?:\\.|$)|(?:^|\\.)(?:${ADDED_WORDS})(?:${BRAND_GROUP})(?:\\.|$)`,
  "i",
);

const IPV4_HOST =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const PUNYCODE_HOST = /(?:^|\.)xn--[a-z0-9-]+/i;
const SUSPICIOUS_TLD = /\.(?:xyz|top|click|buzz)$/i;

const linkRules: LinkRule[] = [
  {
    test: (host) => IPV4_HOST.test(host),
    weight: 35,
    reason: "Uses a raw IP address instead of a normal company domain.",
  },
  {
    test: (host) => PUNYCODE_HOST.test(host),
    weight: 35,
    reason: "Uses a punycode (xn--) domain that can disguise lookalike characters.",
  },
  {
    test: (host) => BRAND_LOOKALIKE.test(host),
    weight: 35,
    reason: "Looks like a lookalike domain combining a company name with extra words.",
  },
  {
    test: (host) => SUSPICIOUS_TLD.test(host),
    weight: 30,
    reason: "Uses a high-risk domain ending (.xyz, .top, .click, or .buzz).",
  },
];

const LINK_CANDIDATE =
  /(?:https?:\/\/[^\s<>"{}|\\^`]+)|(?:(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]+)(?:\/[^\s<>"{}|\\^`]*)?)|(?:(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?::\d+)?(?:\/[^\s<>"{}|\\^`]*)?)/gi;

export function stripSafetyWarnings(message: string): string {
  let cleaned = message;
  for (const pattern of safetyWarningPatterns) {
    cleaned = cleaned.replace(pattern, " ");
  }
  return stripMultilingualSafetyWarnings(cleaned);
}

function extractHost(candidate: string): string | null {
  const withScheme = /^https?:\/\//i.test(candidate) ? candidate : `http://${candidate}`;
  try {
    return new URL(withScheme).hostname.toLowerCase();
  } catch {
    return null;
  }
}

export function formatWarning(result: CheckResult): string {
  const lines: string[] = [
    `OfferGuard Warning: ${result.level} risk (${result.score}/100)`,
  ];

  if (result.languages.length > 0) {
    lines.push(`Language patterns matched: ${result.languages.join(", ")}`);
  }

  const uniqueReasons = [...new Set(result.hits.map((hit) => hit.reason))];
  if (uniqueReasons.length > 0) {
    lines.push("Reasons:");
    for (const reason of uniqueReasons) {
      lines.push(`- ${reason}`);
    }
  } else {
    lines.push("Reasons: No major scam warning signs detected.");
  }

  lines.push(`Next step: ${result.nextStep}`);
  return lines.join("\n");
}

function spansOverlap(aStart: number, aEnd: number, bStart: number, bEnd: number): boolean {
  return aStart < bEnd && bStart < aEnd;
}

export function check(message: string): CheckResult {
  const cleaned = stripSafetyWarnings(normalize(message));
  const base = analyze(cleaned);
  const multiHits = analyzeMultilingual(cleaned);
  const hits: CheckHit[] = [];
  let score = 0;

  for (const hit of base.hits) {
    const meta = ENGLISH_RULE_META[hit.reason];
    const start = cleaned.indexOf(hit.text);
    const end = start >= 0 ? start + hit.text.length : -1;

    const overlappingMulti =
      meta?.category && start >= 0
        ? multiHits.find(
            (multi) =>
              multi.category === meta.category &&
              spansOverlap(start, end, multi.start, multi.end),
          )
        : undefined;

    if (overlappingMulti) {
      if (meta && meta.weight > overlappingMulti.weight) {
        overlappingMulti.weight = meta.weight;
      }
      continue;
    }

    score += meta ? meta.weight : 0;
    hits.push({ text: hit.text, reason: hit.reason, language: "English" });
  }

  for (const multi of multiHits) {
    score += multi.weight;
    hits.push({ text: multi.text, reason: multi.reason, language: multi.language });
  }

  const candidates = (cleaned.match(LINK_CANDIDATE) ?? []).map((raw) =>
    raw.replace(/[.,;:!?)]+$/, ""),
  );

  for (const rule of linkRules) {
    const matched = candidates.find((candidate) => {
      const host = extractHost(candidate);
      return host !== null && rule.test(host);
    });
    if (!matched) continue;
    score += rule.weight;
    hits.push({ text: matched, reason: rule.reason, language: "English" });
  }

  const matchedLanguages = new Set<LanguagePattern>(hits.map((hit) => hit.language));
  const languages = LANGUAGE_ORDER.filter((lang) => matchedLanguages.has(lang));

  score = Math.min(score, 100);
  const level: Result["level"] = score >= 60 ? "High" : score >= 30 ? "Medium" : "Low";
  return { score, level, hits, languages, nextStep: nextSteps[level] };
}
