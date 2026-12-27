export interface Rule { pattern: RegExp; weight: number; reason: string }
export interface Result { score: number; level: "Low" | "Medium" | "High"; hits: { text: string; reason: string }[] }

const rules: Rule[] = [
  { pattern: /(registration|security|processing|training|verification)\s+(fee|deposit|charge|amount)|refundable\s+(fee|deposit|amount)/i, weight: 45, reason: "Asks you to pay. Genuine employers do not charge candidates." },
  { pattern: /\b(otp|aadhaar|pan card|bank (account )?details|cvv|upi pin)\b/i, weight: 30, reason: "Asks for sensitive personal or bank information." },
  { pattern: /[\w.+-]+@(gmail|yahoo|outlook|hotmail)\.com/i, weight: 20, reason: "Uses a free email address instead of a company domain." },
  { pattern: /no interview|without (any )?interview|direct(ly)? select(ed|ion)|you (have been|are) selected/i, weight: 20, reason: "Offers selection without a real hiring process." },
  { pattern: /within \d+ (hours?|minutes?)|urgent(ly)?|limited (seats|slots)|last chance|immediately/i, weight: 15, reason: "Pressures you to act quickly." },
  { pattern: /(earn|salary|income)[^.\n]{0,30}(per day|daily)|work only \d+.{0,5}hours?/i, weight: 20, reason: "Promises unusually easy money." },
  { pattern: /\b(bit\.ly|tinyurl\.com|t\.me|wa\.me)\/\S+/i, weight: 20, reason: "Uses a shortened or chat link that hides where it leads." },
  { pattern: /\b(pay|send|transfer|deposit)\b[^.\n]{0,30}(₹|\brs\.?|\binr\b|\$)\s?\d+|(₹|\brs\.?|\binr\b|\$)\s?[\d,]+[^.\n]{0,20}\b(fees?|deposit|charges?)\b|\b(joining|application|enrol?ment|course|kit|laptop|certificate)\s+(fee|charge|deposit)/i, weight: 45, reason: "Asks for money." },
  { pattern: /(₹|\brs\.?|\binr\b|\$)\s?[\d,]+\s*(\/|per |a |every )\s?(day|hour)|work from (home|mobile)|part[- ]time (job|work)|(like|rate|review)[^.\n]{0,20}(videos?|products?|hotels?)/i, weight: 30, reason: "Looks like an easy-money task offer." },
  { pattern: /(whatsapp|telegram)\b|click (here|the link|this link|below)|https?:\/\/\S+/i, weight: 15, reason: "Moves you to a chat app or link. Check where it really goes." },
  { pattern: /congratulations|shortlisted|no experience (needed|required)|guaranteed (job|placement|internship)/i, weight: 15, reason: "Uses bait wording common in scam messages." },
];

export function analyze(message: string): Result {
  const hits: Result["hits"] = [];
  let score = 0;
  for (const rule of rules) {
    const match = message.match(rule.pattern);
    if (!match) continue;
    score += rule.weight;
    hits.push({ text: match[0], reason: rule.reason });
  }
  score = Math.min(score, 100);
  const level = score >= 60 ? "High" : score >= 30 ? "Medium" : "Low";
  return { score, level, hits };
}
