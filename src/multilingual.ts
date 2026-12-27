export type LanguagePattern = "English" | "Hindi" | "Hinglish" | "Bengali" | "Banglish";
export type NativeOrRomanisedLanguage = Exclude<LanguagePattern, "English">;
export type SignalCategory =
  | "payment"
  | "sensitive"
  | "urgency"
  | "no_interview"
  | "easy_money";

export interface MultilingualRule {
  language: NativeOrRomanisedLanguage;
  category: SignalCategory;
  pattern: RegExp;
  weight: number;
  reason: string;
}

export interface MultilingualHit {
  text: string;
  reason: string;
  language: NativeOrRomanisedLanguage;
  category: SignalCategory;
  weight: number;
  start: number;
  end: number;
}

// Unicode-safe boundaries for Devanagari, Bengali, and mixed Latin/Indic text.
// Avoids `\b`, which only recognizes ASCII [A-Za-z0-9_].
const BOUNDARY_START = "(?<![\\p{L}\\p{N}\\p{M}])";
const BOUNDARY_END = "(?![\\p{L}\\p{N}\\p{M}])";

const uPhrase = (body: string, flags = "iu"): RegExp =>
  new RegExp(`${BOUNDARY_START}(?:${body})${BOUNDARY_END}`, flags);

const uGlobal = (body: string, flags = "giu"): RegExp =>
  new RegExp(body, flags);

// Clause boundary preventing safety-warning removal from swallowing a following scam demand.
const NO_BREAK_HI = "[^.!?;,\\n।॥]{0,35}?";
const NO_BREAK_BN = "[^.!?;,\\n।॥]{0,35}?";
const NO_BREAK_ROMAN = "[^.!?;,\\n]{0,35}?";

// Avoid letting `par` (which can mean "on" inside "WhatsApp par OTP mat bhejo") terminate
// early; contrast conjunctions explicitly stop a safety warning.
const CONTRAST_STOP =
  "(?:but|however|lekin|magar|kintu|parantu|balki|jabki|लेकिन|परंतु|परन्तु|मगर|किंतु|किन्तु|बल्कि|जबकि|কিন্তু|তবে|তবু|বরং|অথচ)";
const NOT_CONTRAST_GAP = (limit: number) =>
  `(?:(?!${BOUNDARY_START}${CONTRAST_STOP}${BOUNDARY_END})[^.!?;,\\n।॥]){0,${limit}}?`;

const HI_SENSITIVE_TERM =
  "(?:ओटीपी|ओ\\.टी\\.पी\\.?|आधार(?:\\s*(?:कार्ड|नंबर|संख्या))?|पैन(?:\\s*(?:कार्ड|नंबर))?|बैंक\\s*(?:खाता|अकाउंट|अकाउन्ट)?\\s*(?:डिटेल्स?|विवरण|नंबर|जानकारी|संख्या)|खाता\\s*(?:नंबर|संख्या|विवरण)|सीवीवी|यूपीआई\\s*पिन|एटीएम\\s*पिन|पिन(?:\\s*(?:नंबर|संख्या))?|आईएफएससी|पासवर्ड|निजी\\s*जानकारी|बैंक\\s*जानकारी|otp|aadhaar|aadhar|pan\\s*card|bank\\s*(?:account\\s*)?details?|cvv|upi\\s*pin|pin|password)";
const HI_FEE_TERM =
  "(?:(?:रजिस्ट्रेशन|पंजीकरण|सिक्योरिटी|प्रोसेसिंग|वेरिफिकेशन|ट्रेनिंग|जॉइनिंग|ज्वाइनिंग|एडवांस|आवेदन|किट|लैपटॉप|रिफंडेबल|वापसी\\s*योग्य|सुरक्षा|कोई\\s*(?:भी\\s*)?)\\s*(?:फीस|शुल्क|डिपॉ[जज़]िट|जमा\\s*राशि|राशि|रकम|पैसे|पैसा|पेमेंट)|फीस|शुल्क|डिपॉ[जज़]िट|पैसे|पैसा|रकम|राशि|पेमेंट|registration\\s*fee|security\\s*deposit|fees?|charges?|money)";
const HI_TARGET = `(?:${HI_SENSITIVE_TERM}|${HI_FEE_TERM})`;
const HI_TARGET_LIST = `${HI_TARGET}(?:\\s*(?:,|या|और|व|अथवा|तथा|and|or)\\s*(?:अपना|अपनी|अपने|कोई(?:\\s*भी)?|your|any)?\\s*${HI_TARGET})*`;
const HI_NEG_VERB =
  "(?:(?:शेयर|साझा|देने|बताने|भेजने|जमा\\s*करने|भरने|ट्रांसफर\\s*करने|मांगने|लेने|share|send|transfer|pay)\\s*)?(?:न|मत|नहीं|ना)\\s*(?:करें|करो|करना|बताएं|बताओ|बताइए|बताएँ|दें|दो|दीजिए|देना|भेजें|भेजो|भेजना|मांगते|मांगती|लेते|लेती|लगती|लगता|होगी|होता|चाहिए|करवाएं|करवाएँ)";

const HINGLISH_SENSITIVE_TERM =
  "(?:otp|o\\.t\\.p\\.?|aadhaar|aadhar(?:\\s*(?:card|number))?|pan\\s*card|bank\\s*(?:account\\s*)?(?:details?|info|jankari|vivaran|number)|khata\\s*(?:number|sankhya|details?)|account\\s*number|cvv|upi\\s*pin|atm\\s*pin|ifsc|pin|passwords?|credentials)";
const HINGLISH_FEE_TERM =
  "(?:(?:registration|security|processing|training|verification|joining|advance|kit|laptop|refundable|koi\\s*(?:bhi\\s*)?)\\s*(?:fees?|deposit|charges?|amount|paisa|paise|rashi|shulk|payment)|fees?|deposit|charges?|paisa|paise|rashi|shulk|money|payment)";
const HINGLISH_TARGET = `(?:${HINGLISH_SENSITIVE_TERM}|${HINGLISH_FEE_TERM})`;
const HINGLISH_TARGET_LIST = `${HINGLISH_TARGET}(?:\\s*(?:,|ya|aur|or|and)\\s*(?:apna|apni|apne|koi(?:\\s*bhi)?|your|any)?\\s*${HINGLISH_TARGET})*`;
const HINGLISH_NEG_VERB =
  "(?:(?:share|bhej|bata|de|dena|jama|bhar|transfer|pay|mang|maang|le|send|disclose)\\w*\\s+)?(?:na|mat|nahi|nahin|nhi)\\s*(?:karein|kare|karen|karo|karna|kariye|bhejein|bhejo|bhejna|batayein|batao|batana|bataye|dein|do|dena|dijiy?e|bharo|bharein|bharna|mangte|mangti|maangte|maangti|lete|leti|leta|lenge|lengi|chahiye|hoga|hogi|lagta|lagti|lagega|lagegi)(?:\\s*(?:hai|hain|h|chahiye))?";
const HINGLISH_PREFIX_NEG =
  "(?:kabhi(?:\\s+bhi)?\\s+(?:na|mat|nahi|nahin)|(?:na|mat|nahi)\\s+(?:share|bhejein|bhejo|batayein|batao|dein|do|jama|bharein|bharo|transfer|pay))";

const BN_SENSITIVE_TERM =
  "(?:ওটিপি|ও\\.টি\\.পি\\.?|আধার(?:\\s*(?:কার্ড|নম্বর|নাম্বার))?|প্যান(?:\\s*(?:কার্ড|নম্বর|নাম্বার))?|ব্যাং?ক(?:ের)?\\s*(?:অ্যাকাউন্ট|একাউন্ট)?\\s*(?:তথ্য|ডিটেইলস?|নম্বর|নাম্বার|বিবরণ)|ব্যাঙ্ক(?:ের)?\\s*(?:অ্যাকাউন্ট|একাউন্ট)?\\s*(?:তথ্য|ডিটেইলস?|নম্বর|নাম্বার|বিবরণ)|অ্যাকাউন্ট\\s*(?:নম্বর|নাম্বার|তথ্য)|একাউন্ট\\s*(?:নম্বর|নাম্বার|তথ্য)|সিভিভি|ইউপিআই\\s*পিন|এটিএম\\s*পিন|পিন(?:\\s*(?:নম্বর|নাম্বার))?|আইএফএসসি|পাসওয়ার্ড|গোপন\\s*তথ্য|ব্যক্তিগত\\s*তথ্য|otp|aadhaar|aadhar|pan\\s*card|bank\\s*(?:account\\s*)?details?|cvv|upi\\s*pin|pin|password)";
const BN_FEE_TERM =
  "(?:(?:রেজিস্ট্রেশন|নিবন্ধন|সিকিউরিটি|প্রসেসিং|ভেরিফিকেশন|ট্রেনিং|জয়েনিং|অ্যাডভান্স|আবেদন|কিট|ল্যাপটপ|রিফান্ডেবল|ফেরতযোগ্য|কোনো)\\s*(?:ফি|ফিস|ডিপোজিট|জমা|টাকা|অর্থ|পেমেন্ট)|ফি|ফিস|ডিপোজিট|জামানত|টাকা|টাকাপয়সা|অর্থ|পেমেন্ট|registration\\s*fee|security\\s*deposit|fees?|charges?|money)";
const BN_TARGET = `(?:${BN_SENSITIVE_TERM}|${BN_FEE_TERM})`;
const BN_TARGET_LIST = `${BN_TARGET}(?:\\s*(?:,|বা|ও|এবং|অথবা|or|and)\\s*(?:আপনার|তোমার|কোনো|your|any)?\\s*${BN_TARGET})*`;
const BN_NEG_VERB =
  "(?:(?:শেয়ার|পাঠানো|দেওয়া|বলা|জমা|ট্রান্সফার|পেমেন্ট|share|send|transfer|pay)\\s*)?(?:করবেন|করো|করুন|দেবেন|দিবেন|দাও|দিন|পাঠাবেন|পাঠাও|বলবেন|বলো|নিই|নেই|নেওয়া|নেবেন|চাই|চায়|লাগে|লাগবে|দিতে\\s*হবে|দরকার)\\s*(?:না|নয়|নেই)";

const BANGLISH_SENSITIVE_TERM =
  "(?:otp|o\\.t\\.p\\.?|aadhaar|aadhar(?:\\s*(?:card|number))?|pan\\s*card|bank\\s*(?:account\\s*)?(?:details?|info|tothyo|tottho|number|biboron)|account\\s*number|cvv|upi\\s*pin|atm\\s*pin|ifsc|pin|passwords?|credentials)";
const BANGLISH_FEE_TERM =
  "(?:(?:registration|security|processing|training|verification|joining|advance|kit|laptop|refundable|kono)\\s*(?:fees?|deposit|charges?|amount|taka|poisha|poysha|payment)|fees?|deposit|charges?|taka|poisha|poysha|money|payment)";
const BANGLISH_TARGET = `(?:${BANGLISH_SENSITIVE_TERM}|${BANGLISH_FEE_TERM})`;
const BANGLISH_TARGET_LIST = `${BANGLISH_TARGET}(?:\\s*(?:,|ba|o|ebong|or|and)\\s*(?:apnar|tomar|kono|your|any)?\\s*${BANGLISH_TARGET})*`;
const BANGLISH_NEG_VERB =
  "(?:(?:share|send|transfer|pay|joma|bol|de|dite|patha)\\w*\\s+)?(?:korben|koro|korun|korbo|korte|deben|diben|dao|din|pathaben|pathao|bolben|bolo|nei|ni|niye|neya|chai|chay|lagbe|lage|dorkar)\\s*(?:na|noi|noy|nei)";

const HI_LEAD =
  "(?:(?:कृपया|ध्यान\\s*रखें|याद\\s*रखें|चेतावनी|नोट|सावधान|हम|कंपनी|कोई\\s*भी|कभी(?:\\s*भी)?|अपना|अपनी|अपने|किसी(?:\\s*को(?:\\s*भी)?)?|(?:व्हाट्सएप|टेलीग्राम|फोन|कॉल|मैसेज|ईमेल|लिंक)\\s*(?:पर|में))\\s+){0,5}";
const HINGLISH_LEAD =
  "(?:(?:please|kripya|dhyan\\s*rakhein|yaad\\s*rakhein|note|reminder|warning|hum|company|koi\\s*bhi|kabhi(?:\\s*bhi)?|apna|apni|apne|kisi(?:\\s*(?:ko|se)(?:\\s*bhi)?)?|(?:whatsapp|telegram|phone|call|sms|message|email|chat|link)\\s+(?:par|pe|per|mein|me))\\s+){0,5}";
const BN_LEAD =
  "(?:(?:দয়া\\s*করে|অনুগ্রহ\\s*করে|মনে\\s*রাখবেন|সতর্কতা|নোট|আমরা|কোম্পানি|কোনো|কখনো|আপনার|তোমার|কাউকে|কারও\\s*সাথে|কারো\\s*সাথে|(?:হোয়াটসঅ্যাপ|টেলিগ্রাম|ফোন|কল|মেসেজ|ইমেইল|লিংক)(?:ে|এ|তে))\\s+){0,5}";
const BANGLISH_LEAD =
  "(?:(?:please|doya\\s*kore|mone\\s*rakhben|note|warning|amra|company|kono|kokhono|konodin|apnar|tomar|kauke|karo\\s*sathe|karor\\s*sathe|(?:whatsapp|telegram|phone|call|sms|message|email|chat|link)\\s*(?:e|te))\\s+){0,5}";

export const multilingualSafetyPatterns: RegExp[] = [
  // Hindi (Devanagari) SOV safety warnings
  uGlobal(
    `${BOUNDARY_START}${HI_LEAD}${HI_TARGET_LIST}${NOT_CONTRAST_GAP(45)}${HI_NEG_VERB}${BOUNDARY_END}`,
  ),
  // Hindi (Devanagari) verb-first warnings, e.g. "कभी साझा न करें अपना ओटीपी"
  uGlobal(
    `${BOUNDARY_START}${HI_NEG_VERB}${NO_BREAK_HI}${HI_TARGET_LIST}${BOUNDARY_END}`,
  ),
  // Hinglish SOV safety warnings, e.g. "OTP kisi ko share na karein"
  uGlobal(
    `${BOUNDARY_START}${HINGLISH_LEAD}${HINGLISH_TARGET_LIST}${NOT_CONTRAST_GAP(45)}${HINGLISH_NEG_VERB}${BOUNDARY_END}`,
  ),
  // Hinglish prefix-negated warnings, e.g. "kabhi bhi OTP share mat karo" / "mat bhejo apna OTP"
  uGlobal(
    `${BOUNDARY_START}${HINGLISH_PREFIX_NEG}${NO_BREAK_ROMAN}${HINGLISH_TARGET_LIST}(?:\\s+${HINGLISH_NEG_VERB})?${BOUNDARY_END}`,
  ),
  // Hinglish bare negated action, e.g. "never share OTP kisi ke saath" (covered by English too) and "kisi ko OTP na batana"
  uGlobal(
    `${BOUNDARY_START}(?:kisi(?:\\s*ko|\\s*ke\\s*saath)?|apna|apni|kabhi(?:\\s*bhi)?)\\s+${NOT_CONTRAST_GAP(20)}${HINGLISH_TARGET_LIST}${NOT_CONTRAST_GAP(30)}(?:na|mat|nahi|nahin)\\s+(?:share|bhejein|bhejo|batayein|batao|dein|do|dena|karein|karo|karna)${BOUNDARY_END}`,
  ),
  // Bengali SOV safety warnings, e.g. "ওটিপি কাউকে শেয়ার করবেন না"
  uGlobal(
    `${BOUNDARY_START}${BN_LEAD}${BN_TARGET_LIST}${NOT_CONTRAST_GAP(45)}${BN_NEG_VERB}${BOUNDARY_END}`,
  ),
  // Bengali negation-first warnings, e.g. "কখনো শেয়ার করবেন না আপনার ওটিপি"
  uGlobal(
    `${BOUNDARY_START}(?:কখনো|কখনও)\\s*${BN_NEG_VERB}${NO_BREAK_BN}${BN_TARGET_LIST}${BOUNDARY_END}`,
  ),
  // Banglish SOV safety warnings, e.g. "OTP kauke share korben na"
  uGlobal(
    `${BOUNDARY_START}${BANGLISH_LEAD}${BANGLISH_TARGET_LIST}${NOT_CONTRAST_GAP(45)}${BANGLISH_NEG_VERB}${BOUNDARY_END}`,
  ),
  // Banglish "never" / "kokhono" warnings
  uGlobal(
    `${BOUNDARY_START}(?:kokhono|konodin)\\s+${NOT_CONTRAST_GAP(20)}${BANGLISH_TARGET_LIST}${NOT_CONTRAST_GAP(30)}${BANGLISH_NEG_VERB}${BOUNDARY_END}`,
  ),
];

export function stripMultilingualSafetyWarnings(message: string): string {
  let cleaned = message.normalize("NFC");
  for (const pattern of multilingualSafetyPatterns) {
    cleaned = cleaned.replace(pattern, " ");
  }
  return cleaned;
}

const REASONS: Record<SignalCategory, string> = {
  payment: "Asks you to pay. Genuine employers do not charge candidates.",
  sensitive: "Asks for sensitive personal or bank information.",
  urgency: "Pressures you to act quickly.",
  no_interview: "Offers selection without a real hiring process.",
  easy_money: "Promises unusually easy money.",
};

const WEIGHTS: Record<SignalCategory, number> = {
  payment: 45,
  sensitive: 30,
  urgency: 15,
  no_interview: 20,
  easy_money: 25,
};

export const multilingualRules: MultilingualRule[] = [
  // --- Hindi (Devanagari) ---
  {
    language: "Hindi",
    category: "payment",
    weight: WEIGHTS.payment,
    reason: REASONS.payment,
    pattern: uPhrase(
      "(?:रजिस्ट्रेशन|पंजीकरण|सिक्योरिटी|प्रोसेसिंग|वेरिफिकेशन|ट्रेनिंग|जॉइनिंग|ज्वाइनिंग|एडवांस|आवेदन|किट|लैपटॉप|रिफंडेबल|वापसी\\s*योग्य|सुरक्षा)\\s*(?:फीस|शुल्क|डिपॉ[जज़]िट|जमा\\s*राशि|जमा|राशि|रकम|पेमेंट)" +
        "|(?:₹|रु\\.?|रुपये|रुपए|रुपया)\\s*[0-9०-९,]+[^.\\n।]{0,22}(?:भेजें|भेजो|जमा|देने|दें|दे|भुगतान|ट्रांसफर|पेमेंट|फीस|शुल्क|लगेंगे)" +
        "|(?:[0-9०-९,]+\\s*(?:रुपये|रुपए|रुपया|₹))[^.\\n।]{0,22}(?:भेजें|भेजो|जमा|भुगतान|ट्रांसफर|फीस|शुल्क|देना|लगेंगे)" +
        "|(?:फीस|शुल्क|पैसे|रकम|राशि|डिपॉ[जज़]िट|पेमेंट)[^.\\n।]{0,22}(?:भेजें|भेजो|जमा\\s*करें|जमा\\s*करो|भरें|भरो|ट्रांसफर\\s*करें|देना\\s*होगा|देने\\s*होंगे|अदा\\s*करें)" +
        "|(?:यूपीआई|गूगल\\s*पे|फोनपे|पेटीएम)\\s*(?:से|पर)\\s*(?:पैसे|राशि|फीस|[0-9०-९₹])",
    ),
  },
  {
    language: "Hindi",
    category: "sensitive",
    weight: WEIGHTS.sensitive,
    reason: REASONS.sensitive,
    pattern: uPhrase(
      "ओटीपी|ओ\\.टी\\.पी\\.?" +
        "|आधार(?:\\s*(?:कार्ड|नंबर|संख्या))?" +
        "|पैन\\s*(?:कार्ड|नंबर)" +
        "|बैंक\\s*(?:खाता|अकाउंट|अकाउन्ट)?\\s*(?:डिटेल्स?|विवरण|नंबर|जानकारी|संख्या)" +
        "|खाता\\s*(?:नंबर|संख्या|विवरण)" +
        "|सीवीवी|यूपीआई\\s*पिन|एटीएम\\s*पिन|आईएफएससी|पासवर्ड",
    ),
  },
  {
    language: "Hindi",
    category: "urgency",
    weight: WEIGHTS.urgency,
    reason: REASONS.urgency,
    pattern: uPhrase(
      "तुरंत|फौरन|फ़ौरन" +
        "|अभी\\s*(?:के\\s*अभी|भेजें|भुगतान|अप्लाई|रजिस्टर|जवाब|संपर्क)" +
        "|जल्दी\\s*(?:करें|करो|से|जवाब|भेजें|अप्लाई)" +
        "|सीमित\\s*(?:सीटें?|सीट|मौके|स्लॉट)" +
        "|आखिरी\\s*(?:मौका|अवसर|दिन)|अंतिम\\s*(?:मौका|अवसर|तिथि)" +
        "|[0-9०-९]+\\s*(?:घंटे|घंटों|घंटा|मिनट)\\s*(?:के\\s*अंदर|में)" +
        "|आज\\s*ही\\s*(?:जमा|भेजें|अप्लाई|जवाब|संपर्क|रजिस्टर)" +
        "|देर\\s*न\\s*करें|शीघ्र\\s*(?:भेजें|संपर्क|जवाब|भुगतान)",
    ),
  },
  {
    language: "Hindi",
    category: "no_interview",
    weight: WEIGHTS.no_interview,
    reason: REASONS.no_interview,
    pattern: uPhrase(
      "बिना\\s*(?:किसी\\s*)?(?:इंटरव्यू|साक्षात्कार)(?:\\s*के)?" +
        "|बगैर\\s*(?:किसी\\s*)?(?:इंटरव्यू|साक्षात्कार)" +
        "|इंटरव्यू\\s*(?:नहीं\\s*होगा|की\\s*जरूरत\\s*नहीं|देने\\s*की\\s*जरूरत\\s*नहीं)" +
        "|सीध[ाीे]\\s*(?:चयन|सिलेक्शन|नौकरी|जॉइनिंग|ज्वाइनिंग|भर्ती|ऑफर)" +
        "|डायरेक्ट\\s*(?:सिलेक्शन|जॉइनिंग|ज्वाइनिंग|भर्ती|नौकरी)" +
        "|आपका\\s*(?:चयन|सिलेक्शन)\\s*हो\\s*गया|आप\\s*चयनित\\s*हो\\s*गए" +
        "|पक्की\\s*नौकरी|गारंटीड?\\s*(?:नौकरी|जॉब|प्लेसमेंट|इंटर्नशिप)",
    ),
  },
  {
    language: "Hindi",
    category: "easy_money",
    weight: WEIGHTS.easy_money,
    reason: REASONS.easy_money,
    pattern: uPhrase(
      "(?:रोज़|रोज़ाना|रोज|रोजाना|प्रतिदिन|प्रति\\s*दिन|हर\\s*दिन|डेली)[^.\\n।]{0,30}(?:[0-9०-९₹]|हज़ार|हजार|कमा(?:एं|ओ|एँ|इए)|आय|रुपये|रुपए|इनकम)" +
        "|(?:₹|रु\\.?|रुपये|रुपए)?\\s*[0-9०-९,]+\\s*(?:रुपये|रुपए|₹)?\\s*(?:प्रति\\s*दिन|रोज़|रोज|रोजाना|हर\\s*दिन|प्रति\\s*घंटा|हर\\s*घंटे)" +
        "|घर\\s*बैठे[^.\\n।]{0,30}(?:कमा(?:एं|ओ|एँ|इए)|इनकम|आय|पैसे|[0-9०-९₹]|रुपये|रुपए|नौकरी|जॉब)" +
        "|आसान\\s*(?:काम|कमाई|तरीके\\s*से\\s*कमाई)|कम\\s*काम\\s*(?:ज्यादा|ज़्यादा)\\s*कमाई|बिना\\s*मेहनत" +
        "|(?:केवल|सिर्फ|सिर्फ़)\\s*[0-9०-९]+\\s*(?:घंटे|घंटा|मिनट)\\s*काम" +
        "|वीडियो\\s*लाइक|प्रोडक्ट\\s*रिव्यू|टास्क\\s*पूरा\\s*करके\\s*कमा",
    ),
  },

  // --- Hinglish (Romanised Hindi) ---
  {
    language: "Hinglish",
    category: "payment",
    weight: WEIGHTS.payment,
    reason: REASONS.payment,
    pattern: uPhrase(
      "(?:registration|security|processing|training|verification|joining|advance|kit|laptop|refundable)\\s*(?:paisa|paise|rashi|shulk)" +
        "|(?:fee|fees|paisa|paise|deposit|charge|rashi|shulk|payment|rs\\.?|inr|₹)[^.\\n!?;]{0,25}(?:bhejo|bhejein|bhej\\s*do|bhejna|jama\\s*karo|jama\\s*karein|jama\\s*karna|bharo|bharein|bharna|transfer\\s*karo|transfer\\s*karein|pay\\s*karo|pay\\s*karein|dena\\s*hoga|dene\\s*honge|lagte?\\s*hai|lagega)" +
        "|(?:bhejo|bhejein|jama\\s*karo|jama\\s*karein|bharo|bharein|transfer\\s*karo|transfer\\s*karein|pay\\s*karo|pay\\s*karein)[^.\\n!?;]{0,25}(?:₹|rs\\.?|inr|rupaye?|rupees?|paisa|paise|fee|fees|deposit|rashi|shulk)" +
        "|(?:pehle|abhi|turant)\\s*(?:₹|rs\\.?)?\\s*\\d+\\s*(?:rupaye?|rs|paisa|paise)?\\s*(?:jama|bhejo|bhejein|bharo|bharein|pay|transfer)" +
        "|(?:upi|gpay|phonepe|paytm)\\s*(?:pe|par|se)\\s*(?:paisa|paise|fee|fees|bhejo|bhejein|transfer|₹|rs\\.?\\s*\\d+)" +
        "|(?:deposit|fee|paisa|paise|rashi)[^.\\n!?;]{0,25}wapas\\s*mil",
    ),
  },
  {
    language: "Hinglish",
    category: "sensitive",
    weight: WEIGHTS.sensitive,
    reason: REASONS.sensitive,
    pattern: uPhrase(
      "(?:otp|aadhaar|aadhar|pan\\s*card|bank\\s*(?:account\\s*)?(?:details?|info|number|jankari|vivaran)|khata\\s*(?:number|sankhya|details?)|account\\s*number|cvv|upi\\s*pin|atm\\s*pin|ifsc|password)[^.\\n!?;]{0,25}(?:bhejo|bhejein|bhej\\s*do|batao|batayein|bata\\s*do|share\\s*karo|share\\s*karein|do|dein|dena|send\\s*karo|send\\s*karein|daalo|daalein)" +
        "|(?:apna|apni|apne|tumhara)\\s+(?:otp|aadhaar|aadhar|pan\\s*card|bank\\s*(?:account\\s*)?(?:details?|number)|khata\\s*number|cvv|upi\\s*pin|atm\\s*pin|password)" +
        "|aadhar(?:\\s*(?:card|number))?|khata\\s*(?:number|details?|sankhya)|bank\\s*jankari",
    ),
  },
  {
    language: "Hinglish",
    category: "urgency",
    weight: WEIGHTS.urgency,
    reason: REASONS.urgency,
    pattern: uPhrase(
      "turant|fauran|foran|fatafat|abhi\\s*ke\\s*abhi" +
        "|jaldi\\s*(?:karo|karein|bhejo|bhejein|apply|reply|register|sampark)" +
        "|aakhri\\s*(?:mauka|din|chance)|antim\\s*(?:mauka|tithi)" +
        "|(?:sirf|bas|agle)\\s*\\d+\\s*(?:ghante?|ghanton|minute|min)\\s*(?:mein|me|ke\\s*andar)" +
        "|\\d+\\s*(?:ghante?|ghanton|minute|min)\\s*(?:mein|me|ke\\s*andar)" +
        "|aaj\\s*hi\\s*(?:bhejo|bhejein|jama|apply|register|pay|confirm)" +
        "|der\\s*mat\\s*karo|der\\s*na\\s*karein",
    ),
  },
  {
    language: "Hinglish",
    category: "no_interview",
    weight: WEIGHTS.no_interview,
    reason: REASONS.no_interview,
    pattern: uPhrase(
      "(?:bina|bagair|bager)\\s*(?:kisi\\s*)?(?:interview|sakshatkar)(?:\\s*ke)?" +
        "|interview\\s*(?:nahi\\s*hoga|ki\\s*zarurat\\s*nahi|dene\\s*ki\\s*zarurat\\s*nahi)" +
        "|seedh[ae]\\s*(?:selection|joining|naukri|job|bharti|offer)" +
        "|sidh[ae]\\s*(?:selection|joining|naukri|job|bharti|offer)" +
        "|aapka\\s*selection\\s*ho\\s*gaya|aap\\s*select\\s*ho\\s*gaye" +
        "|pakki\\s*(?:naukri|job)|guaranteed?\\s*naukri",
    ),
  },
  {
    language: "Hinglish",
    category: "easy_money",
    weight: WEIGHTS.easy_money,
    reason: REASONS.easy_money,
    pattern: uPhrase(
      "(?:rozana|roz|roj|rojana|har\\s*din)[^.\\n!?;]{0,30}(?:₹|rs\\.?|\\d|hazaar|hazar|kamao|kamaein|kama\\s*sakte|kamai|income|rupaye?)" +
        "|(?:ghar\\s*baithe|ghar\\s*baithkar|ghar\\s*se\\s*baithe)[^.\\n!?;]{0,30}(?:kamao|kamaein|kama\\s*sakte|kamai|income|paisa|paise|₹|rs\\.?|\\d|job|naukri)" +
        "|(?:sirf|bas|keval)\\s*\\d+\\s*(?:ghante?|minute|min)\\s*(?:kaam|work)" +
        "|(?:aasan|asan)\\s*(?:kaam|kamai)|bina\\s*mehnat|kam\\s*kaam\\s*(?:zyada|jyada)\\s*(?:kamai|paisa|salary)" +
        "|video\\s*like\\s*karke|task\\s*(?:pura|complete)\\s*karke\\s*(?:kamao|kamaein|paise)",
    ),
  },

  // --- Bengali (Native Script) ---
  {
    language: "Bengali",
    category: "payment",
    weight: WEIGHTS.payment,
    reason: REASONS.payment,
    pattern: uPhrase(
      "(?:রেজিস্ট্রেশন|নিবন্ধন|সিকিউরিটি|প্রসেসিং|ভেরিফিকেশন|ট্রেনিং|জয়েনিং|অ্যাডভান্স|আবেদন|কিট|ল্যাপটপ|রিফান্ডেবল|ফেরতযোগ্য)\\s*(?:ফি|ফিস|ডিপোজিট|জমা|টাকা|অর্থ|পেমেন্ট)" +
        "|জামানত" +
        "|(?:₹|৳|টাকা|টাকাপয়সা|ফি|ফিস|ডিপোজিট|অর্থ|পেমেন্ট)[^.\\n।]{0,22}(?:পাঠান|পাঠাও|পাঠাতে\\s*হবে|দিন|দাও|দিতে\\s*হবে|জমা\\s*দিন|জমা\\s*দাও|জমা\\s*করুন|পেমেন্ট\\s*করুন|ট্রান্সফার\\s*করুন|পরিশোধ\\s*করুন|লাগবে)" +
        "|(?:₹|৳)?\\s*[0-9০-৯,]+\\s*(?:টাকা|₹|৳)[^.\\n।]{0,22}(?:পাঠান|পাঠাও|জমা|দিন|দাও|দিতে\\s*হবে|ফি|ডিপোজিট|পেমেন্ট|ট্রান্সফার|লাগবে)" +
        "|(?:বিকাশ|নগদ|রকেট|ইউপিআই|ফোনপে|গুগল\\s*পে)\\s*(?:এ|তে|য়ে|ে|নম্বরে|নাম্বারে|করে)?\\s*(?:টাকা|ফি|পাঠান|পাঠাও|[0-9০-৯₹৳])",
    ),
  },
  {
    language: "Bengali",
    category: "sensitive",
    weight: WEIGHTS.sensitive,
    reason: REASONS.sensitive,
    pattern: uPhrase(
      "ওটিপি|ও\\.টি\\.পি\\.?" +
        "|আধার(?:\\s*(?:কার্ড|নম্বর|নাম্বার))?" +
        "|প্যান\\s*(?:কার্ড|নম্বর|নাম্বার)" +
        "|ব্যাং?ক(?:ের)?\\s*(?:অ্যাকাউন্ট|একাউন্ট)?\\s*(?:তথ্য|ডিটেইলস?|নম্বর|নাম্বার|বিবরণ)" +
        "|ব্যাঙ্ক(?:ের)?\\s*(?:অ্যাকাউন্ট|একাউন্ট)?\\s*(?:তথ্য|ডিটেইলস?|নম্বর|নাম্বার|বিবরণ)" +
        "|অ্যাকাউন্ট\\s*(?:নম্বর|নাম্বার|তথ্য)|একাউন্ট\\s*(?:নম্বর|নাম্বার|তথ্য)" +
        "|সিভিভি|ইউপিআই\\s*পিন|এটিএম\\s*পিন|পিন\\s*(?:নম্বর|নাম্বার)|আইএফএসসি|পাসওয়ার্ড",
    ),
  },
  {
    language: "Bengali",
    category: "urgency",
    weight: WEIGHTS.urgency,
    reason: REASONS.urgency,
    pattern: uPhrase(
      "এখনই|এখনি|এক্ষুনি|অবিলম্বে" +
        "|তাড়াতাড়ি|দ্রুত\\s*(?:পাঠান|পাঠাও|জমা|আবেদন|উত্তর|রিপ্লাই|যোগাযোগ|নিশ্চিত|রেজিস্টার|করুন)" +
        "|জরুরি|জরুরী" +
        "|সীমিত\\s*(?:আসন|সিট|সুযোগ|স্লট)" +
        "|শেষ\\s*(?:সুযোগ|দিন|সময়|তারিখ)" +
        "|[0-9০-৯]+\\s*(?:ঘণ্টা|ঘন্টা|ঘণ্টার|ঘন্টার|মিনিট|মিনিটের)\\s*(?:মধ্যে|ভেতরে|ভিতরে)" +
        "|আজই\\s*(?:পাঠান|জমা|আবেদন|যোগাযোগ|রেজিস্টার|নিশ্চিত)" +
        "|দেরি\\s*করবেন\\s*না|দেরি\\s*করো\\s*না",
    ),
  },
  {
    language: "Bengali",
    category: "no_interview",
    weight: WEIGHTS.no_interview,
    reason: REASONS.no_interview,
    pattern: uPhrase(
      "(?:কোনো\\s*)?ইন্টারভিউ\\s*(?:ছাড়াই|ছাড়া|লাগবে\\s*না|হবে\\s*না|নেই|প্রয়োজন\\s*নেই)" +
        "|(?:কোনো\\s*)?সাক্ষাৎকার\\s*(?:ছাড়াই|ছাড়া|লাগবে\\s*না|হবে\\s*না)" +
        "|সরাসরি\\s*(?:নির্বাচন|সিলেকশন|নিয়োগ|চাকরি|জয়েনিং|অফার|ইন্টার্নশিপ)" +
        "|ডাইরেক্ট\\s*(?:সিলেকশন|নিয়োগ|জয়েনিং|চাকরি)" +
        "|আপনি\\s*নির্বাচিত\\s*হয়েছেন|আপনার\\s*সিলেকশন\\s*হয়ে\\s*গেছে" +
        "|নিশ্চিত\\s*(?:চাকরি|নিয়োগ|প্লেসমেন্ট)|গ্যারান্টিড?\\s*(?:চাকরি|জব|প্লেসমেন্ট|ইন্টার্নশিপ)",
    ),
  },
  {
    language: "Bengali",
    category: "easy_money",
    weight: WEIGHTS.easy_money,
    reason: REASONS.easy_money,
    pattern: uPhrase(
      "(?:প্রতিদিন|রোজ|দৈনিক|প্রতি\\s*ঘণ্টা|প্রতি\\s*ঘন্টা)[^.\\n।]{0,30}(?:[0-9০-৯₹৳]|হাজার|আয়|উপার্জন|টাকা|ইনকাম|কামান|কমাও)" +
        "|(?:₹|৳|টাকা)?\\s*[0-9০-৯,]+\\s*(?:টাকা|₹|৳)?\\s*(?:প্রতিদিন|রোজ|দৈনিক|প্রতি\\s*ঘণ্টায়?|প্রতি\\s*ঘন্টায়?|প্রতি\\s*দিন)" +
        "|(?:ঘরে|বাড়ি)\\s*বসে[^.\\n।]{0,30}(?:আয়|উপার্জন|টাকা|ইনকাম|কামান|কমাও|[0-9০-৯₹৳]|চাকরি|জব)" +
        "|সহজ\\s*(?:কাজ|আয়|উপার্জন|ইনকাম)|পরিশ্রম\\s*ছাড়া|কোনো?\\s*কাজ\\s*ছাড়া" +
        "|(?:মাত্র|শুধু)\\s*[0-9০-৯]+\\s*(?:ঘণ্টা|ঘন্টা|মিনিট)\\s*কাজ" +
        "|ভিডিও\\s*লাইক|প্রোডাক্ট\\s*রিভিউ|টাস্ক\\s*(?:পূরণ|সম্পূর্ণ|কমপ্লিট)\\s*করে\\s*(?:আয়|টাকা|ইনকাম)",
    ),
  },

  // --- Banglish (Romanised Bengali) ---
  {
    language: "Banglish",
    category: "payment",
    weight: WEIGHTS.payment,
    reason: REASONS.payment,
    pattern: uPhrase(
      "(?:registration|security|processing|training|verification|joining|advance|kit|laptop|refundable)\\s*(?:taka|poisha|poysha|joma)" +
        "|(?:fee|fees|taka|deposit|charge|payment|rs\\.?|inr|₹|৳)[^.\\n!?;]{0,25}(?:pathao|pathan|joma\\s*din|joma\\s*dao|joma\\s*korun|joma\\s*koro|dite\\s*hobe|lagbe|din|dao|transfer\\s*korun|pay\\s*korun|pay\\s*koro)" +
        "|(?:pathao|pathan|joma\\s*din|joma\\s*dao|joma\\s*korun|din|dao|transfer\\s*korun|pay\\s*korun)[^.\\n!?;]{0,25}(?:₹|৳|rs\\.?|inr|taka|fee|fees|deposit|poisha|poysha)" +
        "|(?:bkash|nagad|rocket|upi|gpay|phonepe)\\s*(?:e|te|diye|number\\s*e)?\\s*(?:taka|fee|pathao|pathan|joma|₹|৳|\\d)" +
        "|(?:taka|fee|deposit)[^.\\n!?;]{0,20}(?:ferot|pherot)\\s*(?:paben|dewa\\s*hobe|hobe)",
    ),
  },
  {
    language: "Banglish",
    category: "sensitive",
    weight: WEIGHTS.sensitive,
    reason: REASONS.sensitive,
    pattern: uPhrase(
      "(?:otp|aadhaar|aadhar|pan\\s*card|bank\\s*(?:account\\s*)?(?:details?|info|tothyo|tottho|number|biboron)|account\\s*number|cvv|upi\\s*pin|atm\\s*pin|ifsc|password)[^.\\n!?;]{0,25}(?:pathao|pathan|din|dao|deben|share\\s*korun|share\\s*koro|bolun|bolo|janan|send\\s*korun|send\\s*koro)" +
        "|(?:apnar|tomar)\\s+(?:otp|aadhaar|aadhar|pan\\s*card|bank\\s*(?:account\\s*)?(?:details?|number|tothyo|tottho)|account\\s*number|cvv|upi\\s*pin|atm\\s*pin|password)" +
        "|bank(?:er)?\\s*(?:tothyo|tottho|biboron)",
    ),
  },
  {
    language: "Banglish",
    category: "urgency",
    weight: WEIGHTS.urgency,
    reason: REASONS.urgency,
    pattern: uPhrase(
      "ekhoni|ekhuni|taratari|joruri" +
        "|druto\\s*(?:pathao|pathan|joma|apply|reply|jogajog|confirm|korun)" +
        "|(?:shesh|shes)\\s*(?:sujog|din|tarikh|somoy)" +
        "|simito\\s*(?:seat|ason|sujog|slot)" +
        "|\\d+\\s*(?:ghonta|ghontar|minute|min)\\s*(?:er\\s*moddhe|moddhe|bhitore|vitore)" +
        "|ajkei\\s*(?:pathao|pathan|joma|apply|confirm|jogajog)" +
        "|deri\\s*korben\\s*na|deri\\s*koro\\s*na",
    ),
  },
  {
    language: "Banglish",
    category: "no_interview",
    weight: WEIGHTS.no_interview,
    reason: REASONS.no_interview,
    pattern: uPhrase(
      "(?:kono\\s*)?interview\\s*(?:charai|chara|chharai|chhara|lagbe\\s*na|hobe\\s*na|nei|dite\\s*hobe\\s*na)" +
        "|sorasori\\s*(?:selection|niyog|chakri|joining|offer|job)" +
        "|apni\\s*(?:select|nirbachito)\\s*hoyechen|apnar\\s*selection\\s*hoye\\s*geche" +
        "|nishchit\\s*(?:chakri|job|niyog)|guaranteed?\\s*chakri",
    ),
  },
  {
    language: "Banglish",
    category: "easy_money",
    weight: WEIGHTS.easy_money,
    reason: REASONS.easy_money,
    pattern: uPhrase(
      "(?:protidin|roj|doinik)[^.\\n!?;]{0,30}(?:₹|৳|rs\\.?|\\d|hajar|hazaar|taka|aay|ay|income|uparjon|kamano|kamate|kaman)" +
        "|(?:ghore\\s*boshe|ghore\\s*bose|bari\\s*boshe|bari\\s*bose)[^.\\n!?;]{0,30}(?:aay|ay|income|taka|uparjon|kaman|kamate|kamano|₹|৳|rs\\.?|\\d|chakri|job)" +
        "|(?:sohoj|shohoj)\\s*(?:kaj|aay|ay|income)|porishrom\\s*chara|kono\\s*kaj\\s*chara" +
        "|(?:matro|shudhu)\\s*\\d+\\s*(?:ghonta|minute|min)\\s*kaj" +
        "|video\\s*like\\s*kore|task\\s*(?:complete|puro)\\s*kore\\s*(?:aay|ay|taka|income)",
    ),
  },
];

export function analyzeMultilingual(message: string): MultilingualHit[] {
  const normalized = message.normalize("NFC");
  const hits: MultilingualHit[] = [];
  for (const rule of multilingualRules) {
    const match = normalized.match(rule.pattern);
    if (!match || match.index === undefined) continue;
    hits.push({
      text: match[0],
      reason: rule.reason,
      language: rule.language,
      category: rule.category,
      weight: rule.weight,
      start: match.index,
      end: match.index + match[0].length,
    });
  }
  return hits;
}
