import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { check, formatWarning, nextSteps } from "./check";

describe("check", () => {
  it("flags a payment scam as High risk, caps score at 100, and returns urgent next steps", () => {
    const message =
      "Congratulations! You are selected for a Data Entry Internship, no interview needed. " +
      "Earn Rs 3000 per day. Pay a refundable deposit of Rs 999 within 2 hours. " +
      "Send your Aadhaar to hr.careers@gmail.com";

    const result = check(message);

    assert.equal(result.level, "High");
    assert.equal(result.score, 100);
    assert.ok(result.hits.length > 0);
    assert.deepEqual(result.languages, ["English"]);
    assert.equal(result.nextStep, nextSteps.High);
    assert.match(result.nextStep, /do not reply or pay/i);
    assert.match(result.nextStep, /1930/);
    assert.match(result.nextStep, /cybercrime\.gov\.in/i);
  });

  it("treats a normal interview message as Low risk with no hits", () => {
    const message =
      "Thank you for applying to our Software Intern role. " +
      "Your first-round technical interview is scheduled for next Tuesday. " +
      "Please confirm your availability through the candidate portal.";

    const result = check(message);

    assert.equal(result.level, "Low");
    assert.equal(result.score, 0);
    assert.deepEqual(result.hits, []);
    assert.deepEqual(result.languages, []);
    assert.equal(result.nextStep, nextSteps.Low);
  });

  it("ignores OTP and fee safety warnings", () => {
    const otpWarning =
      "Reminder: never share your OTP with anyone. Your interview is scheduled for Friday.";
    const otpResult = check(otpWarning);
    assert.equal(otpResult.level, "Low");
    assert.equal(otpResult.score, 0);
    assert.deepEqual(otpResult.hits, []);

    const feeWarning =
      "Please note that we will never ask you to pay a registration fee or security deposit. " +
      "Do not share your OTP, CVV, or bank account details.";
    const feeResult = check(feeWarning);
    assert.equal(feeResult.level, "Low");
    assert.equal(feeResult.score, 0);
    assert.deepEqual(feeResult.hits, []);
  });

  it("still flags scam demands following 'but' after a safety warning", () => {
    const feeAfterBut =
      "We will never ask you to pay a registration fee, but pay a refundable deposit of Rs 999 within 2 hours.";
    const feeResult = check(feeAfterBut);
    assert.equal(feeResult.level, "High");
    assert.ok(feeResult.score >= 60);
    assert.ok(feeResult.hits.some((hit) => /refundable deposit/i.test(hit.text)));

    const otpAfterBut =
      "Never share your OTP with anyone, but send your OTP to confirm your seat.";
    const otpResult = check(otpAfterBut);
    assert.equal(otpResult.level, "Medium");
    assert.ok(otpResult.score >= 30);
    assert.ok(otpResult.hits.some((hit) => /otp/i.test(hit.text)));
  });

  it("flags lookalike links and other suspicious URLs", () => {
    const lookalike = check("Apply now at https://amazon-careers.com/jobs");
    assert.equal(lookalike.level, "Medium");
    assert.ok(lookalike.hits.some((hit) => /lookalike/i.test(hit.reason)));
    assert.equal(lookalike.nextStep, nextSteps.Medium);

    const lookalikeTld = check("Complete your application at https://amazon-careers.xyz/offer");
    assert.equal(lookalikeTld.level, "High");
    assert.ok(lookalikeTld.hits.some((hit) => /lookalike/i.test(hit.reason)));
    assert.ok(lookalikeTld.hits.some((hit) => /\.xyz/i.test(hit.reason)));

    const rawIp = check("Verify your details at http://192.168.1.1/login");
    assert.equal(rawIp.level, "Medium");
    assert.ok(rawIp.hits.some((hit) => /ip address/i.test(hit.reason)));

    const punycode = check("Sign in at https://xn--pple-43d.com/apply");
    assert.equal(punycode.level, "Medium");
    assert.ok(punycode.hits.some((hit) => /xn--/i.test(hit.reason)));

    const suspiciousTlds = [
      "https://jobs-portal.top/apply",
      "https://hiring-now.click/form",
      "https://campus-drive.buzz/register",
    ];
    for (const url of suspiciousTlds) {
      const result = check(`Open ${url}`);
      assert.equal(result.level, "Medium", `expected Medium for ${url}`);
      assert.ok(result.hits.some((hit) => /\.xyz|\.top|\.click|\.buzz/i.test(hit.reason)));
    }

    const official = check("View the role on https://careers.amazon.com/en/jobs");
    assert.equal(official.level, "Low");
    assert.ok(!official.hits.some((hit) => /lookalike/i.test(hit.reason)));
  });

  it("exports next-step messages for every risk level", () => {
    assert.ok(nextSteps.Low.length > 0);
    assert.ok(nextSteps.Medium.length > 0);
    assert.ok(nextSteps.High.length > 0);
  });

  it("flags Hindi (Devanagari) scams across all categories without relying on \\b", () => {
    const scam =
      "बधाई हो! बिना किसी इंटरव्यू के आपका डेटा एंट्री इंटर्नशिप में सीधा चयन हो गया है। " +
      "घर बैठे रोज़ ₹3000 कमाएं। सीट पक्की करने के लिए 2 घंटे के अंदर ₹999 रजिस्ट्रेशन फीस तुरंत जमा करें " +
      "और अपना ओटीपी व आधार कार्ड विवरण भेजें।";

    const result = check(scam);
    assert.equal(result.level, "High");
    assert.equal(result.score, 100);
    assert.deepEqual(result.languages, ["Hindi"]);
    assert.ok(result.hits.some((h) => /pay/i.test(h.reason)));
    assert.ok(result.hits.some((h) => /sensitive/i.test(h.reason)));
    assert.ok(result.hits.some((h) => /quickly/i.test(h.reason)));
    assert.ok(result.hits.some((h) => /without a real hiring process/i.test(h.reason)));
    assert.ok(result.hits.some((h) => /easy money/i.test(h.reason)));

    const otpOnly = check("कृपया अपना ओटीपी।");
    assert.equal(otpOnly.level, "Medium");
    assert.deepEqual(otpOnly.languages, ["Hindi"]);

    const devanagariDigits = check("५०० रुपये तुरंत जमा करें।");
    assert.equal(devanagariDigits.level, "High");
    assert.deepEqual(devanagariDigits.languages, ["Hindi"]);
  });

  it("flags Hinglish (romanised Hindi) scams across all categories", () => {
    const scam =
      "Badhai ho! Bina kisi interview ke aapka selection ho gaya. " +
      "Ghar baithe roz ₹3000 kamao. Turant ₹999 registration fee bharo " +
      "aur apna OTP, aadhar card bhejo.";

    const result = check(scam);
    assert.equal(result.level, "High");
    assert.equal(result.score, 100);
    assert.deepEqual(result.languages, ["Hinglish"]);
    assert.ok(result.hits.length >= 5);
  });

  it("flags Bengali (native script) scams across all categories including decomposed Unicode", () => {
    const scam =
      "অভিনন্দন! কোনো ইন্টারভিউ ছাড়াই আপনার ডেটা এন্ট্রি ইন্টার্নশিপে সরাসরি সিলেকশন হয়ে গেছে। " +
      "ঘরে বসে প্রতিদিন ₹3000 আয় করুন। সিট নিশ্চিত করতে 2 ঘণ্টার মধ্যে ₹999 রেজিস্ট্রেশন ফি এখনই পাঠান " +
      "এবং আপনার ওটিপি ও আধার কার্ড তথ্য দিন।";

    const result = check(scam);
    assert.equal(result.level, "High");
    assert.equal(result.score, 100);
    assert.deepEqual(result.languages, ["Bengali"]);
    assert.ok(result.hits.some((h) => /pay/i.test(h.reason)));
    assert.ok(result.hits.some((h) => /sensitive/i.test(h.reason)));
    assert.ok(result.hits.some((h) => /quickly/i.test(h.reason)));
    assert.ok(result.hits.some((h) => /without a real hiring process/i.test(h.reason)));
    assert.ok(result.hits.some((h) => /easy money/i.test(h.reason)));

    // Decomposed য় (U+09AF U+09BC) and Bengali numerals ৫০০
    const decomposed = "ঘরে বসে প্রতিদিন ৫০০ টাকা আ\u09AF\u09BC করুন এবং ওটিপি দিন।";
    const decomposedResult = check(decomposed);
    assert.ok(decomposedResult.score >= 55);
    assert.deepEqual(decomposedResult.languages, ["Bengali"]);
  });

  it("flags Banglish (romanised Bengali) scams across all categories", () => {
    const scam =
      "Interview charai apnar selection hoye geche! " +
      "Ghore boshe protidin 3000 taka aay korun. " +
      "Ekhoni 999 taka registration fee pathao ebong apnar OTP o bank er tothyo din.";

    const result = check(scam);
    assert.equal(result.level, "High");
    assert.equal(result.score, 100);
    assert.deepEqual(result.languages, ["Banglish"]);
    assert.ok(result.hits.length >= 5);
  });

  it("treats genuine Hindi, Hinglish, Bengali, and Banglish messages as Low risk", () => {
    const genuineMessages = [
      "सॉफ्टवेयर इंटर्न पद के लिए आवेदन करने के लिए धन्यवाद। आपका पहला तकनीकी इंटरव्यू मंगलवार को निर्धारित है।",
      "Software intern role ke liye apply karne ke liye shukriya. Aapka pehla technical interview agle Tuesday ko hai.",
      "সফটওয়্যার ইন্টার্ন পদের জন্য আবেদন করার জন্য ধন্যবাদ। আপনার প্রথম ইন্টারভিউ আগামী মঙ্গলবার নির্ধারিত হয়েছে।",
      "Software intern er jonno apply korar jonno dhonyobad. Apnar prothom technical interview agami Tuesday hobe.",
    ];

    for (const msg of genuineMessages) {
      const result = check(msg);
      assert.equal(result.level, "Low", `expected Low for genuine message: ${msg}`);
      assert.equal(result.score, 0, `expected score 0 for genuine message: ${msg}`);
      assert.deepEqual(result.hits, [], `expected no hits for genuine message: ${msg}`);
      assert.deepEqual(result.languages, [], `expected no languages for genuine message: ${msg}`);
    }
  });

  it("does not flag safety warnings in Hindi, Hinglish, Bengali, or Banglish", () => {
    const warnings = [
      "OTP kisi ko share na karein",
      "Kisi ko bhi apna OTP, Aadhaar ya bank details mat batayein.",
      "Hum kabhi bhi registration fee ya security deposit nahi lete.",
      "WhatsApp par OTP share na karein.",
      "अपना ओटीपी, आधार या बैंक विवरण किसी के साथ साझा न करें।",
      "हम कभी भी रजिस्ट्रेशन फीस या पैसे नहीं मांगते।",
      "ওটিপি বা ব্যাংক তথ্য কখনো কাউকে শেয়ার করবেন না।",
      "আমরা কখনো কোনো রেজিস্ট্রেশন ফি বা টাকা চাই না।",
      "OTP kauke share korben na.",
      "Kono registration fee ba taka konodin deben na.",
    ];

    for (const msg of warnings) {
      const result = check(msg);
      assert.equal(result.level, "Low", `expected Low for safety warning: ${msg}`);
      assert.equal(result.score, 0, `expected score 0 for safety warning: ${msg}`);
      assert.deepEqual(result.hits, [], `expected no hits for safety warning: ${msg}`);
      assert.deepEqual(result.languages, [], `expected no languages for safety warning: ${msg}`);
    }
  });

  it("still flags scam demands after contrast words following Hindi/Bengali safety warnings", () => {
    const hinglish = check(
      "OTP kisi ko share na karein, lekin apna OTP abhi bhejo.",
    );
    assert.equal(hinglish.level, "Medium");
    assert.deepEqual(hinglish.languages, ["Hinglish"]);

    const hinglishNoComma = check(
      "OTP kisi ko share na karein par abhi OTP bhejo.",
    );
    assert.equal(hinglishNoComma.level, "Medium");
    assert.deepEqual(hinglishNoComma.languages, ["Hinglish"]);

    const hindi = check(
      "ओटीपी किसी को न बताएं, लेकिन सीट पक्की करने के लिए ₹500 रजिस्ट्रेशन फीस तुरंत भेजें।",
    );
    assert.equal(hindi.level, "High");
    assert.deepEqual(hindi.languages, ["Hindi"]);

    const bengali = check(
      "ওটিপি কাউকে বলবেন না, কিন্তু ₹500 রেজিস্ট্রেশন ফি এখনই পাঠান।",
    );
    assert.equal(bengali.level, "High");
    assert.deepEqual(bengali.languages, ["Bengali"]);

    const banglish = check(
      "OTP kauke share korben na, tobe ekhoni 500 taka pathao.",
    );
    assert.equal(banglish.level, "High");
    assert.deepEqual(banglish.languages, ["Banglish"]);

    const whatsappStillFlagged = check(
      "WhatsApp par ₹500 bhejo, OTP kisi ko share na karein.",
    );
    assert.equal(whatsappStillFlagged.level, "High");
    assert.ok(whatsappStillFlagged.hits.some((h) => /whatsapp/i.test(h.text)));
  });

  it("reports multiple matched languages in mixed-language scam messages", () => {
    const mixed = check(
      "Congratulations! You are selected. Turant ₹500 bhejo!",
    );
    assert.equal(mixed.level, "High");
    assert.deepEqual(mixed.languages, ["English", "Hinglish"]);
  });

  it("formats a shareable warning without copying the original message", () => {
    const secretMessage =
      "MyName123 secret-token-xyz: Turant ₹999 registration fee bharo aur apna OTP bhejo!";
    const result = check(secretMessage);
    const warning = formatWarning(result);

    assert.match(warning, /High risk \(90\/100\)/);
    assert.match(warning, /Language patterns matched: Hinglish/);
    assert.match(warning, /Asks you to pay/);
    assert.match(warning, /Asks for sensitive personal or bank information/);
    assert.match(warning, /Pressures you to act quickly/);
    assert.match(warning, /Next step:/);
    assert.match(warning, /1930/);
    assert.ok(!warning.includes(secretMessage));
    assert.ok(!warning.includes("MyName123"));
    assert.ok(!warning.includes("secret-token-xyz"));
    assert.ok(!warning.includes("₹999"));
  });
});
