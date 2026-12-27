import { modelOpinion } from "./model";
import { check as analyzeMessage, formatWarning } from "./check";
import "./style.css";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const input = $<HTMLTextAreaElement>("message");
const output = $("result");

const samples = {
  fake: "Congratulations! You are selected for a Data Entry Internship, no interview needed. Earn Rs 3000 per day. Pay a refundable deposit of Rs 999 within 2 hours. Send your Aadhaar to hr.careers@gmail.com",
  real: "Thank you for applying to our Software Intern role. Your first-round technical interview is scheduled for next Tuesday. Please confirm your availability through the candidate portal.",
  hindi: "बधाई हो! बिना किसी इंटरव्यू के आपका डेटा एंट्री इंटर्नशिप में सीधा चयन हो गया है। घर बैठे रोज़ ₹3000 कमाएं। सीट पक्की करने के लिए 2 घंटे के अंदर ₹999 रजिस्ट्रेशन फीस तुरंत जमा करें और अपना ओटीपी व आधार कार्ड विवरण भेजें।",
  bengali: "অভিনন্দন! কোনো ইন্টারভিউ ছাড়াই আপনার ডেটা এন্ট্রি ইন্টার্নশিপে সরাসরি সিলেকশন হয়ে গেছে। ঘরে বসে প্রতিদিন ₹3000 আয় করুন। সিট নিশ্চিত করতে 2 ঘণ্টার মধ্যে ₹999 রেজিস্ট্রেশন ফি এখনই পাঠান এবং আপনার ওটিপি ও আধার কার্ড তথ্য দিন।",
};

async function copyText(text: string): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall back to execCommand below.
    }
  }
  const helper = document.createElement("textarea");
  helper.value = text;
  helper.setAttribute("readonly", "");
  helper.style.position = "fixed";
  helper.style.opacity = "0";
  document.body.append(helper);
  helper.select();
  try {
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    helper.remove();
  }
}

function check(): void {
  output.replaceChildren();
  const add = (tag: string, text: string) => {
    const el = document.createElement(tag);
    el.textContent = text;
    output.append(el);
    return el;
  };
  if (!input.value.trim()) {
    delete output.dataset.level;
    add("p", "Paste a message first.");
    return;
  }
  const result = analyzeMessage(input.value);
  const { score, level, hits, languages, nextStep } = result;
  output.dataset.level = level;
  add("h2", score === 0 ? "No known warning signs" : `${level} risk: ${score}/100`);

  const copyRow = document.createElement("div");
  copyRow.className = "copy-row";
  const copyBtn = document.createElement("button");
  copyBtn.id = "copy-warning";
  copyBtn.type = "button";
  copyBtn.textContent = "Copy warning";
  const copyStatus = document.createElement("span");
  copyStatus.className = "copy-status";
  copyStatus.setAttribute("role", "status");
  copyBtn.addEventListener("click", async () => {
    const warning = formatWarning(result);
    const copied = await copyText(warning);
    copyStatus.textContent = copied ? "Warning copied!" : "Could not copy warning.";
  });
  copyRow.append(copyBtn, copyStatus);
  output.append(copyRow);

  if (languages.length > 0) {
    const patternsEl = document.createElement("p");
    patternsEl.className = "patterns";
    const patternsLabel = document.createElement("strong");
    patternsLabel.textContent = "Language patterns matched: ";
    patternsEl.append(patternsLabel);
    for (const lang of languages) {
      const chip = document.createElement("span");
      chip.className = "lang-chip";
      chip.textContent = lang;
      patternsEl.append(chip);
    }
    output.append(patternsEl);
  }

  const stepEl = add("p", ` ${nextStep}`);
  const label = document.createElement("strong");
  label.textContent = "Next step:";
  stepEl.prepend(label); const opinion = add("p", "Model: checking..."); modelOpinion(input.value).then((t) => { opinion.textContent = `Model second opinion: ${t}`; });
  for (const hit of hits) {
    const p = add("p", hit.reason);
    const head = document.createElement("div");
    head.className = "hit-head";
    const mark = document.createElement("mark");
    mark.textContent = hit.text;
    const tag = document.createElement("span");
    tag.className = "lang-tag";
    tag.textContent = hit.language;
    head.append(mark, tag);
    p.prepend(head);
  }
}

$("check").addEventListener("click", check);
for (const key of ["fake", "real", "hindi", "bengali"] as const) {
  $(key).addEventListener("click", () => { input.value = samples[key]; check(); });
}
