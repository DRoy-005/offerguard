import { check as analyzeMessage } from "./check";
import "./style.css";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const input = $<HTMLTextAreaElement>("message");
const output = $("result");

const samples = {
  fake: "Congratulations! You are selected for a Data Entry Internship, no interview needed. Earn Rs 3000 per day. Pay a refundable deposit of Rs 999 within 2 hours. Send your Aadhaar to hr.careers@gmail.com",
  real: "Thank you for applying to our Software Intern role. Your first-round technical interview is scheduled for next Tuesday. Please confirm your availability through the candidate portal.",
};

function check(): void {
  output.replaceChildren();
  const add = (tag: string, text: string) => {
    const el = document.createElement(tag);
    el.textContent = text;
    output.append(el);
    return el;
  };
  if (!input.value.trim()) { add("p", "Paste a message first."); return; }
  const { score, level, hits, nextStep } = analyzeMessage(input.value);
  output.dataset.level = level;
  add("h2", `${level} risk: ${score}/100`);
  const stepEl = add("p", ` ${nextStep}`);
  const label = document.createElement("strong");
  label.textContent = "Next step:";
  stepEl.prepend(label);
  for (const hit of hits) {
    const p = add("p", ` ${hit.reason}`);
    const mark = document.createElement("mark");
    mark.textContent = hit.text;
    p.prepend(mark);
  }
}

$("check").addEventListener("click", check);
for (const key of ["fake", "real"] as const) {
  $(key).addEventListener("click", () => { input.value = samples[key]; check(); });
}
