export function normalize(message: string): string {
  return message
    .replace(/[\u200B\u2060\uFEFF]/g, "")
    .replace(/(?<![\w./@-])[A-Za-z](?:[ .][A-Za-z]){2,}(?![\w@/-])/g, (run) => run.replace(/[ .]/g, ""))
    .replace(/(?<!\S)0(?=tp\b)/gi, "O")
    .replace(/(?<!\S)[A-Za-z]+0[A-Za-z]+(?=$|[\s,!?])/g, (word) => word.replace("0", "o"));
}