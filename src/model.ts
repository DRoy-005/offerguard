const loading: Promise<Record<string, number> | null> = fetch("/model.json")
    .then((r) => (r.ok ? r.json() : null))
    .catch(() => null);

export async function modelOpinion(message: string): Promise<string> {
    const weights = await loading;
    if (!weights) return "Model unavailable.";
    const words = [...new Set(message.toLowerCase().match(/[a-z]{3,}/g) ?? [])]
        .filter((w) => Object.hasOwn(weights, w));
    if (words.length < 20) return "Not enough information (needs a longer English message).";
    const sum = words.reduce((total, w) => total + weights[w], 0);
    return sum > 0
        ? "Wording resembles fake job postings. Verify before acting."
        : "Wording does not resemble fake job postings. This does not prove it is safe.";
}