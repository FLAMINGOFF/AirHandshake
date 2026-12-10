import { candidateProblemLabels, type CandidateProblem } from "./labels";

export const MAX_CANDIDATES = 100;
const MIN_PASSPHRASE = 8;
const MAX_PASSPHRASE = 63;

/** One candidate the person typed. It stays in component memory and is sent only in a POST body. */
export interface CandidateEntry {
  id: string;
  source: string;
  passphrase: string;
}

export interface CandidateParse {
  entries: CandidateEntry[];
  errors: string[];
}

/** The local service's rules in the same order: a raw 64-digit PSK, then characters, then length. */
export function candidateProblem(text: string): CandidateProblem | null {
  if (/^[0-9A-Fa-f]{64}$/.test(text)) return "CANDIDATE_RAW_PSK_UNSUPPORTED";
  if (/[^\x20-\x7e]/.test(text)) return "CANDIDATE_CHARACTERS";
  if (text.length < MIN_PASSPHRASE || text.length > MAX_PASSPHRASE) return "CANDIDATE_LENGTH";
  return null;
}

const nothing = "请至少输入一个候选。";

/** The text is kept exactly as typed: spaces are valid passphrase characters. */
export function parseSingleCandidate(text: string): CandidateParse {
  if (!text) return { entries: [], errors: [nothing] };
  const problem = candidateProblem(text);
  return problem
    ? { entries: [], errors: ["单个候选：" + candidateProblemLabels[problem] + "。"] }
    : { entries: [{ id: "single", source: "单个候选", passphrase: text }], errors: [] };
}

/** One candidate per line. Empty lines are skipped, and errors name the line as the person sees it. */
export function parseCandidateList(text: string): CandidateParse {
  const entries: CandidateEntry[] = [];
  const errors: string[] = [];
  text.split(/\r?\n/).forEach((line, index) => {
    if (!line) return;
    const number = index + 1;
    const problem = candidateProblem(line);
    if (problem) errors.push("第 " + number + " 行：" + candidateProblemLabels[problem] + "。");
    else entries.push({ id: "line-" + number, source: "第 " + number + " 行", passphrase: line });
  });
  const count = entries.length + errors.length;
  if (count > MAX_CANDIDATES) return { entries, errors: ["最多 " + MAX_CANDIDATES + " 个候选，当前为 " + count + " 个。"] };
  if (!count) return { entries, errors: [nothing] };
  return { entries, errors };
}
