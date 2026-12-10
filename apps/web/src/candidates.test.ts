import { describe, expect, it } from "vitest";
import { candidateProblem, MAX_CANDIDATES, parseCandidateList, parseSingleCandidate } from "./candidates";

describe("candidate rules", () => {
  it("applies the local service rules in the same order", () => {
    expect(candidateProblem("password")).toBeNull();
    expect(candidateProblem(" spaces count ")).toBeNull();
    expect(candidateProblem("~".repeat(63))).toBeNull();
    expect(candidateProblem("a".repeat(64))).toBe("CANDIDATE_RAW_PSK_UNSUPPORTED");
    expect(candidateProblem("AbCdEf0123456789".repeat(4))).toBe("CANDIDATE_RAW_PSK_UNSUPPORTED");
    expect(candidateProblem("g".repeat(64))).toBe("CANDIDATE_LENGTH");
    expect(candidateProblem("short")).toBe("CANDIDATE_LENGTH");
    expect(candidateProblem("")).toBe("CANDIDATE_LENGTH");
    expect(candidateProblem("口令口令口令口令")).toBe("CANDIDATE_CHARACTERS");
    expect(candidateProblem("tab\tinside")).toBe("CANDIDATE_CHARACTERS");
    expect(candidateProblem("é".repeat(70))).toBe("CANDIDATE_CHARACTERS");
  });

  it("names the line of every rejected list entry and skips empty lines", () => {
    const parsed = parseCandidateList(["airhandshake-public-lab", "", "short", "a".repeat(64), "中文候选口令abcdefg", "  padded  "].join("\r\n"));
    expect(parsed.entries.map(({ id, source }) => [id, source])).toEqual([["line-1", "第 1 行"], ["line-6", "第 6 行"]]);
    expect(parsed.entries[1].passphrase).toBe("  padded  ");
    expect(parsed.errors).toEqual([
      "第 3 行：长度需为 8–63 个字符。",
      "第 4 行：暂不支持 64 位十六进制 PSK，请输入口令原文。",
      "第 5 行：只能包含可打印 ASCII 字符。",
    ]);
  });

  it("limits a list to one hundred candidates", () => {
    const lines = Array.from({ length: MAX_CANDIDATES + 1 }, (_, index) => "candidate-" + index);
    expect(parseCandidateList(lines.slice(0, MAX_CANDIDATES).join("\n")).errors).toEqual([]);
    expect(parseCandidateList(lines.join("\n")).errors).toEqual(["最多 100 个候选，当前为 101 个。"]);
    expect(parseCandidateList("\n \n").errors).toEqual(["第 2 行：长度需为 8–63 个字符。"]);
    expect(parseCandidateList("\n\n")).toEqual({ entries: [], errors: ["请至少输入一个候选。"] });
  });

  it("checks the single candidate field without trimming it", () => {
    expect(parseSingleCandidate(" password ")).toEqual({
      entries: [{ id: "single", source: "单个候选", passphrase: " password " }],
      errors: [],
    });
    expect(parseSingleCandidate("").errors).toEqual(["请至少输入一个候选。"]);
    expect(parseSingleCandidate("1234567").errors).toEqual(["单个候选：长度需为 8–63 个字符。"]);
  });
});
