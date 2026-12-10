// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { demoSamples } from "./demo";
import { LocalApiError } from "./providers";
import type { Attempt, CandidateResult, Job, LocalCapture, SystemInfo, VerificationDetail, VerificationResult } from "./types";

// Only the HTTP provider is stubbed here. The browser suite runs the same panel against real TShark.
const api = vi.hoisted(() => ({
  system: vi.fn(),
  importCapture: vi.fn(),
  waitForJob: vi.fn(),
  cancelJob: vi.fn(),
  capture: vi.fn(),
  attempts: vi.fn(),
  attempt: vi.fn(),
  frame: vi.fn(),
  updateContext: vi.fn(),
  startVerification: vi.fn(),
  verification: vi.fn(),
  report: vi.fn(),
  deleteCapture: vi.fn(),
}));

vi.mock("./providers", async (importOriginal) => ({
  ...await importOriginal<typeof import("./providers")>(),
  localBuild: true,
  LocalApiProvider: function () { return api; },
}));

const PUBLIC = "airhandshake-public-lab";
const WRONG = "airhandshake-wrong-guess";
const [complete] = demoSamples;
const capture: LocalCapture = { ...complete.capture, provenance: "local_capture", parser_version: "1" };
const scope = capture.processed_scope;
const parsed: Job = {
  job_id: "parse-job",
  kind: "parse",
  state: "ready",
  progress: scope,
  processed_scope: scope,
  result_ref: { capture_id: capture.capture_id, analysis_version: "1" },
  cancel_requested: false,
  stop_reason: null,
  error: null,
};
const available: SystemInfo = {
  version: "0.1.0",
  tshark: {
    available: true,
    version: "4.6.10",
    features: [],
    reason: null,
    error: null,
    security_status: "ok",
    security_message: "TShark 版本符合建议。",
  },
  limits: {
    max_upload_bytes: 50 * 1024 * 1024,
    max_frames: 3_300_000,
    max_events: 50_000,
    max_events_hard: 75_000,
    timeout_seconds: 60,
    max_captures: 12,
    max_tasks: 4,
    max_page_size: 500,
  },
};
const usable: VerificationDetail = {
  profile_id: "wpa2_psk_ccmp_v2",
  reason_codes: [],
  missing: [],
  ambiguous: [],
  frames: [
    { frame_number: 120, role: "M1", side: "ap", material: "usable", uses: ["anonce"] },
    { frame_number: 124, role: "M2", side: "client", material: "usable", uses: ["snonce", "mic"] },
    { frame_number: 129, role: "M3", side: "ap", material: "usable", uses: ["anonce", "mic"] },
    { frame_number: 132, role: "M4", side: "client", material: "usable", uses: ["mic"] },
  ],
};
const ready: Attempt = { ...complete.attempts[0], verification_readiness: "ready", verification_detail: usable };
const selected = [
  { frame_number: 124, role: "M2", side: "client" },
  { frame_number: 129, role: "M3", side: "ap" },
  { frame_number: 132, role: "M4", side: "client" },
] as const;

function verifying(tested: number, total: number): Job {
  return {
    ...parsed,
    job_id: "verify-job",
    kind: "verify",
    state: "verifying",
    result_ref: null,
    verification_progress: { candidate_count: total, tested_count: tested },
  };
}

function finished(state: Job["state"] = "ready"): Job {
  return { ...verifying(0, 0), state, result_ref: { verification_id: "verification-1" }, stop_reason: state === "cancelled" ? "CANCELLED" : null };
}

function candidate(candidate_id: string, outcomes: ("matched" | "not_matched")[] | CandidateResult["status"]): CandidateResult {
  if (typeof outcomes === "string") {
    return { candidate_id, status: outcomes, elapsed_ms: null, evidence_sides: [], per_frame_results: [] };
  }
  const frames = selected.map((frame, index) => ({ ...frame, result: outcomes[index] }));
  const status = outcomes.every((item) => item === "matched") ? "matched" : outcomes.every((item) => item === "not_matched") ? "not_matched" : "mixed";
  const sides = [...new Set(frames.filter(({ result }) => result === "matched").map(({ side }) => side))];
  return { candidate_id, status, elapsed_ms: 6.25, evidence_sides: sides, per_frame_results: frames };
}

function result(candidates: CandidateResult[], extra: Partial<VerificationResult> = {}): VerificationResult {
  const untested = candidates.filter(({ status }) => status === "not_tested" || status === "cancelled");
  return {
    verification_id: "verification-1",
    capture_id: capture.capture_id,
    attempt_id: ready.attempt_id,
    profile_id: "wpa2_psk_ccmp_v2",
    context_version: 1,
    context_current: true,
    state: "ready",
    stop_reason: null,
    selected_frames: [...selected],
    candidate_count: candidates.length,
    tested_count: candidates.length - untested.length,
    untested_candidate_ids: untested.map(({ candidate_id }) => candidate_id),
    candidates,
    notice: null,
    findings: [],
    limitations: [],
    ...extra,
  };
}

beforeEach(() => {
  history.replaceState(null, "", "/#token=component-test");
  vi.stubGlobal("matchMedia", vi.fn(() => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() })));
  api.system.mockResolvedValue(available);
  api.importCapture.mockResolvedValue({ capture_id: capture.capture_id, job_id: parsed.job_id });
  api.waitForJob.mockResolvedValue(parsed);
  api.capture.mockResolvedValue(capture);
  api.frame.mockImplementation(async (_id: string, number: number) =>
    complete.frames.find(({ frame_number }) => frame_number === number) ?? { ...complete.frames[0], frame_number: number });
  api.startVerification.mockResolvedValue({ job_id: "verify-job" });
  api.cancelJob.mockResolvedValue(verifying(0, 0));
  api.deleteCapture.mockResolvedValue(undefined);
  fixtureAttempts([ready]);
});

afterEach(() => {
  cleanup();
  vi.resetAllMocks();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  localStorage.clear();
  sessionStorage.clear();
});

function fixtureAttempts(attempts: Attempt[]) {
  api.attempts.mockResolvedValue({ items: attempts, total: attempts.length, offset: 0, limit: 100 });
  api.attempt.mockImplementation(async (id: string) => attempts.find(({ attempt_id }) => attempt_id === id));
}

/** Resolve the parse job at once and hand verification jobs to the given handler. */
function verificationJobs(handler: (onUpdate?: (job: Job) => void) => Promise<Job>) {
  api.waitForJob.mockImplementation((id: string, onUpdate?: (job: Job) => void) =>
    id === "verify-job" ? handler(onUpdate) : Promise.resolve(parsed));
}

async function openPanel() {
  render(<App />);
  await waitFor(() => expect(screen.getByRole<HTMLButtonElement>("button", { name: "导入抓包" }).disabled).toBe(false));
  fireEvent.change(screen.getByLabelText("选择抓包文件"), { target: { files: [new File(["ui test"], "fixture.pcapng")] } });
  await screen.findByText("抓包已在本机分析完成。");
  return within(await screen.findByRole("region", { name: "候选验证" }));
}

function enterList(panel: ReturnType<typeof within>, lines: string[]) {
  fireEvent.click(panel.getByRole("button", { name: "候选列表" }));
  fireEvent.change(panel.getByRole("textbox", { name: "候选列表" }), { target: { value: lines.join("\n") } });
  fireEvent.click(panel.getByRole("button", { name: "开始验证" }));
}

function rows(panel: ReturnType<typeof within>) {
  return within(panel.getByRole("list", { name: "逐候选结果" })).getAllByRole("listitem");
}

describe("candidate verification panel", () => {
  it.each([
    ["missing_material", "材料不足", "缺少验证需要的材料。"],
    ["ambiguous", "材料有歧义", "部分材料存在多种可能，验证保持停用。"],
    ["unsupported", "方法不适用", "协商配置不是 WPA2-PSK / CCMP，这种验证方法不适用。"],
  ] as const)("explains %s material and offers no way to submit", async (readiness, label, reason) => {
    const code = { missing_material: "VERIFY_MATERIAL_MISSING", ambiguous: "VERIFY_MATERIAL_AMBIGUOUS", unsupported: "VERIFY_PROFILE_UNSUPPORTED" }[readiness];
    fixtureAttempts([{
      ...ready,
      verification_readiness: readiness,
      verification_detail: {
        ...usable,
        reason_codes: [code, "VERIFY_FRAME_MATERIAL_LIMITED"],
        missing: readiness === "missing_material" ? ["ssid", "snonce"] : [],
        ambiguous: readiness === "ambiguous" ? ["anonce"] : [],
        frames: [usable.frames[0], { ...usable.frames[1], material: "truncated", uses: [] }],
      },
    }]);
    const panel = await openPanel();

    expect(panel.getByText(label)).toBeDefined();
    expect(panel.getByText(reason)).toBeDefined();
    expect(panel.getByText("部分握手帧的原始记录不可用，未用于验证。")).toBeDefined();
    expect(panel.getByText(/第 124 帧 M2：记录被截断/)).toBeDefined();
    if (readiness === "missing_material") expect(panel.getByText("缺少：SSID、SNonce")).toBeDefined();
    if (readiness === "ambiguous") expect(panel.getByText("存在歧义：ANonce")).toBeDefined();
    expect(panel.queryByRole("button", { name: "开始验证" })).toBeNull();
    expect(panel.queryByRole("textbox")).toBeNull();
  });

  it("checks every list line before sending candidates", async () => {
    const panel = await openPanel();
    expect(panel.getByText("可以验证")).toBeDefined();
    enterList(panel, [PUBLIC, "short", "f".repeat(64), "口令-not-ascii"]);

    const alert = panel.getByRole("alert");
    expect(alert.textContent).toContain("第 2 行：长度需为 8–63 个字符。");
    expect(alert.textContent).toContain("第 3 行：暂不支持 64 位十六进制 PSK，请输入口令原文。");
    expect(alert.textContent).toContain("第 4 行：只能包含可打印 ASCII 字符。");
    expect(api.startVerification).not.toHaveBeenCalled();
  });

  it("submits candidates by id and maps per-frame results back to each line", async () => {
    const consoles = (["log", "info", "warn", "error", "debug"] as const).map((method) => vi.spyOn(console, method));
    verificationJobs(async (onUpdate) => {
      onUpdate?.(verifying(1, 2));
      return finished();
    });
    api.verification.mockResolvedValue(result([
      candidate("line-1", ["matched", "matched", "matched"]),
      candidate("line-2", ["not_matched", "not_matched", "not_matched"]),
    ]));
    const panel = await openPanel();
    enterList(panel, [PUBLIC, WRONG]);

    await panel.findByText("候选与客户端发出的第 124、132 帧 MIC 匹配。");
    expect(panel.getByText("候选与 AP 发出的第 129 帧 MIC 匹配。")).toBeDefined();
    const [hit, miss] = rows(panel);
    expect(within(hit).getByText(PUBLIC)).toBeDefined();
    expect(within(hit).getByText("匹配", { selector: ".candidate-status" })).toBeDefined();
    expect(within(hit).getByText("M3（AP）#129 匹配")).toBeDefined();
    expect(within(hit).getByText("6.3 ms")).toBeDefined();
    expect(within(miss).getByText(WRONG)).toBeDefined();
    expect(within(miss).getByText("未匹配", { selector: ".candidate-status" })).toBeDefined();
    expect(within(miss).getByText("M2（客户端）#124 未匹配")).toBeDefined();
    expect(panel.queryByText("本次测试的候选均未匹配所选报文。该结果不评价其他候选，也不证明口令安全。")).toBeNull();

    expect(api.startVerification).toHaveBeenCalledWith(
      expect.objectContaining({ attempt_id: ready.attempt_id, context_version: 1 }),
      [{ candidate_id: "line-1", passphrase: PUBLIC }, { candidate_id: "line-2", passphrase: WRONG }],
    );
    expect(api.verification).toHaveBeenCalledWith("verification-1", expect.anything());
    expect(location.href).not.toContain(PUBLIC);
    expect(JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage })).not.toContain("airhandshake-");
    for (const spy of consoles) expect(JSON.stringify(spy.mock.calls)).not.toContain("airhandshake-");
  });

  it("keeps per-frame conflicts prominent and untested candidates apart from misses", async () => {
    verificationJobs(async () => finished("partial"));
    api.verification.mockResolvedValue(result([
      candidate("line-1", ["matched", "not_matched", "matched"]),
      candidate("line-2", "not_tested"),
    ], {
      state: "partial",
      stop_reason: "VERIFY_TIME_LIMIT",
      limitations: ["达到验证时限，1 个候选未测试。未测试的候选不计为不匹配。"],
      findings: [{
        rule_id: "CANDIDATE_MIC_EVIDENCE_CONFLICT",
        rule_version: "1",
        severity: "warning",
        evidence_level: "observed",
        summary: "同一候选只与部分所选报文的 MIC 匹配，逐帧结果存在冲突。",
        observed_facts: ["候选 line-1 与AP发出的第 129 帧 MIC 不匹配。"],
        evidence_frame_refs: [],
        field_assertions: [],
        possible_explanations: [],
        missing_evidence: [],
        suggested_lab_check: null,
      }],
    }));
    const panel = await openPanel();
    enterList(panel, [PUBLIC, WRONG]);

    const conflict = await panel.findByRole("alert");
    expect(conflict.textContent).toContain("同一候选只与部分所选报文的 MIC 匹配，逐帧结果存在冲突。");
    const [mixed, untested] = rows(panel);
    expect(mixed.className).toContain("is-mixed");
    expect(within(mixed).getByText("逐帧结果冲突", { selector: ".candidate-status" })).toBeDefined();
    expect(within(mixed).getByText("M3（AP）#129 未匹配")).toBeDefined();
    expect(within(mixed).getByText("候选与客户端发出的第 124、132 帧 MIC 匹配。")).toBeDefined();
    expect(within(untested).getByText("未测试", { selector: ".candidate-status" })).toBeDefined();
    expect(within(untested).queryByText(/未匹配/)).toBeNull();
    expect(within(untested).getByText("—")).toBeDefined();
    expect(panel.getByText("已测试 1 / 2 个候选")).toBeDefined();
    expect(panel.getByText("达到验证时限")).toBeDefined();
    expect(panel.getByText("达到验证时限，1 个候选未测试。未测试的候选不计为不匹配。")).toBeDefined();
  });

  it("shows the fixed wording when every tested candidate misses", async () => {
    const notice = "本次测试的候选均未匹配所选报文。该结果不评价其他候选，也不证明口令安全。";
    verificationJobs(async () => finished());
    api.verification.mockResolvedValue(result([candidate("single", ["not_matched", "not_matched", "not_matched"])], { notice }));
    const panel = await openPanel();
    fireEvent.change(panel.getByRole("textbox", { name: "候选口令" }), { target: { value: WRONG } });
    fireEvent.click(panel.getByRole("button", { name: "开始验证" }));

    expect(await panel.findByText(notice)).toBeDefined();
    expect(api.startVerification).toHaveBeenCalledWith(expect.anything(), [{ candidate_id: "single", passphrase: WRONG }]);
  });

  it("marks results from an older context once a new SSID is saved", async () => {
    verificationJobs(async () => finished());
    api.verification.mockResolvedValue(result([candidate("single", ["matched", "matched", "matched"])]));
    api.updateContext.mockImplementation(async (attempt: Attempt, ssidHex: string) => ({
      ...attempt,
      context_version: attempt.context_version + 1,
      peer_context: { ...attempt.peer_context, ssid_hex: ssidHex, ssid_source: "user_supplied" },
    }));
    const panel = await openPanel();
    fireEvent.change(panel.getByRole("textbox", { name: "候选口令" }), { target: { value: PUBLIC } });
    fireEvent.click(panel.getByRole("button", { name: "开始验证" }));
    await panel.findByText("候选与 AP 发出的第 129 帧 MIC 匹配。");
    expect(panel.queryByText(/基于旧上下文/)).toBeNull();

    fireEvent.click(screen.getByText("补充 SSID"));
    fireEvent.change(screen.getByRole("textbox", { name: "SSID 文本" }), { target: { value: "AirLab-02" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByText("已保存用户补充的 SSID。");

    expect(panel.getByText("基于旧上下文（版本 1）")).toBeDefined();
    expect(panel.getByText(/不代表当前 SSID 下的结论/)).toBeDefined();
    expect(panel.getByText(/上下文版本 2/)).toBeDefined();
  });

  it("cancels a running verification and lists the candidates it never reached", async () => {
    let finish: ((job: Job) => void) | undefined;
    verificationJobs((onUpdate) => new Promise<Job>((resolve) => {
      onUpdate?.(verifying(1, 3));
      finish = resolve;
    }));
    api.verification.mockResolvedValue(result([
      candidate("line-1", ["not_matched", "not_matched", "not_matched"]),
      candidate("line-2", "cancelled"),
      candidate("line-3", "cancelled"),
    ], { state: "cancelled", stop_reason: "CANCELLED", limitations: ["验证已取消，2 个候选未测试。"] }));
    const panel = await openPanel();
    enterList(panel, [PUBLIC, WRONG, "third-candidate"]);

    expect(await panel.findByText("已完成 1 / 3 个候选")).toBeDefined();
    fireEvent.click(panel.getByRole("button", { name: "取消验证" }));
    expect(api.cancelJob).toHaveBeenCalledWith("verify-job");
    finish?.(finished("cancelled"));

    await panel.findByText("验证已取消，2 个候选未测试。");
    const [, second, third] = rows(panel);
    for (const row of [second, third]) {
      expect(within(row).getByText("已取消，未测试", { selector: ".candidate-status" })).toBeDefined();
      expect(within(row).queryByText(/未匹配/)).toBeNull();
    }
  });

  it("maps a service-side rejection back to line numbers without echoing candidates", async () => {
    api.startVerification.mockRejectedValue(new LocalApiError("部分候选不符合输入要求。", 422, "CANDIDATE_INVALID", {
      candidates: [{ candidate_id: "line-2", reason: "CANDIDATE_LENGTH" }],
    }));
    const panel = await openPanel();
    enterList(panel, [PUBLIC, WRONG]);

    const alert = await panel.findByRole("alert");
    expect(alert.textContent).toContain("第 2 行：长度需为 8–63 个字符。");
    expect(alert.textContent).not.toContain(WRONG);
  });

  it("reads the attempt again when its context changed elsewhere", async () => {
    api.startVerification.mockRejectedValue(new LocalApiError("握手上下文已更新，请按新的上下文重新验证。", 409, "CONTEXT_CHANGED", {}));
    const panel = await openPanel();
    const reads = api.attempt.mock.calls.length;
    fireEvent.change(panel.getByRole("textbox", { name: "候选口令" }), { target: { value: PUBLIC } });
    fireEvent.click(panel.getByRole("button", { name: "开始验证" }));

    expect((await panel.findByRole("alert")).textContent).toContain("握手上下文已更新");
    await waitFor(() => expect(api.attempt.mock.calls.length).toBeGreaterThan(reads));
  });

  it("forgets candidates and stops the job when another attempt is chosen", async () => {
    verificationJobs(() => new Promise<Job>(() => {}));
    const second: Attempt = {
      ...ready,
      attempt_id: "second-attempt",
      peer_context: { ...ready.peer_context, ssid_display: "第二个尝试" },
    };
    fixtureAttempts([ready, second]);
    const panel = await openPanel();
    fireEvent.change(panel.getByRole("textbox", { name: "候选口令" }), { target: { value: PUBLIC } });
    fireEvent.click(panel.getByRole("button", { name: "开始验证" }));
    await panel.findByRole("button", { name: "取消验证" });

    const sidebar = within(screen.getByRole("complementary", { name: "会话浏览器" }));
    fireEvent.click(sidebar.getByRole("button", { name: /第二个尝试/ }));
    await waitFor(() => expect(api.cancelJob).toHaveBeenCalledWith("verify-job"));
    const fresh = within(screen.getByRole("region", { name: "候选验证" }));
    expect(fresh.getByRole<HTMLInputElement>("textbox", { name: "候选口令" }).value).toBe("");
    expect(fresh.queryByRole("button", { name: "取消验证" })).toBeNull();
    expect(screen.queryByDisplayValue(PUBLIC)).toBeNull();
  });

  it("forgets candidates when the page is left", async () => {
    const panel = await openPanel();
    const field = panel.getByRole<HTMLInputElement>("textbox", { name: "候选口令" });
    fireEvent.change(field, { target: { value: PUBLIC } });
    expect(field.value).toBe(PUBLIC);
    fireEvent(window, new Event("pagehide"));
    await waitFor(() => expect(panel.getByRole<HTMLInputElement>("textbox", { name: "候选口令" }).value).toBe(""));
  });

  it("keeps the input out of browser autofill and spell checking", async () => {
    const panel = await openPanel();
    const single = panel.getByRole("textbox", { name: "候选口令" });
    fireEvent.click(panel.getByRole("button", { name: "候选列表" }));
    const list = panel.getByRole("textbox", { name: "候选列表" });
    for (const field of [single, list]) {
      expect(field.getAttribute("autocomplete")).toBe("off");
      expect(field.getAttribute("spellcheck")).toBe("false");
      expect(field.getAttribute("name")).toBeNull();
    }
  });

  it("offers no live verification in the synthetic demo", () => {
    history.replaceState(null, "", "/?demo=complete");
    render(<App />);
    expect(screen.queryByRole("region", { name: "候选验证" })).toBeNull();
    expect(screen.getByRole("button", { name: "合成 MIC 教学轨迹" })).toBeDefined();
    expect(api.startVerification).not.toHaveBeenCalled();
  });
});
