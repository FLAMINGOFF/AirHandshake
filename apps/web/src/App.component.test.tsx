// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { demoSamples } from "./demo";
import type { Attempt, Job, LocalCapture, ReportFormat, SystemInfo } from "./types";
import { FRAMES_PER_VIEW } from "./Workbench";

// These component tests stub the HTTP provider only. The browser suite exercises real TShark.
const api = vi.hoisted(() => ({
  system: vi.fn(),
  importCapture: vi.fn(),
  waitForJob: vi.fn(),
  capture: vi.fn(),
  attempts: vi.fn(),
  attempt: vi.fn(),
  frame: vi.fn(),
  updateContext: vi.fn(),
  report: vi.fn(),
  deleteCapture: vi.fn(),
}));

vi.mock("./providers", async (importOriginal) => ({
  ...await importOriginal<typeof import("./providers")>(),
  localBuild: true,
  LocalApiProvider: function () { return api; },
}));

const [complete] = demoSamples;
const first = complete.attempts[0];
const capture: LocalCapture = { ...complete.capture, provenance: "local_capture", parser_version: "1" };
const ready: Job = {
  job_id: "parse-job",
  kind: "parse",
  state: "ready",
  progress: capture.processed_scope,
  processed_scope: capture.processed_scope,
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

beforeEach(() => {
  history.replaceState(null, "", "/#token=component-test");
  vi.stubGlobal("matchMedia", vi.fn(() => ({
    matches: false,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
  })));
  if (!HTMLDialogElement.prototype.showModal) {
    HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  }
  if (!HTMLDialogElement.prototype.close) {
    HTMLDialogElement.prototype.close = function () { this.open = false; };
  }

  api.system.mockResolvedValue(available);
  api.importCapture.mockResolvedValue({ capture_id: capture.capture_id, job_id: ready.job_id });
  api.waitForJob.mockResolvedValue(ready);
  api.capture.mockResolvedValue(capture);
  fixtureAttempts([first]);
  api.frame.mockImplementation(async (_id: string, number: number) =>
    complete.frames.find(({ frame_number }) => frame_number === number)
    ?? { ...complete.frames[0], frame_number: number });
  api.deleteCapture.mockResolvedValue(undefined);
});

afterEach(() => {
  cleanup();
  vi.resetAllMocks();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  localStorage.clear();
  delete document.documentElement.dataset.theme;
});

function fixtureAttempts(attempts: Attempt[]) {
  api.attempts.mockResolvedValue({ items: attempts, total: attempts.length, offset: 0, limit: 100 });
  api.attempt.mockImplementation(async (id: string) => attempts.find(({ attempt_id }) => attempt_id === id));
}

async function openLocalCapture() {
  render(<App />);
  await waitFor(() => expect(screen.getByRole<HTMLButtonElement>("button", { name: "导入抓包" }).disabled).toBe(false));
  const input = screen.getByLabelText("选择抓包文件");
  fireEvent.change(input, { target: { files: [new File(["ui test"], "fixture.pcap")] } });
  await screen.findByText("抓包已在本机分析完成。");
}

describe("workbench components", () => {
  it("moves through a long timeline and renders missing steps without frame buttons", async () => {
    const events = Array.from({ length: FRAMES_PER_VIEW + 1 }, (_, index) => ({
      ...first.events[index === 0 ? 0 : 1],
      frame_number: index + 1,
    }));
    fixtureAttempts([{ ...first, events, observation_status: "partial" }]);
    await openLocalCapture();

    const timeline = within(screen.getByRole("region", { name: "握手时间线" }));
    const lastFrame = `第 ${events.length} 帧 M2`;
    expect(timeline.getByRole("button", { name: "第 1 帧 M1" })).toBeDefined();
    expect(timeline.queryByRole("button", { name: lastFrame })).toBeNull();
    fireEvent.click(timeline.getByRole("button", { name: "下一页帧" }));
    expect(timeline.getByRole("button", { name: lastFrame })).toBeDefined();
    expect(timeline.getByRole("note", { name: /M3/ })).toBeDefined();
    expect(timeline.getByRole("note", { name: /M4/ })).toBeDefined();
    expect(timeline.queryByRole("button", { name: /^第 .* 帧 M[34]$/ })).toBeNull();
    fireEvent.click(timeline.getByRole("button", { name: "上一页帧" }));
    expect(timeline.getByRole("button", { name: "第 1 帧 M1" })).toBeDefined();
  });

  it("folds group key and unclassified EAPOL records together", async () => {
    function auxiliary(role: "group_key" | "unknown", number: number, name: string): Attempt {
      return {
        ...first,
        attempt_id: role,
        observation_status: "unsupported",
        peer_context: { ...first.peer_context, ssid_display: name },
        events: [{ ...first.events[0], role, frame_number: number }],
      };
    }
    fixtureAttempts([first, auxiliary("group_key", 901, "组密钥样本"), auxiliary("unknown", 902, "未分类样本")]);
    await openLocalCapture();

    const sidebar = within(screen.getByRole("complementary", { name: "会话浏览器" }));
    const toggle = sidebar.getByRole("button", { name: /组密钥与其他 EAPOL 记录/ });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(sidebar.queryByRole("button", { name: /组密钥样本/ })).toBeNull();
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    expect(sidebar.getByRole("button", { name: /组密钥样本/ })).toBeDefined();
    expect(sidebar.getByRole("button", { name: /未分类样本/ })).toBeDefined();
    fireEvent.click(toggle);
    expect(sidebar.queryByRole("button", { name: /未分类样本/ })).toBeNull();
  });

  it("hides and restores retransmissions while preserving original frames", () => {
    history.replaceState(null, "", "/?demo=retry");
    render(<App />);

    const timeline = within(screen.getByRole("region", { name: "握手时间线" }));
    expect(timeline.getByRole("button", { name: "第 203 帧 M1" })).toBeDefined();
    expect(timeline.getByRole("button", { name: "第 217 帧 M3" })).toBeDefined();
    fireEvent.click(timeline.getByRole("button", { name: /隐藏重传/ }));
    expect(timeline.queryByRole("button", { name: "第 203 帧 M1" })).toBeNull();
    expect(timeline.queryByRole("button", { name: "第 217 帧 M3" })).toBeNull();
    expect(timeline.getByRole("button", { name: "第 206 帧 M2" })).toBeDefined();
    fireEvent.click(timeline.getByRole("button", { name: /显示重传/ }));
    expect(timeline.getByRole("button", { name: "第 203 帧 M1" })).toBeDefined();
  });

  it("shows and dismisses a local service error", async () => {
    api.system.mockRejectedValue(new Error("本机服务暂不可用。"));
    render(<App />);
    const banner = await screen.findByRole("alert");
    expect(banner.textContent).toContain("本机服务暂不可用。");
    fireEvent.click(within(banner).getByRole("button", { name: "关闭错误提示" }));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("warns about an outdated TShark while still allowing import", async () => {
    api.system.mockResolvedValue({
      ...available,
      tshark: { ...available.tshark, version: "4.4.19", security_status: "outdated", security_message: "发行版可能已经回移安全补丁。" },
    } satisfies SystemInfo);
    render(<App />);

    const warning = await screen.findByRole("alert");
    expect(warning.textContent).toContain("发行版可能已经回移安全补丁。");
    expect(warning.textContent).toContain("brew upgrade wireshark");
    expect(screen.getByText(/4\.4\.19 · 版本过期/)).toBeDefined();
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "导入抓包" }).disabled).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "切换到深色主题" }));
    expect(screen.getByRole("alert")).toBe(warning);
  });

  it("previews and downloads Markdown and JSON reports", async () => {
    const files: string[] = [];
    const createObjectURL = vi.fn(() => "blob:report");
    vi.stubGlobal("URL", class extends URL {
      static createObjectURL = createObjectURL;
      static revokeObjectURL = vi.fn();
    });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      files.push(this.download);
    });
    api.report.mockImplementation(async (_id: string, _attemptId: string, format: ReportFormat) => {
      const content = format === "markdown" ? "# 审计学习报告" : '{"title":"审计学习报告"}';
      return new Response(content, { headers: { "Content-Type": format === "markdown" ? "text/markdown" : "application/json" } }).blob();
    });
    await openLocalCapture();

    fireEvent.click(screen.getByRole("button", { name: "导出报告" }));
    const dialog = within(screen.getByRole("dialog", { name: "公开学习报告" }));
    await dialog.findByText("# 审计学习报告");
    fireEvent.click(dialog.getByRole("button", { name: "下载 Markdown" }));
    await waitFor(() => expect(files).toEqual(["airhandshake-report.md"]));
    fireEvent.click(dialog.getByRole("button", { name: "下载 JSON" }));
    await waitFor(() => expect(files).toEqual(["airhandshake-report.md", "airhandshake-report.json"]));
    expect(api.report.mock.calls).toEqual([
      [capture.capture_id, first.attempt_id, "markdown"],
      [capture.capture_id, first.attempt_id, "json"],
    ]);
    expect(createObjectURL).toHaveBeenCalledTimes(2);
  });

  it("deletes a local capture only after confirmation", async () => {
    let finishDelete: (() => void) | undefined;
    api.deleteCapture.mockReturnValueOnce(new Promise<void>((resolve) => { finishDelete = resolve; }));
    await openLocalCapture();

    const open = () => fireEvent.click(screen.getByRole("button", { name: "删除抓包" }));
    open();
    fireEvent.click(within(screen.getByRole("dialog", { name: "删除抓包" })).getByRole("button", { name: "取消" }));
    expect(api.deleteCapture).not.toHaveBeenCalled();

    open();
    const dialog = within(screen.getByRole("dialog", { name: "删除抓包" }));
    fireEvent.click(dialog.getByRole("button", { name: "确认删除" }));
    expect(api.deleteCapture).toHaveBeenCalledWith(capture.capture_id);
    expect(dialog.getByRole<HTMLButtonElement>("button", { name: "正在清理…" }).disabled).toBe(true);
    finishDelete?.();
    await screen.findByText("导入的副本与关联结果已删除。");
    expect(screen.queryByRole("dialog", { name: "删除抓包" })).toBeNull();
    expect(screen.queryByRole("button", { name: "删除抓包" })).toBeNull();
  });

  it("submits exact SSID bytes from text and hexadecimal input", async () => {
    api.updateContext.mockImplementation(async (attempt: Attempt, ssidHex: string) => ({
      ...attempt,
      context_version: attempt.context_version + 1,
      peer_context: { ...attempt.peer_context, ssid_hex: ssidHex, ssid_source: "user_supplied" },
    }));
    await openLocalCapture();

    fireEvent.click(screen.getByText("补充 SSID"));
    fireEvent.change(screen.getByRole("textbox", { name: "SSID 文本" }), { target: { value: " 实验 " } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByText("已保存用户补充的 SSID。");
    expect(api.updateContext).toHaveBeenNthCalledWith(1, expect.objectContaining({ context_version: 1 }), "20e5ae9ee9aa8c20");

    fireEvent.click(screen.getByRole("button", { name: "十六进制" }));
    fireEvent.change(screen.getByRole("textbox", { name: "SSID 十六进制字节" }), { target: { value: "00FF" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await screen.findByText("已保存用户补充的 SSID。");
    expect(api.updateContext).toHaveBeenNthCalledWith(2, expect.objectContaining({ context_version: 2 }), "00FF");
  });

  it("renders an SSID resembling markup as text", async () => {
    const ssid = "<script>alert(1)</script>";
    fixtureAttempts([{ ...first, peer_context: { ...first.peer_context, ssid_display: ssid } }]);
    await openLocalCapture();

    const timeline = screen.getByRole("region", { name: "握手时间线" });
    expect(within(timeline).getByText(ssid).textContent).toBe(ssid);
    expect(timeline.querySelector("script")).toBeNull();
  });

  it("identifies the MIC teaching trace as precomputed synthetic evidence", () => {
    history.replaceState(null, "", "/?demo=complete");
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "合成 MIC 教学轨迹" }));
    expect(screen.getByText(/预先算好的演示轨迹/)).toBeDefined();
    expect(api.system).not.toHaveBeenCalled();
  });
});
