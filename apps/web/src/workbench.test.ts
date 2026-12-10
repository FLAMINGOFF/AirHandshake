import { describe, expect, it, vi } from "vitest";
import localReportSchema from "../../../schemas/local-learning-report.schema.json";
import { demoReport, demoSamples } from "./demo";
import { consumeToken, LocalApiProvider } from "./providers";
import type { PublicLearningReport } from "./types";

describe("synthetic demos", () => {
  it("preserves evidence for complete, missing, and repeated exchanges", () => {
    const [complete, partial, retry] = demoSamples;
    expect(complete.attempts[0].events.map(({ role }) => role)).toEqual(["M1", "M2", "M3", "M4"]);
    expect(partial.attempts[0].events.map(({ role }) => role)).toEqual(["M1", "M2"]);
    expect(retry.attempts.length).toBeGreaterThan(1);
    expect(retry.attempts.some(({ events }) => events.some((event) => event.retry))).toBe(true);
    for (const sample of demoSamples) {
      const evidence = new Set(sample.frames.map(({ frame_number }) => frame_number));
      for (const attempt of sample.attempts) {
        expect(attempt.events.every(({ frame_number }) => evidence.has(frame_number))).toBe(true);
        expect(attempt.connection_outcome).toBe("unknown");
      }
    }
  });

  it("keeps replay counters as strings and omits capture identities from reports", async () => {
    const sample = demoSamples[0];
    const markdown = await demoReport(sample, null, "markdown").text();
    const json = await demoReport(sample, null, "json").text();
    const { events, peer_context } = sample.attempts[0];
    expect(json).toContain(JSON.stringify(events[0].replay_counter));
    for (const report of [markdown, json]) {
      expect(report).toContain("AP 01");
      expect(report).toContain("STA 01");
      expect(report).not.toContain(peer_context.ap);
      expect(report).not.toContain(peer_context.sta);
      expect(report).not.toContain(peer_context.ssid_display!);
    }
  });

  it("uses the public report schema and aliases for every synthetic sample", async () => {
    const { $defs: definitions, properties } = localReportSchema;
    function expectFields(row: object, fields: object) {
      expect(Object.keys(row).sort()).toEqual(Object.keys(fields).sort());
    }
    for (const sample of demoSamples) {
      const report = JSON.parse(await demoReport(sample, null, "json").text()) as PublicLearningReport;
      expectFields(report, properties);
      expectFields(report.scope, definitions.ReportScope.properties);
      expect(report.provenance).toBe("synthetic_demo");
      expect(report.scope.selected_attempts).toBe(sample.attempts.length);
      for (const attempt of report.attempts) {
        expectFields(attempt, definitions.PublicAttempt.properties);
        expect(attempt.ap_alias).toMatch(/^AP \d{2,}$/);
        expect(attempt.sta_alias).toMatch(/^STA \d{2,}$/);
        expect(attempt.stream_alias).toMatch(/^捕获流 \d{2,}$/);
        attempt.events.forEach((event) => expectFields(event, definitions.PublicEvent.properties));
        attempt.findings.forEach((finding) => expectFields(finding, definitions.PublicFinding.properties));
        attempt.followup_observations.forEach((followup) => expectFields(followup, definitions.PublicFollowup.properties));
      }
      report.findings.forEach((finding) => expectFields(finding, definitions.PublicFinding.properties));
      if (sample.id === "retry") {
        expect(report.attempts.map((attempt) => attempt.sta_alias)).toEqual(["STA 01", "STA 01", "STA 02"]);
      }
    }
  });
});

describe("synthetic demo verification", () => {
  it("states in every demo report that no live candidate verification ran", async () => {
    const { $defs: definitions } = localReportSchema;
    for (const sample of demoSamples) {
      for (const attempt of sample.attempts) {
        expect(attempt.verification_readiness).toBe("missing_material");
        expect(attempt.verification_detail.missing).toEqual(["eapol"]);
      }
      const report = JSON.parse(await demoReport(sample, null, "json").text()) as PublicLearningReport;
      expect(report.candidate_verification).toBe("not_performed");
      for (const attempt of report.attempts) {
        expect(Object.keys(attempt.verification).sort()).toEqual(Object.keys(definitions.PublicVerification.properties).sort());
        expect(attempt.verification).toMatchObject({ performed: false, outcome: "not_performed", tested_candidates: 0, matched_frames: [] });
      }
      const markdown = await demoReport(sample, null, "markdown").text();
      expect(markdown).toContain("演示模式不做实时验证");
      expect(markdown).toContain("本报告未执行候选口令验证。");
    }
  });
});

describe("local session", () => {
  it("consumes the token fragment and preserves the path and sample query", () => {
    const replaceState = vi.fn();
    const location = { hash: "#token=one-time-value", pathname: "/", search: "?demo=complete" } as Location;
    const history = { state: null, replaceState } as unknown as History;
    expect(consumeToken(location, history)).toBe("one-time-value");
    expect(replaceState).toHaveBeenCalledWith(null, "", "/?demo=complete");
  });

  it("keeps authenticated capture reads out of URLs", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(JSON.stringify({ frame_number: 120 })));
    try {
      const local = new LocalApiProvider("one-time-value");
      expect((await local.frame("capture-1", 120)).frame_number).toBe(120);
      const [url, options] = fetchSpy.mock.calls[0];
      expect(url).toBe("/api/v1/captures/capture-1/frames/120");
      expect(new Headers(options?.headers).get("Authorization")).toBe("Bearer one-time-value");
      expect(options?.redirect).toBe("error");
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
