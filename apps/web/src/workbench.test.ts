import { describe, expect, it, vi } from "vitest";
import { demoReport, demoSamples } from "./demo";
import { consumeToken, LocalApiProvider } from "./providers";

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
      expect(report).toContain("AP-01");
      expect(report).toContain("STA-01");
      expect(report).not.toContain(peer_context.ap);
      expect(report).not.toContain(peer_context.sta);
      expect(report).not.toContain(peer_context.ssid_display!);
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
