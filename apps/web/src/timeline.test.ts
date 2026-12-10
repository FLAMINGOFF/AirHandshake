import { describe, expect, it } from "vitest";
import { demoSamples } from "./demo";
import { isHandshakeAttempt, missingSteps, pageRows, type TimelineRow } from "./timeline";
import type { Event, Role } from "./types";

const event = (role: Role, frame_number: number, extra: Partial<Event> = {}): Event => ({
  role,
  direction: role === "M1" || role === "M3" ? "ap_to_sta" : "sta_to_ap",
  frame_number,
  timestamp: null,
  relative_ms: null,
  replay_counter: null,
  classification: "supported",
  classification_reasons: [],
  retry: null,
  related_frame_numbers: [],
  ...extra,
});

const labels = (rows: TimelineRow[]) => rows.map((row) => row.kind === "gap" ? "gap " + row.step : "#" + row.event.frame_number);

describe("timeline rows", () => {
  it("adds no placeholders to a complete exchange", () => {
    const events = demoSamples[0].attempts[0].events;
    expect(missingSteps(events)).toEqual([]);
    expect(pageRows(events, [], 0, 80).every((row) => row.kind === "event")).toBe(true);
  });

  it("places unobserved steps after the last observed message", () => {
    const events = demoSamples[1].attempts[0].events;
    const missing = missingSteps(events);
    expect(missing).toEqual(["M3", "M4"]);
    expect(labels(pageRows(events, missing, 0, 80))).toEqual(["#40", "#44", "gap M3", "gap M4"]);
  });

  it("places an unobserved step before the first later step", () => {
    const events = [event("M3", 7), event("M3", 9, { retry: "mac_retry" })];
    const missing = missingSteps(events);
    expect(missing).toEqual(["M1", "M2", "M4"]);
    expect(labels(pageRows(events, missing, 0, 80))).toEqual(["gap M1", "gap M2", "#7", "#9", "gap M4"]);
  });

  it("does not let ambiguous or group key frames stand in for a pairwise step", () => {
    const events = [event("M1", 1), event("M2", 2, { classification: "ambiguous" }), event("group_key", 3)];
    const missing = missingSteps(events);
    expect(missing).toEqual(["M2", "M3", "M4"]);
    expect(labels(pageRows(events, missing, 0, 80))).toEqual(["#1", "#2", "#3", "gap M2", "gap M3", "gap M4"]);
  });

  it("pages over observed frames only and keeps trailing placeholders on the last page", () => {
    const events = [event("M1", 1), event("M1", 2), event("M1", 3)];
    const missing = missingSteps(events);
    const first = pageRows(events, missing, 0, 2);
    const last = pageRows(events, missing, 1, 2);
    expect(labels(first)).toEqual(["#1", "#2"]);
    expect(labels(last)).toEqual(["#3", "gap M2", "gap M3", "gap M4"]);
    expect([...first, ...last].filter((row) => row.kind === "event")).toHaveLength(events.length);
  });
});

describe("attempt grouping", () => {
  it("separates handshake attempts from lone group key and ambiguous frames", () => {
    const [handshake] = demoSamples[0].attempts;
    const withEvents = (events: Event[]) => ({ ...handshake, events });
    expect(isHandshakeAttempt(handshake)).toBe(true);
    expect(isHandshakeAttempt(withEvents([event("group_key", 1)]))).toBe(false);
    expect(isHandshakeAttempt(withEvents([event("M2", 2, { classification: "ambiguous" })]))).toBe(false);
    expect(isHandshakeAttempt(withEvents([event("unknown", 3), event("M3", 4)]))).toBe(true);
  });
});
