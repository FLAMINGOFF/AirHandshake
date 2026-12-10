import { hasPairwiseStep, steps } from "./labels";
import type { Attempt, Direction, Event } from "./types";

export type Step = typeof steps[number];

/** Direction each pairwise message takes in the theoretical four-way exchange. */
export const stepDirections: Record<Step, Exclude<Direction, "unknown">> = {
  M1: "ap_to_sta",
  M2: "sta_to_ap",
  M3: "ap_to_sta",
  M4: "sta_to_ap",
};

export type TimelineRow =
  | { kind: "event"; event: Event }
  | { kind: "gap"; step: Step };

const stepIndex = (role: string) => steps.indexOf(role as Step);

/** Whether an attempt holds at least one attributable M1–M4 message, unlike lone group key or unclassified frames. */
export function isHandshakeAttempt(attempt: Attempt): boolean {
  return attempt.events.some(hasPairwiseStep);
}

/** Pairwise steps that have no attributable observation in the attempt. */
export function missingSteps(events: readonly Event[]): Step[] {
  const observed = new Set(events.filter(hasPairwiseStep).map(({ role }) => role));
  return steps.filter((step) => !observed.has(step));
}

/**
 * Rows for one page of the timeline. Each unobserved step becomes a placeholder that sits before the
 * first visible pairwise event of a later step, or after the last event. Placeholders carry no frame
 * number and never count as frames, so paging still slices the observed events only.
 */
export function pageRows(events: readonly Event[], missing: readonly Step[], page: number, perPage: number): TimelineRow[] {
  const gaps = missing.map((step) => {
    const before = events.findIndex((event) => hasPairwiseStep(event) && stepIndex(event.role) > stepIndex(step));
    return { step, at: before < 0 ? events.length : before };
  });
  const start = page * perPage;
  const end = Math.min(events.length, start + perPage);
  const rows: TimelineRow[] = [];
  for (let index = start; index < end; index += 1) {
    for (const gap of gaps) if (gap.at === index) rows.push({ kind: "gap", step: gap.step });
    rows.push({ kind: "event", event: events[index] });
  }
  if (end >= events.length) {
    for (const gap of gaps) if (gap.at === events.length) rows.push({ kind: "gap", step: gap.step });
  }
  return rows;
}
