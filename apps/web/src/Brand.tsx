import { pageRows, stepDirections, type Step } from "./timeline";
import type { Event } from "./types";

/** Two lifelines with the four messages of the handshake zig-zagging between them. */
export function LogoMark({ className = "" }: { className?: string }) {
  return <svg className={"logo-mark " + className} viewBox="0 0 32 32" aria-hidden="true" focusable="false">
    <rect width="32" height="32" rx="8" className="logo-ground" />
    <path d="M9.5 6.5v19" className="logo-ap" />
    <path d="M22.5 6.5v19" className="logo-sta" />
    <path d="M9.5 8.5 22.5 12.25 9.5 16 22.5 19.75 9.5 23.5" className="logo-flow" />
  </svg>;
}

/** GitHub's mark (Octicons, MIT), used only to link to the repository. */
export function GitHubMark({ size = 16 }: { size?: number }) {
  return <svg viewBox="0 0 16 16" width={size} height={size} aria-hidden="true" focusable="false" fill="currentColor">
    <path d="M8 0c4.42 0 8 3.58 8 8a8.013 8.013 0 0 1-5.45 7.59c-.4.08-.55-.17-.55-.38 0-.27.01-1.13.01-2.2 0-.75-.25-1.23-.54-1.48 1.78-.2 3.65-.88 3.65-3.95 0-.88-.31-1.59-.82-2.15.08-.2.36-1.02-.08-2.12 0 0-.67-.22-2.2.82-.64-.18-1.32-.27-2-.27-.68 0-1.36.09-2 .27-1.53-1.03-2.2-.82-2.2-.82-.44 1.1-.16 1.92-.08 2.12-.51.56-.82 1.28-.82 2.15 0 3.06 1.86 3.75 3.64 3.95-.23.2-.44.55-.51 1.07-.46.21-1.61.55-2.33-.66-.15-.24-.6-.83-1.23-.82-.67.01-.27.38.01.53.34.19.73.9.82 1.13.16.45.68 1.31 2.69.94 0 .67.01 1.3.01 1.49 0 .21-.15.45-.55.38A7.995 7.995 0 0 1 0 8c0-4.42 3.58-8 8-8Z" />
  </svg>;
}

/** A thumbnail of an attempt's sequence: observed messages as solid strokes, unobserved steps dashed. */
export function SequenceGlyph({ events, missing }: { events: readonly Event[]; missing: readonly Step[] }) {
  const rows = pageRows(events, missing, 0, Math.max(1, events.length));
  const left = 7;
  const right = 37;
  const top = 7;
  const span = 22;
  return <svg className="sequence-glyph" viewBox="0 0 44 36" aria-hidden="true" focusable="false">
    <path d={`M${left} 3v30`} className="glyph-lane glyph-ap" />
    <path d={`M${right} 3v30`} className="glyph-lane glyph-sta" />
    {rows.map((row, index) => {
      const y = rows.length === 1 ? top + span / 2 : top + (index * span) / (rows.length - 1);
      const direction = row.kind === "gap" ? stepDirections[row.step] : row.event.direction;
      const [from, to] = direction === "sta_to_ap" ? [right, left] : [left, right];
      const tone = row.kind === "gap" ? "glyph-gap" : row.event.retry ? "glyph-retry" : direction === "sta_to_ap" ? "glyph-sta" : "glyph-ap";
      return <g key={index} className={"glyph-message " + tone}>
        <path d={`M${from} ${y}H${to}`} />
        {row.kind === "event" && <circle cx={to} cy={y} r="1.9" />}
      </g>;
    })}
  </svg>;
}
