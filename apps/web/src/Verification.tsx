import { CircleCheck, CircleDashed, CircleHelp, CircleSlash, CircleX, History, KeyRound, TriangleAlert, type LucideIcon } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { parseCandidateList, parseSingleCandidate, type CandidateEntry } from "./candidates";
import {
  candidateProblemLabels,
  candidateStatusLabels,
  formatElapsed,
  frameResultLabels,
  jobLabels,
  matchedSideSentence,
  materialHints,
  materialItemLabels,
  materialStatusLabels,
  readinessLabels,
  readinessReasonLabel,
  sideLabels,
  stopReasonLabel,
  type CandidateProblem,
} from "./labels";
import { LocalApiError, type LocalApiProvider } from "./providers";
import type { Attempt, CandidateResult, CandidateStatus, EvidenceSide, Job, VerificationReadiness, VerificationResult } from "./types";
import { Banner, JobProgress, MicResult, PanelTitle } from "./Workbench";

type Tone = "ok" | "warn" | "neutral" | "muted";

const readinessTones: Record<VerificationReadiness, [Tone, LucideIcon]> = {
  ready: ["ok", CircleCheck],
  missing_material: ["warn", CircleDashed],
  ambiguous: ["warn", TriangleAlert],
  unsupported: ["neutral", CircleSlash],
};

const candidateTones: Record<CandidateStatus, [Tone, LucideIcon]> = {
  matched: ["ok", CircleCheck],
  not_matched: ["neutral", CircleX],
  mixed: ["warn", TriangleAlert],
  not_verifiable: ["warn", CircleHelp],
  not_tested: ["muted", CircleDashed],
  cancelled: ["muted", CircleSlash],
};

/** Keeps typed candidates out of form history, password managers and cloud spell checkers. */
const privateField = { autoComplete: "off", autoCorrect: "off", autoCapitalize: "off", spellCheck: false } as const;

interface Run {
  entries: Map<string, CandidateEntry>;
  result: VerificationResult;
}

interface Pending {
  controller: AbortController;
  jobId: string | null;
}

function Pill({ tone, icon: Icon, className, children }: { tone: Tone; icon: LucideIcon; className?: string; children: ReactNode }) {
  return <span className={"status tone-" + tone + (className ? " " + className : "")}><Icon size={13} strokeWidth={2.25} />{children}</span>;
}

/** Map a service-side rejection to the person's own lines. The service never sends candidate text back. */
function rejected(details: Record<string, unknown>, entries: Map<string, CandidateEntry>): string[] {
  const rows = Array.isArray(details.candidates) ? details.candidates as unknown[] : [];
  const lines = rows.flatMap((row) => {
    if (typeof row !== "object" || row === null) return [];
    const { candidate_id: id, reason } = row as { candidate_id?: unknown; reason?: unknown };
    const label = typeof reason === "string" && Object.hasOwn(candidateProblemLabels, reason)
      ? candidateProblemLabels[reason as CandidateProblem] : "不符合输入要求";
    return [(typeof id === "string" ? entries.get(id)?.source ?? "候选" : "候选") + "：" + label + "。"];
  });
  return lines.length ? lines : ["部分候选不符合输入要求。"];
}

interface CandidateVerificationProps {
  api: LocalApiProvider;
  attempt: Attempt;
  onFrame: (frame: number) => void;
  onRefresh: () => Promise<void>;
}

/** Local-only candidate verification. Candidates live in this component's memory and nowhere else. */
export function CandidateVerification({ api, attempt, onFrame, onRefresh }: CandidateVerificationProps) {
  const [mode, setMode] = useState<"single" | "list">("single");
  const [single, setSingle] = useState("");
  const [list, setList] = useState("");
  const [errors, setErrors] = useState<string[]>([]);
  const [message, setMessage] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [submittedCount, setSubmittedCount] = useState(0);
  const [jobId, setJobId] = useState<string | null>(null);
  const [job, setJob] = useState<Job | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [run, setRun] = useState<Run | null>(null);
  const pending = useRef<Pending | null>(null);
  const readiness = attempt.verification_readiness;
  const detail = attempt.verification_detail;
  const [tone, ReadinessIcon] = readinessTones[readiness];
  const micFrames = detail.frames.filter(({ uses }) => uses.includes("mic"));
  const limitedFrames = detail.frames.filter(({ material }) => material !== "usable");

  useEffect(() => {
    // Leaving the attempt stops polling and the local job; leaving the page also forgets what was typed.
    function stop() {
      const current = pending.current;
      pending.current = null;
      if (!current) return;
      current.controller.abort();
      if (current.jobId) void api.cancelJob(current.jobId).catch(() => {});
    }
    function forget() {
      stop();
      setSingle("");
      setList("");
      setErrors([]);
      setMessage(null);
      setRunning(false);
      setJobId(null);
      setJob(null);
      setCancelling(false);
      setRun(null);
    }
    window.addEventListener("pagehide", forget);
    return () => {
      window.removeEventListener("pagehide", forget);
      stop();
    };
  }, [api]);

  function clear() {
    setSingle("");
    setList("");
    setErrors([]);
    setMessage(null);
    setRun(null);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current) return;
    const parsed = mode === "single" ? parseSingleCandidate(single) : parseCandidateList(list);
    setErrors(parsed.errors);
    setMessage(null);
    if (parsed.errors.length) return;
    const entries = new Map(parsed.entries.map((entry) => [entry.id, entry]));
    const current: Pending = { controller: new AbortController(), jobId: null };
    const { signal } = current.controller;
    pending.current = current;
    setRunning(true);
    setSubmittedCount(entries.size);
    try {
      const receipt = await api.startVerification(attempt, parsed.entries.map(({ id, passphrase }) => ({ candidate_id: id, passphrase })));
      if (signal.aborted) {
        void api.cancelJob(receipt.job_id).catch(() => {});
        return;
      }
      current.jobId = receipt.job_id;
      setJobId(receipt.job_id);
      const done = await api.waitForJob(receipt.job_id, setJob, signal);
      current.jobId = null;
      const reference = done.result_ref;
      if (reference && "verification_id" in reference) {
        const result = await api.verification(reference.verification_id, signal);
        setRun({ entries, result });
      } else {
        setMessage(done.state === "cancelled" ? "验证已取消，没有候选完成计算。" : done.error?.message ?? "候选验证失败。");
      }
    } catch (problem) {
      if (signal.aborted) return;
      if (problem instanceof LocalApiError && problem.code === "CANDIDATE_INVALID") {
        setErrors(rejected(problem.details, entries));
      } else {
        setMessage(problem instanceof Error ? problem.message : "候选验证失败。");
        if (problem instanceof LocalApiError && problem.code === "CONTEXT_CHANGED") void onRefresh().catch(() => {});
      }
    } finally {
      if (pending.current === current) {
        pending.current = null;
        setRunning(false);
        setJobId(null);
        setJob(null);
        setCancelling(false);
      }
    }
  }

  async function cancel() {
    const id = pending.current?.jobId;
    if (!id) return;
    setCancelling(true);
    try {
      await api.cancelJob(id);
    } catch (problem) {
      if (!(problem instanceof LocalApiError && problem.status === 409)) {
        setMessage(problem instanceof Error ? problem.message : "无法取消验证。");
      }
      setCancelling(false);
    }
  }

  const progress = job?.verification_progress;
  const title = cancelling ? "正在停止验证" : !job ? "正在提交候选" : job.state === "queued" ? "等待验证" : jobLabels[job.state];

  return <section className="panel verify-panel" aria-label="候选验证">
    <PanelTitle icon={<KeyRound />} meta={<>WPA2-PSK / CCMP · 上下文版本 {attempt.context_version}</>}
      aside={<Pill tone={tone} icon={ReadinessIcon}>{readinessLabels[readiness]}</Pill>}>候选验证</PanelTitle>
    <div className="verify-body">
      <p className="verify-intro">用候选口令在本机重新计算 MIC，并与所选握手帧比较。候选只保留在本页内存中，不进入报告、链接或浏览器存储。</p>
      <div className="verify-material">
        {readiness === "ready" ? <>
          <div className="frame-links">
            <span>比对帧</span>
            {micFrames.map((frame) => <button key={frame.frame_number} type="button" className="frame-tag mono" onClick={() => onFrame(frame.frame_number)}>
              #{frame.frame_number} {frame.role} · {sideLabels[frame.side]}
            </button>)}
          </div>
          {!micFrames.some(({ side }) => side === "ap") && <p className="quiet-note">
            所选报文只包含客户端发出的帧。匹配只说明候选与客户端使用的口令一致，不能确认 AP 侧配置的口令。
          </p>}
        </> : <>
          {detail.reason_codes.length > 0 && <ul className="reason-list">{detail.reason_codes.map((code) => <li key={code}>{readinessReasonLabel(code)}</li>)}</ul>}
          {detail.missing.length > 0 && <p className="verify-items">缺少：{detail.missing.map((item) => materialItemLabels[item]).join("、")}</p>}
          {detail.ambiguous.length > 0 && <p className="verify-items">存在歧义：{detail.ambiguous.map((item) => materialItemLabels[item]).join("、")}</p>}
          {detail.missing.flatMap((item) => materialHints[item] ? [<p key={item} className="quiet-note">{materialHints[item]}</p>] : [])}
        </>}
        {limitedFrames.length > 0 && <ul className="reason-list">
          {limitedFrames.map((frame) => <li key={frame.frame_number}>第 {frame.frame_number} 帧 {frame.role}：{materialStatusLabels[frame.material]}，未用于验证</li>)}
        </ul>}
      </div>
      {readiness === "ready" && <form className="verify-form" onSubmit={(event) => void submit(event)} autoComplete="off">
        <div className="segmented" role="group" aria-label="候选输入方式">
          {([["single", "单个候选"], ["list", "候选列表"]] as const).map(([id, label]) => <button key={id} type="button"
            aria-pressed={mode === id} className={mode === id ? "is-active" : ""} onClick={() => { setMode(id); setErrors([]); }}>{label}</button>)}
        </div>
        {mode === "single"
          ? <input key="single" aria-label="候选口令" value={single} onChange={(event) => setSingle(event.target.value)}
            placeholder="8–63 个可打印 ASCII 字符" className="mono" {...privateField} />
          : <textarea key="list" aria-label="候选列表" value={list} onChange={(event) => setList(event.target.value)}
            placeholder="每行一个候选，最多 100 行" rows={6} className="mono" {...privateField} />}
        <div className="verify-actions">
          <button className="button button-primary" type="submit" disabled={running}><KeyRound size={15} />开始验证</button>
          <button className="button button-ghost" type="button" onClick={clear} disabled={running || (!single && !list && !run && !errors.length)}>清空</button>
          <span className="quiet-note">每次最多 100 个候选，限时 30 秒。暂不支持 64 位十六进制 PSK。</span>
        </div>
      </form>}
      {errors.length > 0 && <ul className="reason-list verify-errors" role="alert">
        {errors.slice(0, 6).map((item) => <li key={item}>{item}</li>)}
        {errors.length > 6 && <li>另有 {errors.length - 6} 项不符合要求。</li>}
      </ul>}
      {running && <JobProgress title={title} detail={"已完成 " + (progress?.tested_count ?? 0) + " / " + (progress?.candidate_count ?? submittedCount) + " 个候选"}
        cancel={jobId && !cancelling ? () => void cancel() : undefined} cancelLabel="取消验证" />}
      {message && <Banner tone="warning" onClose={() => setMessage(null)} closeLabel="关闭验证提示">{message}</Banner>}
      {run && <VerificationRun run={run} attempt={attempt} />}
    </div>
  </section>;
}

function VerificationRun({ run: { entries, result }, attempt }: { run: Run; attempt: Attempt }) {
  // A result belongs to the context it was computed under; a newer SSID never inherits it.
  const stale = !result.context_current || result.context_version !== attempt.context_version;
  const conflicts = result.findings.filter(({ rule_id }) => rule_id === "CANDIDATE_MIC_EVIDENCE_CONFLICT");
  return <section className={"verify-result" + (stale ? " is-stale" : "")} aria-label="验证结果">
    <div className="verify-summary">
      <strong>已测试 {result.tested_count} / {result.candidate_count} 个候选</strong>
      {result.state !== "ready" && <span className="tag tag-warn">{result.state === "cancelled" ? "已取消" : stopReasonLabel(result.stop_reason ?? "UNKNOWN")}</span>}
      {stale && <span className="tag tag-warn"><History size={11} />基于旧上下文（版本 {result.context_version}）</span>}
    </div>
    {stale && <p className="inline-note warning-note"><TriangleAlert size={14} />这次结果基于上下文版本 {result.context_version}，不代表当前 SSID 下的结论。请按当前上下文重新验证。</p>}
    {conflicts.map((finding) => <div key={finding.rule_id} className="verify-conflict" role="alert">
      <TriangleAlert size={16} />
      <div className="verify-conflict-copy">
        <strong>{finding.summary}</strong>
        {[...finding.field_assertions, ...finding.possible_explanations.map((item) => "可能原因：" + item)].map((item) => <p key={item}>{item}</p>)}
      </div>
    </div>)}
    {result.notice && <p className="verify-notice">{result.notice}</p>}
    <ol className="candidate-list" aria-label="逐候选结果">
      {result.candidates.map((candidate) => <CandidateRow key={candidate.candidate_id} candidate={candidate} entry={entries.get(candidate.candidate_id)} />)}
    </ol>
    {result.limitations.length > 0 && <ul className="reason-list">{result.limitations.map((item) => <li key={item}>{item}</li>)}</ul>}
  </section>;
}

function CandidateRow({ candidate, entry }: { candidate: CandidateResult; entry?: CandidateEntry }) {
  const [tone, Icon] = candidateTones[candidate.status];
  const matched = (side: EvidenceSide) => candidate.per_frame_results
    .filter((frame) => frame.side === side && frame.result === "matched")
    .map(({ frame_number }) => frame_number);
  return <li className={"candidate-row is-" + candidate.status}>
    <div className="candidate-head">
      <span className="candidate-source">{entry?.source ?? "候选"}</span>
      <span className="candidate-text mono" title={entry?.passphrase}>{entry?.passphrase ?? candidate.candidate_id}</span>
      <Pill tone={tone} icon={Icon} className="candidate-status">{candidateStatusLabels[candidate.status]}</Pill>
      <span className="candidate-time mono" title="本机实测耗时">{formatElapsed(candidate.elapsed_ms)}</span>
    </div>
    {candidate.per_frame_results.length > 0 && <div className="mic-results">
      {candidate.per_frame_results.map((frame) => <MicResult key={frame.frame_number} result={frame.result}
        side={frame.role + "（" + sideLabels[frame.side] + "）#" + frame.frame_number} value={frameResultLabels[frame.result]} />)}
    </div>}
    {(["client", "ap"] as const).map((side) => {
      const frames = matched(side);
      return frames.length ? <p key={side} className="candidate-match">{matchedSideSentence(side, frames)}</p> : null;
    })}
  </li>;
}
