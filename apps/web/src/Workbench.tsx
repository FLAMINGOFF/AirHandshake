import { ArrowDown, ArrowRightLeft, ArrowUp, BookOpen, Check, ChevronRight, CircleCheck, CircleDashed, CircleHelp, CircleSlash, CircleX, Copy, Eye, EyeOff, FileSearch, Info, Layers3, ListTree, LoaderCircle, Pause, Play, Repeat2, Router, ScanLine, ScanSearch, Search, SkipBack, SkipForward, Smartphone, TriangleAlert, X, type LucideIcon } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { SequenceGlyph } from "./Brand";
import { connectionStages, demoMicTrace, demoSamples, learningCards, learningQuestions, protocolStages } from "./demo";
import { directionLabels, formatRelative, observationLabels, profileLabels, retryLabels, roleLabels, steps, stopReasonLabel, syntheticMicTraceLabel } from "./labels";
import { isHandshakeAttempt, missingSteps, pageRows, stepDirections, type Step } from "./timeline";
import { localBuild } from "./providers";
import type { Attempt, Capture, Event, Finding, FrameEvidence, ObservationStatus } from "./types";

export const FRAMES_PER_VIEW = 80;

const statusIcons: Record<ObservationStatus, LucideIcon> = {
  complete: CircleCheck,
  partial: CircleDashed,
  ambiguous: TriangleAlert,
  unsupported: CircleSlash,
};

export function Status({ value }: { value: ObservationStatus }) {
  const Icon = statusIcons[value];
  return <span className={"status status-" + value}><Icon size={13} strokeWidth={2.25} />{observationLabels[value]}</span>;
}

export function PanelTitle({ icon, children, meta, aside }: { icon: ReactNode; children: ReactNode; meta?: ReactNode; aside?: ReactNode }) {
  return <div className="panel-title">
    <h2>{icon}{children}</h2>
    {meta && <span className="panel-meta">{meta}</span>}
    {aside && <span className="panel-aside">{aside}</span>}
  </div>;
}

function roleShort(role: Event["role"]) {
  return role === "group_key" ? "G" : role === "unknown" ? "?" : role;
}

/** Four cells for M1–M4: filled when the attempt has an attributable observation of that step. */
function StepBar({ events }: { events: readonly Event[] }) {
  const missing = new Set(missingSteps(events));
  return <span className="stepbar" aria-hidden="true">
    {steps.map((step) => <i key={step} className={stepDirections[step] + (missing.has(step) ? "" : " is-seen")} />)}
  </span>;
}

export function StepTrack({ events }: { events: readonly Event[] }) {
  const missing = new Set(missingSteps(events));
  return <ol className="steptrack" aria-label="四次握手步骤">
    {steps.map((step) => {
      const seen = !missing.has(step);
      return <li key={step} className={stepDirections[step] + (seen ? " is-seen" : "")}>
        {seen ? <Check size={12} strokeWidth={2.75} /> : <span className="steptrack-gap" />}
        <span className="mono">{step}</span><span className="sr-only">{seen ? "已观察" : "未观察"}</span>
      </li>;
    })}
  </ol>;
}

interface SidebarProps {
  attempts: Attempt[];
  selectedId: string | null;
  onSelect: (id: string) => void;
  sampleId?: string;
  onSample: (id: typeof demoSamples[number]["id"]) => void;
  more: boolean;
  onMore: () => void;
  loadingMore: boolean;
}

export function Sidebar({ attempts, selectedId, onSelect, sampleId, onSample, more, onMore, loadingMore }: SidebarProps) {
  const [search, setSearch] = useState("");
  const [othersChoice, setOthersChoice] = useState<boolean | null>(null);
  const query = search.trim().toLowerCase();
  const filtered = attempts.filter(({ peer_context: peer, observation_status: status }) => {
    return [peer.ssid_display, peer.ap, peer.sta, peer.stream_key, observationLabels[status]]
      .some((text) => text?.toLowerCase().includes(query));
  });
  const handshakes = filtered.filter(isHandshakeAttempt);
  // Lone group key messages and unclassified EAPOL frames each form an attempt of their own; fold them away by default.
  const others = filtered.filter((attempt) => !isHandshakeAttempt(attempt));
  const othersOpen = othersChoice ?? (!!query || others.some(({ attempt_id }) => attempt_id === selectedId));
  const card = (attempt: Attempt) => {
    const peer = attempt.peer_context;
    const selected = attempt.attempt_id === selectedId;
    const kinds = [...new Set(attempt.events.map(({ role }) => roleLabels[role]))].join("、");
    return <button className={"attempt" + (selected ? " is-selected" : "")}
      key={attempt.attempt_id} type="button" onClick={() => onSelect(attempt.attempt_id)} aria-pressed={selected}>
      <span className="attempt-head">
        <strong>{peer.ssid_display ?? "未知 SSID"}</strong>
        <Status value={attempt.observation_status} />
      </span>
      <span className="attempt-steps">
        {isHandshakeAttempt(attempt) ? <StepBar events={attempt.events} /> : <span className="attempt-kind">{kinds || "无可归属消息"}</span>}
        {attempt.events.length > 0 && <span className="mono">#{attempt.events[0].frame_number}</span>}</span>
      <span className="attempt-peer"><span className="peer-key">STA</span><span className="mono" title={peer.sta}>{peer.sta}</span></span>
      <span className="attempt-peer"><span className="peer-key">AP</span><span className="mono" title={peer.ap}>{peer.ap}</span></span>
    </button>;
  };
  return <aside className={"panel sidebar" + (localBuild ? "" : " samples-first")} aria-label="会话浏览器">
    <PanelTitle icon={<ListTree />}>会话浏览器</PanelTitle>
    <div className="sessions">
      <div className="search-field">
        <Search size={15} />
        <input type="search" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="搜索 SSID / MAC" aria-label="搜索会话" />
      </div>
      <div className="section-label"><span>捕获尝试</span><span className="count mono">{attempts.length}{more ? "+" : ""}</span></div>
      <div className="attempt-list">
        {handshakes.map(card)}
        {others.length > 0 && (handshakes.length === 0 ? others.map(card) : <div className="attempt-group">
          <button className="disclosure-toggle attempt-group-toggle" type="button" aria-expanded={othersOpen} onClick={() => setOthersChoice(!othersOpen)}>
            <ChevronRight size={14} className="disclosure-icon" />组密钥与其他 EAPOL 记录<span className="count mono">{others.length}</span>
          </button>
          {othersOpen && others.map(card)}
        </div>)}
        {filtered.length === 0 && <p className="sidebar-empty">{query ? "当前列表中没有匹配的会话。" : "尚无已重建的握手尝试。"}</p>}
      </div>
      {more && <button className="button button-ghost more" type="button" onClick={onMore} disabled={loadingMore}>{loadingMore ? "正在加载…" : "加载更多尝试"}</button>}
    </div>
    <div className="samples">
      <div className="section-label"><span>演示样本</span></div>
      <div className="sample-list">
        {demoSamples.map((sample) => {
          const events = sample.attempts[0]?.events ?? [];
          return <button className={"sample" + (sample.id === sampleId ? " is-selected" : "")} key={sample.id} type="button"
            onClick={() => { setSearch(""); onSample(sample.id); }} aria-pressed={sample.id === sampleId} aria-label={sample.label} title={sample.description}>
            <SequenceGlyph events={events} missing={missingSteps(events)} />
            <span className="sample-copy"><strong>{sample.label}</strong><small>{sample.description}</small></span>
          </button>;
        })}
      </div>
    </div>
  </aside>;
}

interface TimelineProps {
  attempt: Attempt | null;
  selectedFrame: number | null;
  events: Event[];
  onFrame: (number: number) => void;
  showingRetries: boolean;
  onToggleRetries: () => void;
  playing: boolean;
  onTogglePlaying: () => void;
  onStep: (delta: number) => void;
  page: number;
  onPage: (page: number) => void;
  empty?: ReactNode;
}

export function Timeline(props: TimelineProps) {
  const { attempt, selectedFrame, onFrame, showingRetries, playing, page, events } = props;
  const body = useRef<HTMLDivElement>(null);
  const fromKeyboard = useRef(false);
  const activeIndex = events.findIndex(({ frame_number }) => frame_number === selectedFrame);
  const retries = attempt?.events.filter(({ retry }) => retry !== null).length ?? 0;
  const missing = attempt ? missingSteps(attempt.events) : [];
  const pageCount = Math.ceil(events.length / FRAMES_PER_VIEW);
  const rows = attempt ? pageRows(events, missing, page, FRAMES_PER_VIEW) : [];

  useEffect(() => {
    const container = body.current;
    const row = container?.querySelector<HTMLElement>(`[data-frame="${selectedFrame}"]`);
    if (!container || !row) return;
    // On narrow screens the diagram is not its own scroll area, so let focus move the page instead.
    const scrollable = container.scrollHeight > container.clientHeight;
    if (fromKeyboard.current) {
      fromKeyboard.current = false;
      row.focus({ preventScroll: scrollable });
    }
    if (!scrollable) return;
    // Keep the selected message inside the diagram's own scroll area without moving the page.
    const top = row.offsetTop;
    const bottom = top + row.offsetHeight;
    if (top < container.scrollTop) container.scrollTop = top;
    else if (bottom > container.scrollTop + container.clientHeight) container.scrollTop = bottom - container.clientHeight;
  }, [selectedFrame, page, attempt?.attempt_id]);

  return <section className="panel timeline" aria-label="握手时间线" onKeyDown={(event) => {
    if (event.target instanceof HTMLButtonElement && event.target.classList.contains("event-row") &&
      (event.key === "ArrowUp" || event.key === "ArrowDown")) {
      event.preventDefault();
      fromKeyboard.current = true;
      props.onStep(event.key === "ArrowUp" ? -1 : 1);
    }
  }}>
    <PanelTitle icon={<ArrowRightLeft />} meta={attempt && <>{attempt.peer_context.ssid_display ?? "未知 SSID"}</>}
      aside={attempt && <Status value={attempt.observation_status} />}>握手时间线</PanelTitle>
    {attempt ? <>
      <div className="timeline-toolbar">
        <div className="playback" aria-label="时间线播放控制">
          <button aria-label="上一步" title="上一步" className="icon-button" onClick={() => props.onStep(-1)}
            disabled={activeIndex <= 0}><SkipBack size={15} /></button>
          <button className={"button button-play" + (playing ? " is-playing" : "")} onClick={props.onTogglePlaying} disabled={events.length < 2}>
            {playing ? <Pause size={14} /> : <Play size={14} />}{playing ? "暂停" : "播放"}
          </button>
          <button aria-label="下一步" title="下一步" className="icon-button" onClick={() => props.onStep(1)}
            disabled={activeIndex >= events.length - 1}><SkipForward size={15} /></button>
          <span className="event-count mono">{activeIndex < 0 ? "—" : activeIndex + 1} / {events.length} 帧</span>
        </div>
        <div className="toolbar-end">
          <StepTrack events={attempt.events} />
          {!!retries && <button className="button button-ghost retry-toggle" aria-pressed={!showingRetries} onClick={props.onToggleRetries}>
            {showingRetries ? <EyeOff size={14} /> : <Eye size={14} />}{showingRetries ? "隐藏重传" : "显示重传"} ({retries})
          </button>}
        </div>
      </div>
      <div className="sequence">
        <div className="sequence-head" aria-hidden="true">
          <span className="column-label">相对时间</span>
          <span className="lanes">
            <span className="lane lane-ap"><span className="lane-node"><Router size={15} /></span>
              <span className="lane-text"><strong>接入点 <small>AP</small></strong><span className="mono">{attempt.peer_context.ap}</span></span></span>
            <span className="lane lane-sta"><span className="lane-node"><Smartphone size={15} /></span>
              <span className="lane-text"><strong>客户端 <small>STA</small></strong><span className="mono">{attempt.peer_context.sta}</span></span></span>
          </span>
          <span className="column-label column-frame">帧号</span>
        </div>
        <div className="sequence-body" ref={body}>
          <div className="sequence-track">
            <div className="lifelines" aria-hidden="true"><span /></div>
            {rows.map((row) => row.kind === "gap"
              ? <GapRow key={"gap-" + row.step} step={row.step} />
              : <EventRow key={row.event.frame_number} event={row.event} selected={selectedFrame === row.event.frame_number} onFrame={onFrame} />)}
          </div>
        </div>
      </div>
      <div className="timeline-footer">
        <span className="legend"><i className="legend-solid" />实际观察</span>
        <span className="legend"><i className="legend-dashed" />未观察步骤</span>
        {missing.length > 0 && <span className="missing-note"><Layers3 size={14} />本次未观察到可归属的 {missing.join("、")}。</span>}
        {pageCount > 1 && <span className="frame-paging">
          <button className="icon-button" aria-label="上一页帧" disabled={page === 0} onClick={() => props.onPage(page - 1)}><ArrowUp size={14} /></button>
          <span>第 {page + 1} / {pageCount} 页</span>
          <button className="icon-button" aria-label="下一页帧" disabled={page + 1 >= pageCount} onClick={() => props.onPage(page + 1)}><ArrowDown size={14} /></button>
        </span>}
        <span className="stream-key mono" title={attempt.peer_context.stream_key}>{attempt.peer_context.stream_key}</span>
      </div>
    </> : props.empty ?? <Empty icon={<ArrowRightLeft />} title="等待握手数据" text="选择左侧演示样本，或导入本机捕获文件。" />}
  </section>;
}

function RelativeTime({ value }: { value: number | null }) {
  const text = formatRelative(value);
  const amount = text.endsWith(" ms") ? text.slice(0, -3) : text;
  return <span className="event-time mono">{amount}{amount !== text && <small> ms</small>}</span>;
}

function EventRow({ event, selected, onFrame }: { event: Event; selected: boolean; onFrame: (number: number) => void }) {
  return <button type="button" data-frame={event.frame_number} aria-label={"第 " + event.frame_number + " 帧 " + event.role}
    aria-pressed={selected} onClick={() => onFrame(event.frame_number)}
    className={"event-row " + event.direction + (selected ? " is-selected" : "") + (event.retry ? " is-retry" : "")}>
    <RelativeTime value={event.relative_ms} />
    <span className="event-flow">
      <span className="event-caption">
        <strong>{roleLabels[event.role]}</strong>
        {event.retry && <small className="tag tag-warn"><Repeat2 size={11} />{retryLabels[event.retry]}</small>}
        {event.classification === "ambiguous" && <small className="tag tag-warn"><TriangleAlert size={11} />关联歧义</small>}
      </span>
      <span className="wire-wrap">
        <span className="wire"><span className="wire-dot" /><span className="packet" /></span>
        <span className="role-pill mono">{roleShort(event.role)}</span>
      </span>
    </span>
    <span className="frame-tag mono">#{event.frame_number}</span>
  </button>;
}

function GapRow({ step }: { step: Step }) {
  return <div className={"gap-row " + stepDirections[step]} role="note" aria-label={"理论流程中还包含 " + step + "，但本次未观察到"}>
    <span className="event-time mono">—</span>
    <span className="event-flow">
      <span className="event-caption"><strong>{roleLabels[step]}</strong><small className="tag tag-muted">未观察到</small></span>
      <span className="wire-wrap">
        <span className="wire" />
        <span className="role-pill mono">{step}</span>
      </span>
    </span>
    <span />
  </div>;
}

const fieldNames: Record<string, string> = {
  eapol_version: "EAPOL 版本", eapol_type: "EAPOL 类型", eapol_length: "EAPOL 长度",
  descriptor_type: "描述符类型", descriptor_version: "描述符版本", key_info: "Key Information",
  key_length: "Key Length", key_data_length: "Key Data 长度", pairwise_key: "Pairwise",
  ack: "ACK", mic_flag: "MIC 标志", mic_present: "MIC 字段存在", install: "Install", secure: "Secure",
  encrypted_key_data: "Encrypted Key Data", nonce_present: "Nonce 存在",
  status_code: "关联状态码", reason_code: "断连原因码",
};

/** Key Information flags that identify the pairwise message, drawn as a bit row. */
const flagNames: Record<string, string> = { ack: "ACK", mic_flag: "MIC", install: "Install", secure: "Secure" };

const expertFieldNames: Record<string, string> = {
  sequence: "序列号", fragment: "分片编号", retry: "Retry", subtype: "802.11 子类型", channel: "信道",
  tshark_message: "TShark 消息提示", fcs_status: "FCS 状态", to_ds: "To DS", from_ds: "From DS",
  protected: "Protected", section_number: "Section", interface_id: "接口 ID", link_type: "链路类型",
  ssid_display: "SSID", ssid_hex: "SSID 字节", akm: "AKM", pairwise: "Pairwise Cipher", group: "Group Cipher",
};

function displayValue(value: unknown): string {
  if (typeof value === "boolean") return value ? "1 · 是" : "0 · 否";
  if (typeof value === "string" || typeof value === "number") return String(value);
  if (Array.isArray(value) && value.every((item) => typeof item === "string")) return value.length ? value.join("、") : "—";
  return "—";
}

const present = (fields: Record<string, unknown>, key: string) => fields[key] !== null && fields[key] !== undefined;

interface EvidenceProps {
  event?: Event;
  frame: FrameEvidence | null;
  frameNumber: number | null;
  loading: boolean;
  error: string | null;
  onSelect: (frameNumber: number) => void;
}

export function Evidence({ event, frame, frameNumber, loading, error, onSelect }: EvidenceProps) {
  const [copyMessage, setCopyMessage] = useState("");
  const stage = event?.role && event.role in protocolStages ? protocolStages[event.role as keyof typeof protocolStages] : null;
  const canCopy = globalThis.isSecureContext && !!navigator.clipboard;
  const fields = frame?.fields ?? {};
  const flags = Object.keys(flagNames).filter((key) => present(fields, key));
  const copied = copyMessage === "已复制帧摘要";

  useEffect(() => {
    if (!copyMessage) return;
    const timer = window.setTimeout(() => setCopyMessage(""), 2000);
    return () => window.clearTimeout(timer);
  }, [copyMessage]);

  return <aside className="panel inspector" aria-label="帧证据">
    <PanelTitle icon={<FileSearch />} aside={frameNumber !== null && canCopy && <button className={"icon-button" + (copied ? " is-done" : "")} type="button" aria-label="复制帧摘要" title="复制帧摘要"
      onClick={() => {
        const text = [event?.role, "第 " + frameNumber + " 帧", event && directionLabels[event.direction]].filter(Boolean).join(" · ");
        void navigator.clipboard.writeText(text).then(() => setCopyMessage("已复制帧摘要"), () => setCopyMessage("无法复制帧摘要"));
      }}>{copied ? <Check size={15} /> : <Copy size={15} />}</button>}>帧证据</PanelTitle>
    {frameNumber === null ? <Empty icon={<FileSearch />} title="选择一帧" text="选中时间线事件即可查看字段与分类依据。" /> :
      <div className={"inspector-body " + (event?.direction ?? "unknown")}>
        <div className="frame-hero">
          <div className="frame-number"><small>原始帧号</small><strong className="mono">#{frameNumber}</strong></div>
          {event && <div className="frame-role">
            <span className="role-badge mono">{roleShort(event.role)}</span>
            <span className="frame-direction">{directionLabels[event.direction]}</span>
          </div>}
        </div>
        <span className="sr-only" role="status">{copyMessage}</span>
        {stage && <section className="stage-note"><h3><CircleHelp size={15} />{stage.title}</h3><p>{stage.description}</p></section>}
        {flags.length > 0 && <dl className="flag-row" aria-label="Key Information 标志位">
          {flags.map((key) => <div key={key} className={fields[key] === true ? "is-set" : ""}>
            <dt>{flagNames[key]}</dt><dd className="mono">{fields[key] === true ? "1" : fields[key] === false ? "0" : displayValue(fields[key])}</dd>
          </div>)}
        </dl>}
        <dl className="kv">
          {event && <><div><dt>相对时间</dt><dd className="mono">{formatRelative(event.relative_ms)}</dd></div>
            <div><dt>Replay Counter</dt><dd className="mono">{event.replay_counter ?? "—"}</dd></div></>}
          {frame && <>
            <div><dt>捕获长度</dt><dd className="mono">{frame.lengths.captured ?? "—"} / {frame.lengths.original ?? "—"} B</dd></div>
            {Object.entries(fieldNames).filter(([key]) => !(key in flagNames) && present(fields, key))
              .map(([key, label]) => <div key={key}><dt>{label}</dt><dd className="mono">{displayValue(fields[key])}</dd></div>)}
          </>}
        </dl>
        {loading && <p className="inline-note" role="status"><LoaderCircle size={14} className="spin" />正在读取原始帧索引…</p>}
        {error && <p className="inline-note warning-note" role="alert"><TriangleAlert size={14} />{error}</p>}
        {!!event?.related_frame_numbers.length && <div className="frame-links">
          <span>关联证据</span>{event.related_frame_numbers.map((num) => <button key={num} type="button" className="frame-tag mono" onClick={() => onSelect(num)}>#{num}</button>)}
        </div>}
        {(!!event?.classification_reasons.length || !!frame) && <details className="disclosure">
          <summary><ChevronRight size={14} className="disclosure-icon" />证据详情</summary>
          <div className="disclosure-body">
            {!!event?.classification_reasons.length && <ul className="reason-list">{event.classification_reasons.map((item) => <li key={item}>{item}</li>)}</ul>}
            {frame && <>
              <dl className="kv kv-compact">
                <div><dt>捕获流</dt><dd className="mono">{frame.stream_key}</dd></div>
                <div><dt>原始时间戳</dt><dd className="mono">{frame.timestamp ?? "—"}</dd></div>
                <div><dt>发送地址</dt><dd className="mono">{frame.addresses.ta ?? "—"}</dd></div>
                <div><dt>接收地址</dt><dd className="mono">{frame.addresses.ra ?? "—"}</dd></div>
                {Object.entries(expertFieldNames).filter(([key]) => present(fields, key))
                  .map(([key, label]) => <div key={key}><dt>{label}</dt><dd className="mono">{displayValue(fields[key])}</dd></div>)}
              </dl>
              {frame.lengths.truncated && <p className="inline-note warning-note"><TriangleAlert size={14} />当前帧长度受限。</p>}
              {!!frame.warnings.length && <ul className="reason-list">{frame.warnings.map((item) => <li key={item}>{item}</li>)}</ul>}
            </>}
          </div>
        </details>}
      </div>}
  </aside>;
}

function FindingBasis({ finding }: { finding: Finding }) {
  const groups: [string, ReactNode][] = [];
  if (finding.observed_facts.length) groups.push(["观察事实", <ul>{finding.observed_facts.map((item) => <li key={item}>{item}</li>)}</ul>]);
  if (finding.field_assertions.length) groups.push(["字段依据", <ul>{finding.field_assertions.map((item) => <li key={item}>{item}</li>)}</ul>]);
  if (finding.possible_explanations.length) groups.push(["可能原因", <p>{finding.possible_explanations.join("、")}</p>]);
  if (finding.missing_evidence.length) groups.push(["缺失证据", <p>{finding.missing_evidence.join("、")}</p>]);
  if (finding.suggested_lab_check) groups.push(["复核建议", <p>{finding.suggested_lab_check}</p>]);
  if (!groups.length) return null;
  return <details className="disclosure finding-basis">
    <summary><ChevronRight size={14} className="disclosure-icon" />查看依据</summary>
    <dl className="basis">{groups.map(([label, content]) => <div key={label}><dt>{label}</dt><dd>{content}</dd></div>)}</dl>
  </details>;
}

export function Findings({ attempt, capture, onFrame }: { attempt: Attempt | null; capture: Capture | null; onFrame: (number: number) => void }) {
  const findings: Finding[] = [...(attempt?.findings ?? []), ...(capture?.findings ?? [])];
  return <section className="panel findings" aria-label="观察与诊断">
    <PanelTitle icon={<ScanLine />} aside={<span className="count mono">{findings.length}</span>}>观察与诊断</PanelTitle>
    <div className="findings-body">
      {attempt && <div className="context-chips">
        <span className="chip">{profileLabels[attempt.peer_context.profile.state]}</span>
        <span className="chip">联网结果：未知</span>
        {attempt.followup_observations.length > 0 && <span className="chip">后续观察：{[...new Set(attempt.followup_observations.map(({ kind }) => kind === "protected_data_seen" ? "保护数据" : "断连帧"))].join("、")}</span>}
      </div>}
      {findings.length === 0 && <div className="findings-empty">
        <span className="findings-empty-icon" aria-hidden="true"><ScanSearch size={18} /></span>
        <p>当前范围暂无其他诊断。</p>
      </div>}
      {findings.map((finding, index) => <article className={"finding " + finding.severity} key={finding.rule_id + "-" + index}>
        <span className="finding-icon">{finding.severity === "warning" ? <TriangleAlert size={16} /> : <ScanLine size={16} />}</span>
        <div className="finding-main">
          <strong>{finding.summary}</strong>
          {finding.evidence_frame_refs.length > 0 && <div className="frame-links">
            <span>证据帧</span>
            {finding.evidence_frame_refs.slice(0, 12).map(({ frame_number }, i) => <button key={frame_number + "-" + i} type="button"
              className="frame-tag mono" onClick={() => onFrame(frame_number)}>#{frame_number}</button>)}
            {finding.evidence_frame_refs.length > 12 && <span>另有 {finding.evidence_frame_refs.length - 12} 项</span>}
          </div>}
          <FindingBasis finding={finding} />
        </div>
      </article>)}
      {capture && (capture.processed_scope || capture.limitations.length > 0) && <details className="disclosure capture-limits">
        <summary><ChevronRight size={14} className="disclosure-icon" />捕获分析范围</summary>
        <div className="disclosure-body">
          {capture.processed_scope && <p>已处理 {capture.processed_scope.processed_frames.toLocaleString()} 帧 · 相关帧 {capture.processed_scope.related_frames.toLocaleString()}
            {capture.stop_reason && <> · 停止原因：{stopReasonLabel(capture.stop_reason)}</>}</p>}
          {!!capture.limitations.length && <ul className="reason-list">{capture.limitations.map((limitation) => <li key={limitation}>{limitation}</li>)}</ul>}
        </div>
      </details>}
    </div>
  </section>;
}

/** How each key in the chain feeds the next one; the cards below explain the terms. */
const chainLinks = ["+ 双方随机数与 MAC", "用其中的 KCK"];

export function Learning({ synthetic }: { synthetic: boolean }) {
  const [mic, setMic] = useState(false);
  return <section className="panel learning" aria-label="协议知识">
    <PanelTitle icon={<BookOpen />}>协议知识</PanelTitle>
    <div className="learning-body">
      <p className="key-flow">
        {learningCards.map((card, index) => <span className="key-step" key={card.id}>
          <span className="key-node mono">{card.id}</span>
          {index < chainLinks.length && <span className="key-arrow">{chainLinks[index]}</span>}
        </span>)}
      </p>
      <ol className="key-cards">
        {learningCards.map((card) => <li className="key-card" key={card.id}>
          <div className="key-card-head"><strong className="key-id mono">{card.id}</strong><span>{card.title}</span></div>
          <p>{card.description}</p>
        </li>)}
      </ol>
      {synthetic && <div className="mic-lesson">
        <button className="disclosure-toggle" type="button" aria-expanded={mic} onClick={() => setMic(!mic)}>
          <ChevronRight size={14} className="disclosure-icon" />合成 MIC 教学轨迹
        </button>
        {mic && <div className="mic-traces">
          <p>{syntheticMicTraceLabel}</p>
          {demoMicTrace.map((row) => <article key={row.example}>
            <strong>{row.example}</strong>
            <div className="mic-results">
              <MicResult side="M2（STA）" value={row.m2} />
              <MicResult side="M3（AP）" value={row.m3} />
            </div>
            <p>{row.conclusion}</p>
          </article>)}
        </div>}
      </div>}
      <details className="disclosure protocol-context">
        <summary><ChevronRight size={14} className="disclosure-icon" />无线连接各阶段</summary>
        <ol className="stage-steps">{connectionStages.map(({ title, description }) => <li key={title} className={title === "四次握手" ? "is-current" : ""}>
          <strong>{title}</strong><p>{description}</p>
        </li>)}</ol>
      </details>
      <details className="disclosure protocol-faq">
        <summary><ChevronRight size={14} className="disclosure-icon" />常见疑问</summary>
        <dl className="faq">{learningQuestions.map(({ question, answer }) => <div key={question}>
          <dt>{question}</dt><dd>{answer}</dd>
        </div>)}</dl>
      </details>
    </div>
  </section>;
}

/** One MIC comparison. The synthetic trace passes only the label; live results also pass the outcome. */
export function MicResult({ side, value, result }: { side: string; value: string; result?: "matched" | "not_matched" | "not_verifiable" }) {
  const outcome = result ?? (value === "匹配" ? "matched" : "not_matched");
  return <span className={"mic-result" + (outcome === "matched" ? " is-match" : outcome === "not_verifiable" ? " is-unknown" : "")}>
    {outcome === "matched" ? <Check size={13} strokeWidth={2.5} /> : outcome === "not_verifiable" ? <CircleHelp size={13} /> : <CircleX size={13} />}{side} {value}
  </span>;
}

export function Empty({ icon, title, text, children }: { icon: ReactNode; title: string; text: string; children?: ReactNode }) {
  return <div className="empty"><span className="empty-icon">{icon}</span><strong>{title}</strong><p>{text}</p>{children}</div>;
}

interface JobProgressProps {
  title: string;
  frames?: number;
  related?: number;
  /** Replaces the frame counts, for jobs that count something else. */
  detail?: ReactNode;
  cancel?: () => void;
  cancelLabel?: string;
}

export function JobProgress({ title, frames = 0, related = 0, detail, cancel, cancelLabel = "取消解析" }: JobProgressProps) {
  return <section className="job-progress" role="status">
    <span className="job-icon"><LoaderCircle size={18} className="spin" /></span>
    <div className="job-copy"><strong>{title}</strong><p>{detail ?? <>已处理 {frames.toLocaleString()} 帧 · 相关帧 {related.toLocaleString()}</>}</p></div>
    {cancel && <button onClick={cancel} type="button" className="button button-secondary">{cancelLabel}</button>}
    <span className="job-bar" aria-hidden="true"><span /></span>
  </section>;
}

export function Banner({ tone, children, onClose, closeLabel }: { tone: "info" | "warning"; children: ReactNode; onClose?: () => void; closeLabel?: string }) {
  return <div className={"banner banner-" + tone} role={tone === "warning" ? "alert" : "status"}>
    {tone === "warning" ? <TriangleAlert size={16} /> : <Info size={16} />}
    <span className="banner-text">{children}</span>
    {onClose && <button type="button" className="icon-button icon-button-ghost" aria-label={closeLabel} onClick={onClose}><X size={15} /></button>}
  </div>;
}
