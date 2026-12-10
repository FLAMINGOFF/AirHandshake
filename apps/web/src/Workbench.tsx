import { Activity, ArrowDown, ArrowLeft, ArrowRight, ArrowUp, ChevronRight, CircleHelp, Clock3, Copy, Eye, EyeOff, FileSearch, Filter, Layers3, ListTree, Pause, Play, Radio, Repeat2, Rows3, ScanLine, SkipBack, SkipForward, TriangleAlert, Wifi } from "lucide-react";
import { useState, type ReactNode } from "react";
import { connectionStages, demoMicTrace, demoSamples, learningCards, protocolStages } from "./demo";
import { directionLabels, formatRelative, hasPairwiseStep, observationLabels, profileLabels, retryLabels, roleLabels, steps } from "./labels";
import type { Attempt, Capture, Event, Finding, FrameEvidence, ObservationStatus } from "./types";

export const FRAMES_PER_VIEW = 80;

export function Status({ value }: { value: ObservationStatus }) {
  return <span className={"status status-" + value}><span className="status-dot" />{observationLabels[value]}</span>;
}

export function PanelTitle({ icon, children, aside }: { icon: ReactNode; children: ReactNode; aside?: ReactNode }) {
  return <div className="panel-title"><h2>{icon}{children}</h2>{aside}</div>;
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

const sampleIcons = [Activity, ScanLine, Repeat2];
export function Sidebar({ attempts, selectedId, onSelect, sampleId, onSample, more, onMore, loadingMore }: SidebarProps) {
  const [search, setSearch] = useState("");
  const query = search.trim().toLowerCase();
  const filtered = attempts.filter(({ peer_context: peer, observation_status: status }) => {
    return [peer.ssid_display, peer.ap, peer.sta, peer.stream_key, observationLabels[status]]
      .some((text) => text?.toLowerCase().includes(query));
  });
  return <aside className="panel sidebar" aria-label="会话浏览器">
    <PanelTitle icon={<ListTree />}>会话浏览器</PanelTitle>
    <div className="search-field">
      <Filter size={14} />
      <input type="search" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="搜索 SSID / MAC" aria-label="搜索会话" />
    </div>
    <div className="section-label">捕获尝试 <span>{attempts.length}{more ? "+" : ""}</span></div>
    <div className="attempt-list">
      {filtered.map((attempt) => {
        const peer = attempt.peer_context;
        return <button className={"attempt " + (attempt.attempt_id === selectedId ? "is-selected" : "")}
          key={attempt.attempt_id} type="button" onClick={() => onSelect(attempt.attempt_id)}
          aria-pressed={attempt.attempt_id === selectedId}>
          <Radio size={16} />
          <span className="attempt-content">
            <strong>{peer.ssid_display ?? "未知 SSID"}</strong>
            <span className="mono" title={peer.sta}>{peer.sta}</span>
            <span className="attempt-meta" title={peer.ap}>AP <span className="mono">{peer.ap}</span>{attempt.events.length > 0 && <span className="mono"> · #{attempt.events[0].frame_number}</span>}</span>
            <Status value={attempt.observation_status} />
          </span>
          <ChevronRight size={14} className="attempt-chevron" />
        </button>;
      })}
      {filtered.length === 0 && <p className="sidebar-empty">{query ? "当前列表中没有匹配的会话。" : "尚无已重建的握手尝试。"}</p>}
    </div>
    {more && <button className="button button-quiet more" type="button" onClick={onMore} disabled={loadingMore}>{loadingMore ? "正在加载…" : "加载更多尝试"}</button>}
    <div className="sample-section">
      <div className="section-label">演示样本</div>
      {demoSamples.map((sample, index) => {
        const Icon = sampleIcons[index] ?? Activity;
        return <button className={"sample " + (sample.id === sampleId ? "is-selected" : "")} key={sample.id} type="button"
          onClick={() => { setSearch(""); onSample(sample.id); }} aria-pressed={sample.id === sampleId} aria-label={sample.label}>
          <Icon size={15} />
          <span><strong>{sample.label}</strong><small>{sample.description}</small></span>
          <ChevronRight size={14} className="sample-chevron" />
        </button>;
      })}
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
}

export function Timeline(props: TimelineProps) {
  const { attempt, selectedFrame, onFrame, showingRetries, playing, page, events } = props;
  const activeIndex = events.findIndex(({ frame_number }) => frame_number === selectedFrame);
  const retries = attempt?.events.filter(({ retry }) => retry !== null).length ?? 0;
  const observed = new Set(attempt?.events.filter(hasPairwiseStep).map(({ role }) => role));
  const missing = steps.filter((stage) => !observed.has(stage));
  const pageCount = Math.ceil(events.length / FRAMES_PER_VIEW);
  return <section className="panel timeline" aria-label="握手时间线" onKeyDown={(event) => {
    if (event.target instanceof HTMLButtonElement && event.target.classList.contains("event-row") &&
      (event.key === "ArrowUp" || event.key === "ArrowDown")) {
      event.preventDefault();
      props.onStep(event.key === "ArrowUp" ? -1 : 1);
    }
  }}>
    <PanelTitle icon={<Activity />} aside={attempt && <Status value={attempt.observation_status} />}>握手时间线</PanelTitle>
    {attempt ? <>
      <div className="timeline-toolbar">
        <div className="playback" aria-label="时间线播放控制">
          <button aria-label="上一步" title="上一步" className="icon-button" onClick={() => props.onStep(-1)}
            disabled={activeIndex <= 0}><SkipBack size={15} /></button>
          <button className="button button-play" onClick={props.onTogglePlaying} disabled={events.length < 2}>
            {playing ? <Pause size={14} /> : <Play size={14} />}{playing ? "暂停" : "播放"}
          </button>
          <button aria-label="下一步" title="下一步" className="icon-button" onClick={() => props.onStep(1)}
            disabled={activeIndex >= events.length - 1}><SkipForward size={15} /></button>
        </div>
        <span className="event-count mono">{activeIndex < 0 ? "—" : activeIndex + 1} / {events.length} 帧</span>
        {!!retries && <button className="button button-quiet retry-toggle" aria-pressed={!showingRetries} onClick={props.onToggleRetries}>
          {showingRetries ? <EyeOff size={14} /> : <Eye size={14} />}{showingRetries ? "隐藏重传" : "显示重传"} ({retries})
        </button>}
      </div>
      <div className="timeline-canvas">
        <div className="peer-lanes">
          <div className="endpoint endpoint-ap">
            <span className="endpoint-icon"><Wifi size={19} /></span>
            <div><strong>接入点 <small>AP</small></strong><span className="mono">{attempt.peer_context.ap}</span></div>
          </div>
          <div className="endpoint endpoint-sta">
            <span className="endpoint-icon"><Radio size={19} /></span>
            <div><strong>客户端 <small>STA</small></strong><span className="mono">{attempt.peer_context.sta}</span></div>
          </div>
        </div>
        <div className="timeline-key"><span>相对时间</span><span>交换方向 / 消息</span><span>帧号</span></div>
        <div className="event-grid">
          {events.slice(page * FRAMES_PER_VIEW, (page + 1) * FRAMES_PER_VIEW).map((event) => <button
            type="button" key={event.frame_number} aria-label={"第 " + event.frame_number + " 帧 " + event.role}
            aria-pressed={selectedFrame === event.frame_number} onClick={() => onFrame(event.frame_number)}
            className={"event-row " + event.direction + (selectedFrame === event.frame_number ? " is-selected" : "")}>
            <span className="event-time mono">{formatRelative(event.relative_ms)}</span>
            <span className="event-flow" aria-label={directionLabels[event.direction]}>
              <span className="flow-line">
                <span className="role-pill mono">{event.role === "group_key" ? "G" : event.role === "unknown" ? "?" : event.role}</span>
                {event.direction === "ap_to_sta" ? <ArrowRight size={16} /> : event.direction === "sta_to_ap" ? <ArrowLeft size={16} /> : null}
              </span>
              <span className="event-description">
                <strong>{roleLabels[event.role]}</strong>
                {event.retry && <small><Repeat2 size={11} />{retryLabels[event.retry]}</small>}
                {event.classification === "ambiguous" && <small><TriangleAlert size={11} />关联歧义</small>}
              </span>
            </span>
            <span className="frame-tag mono">#{event.frame_number}</span>
          </button>)}
        </div>
        {pageCount > 1 && <div className="frame-paging">
          <button className="icon-button" aria-label="上一页帧" disabled={page === 0} onClick={() => props.onPage(page - 1)}><ArrowUp size={14} /></button>
          <span>第 {page + 1} / {pageCount} 页</span>
          <button className="icon-button" aria-label="下一页帧" disabled={page + 1 >= pageCount} onClick={() => props.onPage(page + 1)}><ArrowDown size={14} /></button>
        </div>}
        {missing.length > 0 && <div className="missing-stages"><Layers3 size={15} />
          <span>本次未观察到可归属的 {missing.join("、")}。</span></div>}
      </div>
      <div className="timeline-footer"><span><i className="solid-key" />实际观察</span>
        <span><i className="missing-key" />未观察步骤</span><span className="stream-key mono">{attempt.peer_context.stream_key}</span>
      </div>
    </> : <Empty icon={<Activity />} title="等待握手数据" text="选择左侧演示样本，或导入本机捕获文件。" />}
  </section>;
}

const fieldNames: Record<string, string> = {
  eapol_version: "EAPOL 版本", eapol_type: "EAPOL 类型", eapol_length: "EAPOL 长度",
  descriptor_type: "描述符类型", descriptor_version: "描述符版本", key_info: "Key Information",
  key_length: "Key Length", key_data_length: "Key Data 长度", pairwise_key: "Pairwise",
  ack: "ACK", mic_flag: "MIC 标志", mic_present: "MIC 字段存在", install: "Install", secure: "Secure",
  encrypted_key_data: "Encrypted Key Data", nonce_present: "Nonce 存在",
  status_code: "关联状态码", reason_code: "断连原因码",
};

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
  return <aside className="panel evidence" aria-label="帧证据">
    <PanelTitle icon={<FileSearch />} aside={frameNumber !== null && canCopy && <button className="icon-button" type="button" aria-label="复制帧摘要" title="复制帧摘要"
      onClick={() => {
        const text = [event?.role, "第 " + frameNumber + " 帧", event && directionLabels[event.direction]].filter(Boolean).join(" · ");
        void navigator.clipboard.writeText(text).then(() => setCopyMessage("已复制帧摘要"), () => setCopyMessage("无法复制帧摘要"));
      }}><Copy size={15} /></button>}>帧证据</PanelTitle>
    {frameNumber === null ? <Empty icon={<FileSearch />} title="选择一帧" text="选中时间线事件即可查看字段与分类依据。" /> :
      <div className="evidence-body">
        <div className="frame-heading"><div><small>原始帧号</small><strong className="mono">#{frameNumber}</strong></div>
          {event && <span className={"evidence-role mono " + event.direction}>{event.role}</span>}</div>
        <span className="sr-only" role="status">{copyMessage}</span>
        {stage && <div className="stage-note"><span><CircleHelp size={15} />{stage.title}</span><p>{stage.description}</p></div>}
        <dl className="evidence-fields">
          {event && <><div><dt>方向</dt><dd>{directionLabels[event.direction]}</dd></div>
            <div><dt>相对时间</dt><dd className="mono">{formatRelative(event.relative_ms)}</dd></div>
            <div><dt>Replay Counter</dt><dd className="mono">{event.replay_counter ?? "—"}</dd></div></>}
          {frame && <>
            <div><dt>捕获长度</dt><dd className="mono">{frame.lengths.captured ?? "—"} / {frame.lengths.original ?? "—"} B</dd></div>
            {Object.entries(fieldNames).filter(([key]) => fields[key] !== null && fields[key] !== undefined)
              .map(([key, label]) => <div key={key}><dt>{label}</dt><dd className="mono">{displayValue(fields[key])}</dd></div>)}
          </>}
        </dl>
        {loading && <p className="inline-note" role="status">正在读取原始帧索引…</p>}
        {error && <p className="inline-note warning-note" role="alert">{error}</p>}
        {!!event?.related_frame_numbers.length && <div className="evidence-links">
          <span>关联证据</span>{event.related_frame_numbers.map((num) => <button key={num} className="frame-tag mono" onClick={() => onSelect(num)}>#{num}</button>)}
        </div>}
        {(!!event?.classification_reasons.length || !!frame) && <details className="expert-details">
          <summary>证据详情</summary>
          {!!event?.classification_reasons.length && <ul>{event.classification_reasons.map((item) => <li key={item}>{item}</li>)}</ul>}
          {frame && <>
            <dl className="evidence-fields">
              <div><dt>捕获流</dt><dd className="mono">{frame.stream_key}</dd></div>
              <div><dt>原始时间戳</dt><dd className="mono">{frame.timestamp ?? "—"}</dd></div>
              <div><dt>发送地址</dt><dd className="mono">{frame.addresses.ta ?? "—"}</dd></div>
              <div><dt>接收地址</dt><dd className="mono">{frame.addresses.ra ?? "—"}</dd></div>
              {Object.entries(expertFieldNames).filter(([key]) => fields[key] !== null && fields[key] !== undefined)
                .map(([key, label]) => <div key={key}><dt>{label}</dt><dd className="mono">{displayValue(fields[key])}</dd></div>)}
            </dl>
            {frame.lengths.truncated && <p className="inline-note warning-note">当前帧长度受限。</p>}
            {!!frame.warnings.length && <ul>{frame.warnings.map((item) => <li key={item}>{item}</li>)}</ul>}
          </>}
        </details>}
      </div>}
  </aside>;
}

export function Findings({ attempt, capture, onFrame }: { attempt: Attempt | null; capture: Capture | null; onFrame: (number: number) => void }) {
  const findings: Finding[] = [...(attempt?.findings ?? []), ...(capture?.findings ?? [])];
  return <section className="panel findings" aria-label="观察与诊断">
    <PanelTitle icon={<ScanLine />} aside={<span className="panel-count mono">{findings.length}</span>}>观察与诊断</PanelTitle>
    {attempt && <div className="context-summary"><span>{profileLabels[attempt.peer_context.profile.state]}</span>
      <span>联网结果：未知</span>
      {attempt.followup_observations.length > 0 && <span>后续观察：{[...new Set(attempt.followup_observations.map(({ kind }) => kind === "protected_data_seen" ? "保护数据" : "断连帧"))].join("、")}</span>}
    </div>}
    <div className="finding-items">
      {findings.length === 0 && <p className="quiet-note">当前范围暂无其他诊断。</p>}
      {findings.map((finding, index) => <article className={"finding " + finding.severity} key={finding.rule_id + "-" + index}>
        {finding.severity === "warning" ? <TriangleAlert size={16} /> : <ScanLine size={16} />}
        <div><strong>{finding.summary}</strong>
          <div className="evidence-links">
            {finding.evidence_frame_refs.slice(0, 12).map(({ frame_number }, i) => <button key={frame_number + "-" + i}
              className="frame-tag mono" onClick={() => onFrame(frame_number)}>#{frame_number}</button>)}
            {finding.evidence_frame_refs.length > 12 && <span>另有 {finding.evidence_frame_refs.length - 12} 项</span>}
          </div>
          {[finding.observed_facts, finding.field_assertions, finding.possible_explanations, finding.missing_evidence].some((items) => items.length > 0) &&
            <details><summary>查看依据</summary>
              {finding.observed_facts.length > 0 && <ul>{finding.observed_facts.map((item) => <li key={item}>{item}</li>)}</ul>}
              {finding.field_assertions.length > 0 && <ul>{finding.field_assertions.map((item) => <li key={item}>{item}</li>)}</ul>}
              {finding.possible_explanations.length > 0 && <p>可能原因：{finding.possible_explanations.join("、")}</p>}
              {finding.missing_evidence.length > 0 && <p>缺失证据：{finding.missing_evidence.join("、")}</p>}
              {finding.suggested_lab_check && <p>{finding.suggested_lab_check}</p>}
            </details>}
        </div>
      </article>)}
      {capture && (capture.processed_scope || capture.limitations.length > 0) && <details className="capture-limits"><summary>捕获分析范围</summary>
        {capture.processed_scope && <p>已处理 {capture.processed_scope.processed_frames.toLocaleString()} 帧 · 相关帧 {capture.processed_scope.related_frames.toLocaleString()}
          {capture.stop_reason && <> · 停止原因 {capture.stop_reason}</>}</p>}
        {!!capture.limitations.length && <ul>{capture.limitations.map((limitation) => <li key={limitation}>{limitation}</li>)}</ul>}
      </details>}
    </div>
  </section>;
}

export function Learning({ synthetic }: { synthetic: boolean }) {
  const [mic, setMic] = useState(false);
  return <section className="panel learning" aria-label="协议知识">
    <PanelTitle icon={<CircleHelp />}>协议知识</PanelTitle>
    <div className="learning-content">
      <div className="learning-chain">
        {learningCards.map((card) => <div className="concept" key={card.id}>
          <strong className="mono">{card.id}</strong><p><b>{card.title}</b> · {card.description}</p>
        </div>)}
      </div>
      {synthetic && <>
        <button className="button button-quiet mic-toggle" aria-expanded={mic} onClick={() => setMic(!mic)}>
          <Rows3 size={15} />合成 MIC 教学轨迹<ChevronRight size={14} className={mic ? "rotated" : ""} />
        </button>
        {mic && <div className="mic-traces">
          {demoMicTrace.map((row) => <article key={row.example}><strong>{row.example}</strong>
            <div><span>M2（STA）{row.m2}</span><span>M3（AP）{row.m3}</span></div><p>{row.conclusion}</p>
          </article>)}
        </div>}
      </>}
      <details className="protocol-context"><summary>无线连接各阶段</summary>
        <ul>{connectionStages.map(({ title, description }) => <li key={title}><strong>{title}</strong> · {description}</li>)}</ul>
      </details>
    </div>
  </section>;
}

export function Empty({ icon, title, text }: { icon: ReactNode; title: string; text: string }) {
  return <div className="empty"><span>{icon}</span><strong>{title}</strong><p>{text}</p></div>;
}

export function JobProgress({ title, frames, related, cancel }: { title: string; frames: number; related: number; cancel?: () => void }) {
  return <section className="job-progress" role="status">
    <span className="job-icon"><Clock3 size={18} /></span>
    <div><strong>{title}</strong><p>已处理 {frames.toLocaleString()} 帧 · 相关帧 {related.toLocaleString()}</p></div>
    {cancel && <button onClick={cancel} type="button" className="button button-quiet">取消解析</button>}
  </section>;
}
