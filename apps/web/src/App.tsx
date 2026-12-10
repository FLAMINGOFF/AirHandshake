import { Activity, ArrowUpRight, Check, Download, FlaskConical, GitBranch as Github, HardDrive, Info, Radio, ShieldCheck, Terminal, Trash2, TriangleAlert, Upload, X } from "lucide-react";
import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import { demoReport, demoSamples, type DemoSample } from "./demo";
import { formatBytes, jobLabels } from "./labels";
import { consumeToken, downloadReport, LocalApiError, LocalApiProvider, localBuild } from "./providers";
import { Evidence, Findings, FRAMES_PER_VIEW, JobProgress, Learning, PanelTitle, Sidebar, Timeline } from "./Workbench";
import type { Attempt, Capture, FrameEvidence, Job, Page, ReportFormat, SystemInfo } from "./types";

interface CaptureEntry {
  capture: Capture;
  attempts: Page<Attempt>;
}

const explain = (error: unknown) => error instanceof Error ? error.message : "出现意外错误。";

function initialSample(): DemoSample {
  const key = new URLSearchParams(location.search).get("demo");
  return demoSamples.find(({ id }) => id === key) ?? demoSamples[0];
}

function initApi(): LocalApiProvider | null {
  if (!localBuild) return null;
  const token = consumeToken(location, history);
  return token ? new LocalApiProvider(token) : null;
}

export function App() {
  const [api] = useState(initApi);
  const [demo, setDemo] = useState(initialSample);
  const [source, setSource] = useState<"demo" | "local">(localBuild && !new URLSearchParams(location.search).has("demo") ? "local" : "demo");
  const [system, setSystem] = useState<SystemInfo | null>(null);
  const [entries, setEntries] = useState<CaptureEntry[]>([]);
  const [captureId, setCaptureId] = useState<string | null>(null);
  const [jobId, setJobId] = useState<string | null>(null);
  const [job, setJob] = useState<Job | null>(null);
  const [importing, setImporting] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [attemptId, setAttemptId] = useState<string | null>(source === "demo" ? demo.attempts[0]?.attempt_id ?? null : null);
  const [localDetail, setLocalDetail] = useState<Attempt | null>(null);
  const [frameNo, setFrameNo] = useState<number | null>(source === "demo" ? demo.attempts[0]?.events[0]?.frame_number ?? null : null);
  const [frameEvidence, setFrameEvidence] = useState<{ captureId: string; frame: FrameEvidence } | null>(null);
  const [frameError, setFrameError] = useState<string | null>(null);
  const [loadingFrame, setLoadingFrame] = useState(false);
  const [playing, setPlaying] = useState(false);
  const [showRetries, setShowRetries] = useState(true);
  const [framePage, setFramePage] = useState(0);
  const [reportOpen, setReportOpen] = useState(false);
  const [deleteOpen, setDeleteOpen] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const selectorRevision = useRef(0);
  const desktopCaptureChoice = useRef<string | null>(null);

  const synthetic = source === "demo";
  const entry = entries.find(({ capture }) => capture.capture_id === captureId);
  const capture = synthetic ? demo.capture : entry?.capture ?? null;
  const attempts = synthetic ? demo.attempts : entry?.attempts.items ?? [];
  const attempt = (synthetic ? null : localDetail?.attempt_id === attemptId ? localDetail : null)
    ?? attempts.find(({ attempt_id }) => attempt_id === attemptId) ?? null;
  const visibleEvents = (attempt?.events ?? []).filter(({ retry }) => showRetries || retry === null);
  const relevantEvent = attempt?.events.find(({ frame_number }) => frame_number === frameNo);
  const relevantFrame = synthetic
    ? demo.frames.find(({ frame_number }) => frame_number === frameNo) ?? null
    : frameEvidence?.captureId === capture?.capture_id && frameEvidence?.frame.frame_number === frameNo ? frameEvidence.frame : null;

  useEffect(() => {
    if (!api) return;
    void api.system().then(setSystem, (problem) => setError(explain(problem)));
  }, [api]);

  useEffect(() => {
    if (!api || synthetic || !attemptId) return;
    let ignore = false;
    void api.attempt(attemptId).then((current) => {
      if (!ignore) setLocalDetail(current);
    }, (problem) => {
      if (!ignore) setError(explain(problem));
    });
    return () => { ignore = true; };
  }, [api, attemptId, synthetic]);

  useEffect(() => {
    if (!api || synthetic || frameNo === null || !captureId) return;
    let ignore = false;
    setFrameError(null);
    setLoadingFrame(true);
    void api.frame(captureId, frameNo).then((frame) => {
      if (!ignore) setFrameEvidence({ captureId, frame });
    }, (problem) => {
      if (!ignore) setFrameError(explain(problem));
    }).finally(() => {
      if (!ignore) setLoadingFrame(false);
    });
    return () => { ignore = true; };
  }, [api, captureId, frameNo, synthetic]);

  useEffect(() => {
    if (!playing) return;
    const timer = window.setTimeout(() => {
      const currentIndex = visibleEvents.findIndex(({ frame_number }) => frame_number === frameNo);
      if (currentIndex >= visibleEvents.length - 1) {
        setPlaying(false);
        return;
      }
      setFrameNo(visibleEvents[currentIndex + 1].frame_number);
      setFramePage(Math.floor((currentIndex + 1) / FRAMES_PER_VIEW));
    }, 1000);
    return () => window.clearTimeout(timer);
  }, [playing, attempt, showRetries, frameNo]);

  function selectAttempt(next: Attempt | null) {
    setAttemptId(next?.attempt_id ?? null);
    setLocalDetail(null);
    setFrameNo(next?.events[0]?.frame_number ?? null);
    setPlaying(false);
    setShowRetries(true);
    setFramePage(0);
  }

  function selectSample(id: DemoSample["id"]) {
    const next = demoSamples.find((sample) => sample.id === id);
    if (!next) return;
    selectorRevision.current += 1;
    setDemo(next);
    setSource("demo");
    selectAttempt(next.attempts[0] ?? null);
    const url = new URL(location.href);
    url.searchParams.set("demo", id);
    history.replaceState(history.state, "", url);
  }

  function selectLocal(id: string | null, available = entries) {
    selectorRevision.current += 1;
    setSource("local");
    setCaptureId(id);
    desktopCaptureChoice.current = id;
    const active = available.find((item) => item.capture.capture_id === id);
    selectAttempt(active?.attempts.items[0] ?? null);
    const url = new URL(location.href);
    url.searchParams.delete("demo");
    history.replaceState(history.state, "", url);
  }

  function returnToLocal() {
    selectLocal(desktopCaptureChoice.current ?? entries.at(-1)?.capture.capture_id ?? null);
  }

  function selectFrame(number: number) {
    setPlaying(false);
    setFrameNo(number);
    const index = visibleEvents.findIndex(({ frame_number }) => frame_number === number);
    if (index >= 0) setFramePage(Math.floor(index / FRAMES_PER_VIEW));
  }

  function step(delta: number) {
    const index = visibleEvents.findIndex(({ frame_number }) => frame_number === frameNo);
    const next = visibleEvents[index + delta];
    if (next) selectFrame(next.frame_number);
  }

  function toggleRetries() {
    const next = !showRetries;
    setPlaying(false);
    setShowRetries(next);
    const events = attempt?.events.filter(({ retry }) => next || retry === null) ?? [];
    const index = events.findIndex(({ frame_number }) => frame_number === frameNo);
    setFramePage(index < 0 ? 0 : Math.floor(index / FRAMES_PER_VIEW));
    if (index < 0) setFrameNo(events[0]?.frame_number ?? null);
  }

  function togglePlaying() {
    if (!playing && frameNo === visibleEvents.at(-1)?.frame_number) {
      setFrameNo(visibleEvents[0]?.frame_number ?? null);
      setFramePage(0);
    }
    setPlaying(!playing);
  }

  async function importCapture(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file || !api || importing) return;
    setError(null);
    setNotice(null);
    if (system && file.size > system.limits.max_upload_bytes) {
      setError("文件大小超过 " + formatBytes(system.limits.max_upload_bytes) + "。");
      return;
    }
    selectLocal(desktopCaptureChoice.current);
    const revision = selectorRevision.current;
    setImporting(true);
    let importedId: string | undefined;
    try {
      const result = await api.importCapture(file);
      importedId = result.capture_id;
      setJobId(result.job_id);
      const completed = await api.waitForJob(result.job_id, setJob);
      if (completed.state === "cancelled") {
        setNotice("解析已取消。");
        await api.deleteCapture(importedId).catch(() => {});
        return;
      }
      if (completed.state === "failed") throw new Error(completed.error?.message ?? "解析失败：" + (completed.stop_reason ?? "未知原因"));
      const [metadata, list] = await Promise.all([api.capture(importedId), api.attempts(importedId)]);
      const newEntry = { capture: metadata, attempts: list };
      setEntries((previous) => [...previous, newEntry]);
      if (selectorRevision.current === revision) selectLocal(importedId, [newEntry]);
      setNotice(completed.state === "partial"
        ? "解析达到限制，已保留范围明确的结果。"
        : "抓包已在本机分析完成。");
    } catch (problem) {
      setError(explain(problem));
      if (importedId) await api.deleteCapture(importedId).catch(() => {});
    } finally {
      setJob(null);
      setJobId(null);
      setImporting(false);
      setCancelling(false);
    }
  }

  async function cancel() {
    if (!api || !jobId) return;
    setCancelling(true);
    try {
      await api.cancelJob(jobId);
    } catch (problem) {
      if (!(problem instanceof LocalApiError && problem.status === 409)) setError(explain(problem));
      setCancelling(false);
    }
  }

  async function loadMore() {
    if (!api || !entry) return;
    setLoadingMore(true);
    try {
      const id = entry.capture.capture_id;
      const page = await api.attempts(id, entry.attempts.items.length);
      setEntries((previous) => previous.map((item) => item.capture.capture_id === id
        ? { ...item, attempts: { ...page, items: [...item.attempts.items, ...page.items] } } : item));
    } catch (problem) {
      setError(explain(problem));
    } finally {
      setLoadingMore(false);
    }
  }

  async function deleteCapture() {
    if (!api || !captureId) return;
    const target = captureId;
    await api.deleteCapture(target);
    const remaining = entries.filter(({ capture }) => capture.capture_id !== target);
    setEntries(remaining);
    selectLocal(remaining.at(-1)?.capture.capture_id ?? null, remaining);
    setNotice("导入的副本与关联结果已删除。");
  }

  async function exportReport(format: ReportFormat) {
    if (synthetic) return demoReport(demo, attemptId, format);
    if (!api || !capture) throw new Error("请选择一个已分析的抓包。");
    return api.report(capture.capture_id, attemptId, format);
  }

  async function updateSsid(selected: Attempt, ssid: string) {
    if (!api || !captureId) return;
    const next = await api.updateContext(selected, ssid);
    setLocalDetail(next);
    setEntries((previous) => previous.map((item) => item.capture.capture_id === captureId
      ? { ...item, attempts: { ...item.attempts, items: item.attempts.items.map((stored) => stored.attempt_id === next.attempt_id ? next : stored) } }
      : item));
  }

  return <>
    <header className="app-header">
      <div className="header-inner">
        <a className="brand" href={location.pathname} aria-label="AirHandshake 首页" onClick={(event) => {
          if (localBuild) { event.preventDefault(); returnToLocal(); }
        }}>
          <span className="brand-icon"><Activity size={24} strokeWidth={2.5} /></span>
          <span>Air<span className="brand-accent">Handshake</span></span>
        </a>
        <span className="header-divider" />
        <span className="header-product">无线安全工作台</span>
        <div className="header-actions">
          {localBuild && synthetic && <button className="button button-quiet local-switch" onClick={returnToLocal}>
            <HardDrive size={15} />本机工作台
          </button>}
          <span className={"source-badge " + (synthetic ? "synthetic-source" : "local-source")}>
            {synthetic ? <FlaskConical size={14} /> : <ShieldCheck size={14} />}{synthetic ? "合成演示" : "本机抓包"}
          </span>
          <a className="repo-link" href="https://github.com/FLAMINGOFF/AirHandshake" target="_blank" rel="noreferrer">
            <Github size={17} /><span>GitHub</span><ArrowUpRight size={13} />
          </a>
        </div>
      </div>
    </header>
    <main>
      <section className="page-heading">
        <div>
          <div className="eyebrow"><Radio size={13} /> 802.11 / EAPOL-KEY</div>
          <h1>握手工作台</h1>
          <p>{synthetic ? "逐帧查看 WPA2 四次握手，读懂每一步的交换与证据。" : "导入已有的实验抓包。文件在本机处理。"}</p>
        </div>
        <div className="page-actions">
          {localBuild && <>
            <input ref={fileInput} type="file" className="sr-only" aria-label="选择抓包文件" accept=".pcap,.pcapng,.cap,application/vnd.tcpdump.pcap" onChange={(event) => void importCapture(event)} tabIndex={-1} />
            {!synthetic && capture && <button className="icon-button button-delete" title="删除抓包" aria-label="删除抓包" onClick={() => setDeleteOpen(true)} disabled={importing}><Trash2 size={17} /></button>}
            <button className="button button-primary" onClick={() => fileInput.current?.click()} disabled={!api || importing || !system?.tshark.available}><Upload size={16} />导入抓包</button>
          </>}
          <button className={"button " + (localBuild ? "button-outline" : "button-primary")} onClick={() => { setPlaying(false); setReportOpen(true); }} disabled={!capture || importing}>
            <Download size={16} />导出报告
          </button>
        </div>
      </section>
      {!synthetic && <div className="local-bar">
        <div><Terminal size={15} /><strong>TShark</strong>
          {system?.tshark.available ? <span className="good-text"><Check size={13} />{system.tshark.version ?? "可用"}</span>
            : <span>{api && !system && !error ? "正在检查" : "不可用"}</span>}
          {system && <span>文件上限 {formatBytes(system.limits.max_upload_bytes)}</span>}
        </div>
        {entries.length > 0 && <label className="capture-picker">抓包
          <select value={captureId ?? ""} onChange={(event) => selectLocal(event.target.value)}>
            {entries.map(({ capture: item }) => <option key={item.capture_id} value={item.capture_id}>{item.filename}</option>)}
          </select>
        </label>}
      </div>}
      {!synthetic && !api && <p className="banner" role="status"><Info size={16} />通过启动器打开本机工作台可获得会话令牌。左侧演示样本可直接使用。</p>}
      {!synthetic && system && !system.tshark.available && <p className="banner" role="status"><Info size={16} />TShark 未就绪。请安装受支持的版本并重启，或直接体验左侧演示样本。</p>}
      {error && <div className="banner warning-note" role="alert"><TriangleAlert size={16} /><span>{error}</span><button type="button" className="icon-button" aria-label="关闭错误提示" onClick={() => setError(null)}><X size={15} /></button></div>}
      {notice && <div className="banner" role="status"><Info size={16} /><span>{notice}</span><button type="button" className="icon-button" aria-label="关闭状态提示" onClick={() => setNotice(null)}><X size={15} /></button></div>}
      {importing && <JobProgress title={cancelling ? "正在回收解析进程" : job ? jobLabels[job.state] : "正在接收抓包"}
        frames={job?.progress.processed_frames ?? 0} related={job?.progress.related_frames ?? 0}
        cancel={jobId && !cancelling ? () => void cancel() : undefined} />}
      <div className="workbench">
        <Sidebar attempts={attempts} selectedId={attemptId} onSelect={(id) => selectAttempt(attempts.find((item) => item.attempt_id === id) ?? null)}
          sampleId={synthetic ? demo.id : undefined} onSample={selectSample} more={!synthetic && !!entry && entry.attempts.total > attempts.length}
          loadingMore={loadingMore} onMore={() => void loadMore()} />
        <Timeline attempt={attempt} selectedFrame={frameNo} onFrame={selectFrame} events={visibleEvents}
          playing={playing} onTogglePlaying={togglePlaying} onStep={step} showingRetries={showRetries}
          onToggleRetries={toggleRetries} page={framePage} onPage={(page) => { setPlaying(false); setFramePage(page); }} />
        <Evidence key={(capture?.capture_id ?? "empty") + "-" + (frameNo ?? "none")} event={relevantEvent}
          frame={relevantFrame} frameNumber={frameNo} loading={!synthetic && loadingFrame && !relevantFrame}
          error={synthetic ? null : frameError} onSelect={selectFrame} />
      </div>
      <div className="review-grid">
        <Findings attempt={attempt} capture={capture} onFrame={selectFrame} />
        <Learning synthetic={synthetic} />
      </div>
      {!synthetic && attempt && api && <SsidContext key={attempt.attempt_id} attempt={attempt} save={(ssid) => updateSsid(attempt, ssid)} />}
      <footer className="app-footer">
        <span><Activity size={15} />AirHandshake</span>
        <span>{synthetic ? "演示由合成帧证据驱动" : "报告仅包含脱敏的学习证据"}</span>
      </footer>
    </main>
    {reportOpen && <ReportDialog generate={exportReport} onClose={() => setReportOpen(false)} />}
    {deleteOpen && <DeleteDialog deleteCapture={deleteCapture} onClose={() => setDeleteOpen(false)} />}
  </>;
}

function Modal({ children, title, onClose }: { children: React.ReactNode; title: string; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const node = dialog.current;
    node?.showModal();
    return () => node?.close();
  }, []);
  return <dialog ref={dialog} aria-label={title} onCancel={(event) => { event.preventDefault(); onClose(); }}>
    <div className="dialog-header"><h2>{title}</h2><button onClick={onClose} type="button" title="关闭" aria-label="关闭" className="icon-button"><X size={18} /></button></div>
    {children}
  </dialog>;
}

function ReportDialog({ generate, onClose }: { generate: (format: ReportFormat) => Promise<Blob>; onClose: () => void }) {
  const [preview, setPreview] = useState("");
  const [markdown, setMarkdown] = useState<Blob | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState<ReportFormat | null>(null);
  useEffect(() => {
    let alive = true;
    void generate("markdown").then(async (blob) => {
      const previewLimit = 64 * 1024;
      const text = await blob.slice(0, previewLimit).text();
      const footer = blob.size > previewLimit ? "\n\n[…] 下载文件可查看完整报告。" : "";
      if (alive) { setPreview(text + footer); setMarkdown(blob); }
    }).catch((problem) => { if (alive) setError(explain(problem)); });
    return () => { alive = false; };
  }, []);
  async function download(format: ReportFormat) {
    setError(null);
    setDownloading(format);
    try {
      const blob = format === "markdown" && markdown ? markdown : await generate(format);
      downloadReport(blob, format);
    } catch (problem) {
      setError(explain(problem));
    } finally {
      setDownloading(null);
    }
  }
  return <Modal title="公开学习报告" onClose={onClose}>
    <p className="dialog-copy">报告预览使用 AP / STA 别名、相对时间与帧引用。</p>
    {error && <p className="inline-note warning-note" role="alert">{error}</p>}
    {preview ? <pre className="report-preview">{preview}</pre> : !error && <p className="dialog-copy" role="status">正在生成报告预览…</p>}
    <div className="dialog-actions">
      <button className="button button-outline" type="button" disabled={downloading !== null || (!markdown && !error)} onClick={() => void download("json")}>
        <Download size={15} />下载 JSON
      </button>
      <button className="button button-primary" type="button" disabled={downloading !== null || (!markdown && !error)} onClick={() => void download("markdown")}>
        <Download size={15} />下载 Markdown
      </button>
    </div>
  </Modal>;
}

function DeleteDialog({ deleteCapture, onClose }: { deleteCapture: () => Promise<void>; onClose: () => void }) {
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return <Modal title="删除抓包" onClose={deleting ? () => {} : onClose}>
    <p className="dialog-copy">删除本次导入的副本、分析结果及关联报告缓存。</p>
    {error && <p className="inline-note warning-note" role="alert">{error}</p>}
    <div className="dialog-actions"><button className="button button-outline" disabled={deleting} onClick={onClose}>取消</button>
      <button className="button button-danger" disabled={deleting} onClick={() => {
        setDeleting(true);
        void deleteCapture().then(onClose, (problem) => { setError(explain(problem)); setDeleting(false); });
      }}>{deleting ? "正在清理…" : "确认删除"}</button>
    </div>
  </Modal>;
}

function SsidContext({ attempt, save }: { attempt: Attempt; save: (ssid: string) => Promise<void> }) {
  const [value, setValue] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const sources = { association_request: "关联请求", broadcast: "广播通告", user_supplied: "用户补充" };
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setMessage(null);
    void save(value).then(() => {
      setMessage("已保存用户补充的 SSID。");
      setValue("");
    }, (problem) => setMessage(explain(problem))).finally(() => setSaving(false));
  }
  return <section className="panel context-panel">
    <PanelTitle icon={<Radio />}>SSID 上下文</PanelTitle>
    <details>
      <summary>补充 SSID 原始字节</summary>
      <div className="context-info">当前来源：{attempt.peer_context.ssid_source ? sources[attempt.peer_context.ssid_source] : "未知"} · 版本 {attempt.context_version}</div>
      <form onSubmit={submit}>
        <input aria-label="SSID 十六进制字节" value={value} onChange={(event) => setValue(event.target.value)} placeholder="SSID 十六进制字节"
          required minLength={2} maxLength={64} pattern="([0-9A-Fa-f]{2}){1,32}" />
        <button className="button button-outline" type="submit" disabled={saving}>保存</button>
      </form>
      {message && <p className="quiet-note" role="status">{message}</p>}
    </details>
  </section>;
}
