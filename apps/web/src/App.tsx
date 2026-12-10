import { Check, ChevronRight, Download, FileUp, FlaskConical, HardDrive, Info, Moon, ShieldCheck, Sun, Terminal, Trash2, TriangleAlert, Upload, X } from "lucide-react";
import { useEffect, useRef, useState, type ChangeEvent, type DragEvent, type FormEvent, type ReactNode } from "react";
import { GitHubMark, LogoMark } from "./Brand";
import { demoReport, demoSamples, type DemoSample } from "./demo";
import { formatBytes, jobLabels, ssidTextToHex, stopReasonLabel, tsharkSecurityLabels, tsharkUpdateGuidance } from "./labels";
import { consumeToken, downloadReport, LocalApiError, LocalApiProvider, localBuild } from "./providers";
import { useTheme } from "./theme";
import { Banner, Evidence, Findings, FRAMES_PER_VIEW, JobProgress, Learning, PanelTitle, Sidebar, Timeline } from "./Workbench";
import { CandidateVerification } from "./Verification";
import { isHandshakeAttempt } from "./timeline";
import type { Attempt, AttemptPage, FrameEvidence, Job, LocalCapture, ReportFormat, SystemInfo } from "./types";

interface CaptureEntry {
  capture: LocalCapture;
  attempts: AttemptPage;
}

const explain = (error: unknown) => error instanceof Error ? error.message : "出现意外错误。";
const captureExtensions = [".pcap", ".pcapng", ".cap"];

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
  const [theme, toggleTheme] = useTheme();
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
  const [dragging, setDragging] = useState(false);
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
  const canImport = !!api && !importing && !!system?.tshark.available;
  const tsharkWarning = system?.tshark.available && system.tshark.security_status !== "ok" && system.tshark.security_status;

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
    const items = available.find((item) => item.capture.capture_id === id)?.attempts.items ?? [];
    selectAttempt(items.find(isHandshakeAttempt) ?? items[0] ?? null);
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

  async function importFile(file: File) {
    if (!api || importing) return;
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
      if (completed.state === "failed") throw new Error(completed.error?.message ?? "解析失败：" + (completed.stop_reason ? stopReasonLabel(completed.stop_reason) : "未知原因"));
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

  function chooseFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (file) void importFile(file);
  }

  function dropFile(event: DragEvent<HTMLElement>) {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files[0];
    if (!file || !canImport) return;
    if (!captureExtensions.some((extension) => file.name.toLowerCase().endsWith(extension))) {
      setNotice(null);
      setError("请选择 .pcap、.pcapng 或 .cap 抓包文件。");
      return;
    }
    void importFile(file);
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

  function storeAttempt(next: Attempt) {
    setLocalDetail(next);
    setEntries((previous) => previous.map((item) => item.capture.capture_id === captureId
      ? { ...item, attempts: { ...item.attempts, items: item.attempts.items.map((stored) => stored.attempt_id === next.attempt_id ? next : stored) } }
      : item));
  }

  async function updateSsid(selected: Attempt, ssid: string) {
    if (!api || !captureId) return;
    storeAttempt(await api.updateContext(selected, ssid));
  }

  /** Read readiness and the context version again, for example after another tab changed the SSID. */
  async function refreshAttempt(id: string) {
    if (!api || !captureId) return;
    storeAttempt(await api.attempt(id));
  }

  const uploadLimit = system ? formatBytes(system.limits.max_upload_bytes) : null;
  const dropZone = localBuild && !synthetic && canImport ? <div className={"dropzone" + (dragging ? " is-dragging" : "")}
    onDragEnter={(event) => { event.preventDefault(); setDragging(true); }}
    onDragOver={(event) => { event.preventDefault(); event.dataTransfer.dropEffect = "copy"; }}
    onDragLeave={(event) => { if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setDragging(false); }}
    onDrop={dropFile}>
    <span className="dropzone-icon"><FileUp size={22} /></span>
    <strong>导入实验抓包</strong>
    <p>把 pcap 或 pcapng 文件拖到这里{uploadLimit && <>，单个文件不超过 {uploadLimit}</>}。文件在本机处理。</p>
    <div className="dropzone-actions">
      <button className="button button-secondary" type="button" onClick={() => fileInput.current?.click()}><Upload size={15} />选择文件</button>
      <span>或在左侧打开演示样本</span>
    </div>
  </div> : undefined;

  return <div className="app">
    <header className="topbar">
      <div className="topbar-inner">
        <a className="brand" href={location.pathname} aria-label="AirHandshake 首页" onClick={(event) => {
          if (localBuild) { event.preventDefault(); returnToLocal(); }
        }}>
          <LogoMark />
          <span className="brand-name">AirHandshake</span>
        </a>
        <div className="topbar-actions">
          {localBuild && synthetic && <button className="button button-ghost local-switch" onClick={returnToLocal} aria-label="本机工作台">
            <HardDrive size={15} /><span>本机工作台</span>
          </button>}
          <span className={"source-badge " + (synthetic ? "is-synthetic" : "is-local")}>
            {synthetic ? <FlaskConical size={14} /> : <ShieldCheck size={14} />}{synthetic ? "合成演示" : "本机抓包"}
          </span>
          <button className="icon-button icon-button-ghost" type="button" onClick={toggleTheme}
            aria-label={theme === "dark" ? "切换到浅色主题" : "切换到深色主题"} title={theme === "dark" ? "切换到浅色主题" : "切换到深色主题"}>
            {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
          </button>
          <a className="icon-button icon-button-ghost" href="https://github.com/FLAMINGOFF/AirHandshake" target="_blank" rel="noreferrer"
            aria-label="在 GitHub 查看源代码" title="GitHub">
            <GitHubMark size={17} />
          </a>
        </div>
      </div>
    </header>
    <main className="main">
      <section className="intro">
        <div className="intro-copy">
          <h1>握手工作台</h1>
          <p>{synthetic ? "逐帧查看 WPA2 四次握手，读懂每一步的交换与证据。" : "导入已有的实验抓包。文件在本机处理。"}</p>
        </div>
        <div className="intro-actions">
          {localBuild && <>
            <input ref={fileInput} type="file" className="sr-only" aria-label="选择抓包文件" accept=".pcap,.pcapng,.cap,application/vnd.tcpdump.pcap" onChange={chooseFile} tabIndex={-1} />
            <button className="button button-primary" onClick={() => fileInput.current?.click()} disabled={!canImport}><Upload size={16} />导入抓包</button>
          </>}
          <button className={"button " + (localBuild ? "button-secondary" : "button-primary")} onClick={() => { setPlaying(false); setReportOpen(true); }} disabled={!capture || importing}>
            <Download size={16} />导出报告
          </button>
        </div>
      </section>
      {!synthetic && <div className="local-strip">
        <div className="local-checks">
          <span className={"check" + (tsharkWarning ? " is-warning" : system?.tshark.available ? " is-ok" : "")}>
            <Terminal size={14} /><strong>TShark</strong>
            {system?.tshark.available ? <span className="check-value">
              {tsharkWarning ? <TriangleAlert size={13} /> : <Check size={13} strokeWidth={2.5} />}
              {system.tshark.version ?? "可用"}{tsharkWarning && " · " + tsharkSecurityLabels[tsharkWarning]}
            </span>
              : <span className="check-value">{api && !system && !error ? "正在检查" : "不可用"}</span>}
          </span>
          {uploadLimit && <span className="check"><HardDrive size={14} />文件上限 <span className="check-value mono">{uploadLimit}</span></span>}
        </div>
        {entries.length > 0 && <div className="capture-switch">
          <label className="capture-picker"><span>抓包</span>
            <select value={captureId ?? ""} onChange={(event) => selectLocal(event.target.value)}>
              {entries.map(({ capture: item }) => <option key={item.capture_id} value={item.capture_id}>{item.filename}</option>)}
            </select>
          </label>
          {capture && <button className="icon-button icon-button-danger" title="删除抓包" aria-label="删除抓包" onClick={() => setDeleteOpen(true)} disabled={importing}><Trash2 size={15} /></button>}
        </div>}
      </div>}
      {!synthetic && !api && <Banner tone="info">通过启动器打开本机工作台可获得会话令牌。左侧演示样本可直接使用。</Banner>}
      {!synthetic && system && !system.tshark.available && <Banner tone="info">TShark 未就绪。请安装受支持的版本并重启，或直接体验左侧演示样本。</Banner>}
      {!synthetic && tsharkWarning && <Banner tone="warning">{system?.tshark.security_message} {tsharkUpdateGuidance}</Banner>}
      {error && <Banner tone="warning" onClose={() => setError(null)} closeLabel="关闭错误提示">{error}</Banner>}
      {notice && <Banner tone="info" onClose={() => setNotice(null)} closeLabel="关闭状态提示">{notice}</Banner>}
      {importing && <JobProgress title={cancelling ? "正在回收解析进程" : job ? jobLabels[job.state] : "正在接收抓包"}
        frames={job?.progress.processed_frames ?? 0} related={job?.progress.related_frames ?? 0}
        cancel={jobId && !cancelling ? () => void cancel() : undefined} />}
      <div className="workbench">
        <Sidebar attempts={attempts} selectedId={attemptId} onSelect={(id) => selectAttempt(attempts.find((item) => item.attempt_id === id) ?? null)}
          sampleId={synthetic ? demo.id : undefined} onSample={selectSample} more={!synthetic && !!entry && entry.attempts.total > attempts.length}
          loadingMore={loadingMore} onMore={() => void loadMore()} />
        <Timeline attempt={attempt} selectedFrame={frameNo} onFrame={selectFrame} events={visibleEvents}
          playing={playing} onTogglePlaying={togglePlaying} onStep={step} showingRetries={showRetries}
          onToggleRetries={toggleRetries} page={framePage} onPage={(page) => { setPlaying(false); setFramePage(page); }}
          empty={dropZone} />
        <Evidence key={(capture?.capture_id ?? "empty") + "-" + (frameNo ?? "none")} event={relevantEvent}
          frame={relevantFrame} frameNumber={frameNo} loading={!synthetic && loadingFrame && !relevantFrame}
          error={synthetic ? null : frameError} onSelect={selectFrame} />
      </div>
      <div className="review-grid">
        <Findings attempt={attempt} capture={capture} onFrame={selectFrame} />
        <Learning synthetic={synthetic} />
      </div>
      {!synthetic && attempt && api && <SsidContext key={attempt.attempt_id} attempt={attempt} save={(ssid) => updateSsid(attempt, ssid)} />}
      {!synthetic && attempt && api && <CandidateVerification key={"verify-" + attempt.attempt_id} api={api} attempt={attempt} onFrame={selectFrame}
        onRefresh={() => refreshAttempt(attempt.attempt_id)} />}
      <footer className="app-footer">
        <span className="footer-brand"><LogoMark className="logo-small" />AirHandshake</span>
        <span>{synthetic ? "演示由合成帧证据驱动" : "报告仅包含脱敏的学习证据"}</span>
      </footer>
    </main>
    {reportOpen && <ReportDialog generate={exportReport} onClose={() => setReportOpen(false)} />}
    {deleteOpen && <DeleteDialog deleteCapture={deleteCapture} onClose={() => setDeleteOpen(false)} />}
  </div>;
}

function Modal({ children, title, icon, tone, onClose }: { children: ReactNode; title: string; icon?: ReactNode; tone?: "danger"; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const node = dialog.current;
    node?.showModal();
    return () => node?.close();
  }, []);
  return <dialog ref={dialog} className={"modal" + (tone ? " modal-" + tone : "")} aria-label={title} onCancel={(event) => { event.preventDefault(); onClose(); }}>
    <div className="dialog-header">{icon && <span className="dialog-icon">{icon}</span>}<h2>{title}</h2>
      <button onClick={onClose} type="button" title="关闭" aria-label="关闭" className="icon-button icon-button-ghost"><X size={18} /></button></div>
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
  return <Modal title="公开学习报告" icon={<ShieldCheck size={18} />} onClose={onClose}>
    <p className="dialog-copy">报告预览使用 AP / STA 别名、相对时间与帧引用。</p>
    {error && <p className="inline-note warning-note dialog-note" role="alert"><TriangleAlert size={14} />{error}</p>}
    <div className="report-frame">
      <div className="report-frame-head"><span>Markdown 预览</span>{markdown && <span className="mono">{formatBytes(markdown.size)}</span>}</div>
      {preview ? <pre className="report-preview">{preview}</pre> : !error && <p className="report-loading" role="status">正在生成报告预览…</p>}
    </div>
    <div className="dialog-actions">
      <button className="button button-secondary" type="button" disabled={downloading !== null || (!markdown && !error)} onClick={() => void download("json")}>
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
  return <Modal title="删除抓包" icon={<Trash2 size={18} />} tone="danger" onClose={deleting ? () => {} : onClose}>
    <p className="dialog-copy">删除本次导入的副本、分析结果及关联报告缓存。</p>
    {error && <p className="inline-note warning-note dialog-note" role="alert"><TriangleAlert size={14} />{error}</p>}
    <div className="dialog-actions"><button className="button button-secondary" disabled={deleting} onClick={onClose}>取消</button>
      <button className="button button-danger" disabled={deleting} onClick={() => {
        setDeleting(true);
        void deleteCapture().then(onClose, (problem) => { setError(explain(problem)); setDeleting(false); });
      }}>{deleting ? "正在清理…" : "确认删除"}</button>
    </div>
  </Modal>;
}

const SSID_MAX_BYTES = 32;

function SsidContext({ attempt, save }: { attempt: Attempt; save: (ssid: string) => Promise<void> }) {
  const [mode, setMode] = useState<"text" | "hex">("text");
  const [value, setValue] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const sources = { association_request: "关联请求", broadcast: "广播通告", user_supplied: "用户补充" };
  const textHex = mode === "text" ? ssidTextToHex(value) : "";
  const textBytes = textHex.length / 2;
  function switchMode(next: "text" | "hex") {
    setMode(next);
    setValue("");
    setMessage(null);
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (mode === "text" && textBytes > SSID_MAX_BYTES) {
      setMessage("SSID 最多 " + SSID_MAX_BYTES + " 字节，当前为 " + textBytes + " 字节。");
      return;
    }
    setSaving(true);
    setMessage(null);
    void save(mode === "text" ? textHex : value).then(() => {
      setMessage("已保存用户补充的 SSID。");
      setValue("");
    }, (problem) => setMessage(explain(problem))).finally(() => setSaving(false));
  }
  return <section className="panel context-panel">
    <PanelTitle icon={<Info />} meta={<>当前来源：{attempt.peer_context.ssid_source ? sources[attempt.peer_context.ssid_source] : "未知"} · 版本 {attempt.context_version}</>}>SSID 上下文</PanelTitle>
    <details className="disclosure context-form">
      <summary><ChevronRight size={14} className="disclosure-icon" />补充 SSID</summary>
      <div className="segmented" role="group" aria-label="SSID 输入方式">
        {([["text", "文本"], ["hex", "十六进制"]] as const).map(([id, label]) => <button key={id} type="button"
          aria-pressed={mode === id} className={mode === id ? "is-active" : ""} onClick={() => switchMode(id)}>{label}</button>)}
      </div>
      <form onSubmit={submit}>
        {mode === "text"
          ? <input key="text" aria-label="SSID 文本" value={value} onChange={(event) => setValue(event.target.value)} placeholder="如 AirLab"
            required maxLength={SSID_MAX_BYTES} />
          : <input key="hex" aria-label="SSID 十六进制字节" value={value} onChange={(event) => setValue(event.target.value)} placeholder="十六进制字节，如 4169724c6162"
            required minLength={2} maxLength={SSID_MAX_BYTES * 2} pattern="([0-9A-Fa-f]{2}){1,32}" className="mono" />}
        <button className="button button-secondary" type="submit" disabled={saving}>保存</button>
      </form>
      <p className={"quiet-note" + (textBytes > SSID_MAX_BYTES ? " is-over" : "")}>
        {mode === "hex" ? "按原始字节保存，适合隐藏或非 UTF-8 的 SSID。"
          : value ? <>按 UTF-8 保存 {textBytes} 字节：<span className="mono">{textHex}</span></>
          : "按 UTF-8 编码保存，首尾空格也会保留。"}
      </p>
      {message && <p className="quiet-note" role="status">{message}</p>}
    </details>
  </section>;
}
