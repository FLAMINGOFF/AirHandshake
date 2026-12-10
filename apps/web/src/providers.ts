import type {
  ApiErrorBody,
  Attempt,
  AttemptPage,
  CaptureReceipt,
  ContextRequest,
  FrameEvidence,
  Job,
  LocalCapture,
  ReportFormat,
  ReportReceipt,
  ReportRequest,
  SystemInfo,
  VerificationCandidate,
  VerificationReceipt,
  VerificationRequest,
  VerificationResult,
} from "./types";

export const localBuild = import.meta.env.MODE === "capture";
const terminalStates = new Set<Job["state"]>(["ready", "partial", "failed", "cancelled"]);

export function consumeToken(location: Location, history: History): string | null {
  const fragment = new URLSearchParams(location.hash.slice(1));
  if (!fragment.has("token")) return null;
  const token = fragment.get("token");
  fragment.delete("token");
  const remaining = fragment.toString();
  history.replaceState(history.state, "", location.pathname + location.search + (remaining ? "#" + remaining : ""));
  return token || null;
}

export class LocalApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly code: string | null = null,
    public readonly details: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = "LocalApiError";
  }
}

export class LocalApiProvider {
  constructor(private readonly token: string) {}

  private async request(path: string, options: RequestInit = {}): Promise<Response> {
    const headers = new Headers(options.headers);
    headers.set("Authorization", "Bearer " + this.token);
    const response = await fetch("/api/v1" + path, { ...options, headers, cache: "no-store", redirect: "error" });
    if (!response.ok) {
      const body = await response.json().catch(() => null) as
        | (Partial<ApiErrorBody> & { detail?: Partial<ApiErrorBody> | string })
        | null;
      const detail = typeof body?.detail === "object" ? body.detail : body;
      const message = response.status === 401
        ? "本机会话已失效，请通过 AirHandshake 启动器重新打开工作台。"
        : detail?.message ?? "本机服务返回错误（" + response.status + "）。";
      throw new LocalApiError(message, response.status, detail?.code ?? null, detail?.details ?? {});
    }
    return response;
  }

  private async json<T>(path: string, options?: RequestInit): Promise<T> {
    const response = await this.request(path, options);
    return response.json() as Promise<T>;
  }

  system() {
    return this.json<SystemInfo>("/system");
  }
  importCapture(file: File) {
    const body = new FormData();
    body.append("file", file);
    return this.json<CaptureReceipt>("/captures", { method: "POST", body });
  }
  async waitForJob(id: string, onUpdate?: (job: Job) => void, signal?: AbortSignal) {
    for (;;) {
      const job = await this.json<Job>("/jobs/" + encodeURIComponent(id), { signal });
      signal?.throwIfAborted();
      onUpdate?.(job);
      if (terminalStates.has(job.state)) return job;
      await new Promise<void>((resolve) => setTimeout(resolve, 450));
      signal?.throwIfAborted();
    }
  }
  cancelJob(id: string) {
    return this.json<Job>("/jobs/" + encodeURIComponent(id), { method: "DELETE" });
  }
  capture(id: string) {
    return this.json<LocalCapture>("/captures/" + encodeURIComponent(id));
  }
  attempts(id: string, offset = 0) {
    return this.json<AttemptPage>("/captures/" + encodeURIComponent(id) + "/attempts?offset=" + offset + "&limit=100");
  }
  attempt(id: string) {
    return this.json<Attempt>("/attempts/" + encodeURIComponent(id));
  }
  frame(captureId: string, frameNumber: number) {
    return this.json<FrameEvidence>("/captures/" + encodeURIComponent(captureId) + "/frames/" + frameNumber);
  }
  updateContext(attempt: Attempt, ssidHex: string) {
    const body: ContextRequest = { base_context_version: attempt.context_version, ssid_hex: ssidHex };
    return this.json<Attempt>("/attempts/" + encodeURIComponent(attempt.attempt_id) + "/context", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  }
  /** Candidates travel only in this POST body, never in a URL, log line or browser storage. */
  startVerification(attempt: Attempt, candidates: VerificationCandidate[]) {
    const body: VerificationRequest = { context_version: attempt.context_version, candidates };
    return this.json<VerificationReceipt>("/attempts/" + encodeURIComponent(attempt.attempt_id) + "/verification-jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  }
  verification(id: string, signal?: AbortSignal) {
    return this.json<VerificationResult>("/verifications/" + encodeURIComponent(id), { signal });
  }
  async deleteCapture(id: string) {
    await this.request("/captures/" + encodeURIComponent(id), { method: "DELETE" });
  }
  async report(id: string, attemptId: string | null, format: ReportFormat): Promise<Blob> {
    const { job_id } = await this.json<ReportReceipt>("/captures/" + encodeURIComponent(id) + "/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ format, attempt_id: attemptId ?? undefined } satisfies ReportRequest),
    });
    const job = await this.waitForJob(job_id);
    if (!job.result_ref || !("report_id" in job.result_ref)) {
      throw new Error(job.error?.message ?? "报告生成失败。");
    }
    const response = await this.request("/reports/" + encodeURIComponent(job.result_ref.report_id) + "/download");
    return response.blob();
  }
}

export function downloadReport(blob: Blob, format: ReportFormat) {
  const link = document.createElement("a");
  const url = URL.createObjectURL(blob);
  link.href = url;
  link.download = "airhandshake-report." + (format === "markdown" ? "md" : "json");
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 15_000);
}
