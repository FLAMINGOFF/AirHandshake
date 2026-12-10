export type Role = "M1" | "M2" | "M3" | "M4" | "group_key" | "unknown";
export type Direction = "ap_to_sta" | "sta_to_ap" | "unknown";
export type ObservationStatus = "complete" | "partial" | "ambiguous" | "unsupported";
export type Retry = "mac_retry" | "handshake_retry" | "possible_duplicate";
export interface FrameRef {
  capture_id: string;
  frame_number: number;
}

export interface Finding {
  rule_id: string;
  rule_version: string;
  severity: "info" | "warning";
  evidence_level: "observed" | "inferred" | "unknown";
  summary: string;
  observed_facts: string[];
  evidence_frame_refs: FrameRef[];
  field_assertions: string[];
  possible_explanations: string[];
  missing_evidence: string[];
  suggested_lab_check: string | null;
}

export interface Event {
  role: Role;
  direction: Direction;
  frame_number: number;
  timestamp: string | null;
  relative_ms: number | null;
  replay_counter: string | null;
  classification: "supported" | "ambiguous" | "unsupported";
  classification_reasons: string[];
  retry: Retry | null;
  related_frame_numbers: number[];
}

export interface FrameEvidence extends FrameRef {
  stream_key: string;
  timestamp: string | null;
  lengths: { original: number | null; captured: number | null; truncated: boolean };
  addresses: { bssid: string | null; ta: string | null; ra: string | null; sa: string | null; da: string | null };
  fields: Record<string, unknown>;
  warnings: string[];
}

export interface Attempt {
  attempt_id: string;
  peer_context: {
    stream_key: string;
    ap: string;
    sta: string;
    ssid_display: string | null;
    ssid_hex: string | null;
    ssid_source: "broadcast" | "association_request" | "user_supplied" | null;
    profile: {
      state: "supported" | "unsupported" | "unknown" | "ambiguous";
      akm: string[];
      pairwise: string[];
      descriptor_type: number | null;
      descriptor_version: number | null;
      evidence_frame_numbers: number[];
    };
  };
  events: Event[];
  observation_status: ObservationStatus;
  findings: Finding[];
  followup_observations: {
    kind: "protected_data_seen" | "disconnect_frame_seen";
    frame_number: number;
  }[];
  connection_outcome: "unknown";
  context_version: number;
  verification_readiness: "educational_only";
}

export type JobState = "queued" | "parsing" | "analysing" | "exporting" | "ready" | "partial" | "failed" | "cancelled";
export type ReportFormat = "markdown" | "json";

export interface Capture {
  capture_id: string;
  schema_version: string;
  analysis_version: string;
  rule_version: string;
  provenance: "local_capture" | "synthetic_demo";
  format: string;
  size: number;
  filename: string;
  interfaces: unknown[];
  limitations: string[];
  findings: Finding[];
  observation_count: number;
  parser_version: string | null;
  tshark_version: string | null;
  job_state: JobState;
  window_seconds?: number;
  processed_scope?: Progress;
  stop_reason?: string | null;
}

export interface Progress {
  processed_frames: number;
  related_frames: number;
}
export interface ApiErrorBody {
  code: string;
  message: string;
  details: unknown;
  retryable: boolean;
}

export interface Job {
  job_id: string;
  kind: "parse" | "report";
  state: JobState;
  progress: Progress;
  cancel_requested: boolean;
  result_ref: { capture_id: string; analysis_version: string } | { report_id: string } | null;
  processed_scope: Progress;
  stop_reason: string | null;
  error: ApiErrorBody | null;
}

export type TsharkSecurityStatus = "ok" | "outdated" | "unknown";

export interface SystemInfo {
  version: string;
  tshark: {
    available: boolean;
    version: string | null;
    features: string[];
    reason: string | null;
    error: string | null;
    security_status: TsharkSecurityStatus;
    security_message: string;
  };
  limits: { max_upload_bytes: number; max_frames: number; max_events: number; timeout_seconds: number };
}

export interface Page<T> {
  items: T[];
  total: number;
  offset: number;
  limit: number;
}
