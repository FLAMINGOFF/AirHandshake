/* eslint-disable */
/* tslint:disable */
// @ts-nocheck
/*
 * ---------------------------------------------------------------
 * ## THIS FILE WAS GENERATED VIA SWAGGER-TYPESCRIPT-API        ##
 * ##                                                           ##
 * ## AUTHOR: acacode                                           ##
 * ## SOURCE: https://github.com/acacode/swagger-typescript-api ##
 * ---------------------------------------------------------------
 */

/** ApiError */
export interface ApiError {
  /** Code */
  code: string;
  /** Message */
  message: string;
  /** Details */
  details: Record<string, any>;
  /** Retryable */
  retryable: boolean;
}

/** AttemptsPage */
export interface AttemptsPage {
  /** Items */
  items: HandshakeAttempt[];
  /** Total */
  total: number;
  /** Offset */
  offset: number;
  /** Limit */
  limit: number;
}

/** CandidateResult */
export interface CandidateResult {
  /** Candidate Id */
  candidate_id: string;
  /** Status */
  status:
    | "matched"
    | "not_matched"
    | "mixed"
    | "not_verifiable"
    | "not_tested"
    | "cancelled";
  /** Elapsed Ms */
  elapsed_ms?: number | null;
  /** Evidence Sides */
  evidence_sides?: ("client" | "ap")[];
  /** Per Frame Results */
  per_frame_results?: FrameMicResult[];
}

/** CaptureReceipt */
export interface CaptureReceipt {
  /** Capture Id */
  capture_id: string;
  /** Job Id */
  job_id: string;
}

/** CaptureResponse */
export interface CaptureResponse {
  /** Capture Id */
  capture_id: string;
  /** Provenance */
  provenance: "local_capture";
  /** Schema Version */
  schema_version: string;
  /** Analysis Version */
  analysis_version: string;
  /** Rule Version */
  rule_version: string;
  /** Parser Version */
  parser_version: string;
  /** Tshark Version */
  tshark_version: string | null;
  /** Filename */
  filename: string;
  /** Format */
  format: "pcap" | "pcapng";
  /** Size */
  size: number;
  /** Observation Count */
  observation_count: number;
  /** Job State */
  job_state: "ready" | "partial";
  /** Stop Reason */
  stop_reason: string | null;
  processed_scope: Scope;
  /** Interfaces */
  interfaces: InterfaceResponse[];
  /** Findings */
  findings: Finding[];
  /** Limitations */
  limitations: string[];
  /** Window Seconds */
  window_seconds: number;
}

/** CaptureResult */
export interface CaptureResult {
  /** Capture Id */
  capture_id: string;
  /** Analysis Version */
  analysis_version: string;
}

/** Finding */
export interface Finding {
  /** Rule Id */
  rule_id: string;
  /**
   * Rule Version
   * @default "1"
   */
  rule_version?: string;
  /**
   * Severity
   * @default "info"
   */
  severity?: "info" | "warning";
  /**
   * Evidence Level
   * @default "observed"
   */
  evidence_level?: "observed" | "inferred" | "unknown";
  /** Summary */
  summary: string;
  /** Observed Facts */
  observed_facts?: string[];
  /** Evidence Frame Refs */
  evidence_frame_refs?: FrameRef[];
  /** Field Assertions */
  field_assertions?: string[];
  /** Possible Explanations */
  possible_explanations?: string[];
  /** Missing Evidence */
  missing_evidence?: string[];
  /** Suggested Lab Check */
  suggested_lab_check?: string | null;
}

/** FollowupObservation */
export interface FollowupObservation {
  /** Kind */
  kind: "protected_data_seen" | "disconnect_frame_seen";
  /** Frame Number */
  frame_number: number;
}

/** FrameAddresses */
export interface FrameAddresses {
  /** Bssid */
  bssid: string | null;
  /** Ta */
  ta: string | null;
  /** Ra */
  ra: string | null;
  /** Sa */
  sa: string | null;
  /** Da */
  da: string | null;
}

/** FrameEvidence */
export interface FrameEvidence {
  /** Capture Id */
  capture_id: string;
  /** Frame Number */
  frame_number: number;
  /** Stream Key */
  stream_key: string;
  /** Timestamp */
  timestamp: string | null;
  lengths: FrameLengths;
  addresses: FrameAddresses;
  /** Fields */
  fields: Record<string, boolean | number | string | string[] | null>;
  /** Warnings */
  warnings: string[];
}

/** FrameLengths */
export interface FrameLengths {
  /** Original */
  original: number | null;
  /** Captured */
  captured: number | null;
  /** Truncated */
  truncated: boolean;
}

/** FrameMicResult */
export interface FrameMicResult {
  /** Frame Number */
  frame_number: number;
  /** Role */
  role: "M2" | "M3" | "M4";
  /** Side */
  side: "client" | "ap";
  /** Result */
  result: "matched" | "not_matched" | "not_verifiable";
}

/** FrameRef */
export interface FrameRef {
  /** Capture Id */
  capture_id: string;
  /** Frame Number */
  frame_number: number;
}

/** HandshakeAttempt */
export interface HandshakeAttempt {
  /** Attempt Id */
  attempt_id: string;
  peer_context: PeerContext;
  /** Events */
  events: HandshakeEvent[];
  /** Observation Status */
  observation_status: "complete" | "partial" | "ambiguous" | "unsupported";
  /** Findings */
  findings: Finding[];
  /** Followup Observations */
  followup_observations: FollowupObservation[];
  /**
   * Connection Outcome
   * @default "unknown"
   */
  connection_outcome?: "unknown";
  /**
   * Context Version
   * @default 1
   */
  context_version?: number;
  /** Verification Readiness */
  verification_readiness:
    | "ready"
    | "missing_material"
    | "ambiguous"
    | "unsupported";
  verification_detail: VerificationDetail;
}

/** HandshakeEvent */
export interface HandshakeEvent {
  /** Role */
  role: "M1" | "M2" | "M3" | "M4" | "group_key" | "unknown";
  /** Direction */
  direction: "ap_to_sta" | "sta_to_ap" | "unknown";
  /** Frame Number */
  frame_number: number;
  /** Timestamp */
  timestamp: string | null;
  /** Relative Ms */
  relative_ms: number | null;
  /** Replay Counter */
  replay_counter: string | null;
  /** Classification */
  classification: "supported" | "ambiguous" | "unsupported";
  /** Classification Reasons */
  classification_reasons: string[];
  /** Retry */
  retry?: "mac_retry" | "handshake_retry" | "possible_duplicate" | null;
  /** Related Frame Numbers */
  related_frame_numbers?: number[];
}

/** InterfaceResponse */
export interface InterfaceResponse {
  /** Stream Key */
  stream_key: string;
  /** Section Number */
  section_number: number;
  /** Interface Id */
  interface_id: number;
  /** Link Type */
  link_type: number;
  /** Timestamp Resolution */
  timestamp_resolution: string;
}

/** JobResponse */
export interface JobResponse {
  /** Job Id */
  job_id: string;
  /** Kind */
  kind: "parse" | "verify" | "report";
  /** State */
  state:
    | "queued"
    | "parsing"
    | "analysing"
    | "verifying"
    | "exporting"
    | "ready"
    | "partial"
    | "failed"
    | "cancelled";
  progress: Scope;
  /** Cancel Requested */
  cancel_requested: boolean;
  /** Result Ref */
  result_ref: CaptureResult | VerificationRef | ReportResult | null;
  processed_scope: Scope;
  /** Stop Reason */
  stop_reason: string | null;
  error: ApiError | null;
  verification_progress?: VerificationProgress | null;
}

/** NegotiatedProfile */
export interface NegotiatedProfile {
  /** State */
  state: "supported" | "unsupported" | "unknown" | "ambiguous";
  /** Akm */
  akm?: string[];
  /** Pairwise */
  pairwise?: string[];
  /** Descriptor Type */
  descriptor_type?: number | null;
  /** Descriptor Version */
  descriptor_version?: number | null;
  /** Evidence Frame Numbers */
  evidence_frame_numbers?: number[];
}

/** ParserStatus */
export interface ParserStatus {
  /** Security Status */
  security_status: "ok" | "outdated" | "unknown";
  /** Security Message */
  security_message: string;
  /** Available */
  available: boolean;
  /** Version */
  version: string | null;
  /** Features */
  features: string[];
  /** Reason */
  reason: string | null;
  /** Error */
  error: string | null;
}

/** PeerContext */
export interface PeerContext {
  /** Stream Key */
  stream_key: string;
  /** Ap */
  ap: string;
  /** Sta */
  sta: string;
  /** Ssid Display */
  ssid_display: string | null;
  /** Ssid Hex */
  ssid_hex: string | null;
  /** Ssid Source */
  ssid_source: "broadcast" | "association_request" | "user_supplied" | null;
  profile: NegotiatedProfile;
  /** Ssid Source Frame Number */
  ssid_source_frame_number?: number | null;
  /**
   * Ssid Source After Exchange
   * @default false
   */
  ssid_source_after_exchange?: boolean;
  /**
   * Ssid Ambiguous
   * @default false
   */
  ssid_ambiguous?: boolean;
}

/** PublicAttempt */
export interface PublicAttempt {
  /** Ap Alias */
  ap_alias: string;
  /** Sta Alias */
  sta_alias: string;
  /** Stream Alias */
  stream_alias: string;
  /** Observation Status */
  observation_status: string;
  /** Context Version */
  context_version: number;
  /** Events */
  events: PublicEvent[];
  /** Findings */
  findings: PublicFinding[];
  /** Followup Observations */
  followup_observations: PublicFollowup[];
  /**
   * Connection Outcome
   * @default "unknown"
   */
  connection_outcome?: "unknown";
  /** Whether candidate verification ran for the current context, without any candidate. */
  verification: PublicVerification;
}

/** PublicEvent */
export interface PublicEvent {
  /** Role */
  role: string;
  /** Direction */
  direction: string;
  /** Frame Number */
  frame_number: number;
  /** Relative Ms */
  relative_ms: number | null;
  /** Replay Counter */
  replay_counter: string | null;
  /** Retry */
  retry: string | null;
}

/** PublicFinding */
export interface PublicFinding {
  /** Rule Id */
  rule_id: string;
  /** Summary */
  summary: string;
  /** Evidence Frame Numbers */
  evidence_frame_numbers: number[];
  /** Missing Steps */
  missing_steps: string[];
}

/** PublicFollowup */
export interface PublicFollowup {
  /** Kind */
  kind: "protected_data_seen" | "disconnect_frame_seen";
  /** Frame Number */
  frame_number: number;
}

/** PublicLearningReport */
export interface PublicLearningReport {
  /**
   * Title
   * @default "AirHandshake 学习报告"
   */
  title?: string;
  /**
   * Schema Version
   * @default "1"
   */
  schema_version?: string;
  /**
   * Software Version
   * @default "0.1.0"
   */
  software_version?: string;
  /**
   * Analysis Version
   * @default "1"
   */
  analysis_version?: string;
  /**
   * Rule Version
   * @default "1"
   */
  rule_version?: string;
  /**
   * Provenance
   * @default "local_capture"
   */
  provenance?: "local_capture" | "synthetic_demo";
  scope: ReportScope;
  /** Limitations */
  limitations: string[];
  /** Attempts */
  attempts: PublicAttempt[];
  /** Findings */
  findings: PublicFinding[];
  /** Learning Points */
  learning_points: string[];
  /**
   * Candidate Verification
   * @default "not_performed"
   */
  candidate_verification?: "not_performed" | "performed";
  /** Matching Lesson */
  matching_lesson?: string | null;
}

/** PublicMatchedFrame */
export interface PublicMatchedFrame {
  /** Frame Number */
  frame_number: number;
  /** Side */
  side: "client" | "ap";
}

/**
 * PublicVerification
 * Whether candidate verification ran for the current context, without any candidate.
 */
export interface PublicVerification {
  /** Readiness */
  readiness: "ready" | "missing_material" | "ambiguous" | "unsupported";
  /**
   * Performed
   * @default false
   */
  performed?: boolean;
  /**
   * Outcome
   * @default "not_performed"
   */
  outcome?:
    | "not_performed"
    | "matched"
    | "mixed"
    | "not_matched"
    | "not_verifiable"
    | "not_tested";
  /**
   * Tested Candidates
   * @default 0
   */
  tested_candidates?: number;
  /**
   * Untested Candidates
   * @default 0
   */
  untested_candidates?: number;
  /**
   * Matched Sides
   * @default []
   */
  matched_sides?: ("client" | "ap")[];
  /**
   * Matched Frames
   * @default []
   */
  matched_frames?: PublicMatchedFrame[];
  /**
   * Missing Material
   * @default []
   */
  missing_material?: (
    | "ssid"
    | "anonce"
    | "snonce"
    | "eapol"
    | "profile"
    | "association"
  )[];
}

/** ReportReceipt */
export interface ReportReceipt {
  /** Job Id */
  job_id: string;
}

/** ReportResult */
export interface ReportResult {
  /** Report Id */
  report_id: string;
}

/** ReportScope */
export interface ReportScope {
  /** Processed Frames */
  processed_frames: number;
  /** Related Frames */
  related_frames: number;
  /** Job State */
  job_state: "ready" | "partial";
  /** Stop Reason */
  stop_reason: string | null;
  /**
   * Selected Attempts
   * @default 0
   */
  selected_attempts?: number;
}

/** ResourceLimits */
export interface ResourceLimits {
  /** Max Upload Bytes */
  max_upload_bytes: number;
  /** Max Frames */
  max_frames: number;
  /** Max Events */
  max_events: number;
  /** Max Events Hard */
  max_events_hard: number;
  /** Timeout Seconds */
  timeout_seconds: number;
  /** Max Captures */
  max_captures: number;
  /** Max Tasks */
  max_tasks: number;
  /** Max Page Size */
  max_page_size: number;
}

/** Scope */
export interface Scope {
  /** Processed Frames */
  processed_frames: number;
  /** Related Frames */
  related_frames: number;
  /**
   * Dropped Evidence Frames
   * @default 0
   */
  dropped_evidence_frames?: number;
  /**
   * Protected Frames
   * @default 0
   */
  protected_frames?: number;
  /** Scan Complete */
  scan_complete?: boolean | null;
}

/** SelectedFrame */
export interface SelectedFrame {
  /** Frame Number */
  frame_number: number;
  /** Role */
  role: "M2" | "M3" | "M4";
  /** Side */
  side: "client" | "ap";
}

/** SystemResponse */
export interface SystemResponse {
  /** Version */
  version: string;
  tshark: ParserStatus;
  limits: ResourceLimits;
}

/** VerificationDetail */
export interface VerificationDetail {
  /**
   * Profile Id
   * @default "wpa2_psk_ccmp_v2"
   */
  profile_id?: "wpa2_psk_ccmp_v2";
  /** Reason Codes */
  reason_codes?: string[];
  /** Missing */
  missing?: (
    | "ssid"
    | "anonce"
    | "snonce"
    | "eapol"
    | "profile"
    | "association"
  )[];
  /** Ambiguous */
  ambiguous?: (
    | "ssid"
    | "anonce"
    | "snonce"
    | "eapol"
    | "profile"
    | "association"
  )[];
  /** Frames */
  frames?: VerificationFrame[];
}

/**
 * VerificationFrame
 * How one observed key message can take part in candidate verification.
 */
export interface VerificationFrame {
  /** Frame Number */
  frame_number: number;
  /** Role */
  role: "M1" | "M2" | "M3" | "M4";
  /** Side */
  side: "client" | "ap";
  /** Material */
  material:
    | "usable"
    | "integrity_limited"
    | "unmapped"
    | "unsupported_encapsulation"
    | "protected"
    | "truncated"
    | "length_conflict"
    | "field_conflict";
  /** Uses */
  uses?: ("anonce" | "snonce" | "mic")[];
}

/** VerificationProgress */
export interface VerificationProgress {
  /** Candidate Count */
  candidate_count: number;
  /** Tested Count */
  tested_count: number;
}

/** VerificationReceipt */
export interface VerificationReceipt {
  /** Job Id */
  job_id: string;
}

/** VerificationRef */
export interface VerificationRef {
  /** Verification Id */
  verification_id: string;
}

/**
 * VerificationResult
 * Per-candidate MIC comparisons. Candidate text and derived keys are never included.
 */
export interface VerificationResult {
  /** Verification Id */
  verification_id: string;
  /** Capture Id */
  capture_id: string;
  /** Attempt Id */
  attempt_id: string;
  /**
   * Profile Id
   * @default "wpa2_psk_ccmp_v2"
   */
  profile_id?: "wpa2_psk_ccmp_v2";
  /** Context Version */
  context_version: number;
  /**
   * Context Current
   * @default true
   */
  context_current?: boolean;
  /** State */
  state: "ready" | "partial" | "cancelled";
  /** Stop Reason */
  stop_reason?: string | null;
  /** Selected Frames */
  selected_frames: SelectedFrame[];
  /** Candidate Count */
  candidate_count: number;
  /** Tested Count */
  tested_count: number;
  /** Untested Candidate Ids */
  untested_candidate_ids: string[];
  /** Candidates */
  candidates: CandidateResult[];
  /** Notice */
  notice?: string | null;
  /** Findings */
  findings?: Finding[];
  /** Limitations */
  limitations?: string[];
}

export namespace Api {
  /**
   * No description
   * @name SystemApiV1SystemGet
   * @summary System
   * @request GET:/api/v1/system
   * @secure
   */
  export namespace SystemApiV1SystemGet {
    export type RequestParams = {};
    export type RequestQuery = {};
    export type RequestBody = never;
    export type RequestHeaders = {};
    export type ResponseBody = SystemResponse;
  }

  /**
   * No description
   * @name UploadApiV1CapturesPost
   * @summary Upload
   * @request POST:/api/v1/captures
   * @secure
   */
  export namespace UploadApiV1CapturesPost {
    export type RequestParams = {};
    export type RequestQuery = {};
    export type RequestBody = {
      /** @format binary */
      file: File;
    };
    export type RequestHeaders = {};
    export type ResponseBody = CaptureReceipt;
  }

  /**
   * No description
   * @name JobApiV1JobsJobIdGet
   * @summary Job
   * @request GET:/api/v1/jobs/{job_id}
   * @secure
   */
  export namespace JobApiV1JobsJobIdGet {
    export type RequestParams = {
      /** Job Id */
      jobId: string;
    };
    export type RequestQuery = {};
    export type RequestBody = never;
    export type RequestHeaders = {};
    export type ResponseBody = JobResponse;
  }

  /**
   * No description
   * @name CancelApiV1JobsJobIdDelete
   * @summary Cancel
   * @request DELETE:/api/v1/jobs/{job_id}
   * @secure
   */
  export namespace CancelApiV1JobsJobIdDelete {
    export type RequestParams = {
      /** Job Id */
      jobId: string;
    };
    export type RequestQuery = {};
    export type RequestBody = never;
    export type RequestHeaders = {};
    export type ResponseBody = JobResponse;
  }

  /**
   * No description
   * @name CaptureApiV1CapturesCaptureIdGet
   * @summary Capture
   * @request GET:/api/v1/captures/{capture_id}
   * @secure
   */
  export namespace CaptureApiV1CapturesCaptureIdGet {
    export type RequestParams = {
      /** Capture Id */
      captureId: string;
    };
    export type RequestQuery = {};
    export type RequestBody = never;
    export type RequestHeaders = {};
    export type ResponseBody = CaptureResponse;
  }

  /**
   * No description
   * @name DeleteApiV1CapturesCaptureIdDelete
   * @summary Delete
   * @request DELETE:/api/v1/captures/{capture_id}
   * @secure
   */
  export namespace DeleteApiV1CapturesCaptureIdDelete {
    export type RequestParams = {
      /** Capture Id */
      captureId: string;
    };
    export type RequestQuery = {};
    export type RequestBody = never;
    export type RequestHeaders = {};
    export type ResponseBody = void;
  }

  /**
   * No description
   * @name AttemptsApiV1CapturesCaptureIdAttemptsGet
   * @summary Attempts
   * @request GET:/api/v1/captures/{capture_id}/attempts
   * @secure
   */
  export namespace AttemptsApiV1CapturesCaptureIdAttemptsGet {
    export type RequestParams = {
      /** Capture Id */
      captureId: string;
    };
    export type RequestQuery = {
      /**
       * Offset
       * @min 0
       * @max 250000
       * @default 0
       */
      offset?: number;
      /**
       * Limit
       * @min 1
       * @max 500
       * @default 100
       */
      limit?: number;
    };
    export type RequestBody = never;
    export type RequestHeaders = {};
    export type ResponseBody = AttemptsPage;
  }

  /**
   * No description
   * @name AttemptApiV1AttemptsAttemptIdGet
   * @summary Attempt
   * @request GET:/api/v1/attempts/{attempt_id}
   * @secure
   */
  export namespace AttemptApiV1AttemptsAttemptIdGet {
    export type RequestParams = {
      /** Attempt Id */
      attemptId: string;
    };
    export type RequestQuery = {};
    export type RequestBody = never;
    export type RequestHeaders = {};
    export type ResponseBody = HandshakeAttempt;
  }

  /**
   * No description
   * @name ContextApiV1AttemptsAttemptIdContextPatch
   * @summary Context
   * @request PATCH:/api/v1/attempts/{attempt_id}/context
   * @secure
   */
  export namespace ContextApiV1AttemptsAttemptIdContextPatch {
    export type RequestParams = {
      /** Attempt Id */
      attemptId: string;
    };
    export type RequestQuery = {};
    export type RequestBody = {
      /**
       * Base Context Version
       * @min 1
       */
      base_context_version: number;
      /**
       * Ssid Hex
       * @minLength 2
       * @maxLength 64
       * @pattern ^(?:[a-fA-F0-9]{2})+$
       */
      ssid_hex: string;
    };
    export type RequestHeaders = {};
    export type ResponseBody = HandshakeAttempt;
  }

  /**
   * No description
   * @name VerificationJobApiV1AttemptsAttemptIdVerificationJobsPost
   * @summary Verification Job
   * @request POST:/api/v1/attempts/{attempt_id}/verification-jobs
   * @secure
   */
  export namespace VerificationJobApiV1AttemptsAttemptIdVerificationJobsPost {
    export type RequestParams = {
      /** Attempt Id */
      attemptId: string;
    };
    export type RequestQuery = {};
    export type RequestBody = {
      /**
       * Context Version
       * @min 1
       */
      context_version: number;
      /**
       * Candidates
       * @maxItems 100
       * @minItems 1
       */
      candidates: {
        /**
         * Candidate Id
         * @pattern ^[A-Za-z0-9_-]{1,32}$
         */
        candidate_id: string;
        /**
         * Passphrase
         * 8-63 printable ASCII characters. The service rejects other input with a reason code and never echoes, logs or stores the text.
         */
        passphrase: string;
      }[];
    };
    export type RequestHeaders = {};
    export type ResponseBody = VerificationReceipt;
  }

  /**
   * No description
   * @name VerificationApiV1VerificationsVerificationIdGet
   * @summary Verification
   * @request GET:/api/v1/verifications/{verification_id}
   * @secure
   */
  export namespace VerificationApiV1VerificationsVerificationIdGet {
    export type RequestParams = {
      /** Verification Id */
      verificationId: string;
    };
    export type RequestQuery = {};
    export type RequestBody = never;
    export type RequestHeaders = {};
    export type ResponseBody = VerificationResult;
  }

  /**
   * No description
   * @name FrameApiV1CapturesCaptureIdFramesFrameNumberGet
   * @summary Frame
   * @request GET:/api/v1/captures/{capture_id}/frames/{frame_number}
   * @secure
   */
  export namespace FrameApiV1CapturesCaptureIdFramesFrameNumberGet {
    export type RequestParams = {
      /** Capture Id */
      captureId: string;
      /**
       * Frame Number
       * @min 1
       * @max 9223372036854776000
       */
      frameNumber: number;
    };
    export type RequestQuery = {};
    export type RequestBody = never;
    export type RequestHeaders = {};
    export type ResponseBody = FrameEvidence;
  }

  /**
   * No description
   * @name CreateReportApiV1CapturesCaptureIdReportsPost
   * @summary Create Report
   * @request POST:/api/v1/captures/{capture_id}/reports
   * @secure
   */
  export namespace CreateReportApiV1CapturesCaptureIdReportsPost {
    export type RequestParams = {
      /** Capture Id */
      captureId: string;
    };
    export type RequestQuery = {};
    export type RequestBody = {
      /** Format */
      format: "markdown" | "json";
      /** Attempt Id */
      attempt_id?: string | null;
    };
    export type RequestHeaders = {};
    export type ResponseBody = ReportReceipt;
  }

  /**
   * No description
   * @name DownloadApiV1ReportsReportIdDownloadGet
   * @summary Download
   * @request GET:/api/v1/reports/{report_id}/download
   * @secure
   */
  export namespace DownloadApiV1ReportsReportIdDownloadGet {
    export type RequestParams = {
      /** Report Id */
      reportId: string;
    };
    export type RequestQuery = {};
    export type RequestBody = never;
    export type RequestHeaders = {};
    export type ResponseBody = string;
  }
}
