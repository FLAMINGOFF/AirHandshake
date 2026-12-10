import type * as Contract from "./generated/openapi";

// FastAPI serializes response defaults, including empty lists and nulls.
export type Finding = Required<Contract.Finding>;
export type Event = Required<Contract.HandshakeEvent>;
export type VerificationFrame = Required<Contract.VerificationFrame>;
export type VerificationDetail = Omit<Required<Contract.VerificationDetail>, "frames"> & { frames: VerificationFrame[] };
export type Attempt = Omit<Required<Contract.HandshakeAttempt>, "events" | "findings" | "verification_detail"> & {
  events: Event[];
  findings: Finding[];
  verification_detail: VerificationDetail;
};
export type AttemptPage = Omit<Contract.AttemptsPage, "items"> & { items: Attempt[] };

export type LocalCapture = Omit<Contract.CaptureResponse, "findings"> & { findings: Finding[] };
export type DemoCapture = Omit<LocalCapture, "provenance" | "parser_version"> & {
  provenance: "synthetic_demo";
  parser_version: null;
};
export type Capture = LocalCapture | DemoCapture;

export type Role = Event["role"];
export type Direction = Event["direction"];
export type ObservationStatus = Attempt["observation_status"];
export type Retry = NonNullable<Event["retry"]>;
export type Job = Contract.JobResponse;
export type JobState = Job["state"];
export type SystemInfo = Contract.SystemResponse;
export type TsharkSecurityStatus = SystemInfo["tshark"]["security_status"];
export type ApiErrorBody = Contract.ApiError;
export type FrameEvidence = Contract.FrameEvidence;
export type CaptureReceipt = Contract.CaptureReceipt;
export type ContextRequest = Contract.Api.ContextApiV1AttemptsAttemptIdContextPatch.RequestBody;
export type ReportRequest = Contract.Api.CreateReportApiV1CapturesCaptureIdReportsPost.RequestBody;
export type ReportReceipt = Contract.ReportReceipt;
export type ReportFormat = ReportRequest["format"];
export type PublicAttempt = Contract.PublicAttempt;
export type PublicLearningReport = Contract.PublicLearningReport;
export type VerificationReadiness = Attempt["verification_readiness"];
export type MaterialItem = VerificationDetail["missing"][number];
export type MaterialStatus = VerificationFrame["material"];
export type FrameMicResult = Contract.FrameMicResult;
export type FrameMicOutcome = FrameMicResult["result"];
export type EvidenceSide = FrameMicResult["side"];
export type CandidateResult = Required<Contract.CandidateResult>;
export type CandidateStatus = CandidateResult["status"];
export type VerificationResult = Omit<Required<Contract.VerificationResult>, "candidates" | "findings"> & {
  candidates: CandidateResult[];
  findings: Finding[];
};
export type VerificationRequest = Contract.Api.VerificationJobApiV1AttemptsAttemptIdVerificationJobsPost.RequestBody;
export type VerificationCandidate = VerificationRequest["candidates"][number];
export type VerificationReceipt = Contract.VerificationReceipt;
export type PublicVerification = Contract.PublicVerification;
