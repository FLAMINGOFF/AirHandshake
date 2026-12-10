import type * as Contract from "./generated/openapi";

// FastAPI serializes response defaults, including empty lists and nulls.
export type Finding = Required<Contract.Finding>;
export type Event = Required<Contract.HandshakeEvent>;
export type Attempt = Omit<Required<Contract.HandshakeAttempt>, "events" | "findings"> & {
  events: Event[];
  findings: Finding[];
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
