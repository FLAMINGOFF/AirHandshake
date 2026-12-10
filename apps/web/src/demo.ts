import type { Attempt, DemoCapture, FrameEvidence, PublicAttempt, PublicLearningReport, ReportFormat } from "./types";

export const learningCards = [
  {
    id: "PMK",
    title: "成对主密钥",
    description: "双方在开始四次握手前已经持有的密钥材料。设备不会把 PMK 作为明文放进握手报文。",
  },
  {
    id: "PTK",
    title: "成对临时密钥",
    description: "双方各自在设备上生成的会话密钥材料。本轮交换中的随机数使不同握手可以得到不同的 PTK。",
  },
  {
    id: "MIC",
    title: "消息完整性校验",
    description: "接收方可以据此检查报文完整性和发送方持有的相关密钥。M2 提供客户端侧证据，M3 提供 AP 侧证据。",
  },
] as const;

export const connectionStages = [
  { title: "发现网络", description: "Beacon 广播 AP 的安全能力，为客户端选择网络提供信息。" },
  { title: "认证与关联", description: "管理帧建立无线链路上下文，关联交换提供本次协商的证据。" },
  { title: "四次握手", description: "AP 与 STA 交换随机数，确认双方持有相关密钥，并准备保护后续数据。" },
  { title: "后续通信", description: "捕获到受保护数据表示观察到了后续无线流量。更高层连接状态仍需单独核对。" },
] as const;

export const learningQuestions = [
  {
    question: "为什么 SSID、双方地址与 nonce 会影响候选验证？",
    answer: "WPA2-PSK 的 PMK 由口令和 SSID 计算得到，SSID 相当于盐；PTK 再由 PMK、AP 与 STA 的 MAC 地址以及 ANonce、SNonce 派生，MIC 用其中的 KCK 计算。任一材料取错，即使候选口令正确，算出的 MIC 也不会匹配。",
  },
  {
    question: "抓到四条报文为什么不等于成功联网？",
    answer: "四条报文只说明捕获中观察到了这些帧。之后客户端仍可能因地址分配、上层认证或信号问题没有联网，联网结果需要设备日志或后续流量等独立证据。",
  },
  {
    question: "为什么缺少 M3、M4 不一定妨碍候选验证？",
    answer: "M2 的 MIC 由客户端用 KCK 计算，所需的 ANonce 在 M1 里，SNonce 在 M2 里。只要 M1 与 M2 能可信配对且 SSID 明确，就能用 M2 的 MIC 检验候选。这只构成客户端侧证据，不能说明 AP 侧持有同一密钥。",
  },
  {
    question: "为什么候选全部未命中不能证明密码强？",
    answer: "未命中只说明所试的候选都不是这次握手使用的口令，不代表口令难以猜到。换一份候选或规则可能得到不同结果；SSID 或报文配对有误时，正确口令也会显示为未匹配。",
  },
  {
    question: "为什么 WPA3、Enterprise 和 FT 不能直接套用这里的方法？",
    answer: "这里的方法只针对 WPA2-PSK，PMK 直接由口令和 SSID 计算。WPA3-SAE 的 PMK 来自 SAE 交换，Enterprise 的 PMK 来自每次 802.1X 认证产生的会话密钥，FT 使用分层的 PMK-R0 与 PMK-R1，密钥来源和计算输入都不同。",
  },
] as const;

export const protocolStages = {
  M1: { title: "发送 AP 随机数", description: "AP 发送本轮握手的 ANonce 和重放计数器，客户端收到这些信息后可以建立本轮密钥上下文。" },
  M2: { title: "客户端回应", description: "客户端发送自己的 SNonce 和 MIC，并通过计数器将响应关联到 M1。" },
  M3: { title: "AP 确认密钥", description: "AP 发送本轮 ANonce、MIC 和密钥安装相关信息。加密的 Key Data 内容保持不透明。" },
  M4: { title: "客户端确认", description: "客户端发送带 MIC 的确认报文，并通过计数器响应 M3。捕获侧观察到的是客户端发出的这一帧。" },
} as const;

export const demoMicTrace = [
  { example: "示例 A", m2: "匹配", m3: "匹配", conclusion: "客户端侧和 AP 侧的示例报文都匹配。" },
  { example: "示例 B", m2: "匹配", m3: "未匹配", conclusion: "观察到客户端侧匹配，AP 侧证据仍为未匹配。" },
  { example: "示例 C", m2: "未匹配", m3: "未匹配", conclusion: "结果只评价本示例候选与所选报文。" },
] as const;

export interface DemoSample {
  id: "complete" | "partial" | "retry";
  label: string;
  description: string;
  capture: DemoCapture;
  attempts: Attempt[];
  frames: FrameEvidence[];
}

type HandshakeRole = keyof typeof protocolStages;
type Event = Attempt["events"][number];
type Finding = Attempt["findings"][number];

interface Observation {
  frame: number;
  role: HandshakeRole;
  ms: number;
  counter: string;
  retry?: NonNullable<Event["retry"]>;
  relatedFrame?: number;
}

interface AttemptSpec {
  id: string;
  sta: string;
  associationFrame: number;
  startMs: number;
  observations: Observation[];
  followupFrame?: number;
}

const AP = "02:11:22:33:44:50";
const STA = "02:11:22:33:44:61";
const OTHER_STA = "02:11:22:33:44:72";
const SSID = "AirLab-01";
const STREAM = "section:0/interface:0";
const VERSION = "1";
const SOFTWARE_VERSION = "0.1.0";
const SAMPLE_LIMITATIONS = [
  "使用虚构设备与示例帧，只用于阅读协议证据。",
  "捕获范围只覆盖示例所列事件，连接结果仍未知。",
];

const flagsByRole = {
  M1: { key_info: 138, ack: true, mic_flag: false, install: false, secure: false, encrypted_key_data: false },
  M2: { key_info: 266, ack: false, mic_flag: true, install: false, secure: false, encrypted_key_data: false },
  M3: { key_info: 5066, ack: true, mic_flag: true, install: true, secure: true, encrypted_key_data: true },
  M4: { key_info: 778, ack: false, mic_flag: true, install: false, secure: true, encrypted_key_data: false },
} as const;

/** Synthetic frames carry no raw EAPOL-Key records, so the demo never runs live candidate verification. */
function demoVerification(): Pick<Attempt, "verification_readiness" | "verification_detail"> {
  return {
    verification_readiness: "missing_material",
    verification_detail: {
      profile_id: "wpa2_psk_ccmp_v2",
      reason_codes: ["VERIFY_MATERIAL_MISSING"],
      missing: ["eapol"],
      ambiguous: [],
      frames: [],
    },
  };
}

function timestamp(ms: number): string {
  const microseconds = Math.round(ms * 1000);
  const elapsedSeconds = Math.floor(microseconds / 1_000_000);
  const subsecond = microseconds - elapsedSeconds * 1_000_000;
  return `${1_760_000_000 + elapsedSeconds}.${String(subsecond).padStart(6, "0")}`;
}

function makeFrame(
  captureId: string,
  frame: number,
  timeMs: number,
  fromAp: boolean,
  sta: string,
  lengths: FrameEvidence["lengths"],
  fields: FrameEvidence["fields"],
): FrameEvidence {
  const sender = fromAp ? AP : sta;
  const receiver = fromAp ? sta : AP;
  return {
    capture_id: captureId,
    frame_number: frame,
    stream_key: STREAM,
    timestamp: timestamp(timeMs),
    lengths,
    addresses: { bssid: AP, ta: sender, ra: receiver, sa: sender, da: receiver },
    fields: { interface_id: 0, section_number: 0, link_type: 127, channel: 6, ...fields },
    warnings: [],
  };
}

function makeEvent(spec: AttemptSpec, observed: Observation): Event {
  const { role, frame, ms, counter, retry, relatedFrame } = observed;
  const fromAp = flagsByRole[role].ack;
  const flags = flagsByRole[role];
  const reasons = [
    `${fromAp ? "AP → STA" : "STA → AP"}，双设备密钥（Pairwise）`,
    `ACK=${Number(flags.ack)} · MIC=${Number(flags.mic_flag)} · Install=${Number(flags.install)} · Secure=${Number(flags.secure)}`,
  ];
  if (relatedFrame && (role === "M2" || role === "M4")) {
    reasons.push(`重放计数器与第 ${relatedFrame} 帧一致。`);
  }
  if (relatedFrame && role === "M3" && !retry) {
    reasons.push(`第 ${relatedFrame} 帧属于同一对端与协商上下文，AP 的计数器在该帧之后推进。`);
  }
  return {
    role,
    direction: fromAp ? "ap_to_sta" : "sta_to_ap",
    frame_number: frame,
    timestamp: timestamp(spec.startMs + ms),
    relative_ms: ms,
    replay_counter: counter,
    classification: "supported",
    classification_reasons: reasons,
    retry: retry ?? null,
    related_frame_numbers: relatedFrame ? [relatedFrame] : [],
  };
}

function makeFindings(captureId: string, events: Event[]): Finding[] {
  const observedRoles = new Set(events.map((event) => event.role));
  const missing = (Object.keys(protocolStages) as HandshakeRole[]).filter((role) => !observedRoles.has(role));
  const findings: Finding[] = [];
  if (missing.length) {
    findings.push({
      rule_id: "HANDSHAKE_PARTIAL",
      rule_version: VERSION,
      severity: "info",
      evidence_level: "observed",
      summary: `该尝试未观察到 ${missing.join("、")}。`,
      observed_facts: events.map((event) => `第 ${event.frame_number} 帧是 ${event.role}。`),
      evidence_frame_refs: events.map((event) => ({ capture_id: captureId, frame_number: event.frame_number })),
      field_assertions: [],
      possible_explanations: ["后续帧可能未被捕获。", "该次握手可能在已观察阶段后停止。"],
      missing_evidence: missing,
      suggested_lab_check: "对照 AP 和客户端日志，确认未观察阶段是否发生。",
    });
  }
  const retries = events.filter((event) => event.retry);
  if (retries.length) {
    const frames = [...new Set(retries.flatMap((event) => [...event.related_frame_numbers, event.frame_number]))];
    findings.push({
      rule_id: "HANDSHAKE_RETRY",
      rule_version: VERSION,
      severity: "info",
      evidence_level: "observed",
      summary: "观察到链路层重传和握手步骤重发。",
      observed_facts: retries.map((event) => `第 ${event.frame_number} 帧再次观察到 ${event.role}。`),
      evidence_frame_refs: frames.map((frame) => ({ capture_id: captureId, frame_number: frame })),
      field_assertions: ["链路重传保留相同的序列号。", "步骤重发时计数器仍可推进。"],
      possible_explanations: ["丢包或确认超时可能导致重发。"],
      missing_evidence: ["发送端的重试记录"],
      suggested_lab_check: "查看 Retry 标志、序列号和相关帧，区分链路层重传与握手步骤重发。",
    });
  }
  return findings;
}

function makeSample(
  id: DemoSample["id"],
  label: string,
  description: string,
  specs: AttemptSpec[],
): DemoSample {
  const captureId = `demo-${id}`;
  const frames: FrameEvidence[] = [];
  const attempts = specs.map((spec): Attempt => {
    const evidenceFrame = makeFrame(
      captureId, spec.associationFrame, spec.startMs - 8, false, spec.sta,
      { original: 123, captured: 123, truncated: false },
      { subtype: 0, ssid_display: SSID, akm: ["00-0f-ac:2"], pairwise: ["00-0f-ac:4"] },
    );
    frames.push(evidenceFrame);
    for (const observation of spec.observations) {
      const { role, frame, ms, counter, retry, relatedFrame } = observation;
      const flags = flagsByRole[role];
      const eapolLength = role === "M2" ? 117 : role === "M3" ? 151 : 95;
      const length = eapolLength + 54;
      const macRetry = retry === "mac_retry";
      frames.push(makeFrame(
        captureId, frame, spec.startMs + ms, flags.ack, spec.sta,
        { original: length, captured: length, truncated: false },
        {
          subtype: 32, eapol_type: 3, eapol_version: 2, eapol_length: eapolLength,
          descriptor_type: 2, descriptor_version: 2, pairwise_key: true, ...flags,
          replay_counter: counter, nonce_present: role !== "M4", mic_present: flags.mic_flag,
          retry: macRetry, sequence: (macRetry ? relatedFrame : frame) ?? frame, fragment: 0,
          to_ds: !flags.ack, from_ds: flags.ack, protected: false,
        },
      ));
    }
    const events = spec.observations.map((observed) => makeEvent(spec, observed));
    if (spec.followupFrame) {
      const timeMs = spec.startMs + (events.at(-1)?.relative_ms ?? 0) + 4.5;
      frames.push(makeFrame(
        captureId, spec.followupFrame, timeMs, false, spec.sta,
        { original: 167, captured: 167, truncated: false },
        { subtype: 32, to_ds: true, from_ds: false, protected: true },
      ));
    }
    return {
      attempt_id: spec.id,
      peer_context: {
        stream_key: STREAM,
        ap: AP,
        sta: spec.sta,
        ssid_display: SSID,
        ssid_hex: "4169724c61622d3031",
        ssid_source: "association_request",
        profile: {
          state: "supported",
          akm: ["00-0f-ac:2"],
          pairwise: ["00-0f-ac:4"],
          descriptor_type: 2,
          descriptor_version: 2,
          evidence_frame_numbers: [spec.associationFrame],
        },
      },
      events,
      observation_status: new Set(events.map((event) => event.role)).size === 4 ? "complete" : "partial",
      findings: makeFindings(captureId, events),
      followup_observations: spec.followupFrame ? [{ kind: "protected_data_seen", frame_number: spec.followupFrame }] : [],
      connection_outcome: "unknown",
      context_version: 1,
      ...demoVerification(),
    };
  });
  return {
    id, label, description, attempts,
    frames: frames.sort((left, right) => left.frame_number - right.frame_number),
    capture: {
      capture_id: captureId,
      schema_version: VERSION,
      analysis_version: VERSION,
      rule_version: VERSION,
      provenance: "synthetic_demo",
      format: "pcapng",
      size: frames.reduce((sum, frame) => sum + (frame.lengths.captured ?? 0), 0),
      filename: `airlab-${id}.pcapng`,
      interfaces: [{ stream_key: STREAM, section_number: 0, interface_id: 0, link_type: 127, timestamp_resolution: "0.000001" }],
      limitations: SAMPLE_LIMITATIONS,
      findings: [],
      observation_count: frames.length,
      parser_version: null,
      tshark_version: null,
      job_state: "ready",
      processed_scope: { processed_frames: frames.length, related_frames: frames.length },
      stop_reason: null,
      window_seconds: 30,
    },
  };
}

export const demoSamples: readonly DemoSample[] = [
  makeSample("complete", "完整交换", "沿着 M1 到 M4，逐帧阅读双方交换的证据。", [{
    id: "demo-complete-1", sta: STA, associationFrame: 117, startMs: 12, followupFrame: 147,
    observations: [
      { frame: 120, role: "M1", ms: 0, counter: "1" },
      { frame: 124, role: "M2", ms: 2.31, counter: "1", relatedFrame: 120 },
      { frame: 129, role: "M3", ms: 8.27, counter: "2", relatedFrame: 124 },
      { frame: 132, role: "M4", ms: 10.14, counter: "2", relatedFrame: 129 },
    ],
  }]),
  makeSample("partial", "不完整捕获", "捕获停在 M2，查看后续证据的缺口。", [{
    id: "demo-partial-1", sta: STA, associationFrame: 36, startMs: 32,
    observations: [
      { frame: 40, role: "M1", ms: 0, counter: "7" },
      { frame: 44, role: "M2", ms: 3.48, counter: "7", relatedFrame: 40 },
    ],
  }]),
  makeSample("retry", "重传与多轮", "观察两类重发、同一客户端重连，以及另一台客户端的独立尝试。", [
    {
      id: "demo-retry-1", sta: STA, associationFrame: 197, startMs: 25,
      observations: [
        { frame: 201, role: "M1", ms: 0, counter: "9007199254740993" },
        { frame: 203, role: "M1", ms: 1.12, counter: "9007199254740993", retry: "mac_retry", relatedFrame: 201 },
        { frame: 206, role: "M2", ms: 4.72, counter: "9007199254740993", relatedFrame: 201 },
        { frame: 215, role: "M3", ms: 16.94, counter: "9007199254740996", relatedFrame: 206 },
        { frame: 217, role: "M3", ms: 111.19, counter: "9007199254740997", retry: "handshake_retry", relatedFrame: 215 },
        { frame: 222, role: "M4", ms: 117.08, counter: "9007199254740997", relatedFrame: 217 },
      ],
    },
    {
      id: "demo-retry-2", sta: STA, associationFrame: 258, startMs: 1830,
      observations: [
        { frame: 262, role: "M1", ms: 0, counter: "9007199254741001" },
        { frame: 264, role: "M2", ms: 2.77, counter: "9007199254741001", relatedFrame: 262 },
      ],
    },
    {
      id: "demo-retry-3", sta: OTHER_STA, associationFrame: 275, startMs: 2210,
      observations: [
        { frame: 278, role: "M1", ms: 0, counter: "1" },
        { frame: 279, role: "M2", ms: 3.21, counter: "1", relatedFrame: 278 },
        { frame: 281, role: "M3", ms: 7.74, counter: "2", relatedFrame: 279 },
        { frame: 285, role: "M4", ms: 11.72, counter: "2", relatedFrame: 281 },
      ],
    },
  ]),
];

const reportFindingText: Record<string, string> = {
  HANDSHAKE_PARTIAL: "本次捕获仅观察到部分握手阶段。",
  HANDSHAKE_RETRY: "已观察到握手重发或链路层重传。",
};

export function demoReport(sample: DemoSample, attemptId: string | null, format: ReportFormat): Blob {
  const selectedAttempts = sample.attempts.filter((attempt) => !attemptId || attempt.attempt_id === attemptId);
  const apAliases = new Map<string, string>();
  const stationAliases = new Map<string, string>();
  const streamAliases = new Map<string, string>();
  function alias(aliases: Map<string, string>, value: string, prefix: string) {
    const first = aliases.get(value);
    if (first) return first;
    const label = prefix + " " + String(aliases.size + 1).padStart(2, "0");
    aliases.set(value, label);
    return label;
  }
  const attempts = selectedAttempts.map((attempt): PublicAttempt => {
    const peer = attempt.peer_context;
    return {
      ap_alias: alias(apAliases, peer.ap, "AP"),
      sta_alias: alias(stationAliases, peer.sta, "STA"),
      stream_alias: alias(streamAliases, peer.stream_key, "捕获流"),
      observation_status: attempt.observation_status,
      connection_outcome: "unknown",
      context_version: attempt.context_version,
      events: attempt.events.map((event) => ({
        role: event.role,
        direction: event.direction,
        frame_number: event.frame_number,
        relative_ms: event.relative_ms,
        replay_counter: event.replay_counter,
        retry: event.retry,
      })),
      findings: attempt.findings.filter((finding) => reportFindingText[finding.rule_id]).map((finding) => ({
        rule_id: finding.rule_id,
        summary: reportFindingText[finding.rule_id],
        evidence_frame_numbers: finding.evidence_frame_refs.map((ref) => ref.frame_number),
        missing_steps: finding.missing_evidence.filter((item) => Object.hasOwn(protocolStages, item)),
      })),
      followup_observations: attempt.followup_observations.map((observation) => ({
        kind: observation.kind,
        frame_number: observation.frame_number,
      })),
      verification: {
        readiness: attempt.verification_readiness,
        performed: false,
        outcome: "not_performed",
        tested_candidates: 0,
        untested_candidates: 0,
        matched_sides: [],
        matched_frames: [],
        missing_material: attempt.verification_detail.missing,
      },
    };
  });
  const matchingEvidence = sample.id === "complete" && attempts.length > 0;
  const report = {
    title: "AirHandshake 公共学习报告",
    schema_version: VERSION,
    software_version: SOFTWARE_VERSION,
    analysis_version: VERSION,
    rule_version: VERSION,
    provenance: "synthetic_demo",
    scope: {
      processed_frames: sample.frames.length,
      related_frames: sample.frames.length,
      job_state: "ready",
      stop_reason: null,
      selected_attempts: attempts.length,
    },
    attempts,
    findings: [],
    candidate_verification: "not_performed",
    matching_lesson: matchingEvidence ? "演示轨迹包含 STA 侧 M2 与 AP 侧 M3 的示意匹配结果。" : "该样本聚焦捕获证据与会话关联。",
    learning_points: ["观察到握手帧只说明捕获范围内的无线交换。"],
    limitations: SAMPLE_LIMITATIONS,
  } satisfies PublicLearningReport;
  if (format === "json") {
    return new Blob([JSON.stringify(report, null, 2), "\n"], { type: "application/json;charset=utf-8" });
  }
  const lines = [
    `# ${report.title}`, "", "数据来源 · 合成演示",
    `AirHandshake ${report.software_version} · 分析版本 ${report.analysis_version} · 规则版本 ${report.rule_version}`, "",
    `合成样本含 ${report.scope.related_frames} 条观察记录。报告涵盖 ${report.scope.selected_attempts} 次握手尝试。`, "",
  ];
  for (const [index, attempt] of attempts.entries()) {
    const status = attempt.observation_status === "complete" ? "观察到 M1–M4" : "观察到部分阶段";
    lines.push(
      `## 尝试 ${index + 1} · ${attempt.ap_alias} / ${attempt.sta_alias}`, "",
      `${status}。连接结果未知。`, "",
      "| 帧号 | 消息 | 方向 | 相对时间 | Replay counter | 重试 |", "| --- | --- | --- | --- | --- | --- |",
    );
    for (const event of attempt.events) {
      const direction = event.direction === "ap_to_sta" ? "AP → STA" : "STA → AP";
      const retry = event.retry === "mac_retry" ? "链路重传" : event.retry === "handshake_retry" ? "步骤重发" : "—";
      const relative = event.relative_ms === null ? "—" : `${event.relative_ms} ms`;
      lines.push(`| ${event.frame_number} | ${event.role} | ${direction} | ${relative} | ${event.replay_counter ?? "—"} | ${retry} |`);
    }
    lines.push("");
    for (const finding of attempt.findings) {
      lines.push(`- ${finding.summary} 证据帧 ${finding.evidence_frame_numbers.join("、")}。`);
    }
    for (const observation of attempt.followup_observations) {
      const label = observation.kind === "protected_data_seen" ? "受保护的数据" : "断连";
      lines.push(`- 后续观察到${label}（第 ${observation.frame_number} 帧）。`);
    }
    lines.push("- 候选验证：合成样本不含原始 EAPOL 报文，演示模式不做实时验证。", "");
  }
  lines.push(
    "## 教学与范围", "", "本报告未执行候选口令验证。", report.matching_lesson, "",
    ...[...report.learning_points, ...report.limitations].map((item) => `- ${item}`),
  );
  return new Blob([`${lines.join("\n")}\n`], { type: "text/markdown;charset=utf-8" });
}
