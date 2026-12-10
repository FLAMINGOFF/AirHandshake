import type {
  CandidateStatus,
  Direction,
  EvidenceSide,
  Event,
  FrameMicOutcome,
  JobState,
  MaterialItem,
  MaterialStatus,
  ObservationStatus,
  Retry,
  Role,
  TsharkSecurityStatus,
  VerificationReadiness,
} from "./types";

export const steps = ["M1", "M2", "M3", "M4"] as const;

export const observationLabels: Record<ObservationStatus, string> = {
  complete: "观察完整",
  partial: "观察不完整",
  ambiguous: "关联歧义",
  unsupported: "超出分析范围",
};

export const roleLabels: Record<Role, string> = {
  M1: "ANonce · 随机数交换",
  M2: "SNonce · 客户端响应",
  M3: "密钥确认 · AP",
  M4: "密钥确认 · 客户端",
  group_key: "组密钥交换",
  unknown: "未知消息",
};

export const directionLabels: Record<Direction, string> = {
  ap_to_sta: "AP → STA",
  sta_to_ap: "STA → AP",
  unknown: "方向未知",
};

export const retryLabels: Record<Retry, string> = {
  handshake_retry: "握手重发",
  mac_retry: "链路层重传",
  possible_duplicate: "可能重复记录",
};

export const jobLabels: Record<JobState, string> = {
  queued: "等待解析",
  parsing: "正在读取抓包",
  analysing: "正在重建握手",
  verifying: "正在验证候选",
  exporting: "正在生成报告",
  ready: "处理完成",
  partial: "分析范围受限",
  failed: "处理失败",
  cancelled: "已取消",
};

export const tsharkSecurityLabels: Record<TsharkSecurityStatus, string> = {
  ok: "版本符合建议",
  outdated: "版本过期",
  unknown: "版本安全状态未知",
};

export const tsharkUpdateGuidance = "Windows 请更新 Wireshark。macOS 可运行 brew upgrade wireshark。Linux 请安装发行版提供的安全更新。";
export const syntheticMicTraceLabel = "预先算好的演示轨迹（教学示意）。";

/** Readable forms of the parser and job stop codes; unknown codes stay visible. */
const stopReasonLabels: Record<string, string> = {
  TIME_LIMIT: "达到时间上限",
  FRAME_LIMIT: "达到扫描帧数上限",
  RELATED_FRAME_LIMIT: "达到相关帧数上限",
  RELATED_FRAME_HARD_LIMIT: "达到证据帧硬上限",
  OUTPUT_LIMIT: "达到输出上限",
  TSHARK_READ_FAILED: "解析器提前结束",
  CAPTURE_DAMAGED: "抓包文件损坏或含截断记录",
  VERIFY_TIME_LIMIT: "达到验证时限",
  CANCELLED: "已取消",
};

export function stopReasonLabel(code: string): string {
  return stopReasonLabels[code] ?? "解析提前结束（" + code + "）";
}

export const profileLabels = {
  supported: "WPA2-PSK / CCMP",
  unsupported: "超出协议支持范围",
  unknown: "未确认协商配置",
  ambiguous: "协商证据存在歧义",
};

export function formatRelative(value: number | null): string {
  if (value === null) return "—";
  return (value < 0 ? "−" : "+") + Math.abs(value).toFixed(2) + " ms";
}

export function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return Number((bytes / (1024 * 1024)).toFixed(2)) + " MiB";
  if (bytes >= 1024) return Number((bytes / 1024).toFixed(2)) + " KiB";
  return bytes + " B";
}

export function hasPairwiseStep(event: Event) {
  return steps.some((step) => step === event.role) && event.classification !== "ambiguous";
}

/** UTF-8 bytes of SSID text as hex, exactly as typed: no trimming or Unicode normalization. */
export function ssidTextToHex(text: string): string {
  return Array.from(new TextEncoder().encode(text), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export const readinessLabels: Record<VerificationReadiness, string> = {
  ready: "可以验证",
  missing_material: "材料不足",
  ambiguous: "材料有歧义",
  unsupported: "方法不适用",
};

const readinessReasonLabels: Record<string, string> = {
  VERIFY_PROFILE_UNSUPPORTED: "协商配置不是 WPA2-PSK / CCMP，这种验证方法不适用。",
  VERIFY_PROFILE_UNCONFIRMED: "没有确认本次协商使用 WPA2-PSK / CCMP。",
  VERIFY_MATERIAL_AMBIGUOUS: "部分材料存在多种可能，验证保持停用。",
  VERIFY_MATERIAL_MISSING: "缺少验证需要的材料。",
  VERIFY_FRAME_MATERIAL_LIMITED: "部分握手帧的原始记录不可用，未用于验证。",
};

/** Readable readiness reasons; an unknown code stays visible. */
export function readinessReasonLabel(code: string): string {
  return readinessReasonLabels[code] ?? "验证条件未满足（" + code + "）。";
}

export const materialItemLabels: Record<MaterialItem, string> = {
  ssid: "SSID",
  anonce: "ANonce",
  snonce: "SNonce",
  eapol: "含 MIC 的完整 EAPOL-Key 报文",
  profile: "已确认的 WPA2-PSK / CCMP 协商",
  association: "唯一的握手关联",
};

/** Where each missing item normally comes from, so a gap reads as a capture lesson rather than an error. */
export const materialHints: Partial<Record<MaterialItem, string>> = {
  ssid: "可以在上方“SSID 上下文”中补充 SSID，保存后会重新检查材料。",
  anonce: "ANonce 由 AP 在 M1 或 M3 中发出。",
  snonce: "SNonce 只出现在客户端发出的 M2 中，缺少可用的 M2 就无法派生 PTK。",
  eapol: "需要至少一帧完整记录的 M2、M3 或 M4 来比对 MIC。",
  profile: "Beacon、Probe Response、关联请求或 M2 的 RSN 信息可以确认协商配置。",
};

export const materialStatusLabels: Record<MaterialStatus, string> = {
  usable: "可用",
  integrity_limited: "完整性受限",
  unmapped: "无法对应原始记录",
  unsupported_encapsulation: "封装不受支持",
  protected: "已加密",
  truncated: "记录被截断",
  length_conflict: "长度字段冲突",
  field_conflict: "与解析字段不一致",
};

/** Untested and cancelled candidates are never described as misses. */
export const candidateStatusLabels: Record<CandidateStatus, string> = {
  matched: "匹配",
  not_matched: "未匹配",
  mixed: "逐帧结果冲突",
  not_verifiable: "无法判定",
  not_tested: "未测试",
  cancelled: "已取消，未测试",
};

export const frameResultLabels: Record<FrameMicOutcome, string> = {
  matched: "匹配",
  not_matched: "未匹配",
  not_verifiable: "无法判定",
};

export const sideLabels: Record<EvidenceSide, string> = { client: "客户端", ap: "AP" };

export type CandidateProblem = "CANDIDATE_RAW_PSK_UNSUPPORTED" | "CANDIDATE_CHARACTERS" | "CANDIDATE_LENGTH";

export const candidateProblemLabels: Record<CandidateProblem, string> = {
  CANDIDATE_RAW_PSK_UNSUPPORTED: "暂不支持 64 位十六进制 PSK，请输入口令原文",
  CANDIDATE_CHARACTERS: "只能包含可打印 ASCII 字符",
  CANDIDATE_LENGTH: "长度需为 8–63 个字符",
};

/** The design's wording for an M2 or M3 match: it names the sending side, never a recovered router password. */
export function matchedSideSentence(side: EvidenceSide, frames: readonly number[]): string {
  return "候选与" + (side === "client" ? "客户端" : " AP ") + "发出的第 " + frames.join("、") + " 帧 MIC 匹配。";
}

/** Time measured on this device for one candidate. */
export function formatElapsed(ms: number | null): string {
  if (ms === null) return "—";
  return ms < 1000 ? ms.toFixed(1) + " ms" : (ms / 1000).toFixed(2) + " s";
}
