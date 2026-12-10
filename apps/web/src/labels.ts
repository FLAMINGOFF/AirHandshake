import type { Direction, Event, JobState, ObservationStatus, Retry, Role, TsharkSecurityStatus } from "./types";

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
