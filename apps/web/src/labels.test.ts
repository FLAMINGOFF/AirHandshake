import { describe, expect, it } from "vitest";
import {
  candidateStatusLabels,
  formatElapsed,
  frameResultLabels,
  jobLabels,
  matchedSideSentence,
  materialHints,
  materialItemLabels,
  materialStatusLabels,
  readinessLabels,
  readinessReasonLabel,
  ssidTextToHex,
  stopReasonLabel,
  tsharkSecurityLabels,
  tsharkUpdateGuidance,
} from "./labels";

describe("labels", () => {
  it("encodes SSID text as exact UTF-8 bytes", () => {
    expect(ssidTextToHex("AirLab")).toBe("4169724c6162");
    expect(ssidTextToHex(" 实验 ")).toBe("20e5ae9ee9aa8c20");
    expect(ssidTextToHex("é")).toBe("65cc81");
  });

  it("explains stop codes and keeps unknown codes visible", () => {
    expect(stopReasonLabel("RELATED_FRAME_LIMIT")).toBe("达到相关帧数上限");
    expect(stopReasonLabel("SOMETHING_NEW")).toContain("SOMETHING_NEW");
  });

  it("distinguishes the hard evidence limit from the normal cap", () => {
    expect(stopReasonLabel("RELATED_FRAME_HARD_LIMIT")).toBe("达到证据帧硬上限");
  });

  it("explains outdated and unknown TShark versions and how to update", () => {
    expect(tsharkSecurityLabels).toEqual({
      ok: "版本符合建议",
      outdated: "版本过期",
      unknown: "版本安全状态未知",
    });
    expect(tsharkUpdateGuidance).toContain("Windows");
    expect(tsharkUpdateGuidance).toContain("brew upgrade wireshark");
    expect(tsharkUpdateGuidance).toContain("Linux");
  });
});

describe("candidate verification labels", () => {
  it("names every readiness state and translates reason codes", () => {
    expect(readinessLabels).toEqual({
      ready: "可以验证",
      missing_material: "材料不足",
      ambiguous: "材料有歧义",
      unsupported: "方法不适用",
    });
    expect(readinessReasonLabel("VERIFY_MATERIAL_MISSING")).toBe("缺少验证需要的材料。");
    expect(readinessReasonLabel("VERIFY_MATERIAL_AMBIGUOUS")).toBe("部分材料存在多种可能，验证保持停用。");
    expect(readinessReasonLabel("VERIFY_PROFILE_UNSUPPORTED")).toContain("不适用");
    expect(readinessReasonLabel("VERIFY_PROFILE_UNCONFIRMED")).toContain("WPA2-PSK / CCMP");
    expect(readinessReasonLabel("VERIFY_FRAME_MATERIAL_LIMITED")).toContain("原始记录");
    expect(readinessReasonLabel("VERIFY_SOMETHING_NEW")).toContain("VERIFY_SOMETHING_NEW");
    expect(materialItemLabels.snonce).toBe("SNonce");
    expect(materialItemLabels.eapol).toBe("含 MIC 的完整 EAPOL-Key 报文");
    expect(materialStatusLabels.truncated).toBe("记录被截断");
    expect(materialHints.snonce).toContain("M2");
    expect(materialHints.ssid).toContain("SSID 上下文");
    expect(jobLabels.verifying).toBe("正在验证候选");
    expect(stopReasonLabel("VERIFY_TIME_LIMIT")).toBe("达到验证时限");
  });

  it("never presents an untested candidate as a miss", () => {
    expect(candidateStatusLabels).toEqual({
      matched: "匹配",
      not_matched: "未匹配",
      mixed: "逐帧结果冲突",
      not_verifiable: "无法判定",
      not_tested: "未测试",
      cancelled: "已取消，未测试",
    });
    expect(candidateStatusLabels.not_tested).not.toContain("未匹配");
    expect(candidateStatusLabels.cancelled).not.toContain("未匹配");
    expect(frameResultLabels).toEqual({ matched: "匹配", not_matched: "未匹配", not_verifiable: "无法判定" });
  });

  it("describes a match by the side that sent each frame", () => {
    expect(matchedSideSentence("client", [5, 7])).toBe("候选与客户端发出的第 5、7 帧 MIC 匹配。");
    expect(matchedSideSentence("ap", [6])).toBe("候选与 AP 发出的第 6 帧 MIC 匹配。");
  });

  it("shows measured time without rounding it away", () => {
    expect(formatElapsed(null)).toBe("—");
    expect(formatElapsed(4.236)).toBe("4.2 ms");
    expect(formatElapsed(1534.5)).toBe("1.53 s");
  });
});
