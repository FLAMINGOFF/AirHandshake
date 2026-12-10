import { describe, expect, it } from "vitest";
import { ssidTextToHex, stopReasonLabel } from "./labels";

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
});
