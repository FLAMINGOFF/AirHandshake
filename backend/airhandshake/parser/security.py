"""Recommended upstream TShark patch levels for advisory reporting."""

import re
from typing import Literal

SecurityStatus = Literal["ok", "outdated", "unknown"]
MINIMUM_PATCH = {(4, 4): 20, (4, 6): 10}


def version_advisory(version: str | None) -> tuple[SecurityStatus, str]:
    parsed = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(rc\d+)?", version or "")
    if parsed is None:
        return "unknown", "无法识别 TShark 版本。请通过系统软件包或 Wireshark 检查安全更新。"
    branch = int(parsed[1]), int(parsed[2])
    patch = int(parsed[3])
    minimum = MINIMUM_PATCH.get(branch)
    if (minimum is None and branch < max(MINIMUM_PATCH)) or (
        minimum is not None and (patch < minimum or (patch == minimum and parsed[4]))
    ):
        return "outdated", (
            f"TShark {version} 低于推荐的上游安全版本。发行版可能已回移安全补丁，"
            "请检查系统软件包的安全公告，或更新到 Wireshark 稳定版。"
        )
    return "ok", f"TShark {version} 达到当前推荐的上游安全版本。"
