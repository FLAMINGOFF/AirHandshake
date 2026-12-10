# AirHandshake

[English](README.md)

AirHandshake 是一个本机 Wi-Fi 握手可视化工具。导入自己实验环境中已保存的抓包，按接入点、客户端和握手尝试查看时间线，并通过原始帧号回到捕获证据。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/workbench-dark.png">
  <img alt="AirHandshake 合成演示的完整握手时间线，当前选中第 124 帧" src="docs/workbench.png">
</picture>

## 本机启动

安装 Python 3.11 或更新版本、uv、含 npm 的 Node.js 22.12 或更新版本，以及 Wireshark 中的 TShark。Linux 可使用发行版的 `tshark` 软件包。Windows 安装 Wireshark 时请选中 TShark。应用会检查 `PATH` 以及 Windows 和 macOS 的标准安装位置。自定义安装时，可在启动前将 `AIRHANDSHAKE_TSHARK` 设置为可执行文件的完整路径。[安装 uv](https://docs.astral.sh/uv/getting-started/installation/) · [下载 Wireshark](https://www.wireshark.org/download.html)

```powershell
$env:AIRHANDSHAKE_TSHARK = "$env:ProgramFiles\Wireshark\tshark.exe"
```

在仓库根目录执行以下命令。

```sh
uv sync --locked --dev
npm ci --prefix apps/web
npm run build:local --prefix apps/web
uv run airhandshake
```

启动器会在浏览器中打开 `127.0.0.1:8765` 的本机工作台。可导入不超过 50 MiB 的未压缩 `.pcap` 或 `.pcapng` 文件，也可直接打开合成示例。依赖安装完成后，本机分析可以离线运行。刷新页面导致会话失效时，重启 AirHandshake 即可打开新会话。

## 使用工作台

- **会话时间线。** 选择 AP、客户端及握手尝试，逐步查看已观察帧、分类依据、捕获缺口和重传证据。
- **协议教学。** 示例覆盖完整交换、不完整捕获、重传与多轮握手。MIC 教学使用固定合成结果，分别说明客户端侧和 AP 侧证据。
- **公共报告。** 预览并下载 Markdown 或 JSON。报告包含会话别名、相对时间、证据帧号和诊断结论。

| 输入或协议 | 分析范围 |
| --- | --- |
| IEEE 802.11 / Radiotap 封装的未压缩 pcap / pcapng | 无线管理帧及 EAPOL 观察 |
| 传统 WPA2-Personal / CCMP-128 / Key Descriptor Version 2 | 依据捕获证据识别 M1–M4 并重建尝试 |
| 部分捕获、重传、多客户端交错 | 保留缺失步骤、重传与关联歧义 |
| 组密钥交换或未确认、超出范围的协商模式 | 尽可能展示已有证据及分析限制 |
| 纯 Ethernet EAPOL、压缩抓包或超出范围的链路类型 | 无法进行无线会话分析 |

本机工作台分析已保存的抓包。MIC 教学使用固定的合成轨迹。观察到同一尝试的四条消息只说明捕获包含这四个阶段，连接结果仍可能未知。

## 静态演示

仅浏览合成示例时，可用 Node.js 启动静态前端。

```sh
npm ci --prefix apps/web
npm run dev --prefix apps/web
```

按终端给出的链接打开页面。GitHub Pages 使用 `npm run build:demo --prefix apps/web -- --outDir dist-demo` 生成静态产物。页面只读取随构建提供的合成数据。

**Verify and build AirHandshake** 工作流会在校验通过后上传 `airhandshake-demo` 构建产物。要启用公开演示，仓库管理员可在 **Settings → Pages** 中将来源设为 **GitHub Actions**，然后在 `main` 上运行该工作流。[工作流记录](https://github.com/FLAMINGOFF/AirHandshake/actions/workflows/ci.yml)

## 项目文档

- [测试与平台状态](docs/TESTING.md)
- [协议与证据](docs/PROTOCOL.md)
- [数据生命周期与公开报告](docs/PRIVACY.md)
- [贡献指南](CONTRIBUTING.md)
- [原始项目设计](AirHandshake_Project_Design_zh-CN.md)

AirHandshake 是独立课外学习项目。设计中提到的课程和认证仅用于说明学习背景。
