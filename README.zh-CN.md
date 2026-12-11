# AirHandshake

[English](README.md)

AirHandshake 是一个本机 Wi-Fi 握手可视化工具。导入自己实验环境中已保存的抓包，按接入点、客户端和握手尝试查看时间线，并通过原始帧号回到捕获证据。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/workbench-dark.png">
  <img alt="AirHandshake 合成演示的完整握手时间线，当前选中第 124 帧" src="docs/workbench.png">
</picture>

## 本机启动

安装 Python 3.11 或更新版本以及 TShark。建议使用当前 Wireshark 稳定版。4.4 分支至少使用 **4.4.20**，4.6 分支至少使用 **4.6.10**。Linux 可通过发行版或 Wireshark 稳定版仓库更新，Windows 可在最新版安装程序中选中 TShark，macOS 可更新应用包或 Homebrew 的 `wireshark` 软件包。[下载 Wireshark](https://www.wireshark.org/download.html) · [Wireshark 安全公告](https://www.wireshark.org/security/)

### 从 wheel 安装

将项目构建的 `.whl` 安装到 Python 环境。wheel 已包含工作台静态资源，运行时只需 Python 和 TShark。

```sh
python -m pip install path/to/airhandshake-0.1.0-py3-none-any.whl
python -m airhandshake
```

### 从源码启动或构建

安装 uv 和含 npm 的 Node.js（22.x 需 22.22.2 及以上，24.x 需 24.15.0 及以上，或 26 及以上），在仓库根目录运行以下命令。[安装 uv](https://docs.astral.sh/uv/getting-started/installation/)

```sh
uv sync --locked --dev
npm ci --prefix apps/web
npm run build:local --prefix apps/web
uv run airhandshake
```

需要生成可安装的 wheel 时，构建本机前端后运行 `uv build`，文件位于 `dist/`。

启动器默认在 `127.0.0.1:8765` 打开工作台，默认端口被占用时会改用空闲的本机端口。可导入不超过 50 MiB 的未压缩 `.pcap` 或 `.pcapng` 文件，也可直接打开合成示例。依赖安装完成后，本机分析可以离线运行。刷新页面导致会话失效时，重启 AirHandshake 即可打开新会话。

## 使用工作台

- **会话时间线。** 选择 AP、客户端及握手尝试，逐步查看已观察帧、分类依据、捕获缺口和重传证据。
- **协议教学。** 示例覆盖完整交换、不完整捕获、重传与多轮握手。合成示例附带预先算好的 MIC 演示轨迹，分别说明客户端侧和 AP 侧证据。
- **候选验证。** 对自有实验网络中 WPA2-PSK / CCMP 的握手尝试，每次最多用 100 个候选口令核对已捕获的 MIC。结果按帧和证据侧列出，候选只留在页面内存中，报告不包含候选。
- **公共报告。** 预览并下载 Markdown 或 JSON。报告包含会话别名、相对时间、证据帧号和诊断结论。

| 输入或协议 | 分析范围 |
| --- | --- |
| IEEE 802.11、Radiotap、PPI 或 Prism 封装的未压缩 pcap / pcapng | 无线管理帧及 EAPOL 观察 |
| 传统 WPA2-Personal / CCMP-128 / Key Descriptor Version 2 | 依据捕获证据识别 M1–M4、重建尝试并做候选验证 |
| 部分捕获、重传、多客户端交错 | 保留缺失步骤、重传与关联歧义 |
| 组密钥交换或未确认、超出范围的协商模式 | 尽可能展示已有证据及分析限制 |
| 纯 Ethernet EAPOL、压缩抓包或超出范围的链路类型 | 无法进行无线会话分析 |

本机工作台分析已保存的抓包。候选验证只比对抓包中已有的 MIC，不向网络发送任何内容；仅客户端侧匹配不能确认 AP 的口令。观察到同一尝试的四条消息只说明捕获包含这四个阶段，连接结果仍可能未知。

## 在自己的实验网络记录握手

1. 在 Wireshark 中为支持的无线网卡开启监听模式，在自有实验 AP 所在信道开始被动抓包。
2. 在自己的客户端设备上用系统 Wi-Fi 设置重新连接该 AP。
3. 停止抓包并保存为 `.pcapng`。用 Wireshark 的 `eapol` 显示过滤器定位握手帧，再导入 AirHandshake 对照原始帧号。

## 故障排查

| 现象 | 处理方法 |
| --- | --- |
| 工作台静态文件缺失 | 使用包含工作台的 wheel，或在源码目录运行 `npm ci --prefix apps/web` 和 `npm run build:local --prefix apps/web`。 |
| 找不到 TShark | 应用会检查 `PATH` 和 Windows、macOS 的标准安装位置。自定义安装可将 `AIRHANDSHAKE_TSHARK` 设为可执行文件的完整路径。 |
| 出现旧版 TShark 提示 | 用安装程序或包管理器更新 Wireshark / TShark。发行版可能回移安全补丁，TShark 报告的上游版本号不一定随之变化。 |
| 端口被占用 | 省略 `--port` 可由启动器选择空闲端口，也可用 `python -m airhandshake --port 8766` 显式指定其他端口。 |
| 对缺包、重传或消息分类有疑问 | 在工作台打开 **常见疑问**，结合原始帧证据查看。 |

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
- [API 变更](docs/API_CHANGES.md)
- [审计取舍](docs/DECISIONS.md)
- [变更记录](CHANGELOG.md)
- [贡献指南](CONTRIBUTING.md)
- [设计与实现状态](docs/DESIGN.zh-CN.md)

AirHandshake 是独立课外学习项目。设计中提到的课程和认证仅用于说明学习背景。

## 许可证

AirHandshake 使用 MIT 许可证。[许可证正文](LICENSE) · [第三方声明](THIRD_PARTY_NOTICES.txt)
