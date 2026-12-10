# AirHandshake 无线安全学习可视化工具

## 项目设计与 Codex 开发规格

仓库为 `FLAMINGOFF/AirHandshake`。文档版本 0.2，记录截至 2026 年 12 月 10 日的实现状态与审计调整。

AirHandshake 已提供本机被动握手分析、可视化、诊断、脱敏报告与静态合成示例，并可对导入抓包做有限的候选口令验证（`wpa2_psk_ccmp_v2`，每次最多 100 个候选、限时 30 秒）。原始设计需求保留在正文中。静态演示仍使用预先算好的合成轨迹，不做实时计算。实际覆盖及平台验证见 [实现状态](#156-当前-p0-与-a01a31-实现状态)及[验证记录](TESTING.md)。

**阅读顺序：** 第 1、3 节介绍原始目标与范围，第 15.6 节记录当前状态，第 17 节保留开发阶段规划。协议与工程细节在第 5—15 节，第 20 节保留最初的开发提示词。

---

## 1. 项目定位与关键决定

AirHandshake 将自己实验网络中的无线抓包转化为可逐步阅读的认证与密钥协商过程。用户导入 pcap 或 pcapng，选择一个 AP 与客户端之间的握手尝试，即可看到每一步实际交换了什么、哪些字段支持当前判断、捕获中缺少什么，以及候选密码如何接受离线验证。

它同时服务两个目标：帮助学习者理解与 PEN-210 / OSWP 相关的无线安全原理；作为 GitHub 作品，展示协议分析、证据表达、测试设计和本地应用开发能力。OffSec 的官方课程介绍包含无线流量分析、802.11 与多类无线安全主题，因此本项目只覆盖其中一部分，不宣称替代课程。[S1]

首版采用以下决定：

| 决策 | 具体内容 | 选择理由 |
| --- | --- | --- |
| 核心协议范围 | 传统 WPA2-Personal、PSK AKM、CCMP-128 | 先保证一条重要协议路径正确，便于建立可信测试 |
| 数据输入 | 用户已在自己的实验网络抓取的文件 | 将采集与分析分开，第一版集中处理可视化与解释 |
| 运行方式 | 浏览器界面 + 本机 Python 服务 + 系统 TShark | 利用成熟的包解析能力，同时保留可控的业务逻辑 |
| 在线展示 | GitHub Pages 读取合成演示数据 | 访客无需安装即可了解作品；真实抓包仍在本机分析 |
| 解释生成 | 版本化规则与人工编写的知识卡片 | 每条结论能够回到确定的证据与测试 |
| 密码教学 | 小规模候选验证，解释派生与 MIC 比对 | 展示弱密码风险的原理及验证条件 |
| 数据管理 | 本机临时工作区，显式导出报告 | 减少配置工作，控制抓包与密钥材料的生命周期 |
| 交付顺序 | 真实解析链路 → 领域逻辑 → API → UI → 教学 → 发布 | 让视觉效果建立在可验证的数据上 |

**产品运行不需要 Codex、其他 LLM API 或 GPU。** Codex 是开发工具。第一版不配置用户账户、云端数据库或远程分析服务。

### 1.1 作品集应体现的能力

建议将项目叙述为“把无线协议观测转化为可解释证据的工程项目”。适合展示：

- 网络协议与密码学基础：理解握手消息、密钥派生与验证的区别。
- Security Engineer 思维：给出证据、限制与替代解释，避免把缺包误报为攻击。
- 工程能力：处理不可信文件、管理子进程、建立数据契约、设计回归测试。
- 产品表达：让初学者能点开字段并理解原因，也让有经验者能追溯帧号。

---

## 2. 用户、学习目标与成功标准

### 2.1 典型用户任务

| 用户任务 | 产品应提供的结果 |
| --- | --- |
| 我抓到了自己的 Wi-Fi 重连过程，想知道四次握手在哪 | 列出 AP、客户端与握手尝试，显示每一步对应帧 |
| 为什么只有 M1 和 M2 | 说明本次捕获未观察到后续步骤，展示可能原因与缺失证据 |
| ANonce、SNonce、PMK、PTK、MIC 是什么关系 | 用同一会话的字段连接知识卡片与派生过程 |
| 为什么没传输明文密码也能验证猜测 | 展示候选密码、SSID、密钥派生和 MIC 比对的关系 |
| 两台客户端同时连接，怎么分辨 | 按 AP / STA 与握手尝试分组，避免把报文拼错 |
| 我要把学习过程放到 GitHub 或给面试官看 | 导出不包含真实标识与密钥材料的学习报告 |

### 2.2 学习完成后应能回答的问题

1. 802.11 authentication、association 与 EAPOL 四次握手分别做什么？
2. M1—M4 中哪些值会在空中传输，哪些密钥只在设备本地派生？
3. 为什么 SSID、双方地址与 nonce 会影响候选验证？
4. 抓到四条报文与“成功联网”为什么是不同结论？
5. 为什么缺少 M3/M4 不一定阻止某些候选验证？
6. 为什么候选列表没有命中不能证明密码强？
7. 为什么 WPA3、Enterprise 或 FT 不能直接套用首版的方法？

### 2.3 可验收的产品目标

- 所有标记为“已观察”的握手消息都能定位到原文件帧号。
- 所有自动诊断都带证据、推断范围与缺失信息。
- 完整、缺包、重传、多客户端至少四种样本能产生正确、不同的结果。
- 一组公开实验参数的正确候选可匹配；错误候选不匹配；材料不足时明确无法验证。
- Pages 演示与真实文件分析在界面上有持续可见的来源标识。
- 安装完成后，本机分析与知识卡片在断网条件下可用。
- 不以覆盖率百分比代替协议验收，不以动画播放完成代替算法正确。

---

## 3. 首版范围与后续边界

### 3.1 输入与协议支持矩阵

下表描述原始验收目标。当前已支持 IEEE 802.11、Radiotap、PPI 和 Prism 封装，候选验证条目的实际状态参见第 15.6 节。

| 场景 | 首版处理方式 |
| --- | --- |
| 未压缩 pcap / pcapng，IEEE 802.11、Radiotap、PPI 或 Prism 封装 | 无线管理帧和 EAPOL 观察 |
| 传统 WPA2-Personal：RSN AKM 00-0f-ac:2，pairwise CCMP-128，Key Descriptor Version 2 | 完整的消息识别、可视化和候选验证 |
| 缺少某些握手消息 | 仍呈现已观察事件；是否可验证单独判断 |
| 同一 AP 的多个 STA | 独立重建，不跨客户端合并 |
| 同一 STA 的多次连接，或可直接解析 EAPOL 的 pairwise rekey | 保留多个尝试与关联歧义；已加密且无法读取的重协商仅标记支持受限 |
| 同 SSID 的多个 BSSID | 分开处理，SSID 不作为唯一网络身份 |
| pcapng 多接口 | 保留接口命名空间；默认分别分析，不自动合并不同捕获时钟 |
| 隐藏或非 UTF-8 SSID | 保存原始字节；未知时允许用户显式补充并标记来源 |
| 只有 Ethernet EAPOL，无无线管理帧 | 首版显示“无线上下文不受支持”，可列出有限字段，但不构造完整无线会话 |
| WPA / TKIP、WEP、Enterprise、WPA3-SAE、FT、PSK-SHA256 | 尽可能识别类型，展示范围说明；禁用首版密码验证 |
| Group Key Handshake | 标记为组密钥消息，不编号成 pairwise M1/M2 |
| 64 位十六进制原始 PSK、非 ASCII passphrase | 首版提示输入类型暂不支持；不得当普通口令错误处理 |
| 损坏文件、截断 EAPOL、未知链路类型 | 返回明确错误或部分分析状态，保留限制说明 |
| 压缩包、压缩抓包、任意 URL 或系统路径 | 首版不接收 |

安全模式必须依据相应会话的协商信息判断。Beacon 中“AP 支持哪些 AKM”不等于“这个 STA 实际选择哪个 AKM”。WPA2/WPA3 过渡网络尤其要保留协商证据；仅看到一个 AP 支持 PSK，不能把所有会话都交给 PSK 验证器。

首版仅重建能从捕获中直接解析 EAPOL 内容的重协商。如果 rekey 报文受既有链路密钥保护且当前没有明文，则说明支持受限，不自动解密，也不把“没有解析到 EAPOL”解释为“没有发生 rekey”。[S6]

### 3.2 P0：首版发布必须具备

1. 文件导入、格式验证、进度、取消与删除。
2. AP / STA / 握手尝试列表。
3. 基于实际事件的握手时间线与字段证据面板。
4. 缺包、重传、关联歧义和不支持模式等确定性诊断。
5. PMK / PTK / MIC 教学与有限候选密码验证。
6. 公共学习报告导出为 Markdown 和 JSON。
7. 完整、缺包、重传三类静态演示。
8. 可复现的协议测试、安装说明和持续集成。

### 3.3 P1：首版之后再考虑

- 比较两次实验的握手时序。
- 双语界面与更多知识卡片。
- Ethernet EAPOL 的有限上下文工作流。
- 原始 PSK 独立输入类型、更多明确的加密 profile。
- 更多管理帧教学、组密钥更新可视化。
- 打包桌面启动器或单独的便携运行包。
- 报告 PDF 导出。

### 3.4 不纳入本项目首版的功能

实时监听、主动断连、数据包注入、伪造热点、自动连接目标、批量网络攻击、GPU / 分布式密码搜索、远程上传分析、解密浏览内容、自动诊断外部网络、基于 LLM 的抓包问答。

这些边界用于控制开发量和产品方向。用户已有抓包即可学习，不需要为了“分析文件”额外购买支持监听模式的网卡。Wireshark 官方说明 Windows 即使没有 Npcap，也能打开已保存的抓包文件。[S2]

---

## 4. 使用流程与页面设计

### 4.1 第一次使用

1. 启动本机服务，自动打开本机网页。
2. 首页提供“导入实验抓包”和“体验演示”两个入口。
3. 本机模式先显示 TShark 可用状态和文件上限。
4. 导入后显示解析阶段与已处理帧数。
5. 选择 AP、客户端和一次握手尝试。
6. 点击时间线消息，阅读字段、作用与相关证据。
7. 按需进入候选验证或导出学习报告。

首页用一句话说明“文件在本机处理”。不设计每次上传都要重复确认的弹窗。

### 4.2 页面结构

| 页面 / 区域 | 内容 | 主要交互 |
| --- | --- | --- |
| Import | 文件选择、大小、依赖检测、演示卡片 | 导入、取消、打开示例 |
| Session Explorer | AP、STA、尝试时间、观察完整性、支持状态 | 搜索与选择 |
| Handshake Workbench | AP 与 STA 两条泳道、真实事件、重传与缺失标记 | 播放、暂停、单步、展开重复帧 |
| Evidence Panel | 帧号、时间、方向、原始字段、识别依据 | 查看字段、复制受控摘要 |
| Findings | 观察事实、有限结论、替代原因、复核建议 | 点击回到证据 |
| Password Learning | 派生说明、材料检查、候选输入、逐候选结果 | 单个候选或小列表验证 |
| Report Preview | 即将导出的学习结果与别名 | 下载 Markdown / JSON |

### 4.3 工作台细节

左侧选择会话，中间显示事件，右侧解释当前帧，底部展示诊断。默认用相对时间；保留原始时间作为专家详情。

事件卡片同时显示消息标签、方向、原始帧号与捕获时间。缺失步骤使用“理论流程中还包含这一阶段，但本次未观察到”的占位说明；占位说明不具有帧号，也不得参与消息计数。

时间线的数据模型必须是任意长度事件数组。不能把它写死为四条记录，因为实际捕获可能包含 2 条、4 条、8 条或多个交错尝试。

### 4.4 可视化语义

| 表示 | 含义 |
| --- | --- |
| 实线事件 + 帧号 | 实际观察到的报文 |
| 灰色说明区域 | 理论步骤或未观察到的阶段 |
| 琥珀色标签 | 证据不足、关联歧义、捕获质量问题 |
| 单独的 MIC 匹配标记 | 指定候选匹配指定报文 |
| “合成演示”常驻标签 | 数据来自演示 fixture |

颜色不能成为唯一信息来源。所有状态配文字或图标，支持键盘选择、减少动画偏好和可见焦点。小屏幕将面板改为顺序切换；首版优先保证桌面分析体验。

播放速度是阅读工具，不伪装为真实网络延迟。只有来自可信时间戳的数值才标记为“捕获间隔”。

---

## 5. 协议讲解的正确性要求

### 5.1 概念分层

知识卡片应区分：

- 发现网络与广播的安全能力。
- 802.11 authentication 和 association。
- 已有 PMK 条件下的四次握手及密钥确认。
- 后续的数据保护和网络通信。

对传统 WPA2-Personal，PMK 与 PTK 不会作为明文密钥在 M1—M4 中直接传输。四次握手交换 nonce、相关参数和完整性校验材料，使设备完成相应的密钥协商与确认。[S5][S6] Open System authentication 这一管理过程的名称也不能用来判断该网络没有 WPA2 保护。[S17]

### 5.2 四条消息的教学内容

下表限定为首版支持的传统 WPA2-PSK / CCMP 初始握手。flags 是常见模式；分类器还必须结合方向、Key Type、协商 profile 和上下文。[S3][S5][S6]

| 消息 | 方向 | 主要观察内容 | ACK / MIC / Install / Secure | 教学重点 |
| --- | --- | --- | --- | --- |
| M1 | AP → STA | ANonce、AP 的 replay counter | 1 / 0 / 0 / 0 | 提供 AP 随机数；此帧本身没有 MIC 来证明候选正确 |
| M2 | STA → AP | SNonce、响应 counter、RSN 信息、MIC | 0 / 1 / 0 / 0 | 客户端已能派生 PTK，用 KCK 计算 MIC |
| M3 | AP → STA | ANonce、后续 counter、MIC、通常包含 GTK 等内容的加密 Key Data | 1 / 1 / 1 / 1 | AP 侧密钥确认及密钥安装相关通知 |
| M4 | STA → AP | 对 M3 的响应 counter、MIC | 0 / 1 / 0 / 1 | 客户端发送该交换的确认报文 |

补充要求：

- 首版 pairwise 消息的 Key Type 为 1；组密钥握手独立分类。
- M3 的 Encrypted Key Data 通常为 1。未解封装时只显示加密字节、长度与标志，不能捏造明文 GTK。
- M4 的 nonce 通常不能作为有效 SNonce 使用。
- M2 的 Key Length 在实际实现中可能为 0，不用一个固定“16”拒绝所有其他值。
- EAPOL Version、Key Descriptor Type、Key Descriptor Version 是不同字段。
- Wireshark 的消息编号可辅助识别，但不能作为不可质疑的唯一依据。
- 不因看到重复 M3 就报告 KRACK；本项目未实现此类攻击检测所需的完整证据模型。

### 5.3 三种结果必须分开

| 状态维度 | 允许表达 | 不足以表达 |
| --- | --- | --- |
| 捕获完整性 | “观察到可归属同一尝试的 M1—M4” | “AP 必然接受了最后一帧” |
| 候选 MIC 验证 | “该候选匹配第 N 帧的 MIC” | “所有无线流量都已可解密” |
| 连接结果 | “后续观察到保护数据帧”或“观察到断连帧” | “DHCP、DNS、互联网均成功” |

看到 M4，不能直接知道 AP 是否真正收到、接受并完成本地状态变化。此处是根据被动观测范围以及双方状态机分离作出的工程推断。[S5][S6]

### 5.4 缺包与诊断措辞

“未观察到 M3”是事实；“可能是捕获丢包或协商未继续”是解释；“密码错误”通常还需要额外证据。

系统不应只凭以下现象得出确定的安全结论：

- 缺少 M3 或 M4。
- 重复 M1 / M3。
- replay counter 跳变。
- 一个 Deauthentication 帧。
- 未发现任何 EAPOL。
- 所有测试候选均未命中。

这些原则必须通过自动测试覆盖，不能仅写在 README。

---

## 6. 弱密码与离线验证教学

### 6.1 需要解释的因果关系

传统 WPA2-PSK 中，获得足够握手材料后，可以对一个候选口令在本地派生密钥并计算 MIC，与捕获的 MIC 比较。弱口令容易进入候选集合，因此更可能被有限的猜测命中；协议没有把明文密码放进报文，并不等于候选无法离线验证。[S7][S8]

界面用“候选验证”描述该操作，不用进度动画、密码长度或猜测次数虚构破解成功率。

### 6.2 支持的密码学 profile

profile_id 建议为 wpa2_psk_ccmp_v2：

- RSN AKM：00-0f-ac:2。
- Pairwise cipher：CCMP-128。
- EAPOL-Key Descriptor Type：RSN。
- Key Descriptor Version：2。
- 非 FT、非 SAE、非 PSK-SHA256、非 Enterprise。
- 首版输入口令为 8—63 个可打印 ASCII 字符，这是产品范围限制，不宣称协议只允许此字符集合。

遇到未确认的协商 profile，应保留可视化并返回“验证条件未确认”，不能根据 EAPOL 外形直接猜 PSK。

### 6.3 派生链路

~~~text
PMK = PBKDF2-HMAC-SHA1(passphrase_bytes, ssid_bytes, 4096, 32 bytes)

B = min(AP_MAC, STA_MAC) || max(AP_MAC, STA_MAC)
    || min(ANonce, SNonce) || max(ANonce, SNonce)

PTK = WPA PRF using PMK, "Pairwise key expansion", B
      （本 profile 取 48 bytes）

KCK = PTK[0:16]
KEK = PTK[16:32]
TK  = PTK[32:48]

MIC_candidate = first_16_bytes(
    HMAC-SHA1(KCK, original_EAPOL_with_MIC_field_zeroed)
)
~~~

以上参数依据 wpa_supplicant / hostap 的实现。PRF 的精确 label 终止字节、计数器编码与拼接规则必须按参考实现及独立向量实现，不能把上面的概念式当作完整字节规范。[S7][S8]

工程约束：

1. 地址和 nonce 的 min/max 基于原始字节比较。
2. SSID 保存为 bytes；不 trim，不做 Unicode normalization，不用展示别名替代。
3. MIC 输入包含 4 字节 EAPOL header 和其声明的完整 body。
4. MIC 输入不包含 Radiotap、802.11 MAC header、LLC/SNAP、FCS 或额外 padding。
5. 只将本 profile 的 MIC 字段置零，保留其他原始字节。
6. 使用标准密码学原语和常量时间比较；不自行实现 SHA-1。
7. 截断、长度冲突或材料来源多义时，返回无法验证。
8. 不把格式化后的 JSON 字段重新拼装成“原始 EAPOL”。
9. 不把 64 个十六进制字符当作普通 passphrase 再执行 PBKDF2。
10. 本机演示需要显示中间值时，默认折叠，既不写日志也不加入公共报告。

### 6.4 什么时候材料足够

| 捕获条件 | 计划中的行为 |
| --- | --- |
| 可信匹配的 M1 + M2，SSID 和协商信息明确 | 可以验证 M2 MIC，标记为客户端侧证据 |
| 可信匹配的 M2 + M3，所需 nonce、地址和 profile 明确 | 可以验证相应 MIC，分别记录客户端 / AP 侧证据 |
| M1—M4 全部观察到 | 仍先检查材料完整性与关联，不能跳过验证 |
| 只有 M3 + M4 | 通常缺少 SNonce，不能按首版方法验证 |
| SSID 未知或同一尝试有多个可能 nonce 组合 | 禁用验证并列出缺失或歧义材料 |
| WPA3、FT、Enterprise 等不受支持 profile | 明确“方法不适用” |

此表是依据密钥派生输入和握手消息内容推导的产品规则，不应与 Wireshark 特定数据解密工作流的条件混淆。[S5][S8][S10]

### 6.5 M2 匹配的含义

M2 由客户端使用自己持有的密钥生成。若客户端输入了错误密码，该错误候选仍可能匹配捕获到的 M2。

因此：

- 验证 M2 成功：显示“候选与客户端发出的第 N 帧 MIC 匹配”。
- 验证 AP 发出的 M3 成功：增加“候选与 AP 侧报文 MIC 匹配”的证据。
- 不仅凭 M2 匹配就显示“路由器密码已恢复”。

这是从 supplicant 生成 M2、authenticator 检查 M2 并推进状态机的行为推导出的结论。[S5][S6]

### 6.6 交互和任务限制

首版提供单个候选输入和最多 100 条候选的小列表。默认演示列表使用明确公开的实验口令。逐候选显示状态、耗时与匹配帧，最多展开一个候选的派生细节。

列表全未命中时显示：

> 本次测试的候选均未匹配所选报文。该结果不评价其他候选，也不证明口令安全。

只展示当前设备上的实际测量耗时。若后续加入搜索空间教学，必须明确其假设；不把单机几次测量外推成“破解任意密码需要多久”。

---

## 7. 技术架构

### 7.1 技术栈

| 层 | 选型 | 职责 |
| --- | --- | --- |
| 前端 | React + TypeScript + Vite | 页面与交互 |
| 样式与绘图 | CSS Modules、CSS variables、SVG / HTML | 时间线、状态、字段面板 |
| 本机 API | Python + FastAPI + Pydantic | 输入、任务、契约、报告 |
| 解析 | 本机可信安装的 TShark | 解析抓包及输出字段、原始字节信息 |
| 领域核心 | 独立 Python 模块 | 消息分类、会话重建、诊断、验证准备度 |
| 临时索引 | 每个分析工作区独立的 SQLite | 分页、证据定位与任务结果索引 |
| 后端测试 | pytest | 协议、密码学、输入与任务管理 |
| 前端测试 | Vitest + React Testing Library | 状态呈现与关键交互 |
| 端到端测试 | Playwright | 导入到报告的用户流程 |
| 持续集成 | GitHub Actions | 检查、测试、构建和演示产物 |
| 在线演示 | GitHub Pages | 静态示例体验 |

具体运行时和依赖版本在 M0 根据当前稳定版本锁定，提交 Python 与前端 lockfile，以及 TShark 实测版本清单。未验证的版本不得写为全面兼容。

### 7.2 组件关系

~~~mermaid
flowchart TD
    C["本机实验抓包"] --> A["本机 API 与任务管理"]
    A --> T["TShark 工作进程"]
    T --> N["字段归一化与私有索引"]
    N --> H["会话重建"]
    H --> R["证据诊断"]
    H --> V["有限候选验证"]
    R --> P["LocalApiProvider"]
    V --> P
    P --> U["React 工作台"]
    D["合成演示 JSON"] --> DP["DemoProvider"]
    DP --> U
    U --> E["公共报告预览"]
~~~

这是共享组件的逻辑关系。实际部署有两种：

| 部署方式 | 提供哪些能力 |
| --- | --- |
| 本机应用 | FastAPI 同源提供构建后的前端和 API，调用本机 TShark |
| Pages 演示 | 只提供静态前端、知识卡片与合成数据；无 Python / TShark 服务 |

GitHub Pages 是静态托管，因此不能把 Python / TShark 后端部署到 Pages 中运行。[S11]

### 7.3 为什么选择 TShark

TShark 已提供抓包读取、协议字段导出及原始字节输出能力。首版通过适配层利用这些能力，把开发量集中在会话重建和解释，而不是实现全套 802.11 文件解析器。[S4]

代价是用户需要安装 TShark，程序也需要处理版本、字段与输出形态差异。适配层必须隔离这些差异，不让前端直接依赖某一个 TShark JSON 结构。

Scapy 可作为开发时生成合成样本的候选工具，但不是生产解析的默认依赖。是否加入由样本生成需求决定。

---

## 8. 文件解析与归一化

### 8.1 解析流水线

1. 校验本机会话、文件大小和上传内容。
2. 保存为服务端生成的随机文件名，计算摘要。
3. 检查文件魔数与容器类型。
4. 确认 TShark 可执行文件、版本与必需字段能力。
5. 在独立工作进程中解析，持续消费 stdout / stderr。
6. 生成稳定的内部 FrameEvidence。
7. 对相关管理帧和 EAPOL 建立索引。
8. 重建握手尝试，执行诊断与材料准备度检查。
9. 输出结果或带明确限制的部分结果。

### 8.2 适配器契约

~~~text
probe_capabilities() -> ParserCapabilities
stream_frames(capture_ref, limits) -> iterator[NormalizedFrame]
load_eapol_material(frame_ref) -> RawEapolMaterial
cancel(job_id) -> CancellationResult
~~~

技术探针需先验证下列 TShark 能力，而不是猜测输出：

- 读取文件的参数必须显式包含 -r。
- -n 关闭名称解析。
- -G fields 用于枚举实际字段。
- -T ek 或流式消费的 JSON 作为结构化输出候选。
- 原始字节与字段偏移能否可靠对应原文件帧号。

TShark 的 EK 输出包含用于导入的结构，不能简单地把每一行都视为一个报文；JSON 大数组也不能整体读入内存。M0 选择一种已验证的适配方式并建立固定回归样本。[S4]

### 8.3 最低字段集

| 类别 | 需要保留的语义 |
| --- | --- |
| 帧定位 | 原文件帧号、文件内捕获顺序、接口与 section 标识 |
| 时间 | 精确原始表示、分辨率、用于显示的相对时间 |
| 长度 | 原始长度、实际捕获长度、截断状态 |
| 无线身份 | BSSID、TA、RA、SA、DA、To DS / From DS |
| 无线质量 | Retry、Sequence / Fragment；可得时保存 FCS 状态与信道 |
| 管理过程 | 帧类型；Association / Reassociation 的 status code；Deauth / Disassoc 的 reason code |
| SSID IE 与 RSN 协商 | 独立 SSID 信息元素的原始 bytes；RSN 的 AKM、pairwise/group cipher 与协商信息来源 |
| EAPOL | type、version、declared length、descriptor type |
| Key 信息 | key_info、descriptor version、pairwise / ACK / MIC / Install / Secure / encrypted flags |
| 验证材料 | replay counter、nonce、MIC、原始 EAPOL 字节、边界与完整性状态 |

Wireshark 当前字段参考将多个 RSNA 密钥字段列在 wlan_rsna_eapol 下，而 replay counter 仍见于 eapol.keydes.replay_counter。应按能力映射，不凭一个共同前缀拼出所有字段名。[S3]

### 8.4 容器与捕获质量

默认支持普通 pcap，以及能够稳定取得接口命名空间的 pcapng。

pcapng 的 interface ID 只在当前 section 内唯一，不同 section 可以重复使用同一个数值。[S16] 因此内部 stream_key 必须能够区分 section 与 interface。若适配器无法获得该区分，返回“当前容器结构暂不支持”，不要把同号接口合并。

同一文件的不同接口默认分别重建。第一版不自动做跨接口时钟校正、去重与合并；这属于将来的独立能力。

捕获顺序优先保留原始帧号。时间戳倒退、重复或分辨率不足时提示限制。FCS 异常、字段截断或解析器异常需要记录；缺失信道、RSSI 不是本身的认证故障。

FCS 失败、截断、解析器标为 malformed 的帧保留为低可信度证据，排除在会话状态、SSID 和协商配置判断之外。相同捕获流、BSSID 上内容未变的无线广播只保留代表帧。每组 AP/STA 在有效的关联类事件或 EAPOL 观察之后只保留首条可信保护数据帧作后续证据，另记录扫描到的保护帧计数。

能力探测同时报告 TShark 的上游版本安全状态。4.4 分支建议至少 4.4.20，4.6 分支建议至少 4.6.10。旧版提示不影响解析可用性，发行版可能已经回移补丁。[报告安全问题](../SECURITY.md)

---

## 9. 会话重建与消息识别

### 9.1 重建对象

分三层：

1. NetworkObservation：一个 BSSID 在某段捕获中的观察。
2. PeerContext：AP 与 STA 的无线角色和协商上下文。
3. HandshakeAttempt：其中一次候选 pairwise 握手或重协商。

同一 AP / STA 可能出现多次尝试，不能只生成一个永远增长的握手对象。

### 9.2 分类器输入与输出

输入包括方向、Key Type、flags、nonce、counter、RSN 协商证据、TShark 的消息提示和附近上下文。

输出为：

~~~text
message_role = M1 | M2 | M3 | M4 | group_key | unknown
classification = supported | ambiguous | unsupported
classification_reasons = [...]
~~~

如果 Wireshark 提示与独立字段检查冲突，保留原提示并标记歧义。不静默挑一个结果。

### 9.3 关联规则

- 先按捕获流、AP、STA 与已知协商 profile 分区。
- M2 应能响应某个合理的 M1 counter；M4 应能响应某个合理的 M3 counter。
- ANonce、SNonce、关联过程与时间窗口辅助分辨不同尝试。
- M3 counter 不强制等于 M1 + 1；中间可能发生重发或存在未捕获报文。
- counter 改变不自动等于新会话；相同 counter 也不是同会话的充分条件。
- 不跨 STA、BSSID 或未确认的 AKM 合并。
- 同一 M2 可对应多个可能 M1 时保留歧义，不能为了凑齐四步强行配对。
- 默认上下文窗口可设为 30 秒，但这是候选搜索的工程启发式，不是协议规定的超时；必须记录所用配置。
- M2 + M3 的关联也必须通过身份、nonce 来源和上下文约束；不能仅选择时间最近的两帧。

replay counter 的处理应与状态机和发送逻辑对照，尤其注意 AP 重新发送 EAPOL 时也可能推进 counter。[S6]

### 9.4 重传与重复捕获

分别表达：

| 情况 | 识别依据 | UI |
| --- | --- | --- |
| MAC 层重传 | Retry、Sequence / Fragment 与内容关系 | “链路层重传” |
| 握手步骤重发 | 同一逻辑阶段及 nonce 等上下文；counter / MIC 可变化 | “握手步骤重发” |
| 重复捕获的可能性 | 相同内容与捕获上下文，尤其不同接口 | “可能重复记录” |

保留所有原始观察。折叠只改变展示，不删除证据。

---

## 10. 诊断规则与解释模型

### 10.1 每条诊断的结构

~~~text
rule_id
rule_version
severity
evidence_level
summary
observed_facts[]
evidence_frame_refs[]
field_assertions[]
possible_explanations[]
missing_evidence[]
suggested_lab_check
~~~

evidence_level 使用 observed、inferred 或 unknown。若需要置信度，使用有明确条件的等级；首版不输出 93% 一类没有校准依据的数字。

### 10.2 首批规则

| Rule ID | 触发条件 | 结果与限制 |
| --- | --- | --- |
| CAPTURE_NO_EAPOL | 扫描范围内未发现 EAPOL | 只说明本次范围内未观察到 |
| HANDSHAKE_PARTIAL | 一个尝试缺少至少一个阶段 | 列出未观察步骤；不直接归因为错误密码 |
| HANDSHAKE_RETRY | 识别到重传或步骤重发 | 展示依据；说明可能与丢包、重复记录或协商重试有关 |
| SESSION_AMBIGUOUS | 存在多个可行关联 | 保留候选关系，禁用真实候选验证 |
| ASSOCIATION_REJECT_OBSERVED | 观察到非成功的 association status | 说明该帧状态值及含义，不从中推断全部后续行为 |
| DISCONNECT_FRAME_OBSERVED | 观察到 Deauth / Disassoc | 显示 reason code 与来源帧；不凭发送地址断言真实攻击者 |
| VERIFY_MATERIAL_MISSING | SSID、nonce、完整 EAPOL 等缺失 | 列出具体缺失字段 |
| VERIFY_PROFILE_UNSUPPORTED | 当前 profile 超出首版 | 解释为何方法不适用 |
| CANDIDATE_MIC_NOT_MATCHED | 材料合格且特定候选比对失败 | 只评价这个候选与这些选定帧 |
| CANDIDATE_MIC_EVIDENCE_CONFLICT | 同一候选匹配部分选定帧，但未匹配其他选定帧 | 保留逐帧结果，检查关联与完整性，不升级为双方密钥一致 |
| PARSER_DATA_LIMITED | 截断、版本能力或资源上限影响分析 | 显示已分析范围与未完成原因 |

### 10.3 一个诊断输出示例

以下 JSON 只示范契约形状，不是可用于密码学验证的测试向量。

~~~json
{
  "rule_id": "HANDSHAKE_PARTIAL",
  "rule_version": "1",
  "severity": "info",
  "evidence_level": "observed",
  "summary": "本次捕获未观察到可归属于该尝试的 M3 和 M4。",
  "observed_facts": [
    "第 120 帧被识别为 M1",
    "第 124 帧被识别为 M2"
  ],
  "evidence_frame_refs": [
    {"capture_id": "example-capture", "frame_number": 120},
    {"capture_id": "example-capture", "frame_number": 124}
  ],
  "possible_explanations": [
    "后续帧未被捕获",
    "该次协商没有继续",
    "还有未能关联的帧"
  ],
  "missing_evidence": ["M3", "M4"],
  "suggested_lab_check": "对照自己的 AP 和客户端日志，或重新记录一次完整连接过程。"
}
~~~

---

## 11. 数据契约

### 11.1 核心对象

| 对象 | 最低字段 |
| --- | --- |
| Capture | capture_id、schema_version、provenance、format、size、interfaces、analysis_version、rule_version、tshark_version、limitations |
| FrameEvidence | capture_id、frame_number、stream_key、timestamp、lengths、addresses、fields、warnings |
| NetworkObservation | BSSID、SSID bytes / display、观测范围、广播能力及来源 |
| NegotiatedProfile | AKM、cipher、descriptor、evidence_refs、certainty |
| HandshakeAttempt | attempt_id、peer_context、events、observation_status、verification_readiness、followup_observations |
| HandshakeEvent | role、direction、frame_ref、classification_reasons、retry_relations |
| Finding | 规则版本、事实、推断、证据、缺失信息 |
| VerificationResult | verification_id、context_version、candidate_id、状态、per_frame_results、evidence_sides、tested_count、untested_candidate_ids、limitations |
| Job | job_id、kind、state、progress、cancel_requested、result_ref、processed_scope、stop_reason |
| PublicLearningReport | 别名、相对时间、教学结论、有限证据摘要、软件与规则版本 |

### 11.2 精度与未知值

1. replay counter 是 uint64，JSON 用十进制字符串；前端用 BigInt 或明确的整数字符串比较逻辑。
2. 精确时间使用 ticks + resolution 或十进制字符串。用于动画的相对毫秒是派生展示值。
3. SSID 同时保留 bytes 表示与安全显示文本；无效 UTF-8 不得导致解析失败。
4. 未知字段为 null 或明确状态，不能以 0、空字符串补齐。
5. 原文件帧号不能被过滤后的结果行号替换。
6. 原始 bytes、nonce、密钥材料与文件摘要不默认进入公共报告。
7. schema 与分析算法分别版本化，报告说明生成结果的版本。

JSON 数字在常见实现中的精确互操作范围有边界；RFC 8259 第 6 节说明了 2^53 附近的整数精度问题。这也是此处采用字符串保存 64 位 counter 的原因。[S12]

### 11.3 状态定义

~~~typescript
type ObservationStatus =
  | "complete"
  | "partial"
  | "ambiguous"
  | "unsupported";

type VerificationReadiness =
  | "ready"
  | "missing_material"
  | "ambiguous"
  | "unsupported";

type CandidateStatus =
  | "matched"
  | "not_matched"
  | "mixed"
  | "not_verifiable"
  | "not_tested"
  | "cancelled";

type FollowupObservation =
  | "protected_data_seen"
  | "disconnect_frame_seen";

type JobState =
  | "queued"
  | "parsing"
  | "analysing"
  | "verifying"
  | "exporting"
  | "ready"
  | "partial"
  | "failed"
  | "cancelled";
~~~

followup_observations 为数组，因为数据帧和后续断连可以先后出现，不应设为互斥结果。没有足够连接证据时 connection_outcome 保持 unknown。

候选结果以 per_frame_results 为权威。汇总 matched 要求所有选定帧材料合格且全部匹配；not_matched 要求所有选定帧材料合格且全部不匹配；至少一帧匹配而另一帧不匹配时为 mixed。含材料不足的其他组合为 not_verifiable，并继续展示已经得到的逐帧结果。未开始计算的候选为 not_tested，不能当成密码不匹配。中途主动取消的计算为 cancelled。

客户端侧 MIC 匹配但 AP 侧 MIC 不匹配时，AP 侧证据必须保持未匹配，并生成证据冲突诊断。任何汇总颜色或提示都不能覆盖这个差异。

### 11.4 私有材料与公开模型

RawEapolMaterial 只在后端保存，包含精确 EAPOL bytes、nonce、地址、SSID bytes、MIC offset / length、原始 MIC、完整性状态和来源引用。

前端默认只请求必要字段。展开专家详情可以读取被授权的局部原始字段，但公共报告始终通过单独的 allowlist schema 生成。不能依赖“先输出整个内部对象，再删除几个已知字段”实现脱敏。

### 11.5 上下文版本与结果归属

每个 HandshakeAttempt 的补充上下文有 context_version。原始观察不变，用户补充或修正 SSID 时产生新版本。

PATCH 请求携带 base_context_version；版本不匹配返回 409。验证任务绑定开始时的不可变上下文快照，并在结果中返回 context_version。旧任务可以结束，但 UI 必须标为“基于旧上下文”，不能将其显示为新 SSID 下的验证结果。

报告也绑定分析版本和上下文版本，默认只采用所选当前版本的验证结果。上下文更新后重新计算准备度，必要时重新验证；不能简单复用旧结果。

---

## 12. 本地 API 设计

### 12.1 最小接口

| 方法与路径 | 输入 / 输出 | 要点 |
| --- | --- | --- |
| GET /api/v1/system | 版本、TShark 能力、限制 | 不返回用户目录、系统秘密 |
| POST /api/v1/captures | multipart 文件 → capture_id、job_id | HTTP 202；字节数实际计量 |
| GET /api/v1/jobs/{job_id} | kind、阶段、计数、result_ref、范围和错误码 | 首版使用轮询 |
| DELETE /api/v1/jobs/{job_id} | 取消请求 | 幂等；回收完成前仅设置 cancel_requested |
| GET /api/v1/captures/{capture_id} | 分析摘要、限制 | 区分 ready 与 partial |
| GET /api/v1/captures/{capture_id}/attempts | 分页尝试列表 | 有页大小上限 |
| GET /api/v1/attempts/{attempt_id} | 事件、诊断、材料准备度 | 不返回候选口令 |
| GET /api/v1/captures/{capture_id}/frames/{frame_number} | 受控字段详情 | 检查帧属于该抓包 |
| PATCH /api/v1/attempts/{attempt_id}/context | base_context_version、补充 SSID bytes 等 | 标记 user_supplied，返回新版本；原观测不变 |
| POST /api/v1/attempts/{attempt_id}/verification-jobs | context_version、候选列表 → job_id | POST body，不放 URL；绑定不可变上下文 |
| GET /api/v1/verifications/{verification_id} | 逐候选、逐帧结果及上下文版本 | 包含已执行与未执行候选计数 |
| POST /api/v1/captures/{capture_id}/reports | 格式 → job_id | 只导出 PublicLearningReport |
| GET /api/v1/reports/{report_id}/download | Markdown / JSON | 需本机会话鉴权 |
| DELETE /api/v1/captures/{capture_id} | 删除导入与关联结果 | 不删除用户原始文件 |

任务终态 ready / partial / failed / cancelled 不得相互混淆。partial 表示分析范围受限；HandshakeAttempt 的 partial 则表示某次握手只观察到部分步骤，两者是不同维度。

Job.kind 为 parse、verify 或 report。运行中 result_ref 为 null；有可读取结果时，parse 返回 capture_id 与 analysis_version，verify 返回 verification_id，report 返回 report_id。前端据此调用相应读取接口，不从日志或文件路径猜测结果位置。

超时或资源上限触发后：有可信且范围明确的结果时为 partial，并返回 processed_scope 与 stop_reason；没有可信结果时为 failed。用户主动取消则为 cancelled。若保留取消前的结果，单独标明其范围；未执行候选绝不能计为 not_matched。

cancelled 只有在工作进程已回收后才能进入。删除抓包时先阻止新任务并取消关联任务，清理完成后再删除索引与临时文件。

### 12.2 错误约定

错误结构包含 code、message、details、retryable，不把原始 stderr、完整路径或候选密码直接展示。

| 情况 | HTTP / 错误 |
| --- | --- |
| 无效 token | 401 |
| 不允许的 Host / Origin | 403 |
| 超过上传大小 | 413 |
| 不是受支持抓包容器 | 415 |
| 输入结构不合法 | 422 |
| 当前材料不具备验证条件 | 409，附 readiness 与 reason_codes |
| 队列已满 | 429 |
| TShark 不可用 | 503 |
| 子进程异常或超时 | 按可用结果范围进入 failed / partial，并附稳定原因码 |

材料不足不是“候选密码错误”，因此不能返回一个正常的 not_matched 结果掩盖问题。

---

## 13. 本地运行、资源限制与隐私

### 13.1 本机服务边界

正式运行只绑定 127.0.0.1，由同一 FastAPI 服务提供前端与 API。每次启动生成高熵随机 token，API 使用 Authorization header 校验。

启动器可以通过 URL fragment 将一次启动 token 交给页面，页面读取后立即清除 fragment，并只在内存保存。禁止把 token 放在 query string、日志或 localStorage。

使用严格的 Host 检查与 Origin 允许列表。生产模式不开放通配 CORS；开发模式通过 Vite 代理或固定的开发 origin。CORS 和 Origin 检查都不能代替 token。FastAPI 文档将 origin 定义为协议、主机与端口的组合。[S13]

存在 Origin 时必须精确匹配允许列表，Origin: null 拒绝。无 Origin 的同源读取请求仍须通过 token 与 Host 校验；首版写操作要求允许的 Origin。若以后加入 CLI 调用，再单独定义有效 token 下的无 Origin 客户端模式。

需要鉴权的下载使用带 Authorization 的 fetch 获取 Blob，再触发保存，不能使用裸下载链接或把 token 塞进 URL。刷新页面导致内存 token 丢失时，明确提示从启动器重新打开，不显示无解释的加载失败。

Pages 演示不探测用户本机端口、不连接 localhost API，也不提供真实 pcap 上传入口。

### 13.2 子进程和文件输入

- 使用参数数组与 shell=False 调用可信 TShark，不拼接命令字符串。[S14]
- API 不接收任意可执行文件、shell 参数、过滤表达式或系统文件路径。
- 每次解析显式传入 -r；不依赖 TShark 默认行为来保证离线。
- 使用 -n；运行时不做外部名称查询。
- 给 TShark 配置独立工作配置，避免继承用户已保存的解密密钥。
- 对插件与配置继承行为进行实际验证；隔离配置目录本身不等于操作系统沙箱。
- 原始文件名只作为转义后的展示文本，磁盘名称由服务端生成。
- 临时目录为当前用户私有，校验所有生成文件都位于应用工作区。
- 流式接收与计数，不只相信 Content-Length。UploadFile 的 spooling 与 multipart 配置不能自动代替整个请求的大小限制。[S15]
- stdout、stderr、单条记录与结果索引均有上限，避免解码后的数据无界增长。
- API 事件循环不执行长时间解析或 PBKDF2 工作。
- 超时 / 取消后终止并回收进程，确认退出后再清理文件。
- Windows 与 Unix 分别验证取消和进程树回收；不假定 POSIX 信号跨平台等价。
- 运行过程不要求管理员或 root 权限。

### 13.3 默认资源预算

下表列出当前实现的默认值。变动需要同步文档和测试。实测耗时见 [验证记录](TESTING.md)。

| 资源 | 默认限制 |
| --- | --- |
| 单个抓包 | 50 MiB |
| 同时执行的后台任务 | 1 |
| 排队任务 | 最多 3 |
| 扫描帧数 | 3,300,000 |
| 证据保留软上限 | 50,000 条 |
| 证据保留硬上限 | 75,000 条 |
| 单次解析时间 | 60 秒 |
| 解码输出预算 | 256 MiB |
| 前端分页大小 | 默认 100，最大 500 |
| 每个应用会话保留的抓包 | 12 个 |
| SQLite 主索引上限 | 128 MiB |

证据达到软上限后，解析继续扫描，只保留关键 EAPOL、关联、认证和断连事件。任务以 `partial` 返回并报告省略证据的数量。达到硬上限、处理时限或输出预算时结束扫描并报告实际处理范围。

上传大小在接收字节时累计，任务和抓包分别有数量上限。SQLite 主索引内包括分析和报告记录。

内存上限若使用平台机制，应在各平台实际验证。单独子进程只是隔离故障与管理生命周期的手段，不能宣传为完整安全沙箱。

### 13.4 数据生命周期

导入文件与分析索引默认仅在本次应用会话使用。用户可以随时删除；正常退出执行清理。异常退出后，下次启动只清理带有本应用标识且超过保留窗口的工作目录，建议兜底期限 24 小时。

显式导出的报告由用户保存，不参与临时清理。不承诺 SSD 上可验证的安全擦除。

候选密码、派生密钥和 token 不写日志、不持久化。后端与浏览器可以释放相应引用，但不宣称 Python / JavaScript 能保证所有秘密在内存中即时物理清零。

日志只包含任务 ID、阶段、计数、耗时、版本与错误码。

---

## 14. 学习报告与公开演示

### 14.1 公共报告内容

报告应包括：

1. 报告标题、软件版本、规则版本、数据来源类型。
2. 用别名表示的 AP / STA。
3. 观察到的消息与相对时间。
4. 诊断、支持证据和未解决的问题。
5. 学到的知识点。
6. 候选验证是否进行，以及匹配证据来自哪一侧；不包含口令。
7. 捕获质量、分析范围与支持限制。

### 14.2 默认移除的内容

真实 SSID、MAC、绝对时间、文件路径、接口名称、系统用户名、原始文件摘要、候选密码、PMK / PTK / KCK / KEK / TK、完整 EAPOL、完整 nonce 和可复用于真实离线验证的材料。

证据帧号可以保留，用于用户在本机对照原文件。所有外部文本视为不可信输入，Markdown / JSON 导出也要防止注入危险链接或 HTML；首版不生成执行脚本的 HTML 报告。

公共报告从结构化事实与别名映射重新生成诊断文字，不直接复制可能含有真实 SSID、MAC 或路径的私有 summary / field_assertions 字符串。脱敏检查覆盖嵌套字段、列表、摘要和错误说明。

### 14.3 脱敏不能破坏原始验证

脱敏只发生在展示和报告层。

SSID 参与 PMK 派生，MAC 参与 PTK 派生。直接改写抓包中的这些值，再使用旧 MIC，会破坏其密码学关系。因此不能把简单替换字符串的 pcap 称为“保持验证有效的匿名抓包”。[S7][S8]

公开样本采用虚构身份与公开实验口令，重新生成对应的密码学材料，并经过独立实现核验。

### 14.4 三个必备演示

| 演示 | 内容 | 学习问题 |
| --- | --- | --- |
| 完整交换 | M1—M4，候选匹配的预计算教学轨迹 | 每一步在确认什么？ |
| 不完整捕获 | 只观察到 M1 / M2 | 为什么缺包和连接失败不能等同？ |
| 重传与多次尝试 | 重复 M1 / M3 与一次重新连接 | 为什么不能按四帧一组硬切？ |

Pages 的候选教学只展示公开样本的预计算结果，明确标为“演示轨迹”。首版 Pages 不伪装成本地实时密码计算，也不复用真实抓包材料。

---

## 15. 测试数据与质量门禁

原始验收条件保留在本节。当前实现状态及对应测试见第 15.6 节，实际运行结果见 [验证记录](TESTING.md)。

### 15.1 Fixture 来源

优先级：

1. 使用公开实验参数生成的合成样本。
2. 自己实验环境的抓包，保持私有，作为人工验证材料。
3. 许可明确、允许分发且不包含敏感信息的第三方样本。

每个公开 fixture 配 metadata，记录来源类型、生成脚本版本、实验参数、预期帧角色、已知答案、交叉核验方法及许可说明。没有实际抓包时，可以先用合成样本完成开发，但发布说明必须如实写“真实硬件实验验证待完成”。

### 15.2 三层测试

| 层 | 内容 | 独立性要求 |
| --- | --- | --- |
| 领域单元测试 | normalized frames → 会话 / 规则 | 不依赖 TShark 安装 |
| 适配集成测试 | pcap / pcapng → normalized frames | 对照真实 TShark 输出和固定期望值 |
| 端到端测试 | 文件导入 → 选择 → 证据 → 报告 | 必须包含真实解析路径，不能只跑 DemoProvider |

### 15.3 密码学测试

PBKDF2 可以使用 hostap 的已知答案向量：[S9]

~~~text
passphrase: password
SSID: IEEE
PMK:
f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e
~~~

此向量只证明 PMK 派生部分。PTK 与 MIC 仍需独立的固定向量，至少包含双方地址、双方 nonce、完整 EAPOL、MIC 字段边界与期望结果。

不能用生产验证函数生成全部 fixture，再用同一个函数验证自身正确。至少一个完整向量应由另一实现或独立参考工具生成并核验。可以对照自己的实验设备与 hostap / Wireshark，但不要把第三方工具接受文件就等同于证明所有业务规则正确。

### 15.4 必须通过的验收矩阵

| ID | 输入或操作 | 通过条件 |
| --- | --- | --- |
| A01 | 同一会话的 pcap / pcapng | 帧语义和消息角色一致；接口信息不丢失 |
| A02 | 完整 M1—M4 | 标记观察完整；不自动声称已联网 |
| A03 | M1 + M2，材料充分 | 可验证客户端侧 MIC；仍标记握手捕获不完整 |
| A04 | 客户端输入错密码的 M1 + M2 | 匹配客户端候选也不声称恢复 AP 密码 |
| A05 | M2 + M3，关联明确 | 可验证并分开表示 STA / AP 侧证据 |
| A06 | 只有 M3 + M4 | 提示缺少 SNonce，不返回假阴性 |
| A07 | 重传，counter 相同或推进 | 保留各帧，正确折叠，不固定要求 M3 = M1 + 1 |
| A08 | 同 AP 多 STA 交错 | 不跨客户端拼接 |
| A09 | 同 STA 多轮、同 SSID 多 BSSID | 不把 nonce 与会话错误混合 |
| A10 | Group Key、SAE、FT、Enterprise、TKIP、PSK-SHA256 | 正确标记范围，不调用不适用验证器 |
| A11 | counter 大于 2^53 - 1 | API、前端、排序与导出精确一致 |
| A12 | hidden / 非 UTF-8 SSID | 原始 bytes 保留；缺失来源明确；补充信息可追踪 |
| A13 | EAPOL 截断或长度冲突 | 无法验证，不显示密码错误 |
| A14 | 正确与错误候选 | 固定向量正确通过 / 失败；全失败不评价密码强度 |
| A15 | 改写 SSID / MAC 保留旧 MIC | 负例不匹配；报告别名不影响原始验证 |
| A16 | pcapng 多接口、重复时间或倒退时间 | 保留来源与顺序，不凭时间戳强拼 |
| A17 | 损坏文件或非抓包 | 可解释错误，服务继续响应 |
| A18 | 过大文件、超时、取消 | 限制生效，进程回收，临时数据清理 |
| A19 | 中文、空格、引号、shell 元字符文件名 | 无命令执行与路径逃逸，正常显示 |
| A20 | 错误 token / Host / Origin，以及没有 Origin 的合法读取 | 错误请求拒绝，合法读取正常；不监听局域网地址 |
| A21 | 含 HTML / 脚本样式文本的 SSID | 页面与报告不执行内容 |
| A22 | 公共报告，真实标识同时出现在字段与诊断文字中 | 两处均无真实标识，不包含禁止字段及完整验证材料 |
| A23 | Pages 无后端 | 三个演示可用，来源清楚，无本机端口探测 |
| A24 | 本机断网 | 已安装依赖时可导入分析与阅读知识卡片 |
| A25 | 解析被资源上限截断 | job 为 partial 或 failed，不伪装完整成功 |
| A26 | 启动环境没有 TShark | 明确依赖错误，演示仍可打开 |
| A27 | 无法读取明文的受保护 rekey 流量 | 不声称完成重协商解析，不将未解析等同于未发生 |
| A28 | 同候选匹配 M2、未匹配所选 M3 | 汇总 mixed，逐帧差异保留，AP 侧不升级为匹配 |
| A29 | 验证期间修改 SSID | 旧结果绑定旧 context_version；新上下文不复用旧结果 |
| A30 | 验证与报告异步任务完成 | result_ref 可定位正确结果；鉴权下载可用且 token 不入 URL |
| A31 | 候选列表执行到一半超时 | 明确 tested_count 与 not_tested，未执行项不记为失败猜测 |

### 15.5 性能验证方式

建立一个明确的基准样本，记录文件大小、帧数、有效 EAPOL 数、操作系统、CPU、依赖版本、解析耗时与峰值内存。

第一版目标是界面始终可操作、任务可取消、内存有界。只有测量后才在 README 宣布具体速度。不能仅根据用户有较强的 Windows 或 Mac 硬件就承诺固定性能。

### 15.6 当前 P0 与 A01–A31 实现状态

“自动覆盖”指仓库包含相应断言。运行结果和平台限制见 [TESTING.md](TESTING.md)。候选验证的自动验收使用公开实验向量和测试中构造的抓包，自有硬件抓包的人工复核仍待完成。

| P0 条目 | 实现状态 | 验证入口 |
| --- | --- | --- |
| 1. 导入、状态、取消和删除 | 已实现 | API、无浏览器冒烟及浏览器测试 |
| 2. AP / STA / 尝试列表 | 已实现 | 协议核心及浏览器测试 |
| 3. 时间线与证据 | 已实现 | 协议核心、组件及浏览器测试 |
| 4. 缺包、重传、歧义和支持范围 | 已实现 | 协议核心及组件测试 |
| 5. PMK / PTK / MIC | 已实现。本机对导入抓包做 `wpa2_psk_ccmp_v2` 候选验证；静态演示保留预先算好的合成轨迹 | 密码学、准备度、API、组件及浏览器测试 |
| 6. Markdown / JSON 学习报告 | 已实现 | API、报告脱敏及浏览器测试 |
| 7. 三个静态演示 | 已实现 | Demo 与静态浏览器测试 |
| 8. 测试、安装说明和 CI | 已实现。平台与实机验证状态单独记录 | [验证记录](TESTING.md) |

测试入口包括 [TShark 适配](../backend/tests/test_parser.py)、[协议核心](../backend/tests/test_core.py)、[重协商](../backend/tests/test_rekey.py)、[本机 API](../backend/tests/test_local_api.py)、[跨平台冒烟](../backend/tests/test_platform_smoke.py)、[浏览器](../e2e/test_workbench.py)和 [组件测试](../apps/web/src/App.component.test.tsx)。候选验证另有 [原始 EAPOL 材料](../backend/tests/test_material.py)、[验证准备度](../backend/tests/test_readiness.py)、[密码学](../backend/tests/test_verification.py)、[公开向量](../backend/tests/test_public_vector.py)、[验证 API](../backend/tests/test_verification_api.py) 和 [验证面板](../apps/web/src/Verification.component.test.tsx) 测试。

| ID | 当前状态 | 对应验证 |
| --- | --- | --- |
| A01 | 自动覆盖 | TShark 解析同一组 pcap / pcapng 帧，核对角色与捕获流。 |
| A02 | 自动覆盖 | 协议核心断言完整观察与未知连接结果可同时成立。 |
| A03 | 自动覆盖 | `test_m1_m2_capture_checks_client_side_and_stays_partial`：只比对客户端发出的 M2，尝试仍标记为部分观察。 |
| A04 | 自动覆盖 | `test_client_typed_wrong_passphrase_is_client_side_evidence_only`：客户端输错的口令只匹配 M2，结果和报告都不声称确认 AP 口令。 |
| A05 | 自动覆盖 | `test_m2_m3_capture_separates_station_and_access_point_evidence`：M2 与 M3 分别给出客户端侧和 AP 侧结果。 |
| A06 | 自动覆盖 | `test_m3_m4_capture_reports_missing_snonce_not_a_failed_guess`：只有 M3 + M4 时报告缺少 SNonce，拒绝启动验证，不产生未匹配结果。 |
| A07 | 自动覆盖 | 协议核心和组件测试保留重传帧与递进 counter。 |
| A08 | 自动覆盖 | 协议核心测试隔离交错的客户端。 |
| A09 | 自动覆盖 | 协议核心测试关联边界和不同 BSSID 的独立尝试。 |
| A10 | 自动覆盖 | 协议核心测试不支持的协商模式，组件测试单列组密钥记录。 |
| A11 | 自动覆盖 | TShark、核心、API 与报告测试使用超过安全整数范围的 counter。 |
| A12 | 自动覆盖 | TShark、协议核心和 API 测试覆盖字节、来源、歧义和用户补充。 |
| A13 | 自动覆盖 | `test_truncated_key_record_cannot_be_verified` 与原始记录的截断、长度冲突测试：受影响的帧不参与比对，不显示为口令错误。 |
| A14 | 自动覆盖 | `test_public_vector_matches_only_the_published_passphrase`：独立生成的公开向量只接受公开口令，TShark 自身的解密结果作为第三方核验。浏览器测试覆盖正确、错误候选及全部未匹配时的固定说明。 |
| A15 | 自动覆盖 | `test_rewritten_identity_keeps_old_mic_from_matching`：改写 SSID 或 MAC 而保留旧 MIC 时不匹配，补回原 SSID 后恢复匹配。报告别名另有脱敏测试。 |
| A16 | 自动覆盖 | TShark 多 section / interface 与核心捕获顺序测试。 |
| A17 | 自动覆盖 | TShark 与 API 测试使用损坏、截断或非抓包输入。 |
| A18 | 自动覆盖 | 解析预算与取消、API 分块大小及工作进程清理测试。平台结果见验证记录。 |
| A19 | 自动覆盖 | API 和命令行冒烟测试使用含特殊字符的文件名和路径。 |
| A20 | 自动覆盖 | API 测试分别校验 Host、Origin、token，启动测试使用 loopback。 |
| A21 | 自动覆盖 | 组件测试断言脚本样式 SSID 按文本呈现，API 测试断言报告排除真实标签。 |
| A22 | 自动覆盖 | 报告测试核对字段与嵌套诊断文字的白名单输出。 |
| A23 | 自动覆盖 | 静态浏览器测试依次访问三个合成案例并检查请求边界。 |
| A24 | 自动覆盖，Linux 断网已实测 | `test_local_workbench_works_without_leaving_loopback`：页面只请求本机服务，被页面安全策略拦截的外部请求也会记录，导入、解析与协议知识均可用。全部后端与浏览器测试已在只有回环接口的 Linux 网络命名空间中通过。Windows、macOS 断网未验证。 |
| A25 | 自动覆盖 | TShark、API 测试检查 `partial`、停止原因和剩余证据。 |
| A26 | 自动覆盖 | API 测试模拟 TShark 缺失且工作台仍可打开。 |
| A27 | 自动覆盖，硬件复核待完成 | 协议核心测试明文重协商及受保护流量的限制提示。 |
| A28 | 自动覆盖 | `test_client_match_with_access_point_mismatch_is_reported_as_conflict`：汇总为 mixed，逐帧结果保留，AP 侧不升级为匹配。 |
| A29 | 自动覆盖 | `test_results_stay_bound_to_their_context_version` 与验证面板测试：旧结果保留原 context_version 并标为旧上下文，新上下文必须重新验证。 |
| A30 | 自动覆盖 | 验证任务的 `result_ref.verification_id` 指向对应结果。API、命令行及浏览器测试覆盖异步报告与鉴权下载，token 不进入 URL。 |
| A31 | 自动覆盖 | `test_time_limit_leaves_the_rest_of_the_list_not_tested`：超时后给出已测数量，其余候选标为未测试，不计为未匹配。 |

---

## 16. 仓库结构与工程约定

采用单仓库，建议路径如下。这里描述待创建结构，不表示文件已经存在。

| 路径 | 用途 |
| --- | --- |
| README.md | 英文项目入口、截图、安装、支持矩阵、演示链接 |
| README.zh-CN.md | 中文说明 |
| docs/DESIGN.zh-CN.md | 本设计文档 |
| docs/PROTOCOL.md | profile、状态含义、来源与算法边界 |
| docs/TESTING.md | 测试与实机验证记录 |
| docs/PRIVACY.md | 数据生命周期和导出字段 |
| docs/DECISIONS.md | 重要实现选择与修改原因 |
| apps/web/ | React 页面、组件与 provider |
| apps/web/src/providers/ | LocalApiProvider 与 DemoProvider |
| apps/web/src/features/ | 导入、会话、时间线、证据、学习与报告 |
| backend/airhandshake/api/ | 路由、鉴权与错误 |
| backend/airhandshake/core/ | 与 UI / TShark 无关的领域逻辑 |
| backend/airhandshake/parser/ | TShark 适配与字段映射 |
| backend/airhandshake/crypto/ | profile 与有限候选验证 |
| backend/airhandshake/jobs/ | 调度、取消与回收 |
| backend/airhandshake/reports/ | 公共报告 schema 与导出 |
| backend/airhandshake/storage/ | 临时目录、SQLite 与清理 |
| backend/tests/ | 单元与集成测试 |
| schemas/ | OpenAPI 导出、报告 JSON Schema |
| fixtures/public/ | 已审查可公开的合成样本与 metadata |
| fixtures/generated/ | 运行时生成，默认忽略 |
| scripts/ | 本地启动、验证与演示构建 |
| .github/workflows/ | CI 与静态演示构建 |
| .github/ISSUE_TEMPLATE/ | 缺陷、协议问题、功能请求 |
| SECURITY.md | 如何提交解析器与数据泄露问题 |
| CONTRIBUTING.md | 开发流程与 fixture 要求 |
| LICENSE | MIT 许可证 |
| THIRD_PARTY_NOTICES.txt | 第三方软件和字体声明 |

工程约定：

- Pydantic / OpenAPI 为 API 结构的权威来源，自动生成或严格核对 TypeScript 类型。
- 领域逻辑可以直接用 normalized fixture 运行，不需要启动网页。
- 每个消息分类或诊断规则至少有正例与最有意义的反例。
- 对第三方工具版本与字段映射做能力检测，失败信息可读。
- 公共 fixture 使用显式 allowlist 纳入版本控制。
- .gitignore 覆盖真实抓包、私有实验目录、报告临时文件、密钥与运行数据；不能简单忽略所有 pcap 后又把公开测试样本误排除。
- CI 不上传用户数据、原始私有报告或候选密码。
- 不把本设计文档的示例 JSON 当作真实协议向量。

---

## 17. Codex 开发阶段与验收顺序

时间按实际进度确定，以下以可验证交付物为门禁。

| 阶段 | 任务 | 本阶段交付物 | 继续条件 |
| --- | --- | --- | --- |
| M0 技术探针 | 确认 TShark 字段、原始 EAPOL 边界、版本与 fixtures | 极简 CLI、字段能力报告、固定样本 | 能从真实容器读取数据；字节与帧号对应正确 |
| M1 领域核心 | schema、分类、尝试分组、诊断、准备度 | normalized JSON 与核心测试 | 完整、缺包、重传、多客户端及 profile 边界通过 |
| M2 本机服务 | 上传、任务、取消、鉴权、删除 | 可调用 API 与启动入口 | 上传限制、进程回收、Host / Origin / token 通过 |
| M3 可视化 | 会话选择、时间线、字段与诊断 | 使用 LocalApiProvider 的真实工作台 | 每条结论可回到帧；不补造缺失报文 |
| M4 密码教学 | profile、候选验证、中间步骤与结果语义 | 验证模块、已知答案测试、教学面板 | 客户端 / AP 侧证据与材料不足逻辑通过 |
| M5 报告与演示 | PublicLearningReport、DemoProvider、Pages build | Markdown / JSON 报告与静态产物 | 导出无秘密；演示来源标识清楚 |
| M6 发布候选 | 安装说明、CI、截图、平台验证 | README、发布说明、测试记录 | Windows 主路径完成；其他平台状态如实标注 |

### 17.1 每阶段完成记录

Codex 应报告：

- 实现了什么，以及从哪里运行。
- 用了哪个 fixture，实际输出是什么。
- 哪些验收项通过。
- 哪些内容尚未验证及其影响。
- 任何偏离本文的选择与原因。

所有验证命令都必须实际执行后才写“通过”。开发环境没有 TShark、没有真实实验抓包或无法测试某平台时，要明确记录阻塞；不使用 mock 通过来替代缺失验证。

### 17.2 可转成 GitHub Issues 的任务列表

| Issue | 内容 | 依赖 |
| --- | --- | --- |
| I01 | 仓库骨架、格式检查与 lockfile | 无 |
| I02 | 公共 fixture 与密码学已知答案来源 | I01 |
| I03 | TShark 能力探针与原始字节提取 | I02 |
| I04 | 内部 schema 与字段归一化 | I03 |
| I05 | 消息分类、握手尝试与重传关系 | I04 |
| I06 | 诊断规则与材料准备度 | I05 |
| I07 | 上传、资源预算与进程任务 | I03 |
| I08 | 本机 token、Host / Origin 与清理 | I07 |
| I09 | 工作台与证据面板 | I06、I08 |
| I10 | 有限候选验证及教学解释 | I02、I06 |
| I11 | 公共报告与隐私回归 | I09、I10 |
| I12 | 静态演示、README 与发布验证 | I09、I11 |

协议核心与 UI 可以在契约稳定后并行开发；在此之前先完成同一个真实样本的端到端数据链路。

---

## 18. GitHub 展示与交付说明

### 18.1 建议英文描述

> A local-first Wi-Fi handshake visualizer for learning wireless security from your own lab captures.

### 18.2 README 建议顺序

1. 一张能看清真实时间线与字段证据的截图。
2. 一段说明解决的问题。
3. Demo 链接与“合成数据”说明。
4. 功能清单和准确的协议支持矩阵。
5. Windows 本机启动步骤。
6. macOS / Linux 的实际验证状态。
7. 三个学习案例。
8. 架构与数据生命周期简图。
9. 测试、限制、贡献方式与来源。

不要在软件尚未实现时放置虚构的 passing badge、性能数字、发布下载量或“支持所有 WPA / WPA2 / WPA3”等表述。

### 18.3 平台优先级

| 平台 | 计划 |
| --- | --- |
| Windows 11 x64 | 第一验证平台，覆盖含空格路径、中文文件名和取消任务 |
| macOS Apple Silicon | 第二验证平台，使用原生 Python / TShark；不要求虚拟机 |
| Linux | CI 与开发验证环境 |
| GitHub Pages | 访客演示，不执行真实抓包分析 |

适合用户现有 Windows 与 Apple Silicon Mac 的工作方式是：任意受支持平台分析已经存在的抓包，实验采集在自己配置好的实验环境完成。GPU 与高统一内存不是首版的前置条件。

### 18.4 范围说明

README 标明这是独立的课外学习与实验复盘项目，不声称 OffSec 官方认可或考试授权。涉及考试环境时，应由使用者按当时官方规则核对适用性；本设计不复制付费课程材料、考试数据或第三方私有抓包。

---

## 19. 风险、取舍与尚待验证的事项

| 风险 | 对结果的影响 | 处理方式 |
| --- | --- | --- |
| TShark 字段或 JSON 形态变化 | 解析不稳定 | 适配器、能力探针、固定 fixture 与版本记录 |
| 多次握手混合 | 得出错误 MIC / 完整性结论 | 多候选关联、保留歧义、禁止强拼 |
| 捕获缺失 | 把观察缺口当故障 | 观察状态与结果分离 |
| 只验证 M2 | 误认为得到 AP 配置口令 | 记录 evidence side 与 per-frame result |
| 时间戳与大整数丢失精度 | 顺序与匹配错误 | 原始精度表示、字符串 counter |
| 样本生成与验证共享错误 | 假测试通过 | 独立向量与交叉核验 |
| 抓包包含真实标识和秘密 | 公开报告泄露 | 私有模型 / 公共模型分离与导出 allowlist |
| 大文件或恶意格式 | 资源失控 / 子进程崩溃 | 输入上限、超时、输出预算、受控回收 |
| Pages 与本机模式混淆 | 用户误以为在线版能解析文件 | 独立 provider、来源标识、明确功能边界 |
| 首版范围扩张 | 核心功能迟迟不能完成 | 先通过传统 WPA2-PSK 路径再扩展 |

M0 需要实际回答的问题：

1. 当前选定 TShark 在三个目标平台怎样暴露所需字段与原始 EAPOL？
2. 哪种输出消费方式最容易保持有界内存和可取消？
3. 是否能够可靠区分 pcapng section / interface？
4. Windows 下子进程与临时文件如何可靠回收？
5. 哪个独立实现用于验证完整 PTK / MIC 测试向量？

这些是明确的技术探针任务，不在设计阶段伪造已确认的实现细节。

---

## 20. 可直接交给 Codex 的启动提示词

将本文保存到目标仓库的 docs/DESIGN.zh-CN.md，再发送以下提示词。可使用你准备选择的 Codex 6.2 Sol；本项目不依赖某个模型独有 API。

~~~text
请根据 docs/DESIGN.zh-CN.md 开发 AirHandshake。

目标是一个用于自己实验网络抓包的本地无线安全学习工具：
导入 pcap/pcapng，重建传统 WPA2-PSK/CCMP 四次握手，
展示真实帧证据、诊断捕获缺口，并做有限候选 MIC 验证教学。

先阅读完整设计和仓库已有规范。若仓库为空，建立最小结构。
本轮先完成 M0 和 M1；先跑通：
真实抓包容器 → TShark → 归一化 → 会话重建 → JSON。
暂不把大部分时间花在页面装饰上。

约束：
1. 使用 React + TypeScript + Vite，以及 Python + FastAPI + TShark。
2. 产品只分析已经存在的实验文件，不实现主动无线操作。
3. 捕获完整性、MIC验证和连接结果是不同状态。
4. M1+M2可在材料充分时验证客户端侧MIC；不得称为AP口令已恢复。
5. 重传、缺包、多STA、多轮握手和未知profile必须如实表达。
6. replay counter使用十进制字符串；保留SSID原始bytes。
7. MIC必须基于完整原始EAPOL字节，不从JSON重建报文。
8. 使用独立已知答案向量；不能用同一个函数生成并验证所有样本。
9. 不伪造测试结果，不用演示JSON替代真实解析验收。
10. 只创建本轮所需文件；不上传抓包、不提交秘密、不发布仓库或站点。

请按小步骤实现并实际运行检查。先建立需要的协议fixture与字段探针，
再实现领域核心。遇到缺少TShark、缺少真实硬件样本或访问受限，
明确记录阻塞与已经完成的部分，不绕过限制或伪装支持。

完成后给出：
- 实际新增和修改的文件；
- 启动 / 测试命令；
- 实际执行结果与样本输出；
- 通过的验收项；
- 未验证事项；
- 进入M2前必须解决的问题。
~~~

后续继续提示词：

~~~text
继续按 docs/DESIGN.zh-CN.md 完成下一阶段。
先读取上一阶段的验证记录和当前代码，确认前置门禁已满足。
只实现这一阶段所需功能，保留已经通过的协议语义与测试。
每条新增行为都说明如何验证；不要把模拟结果包装成真实解析结果。
完成后更新实际进度、限制和测试记录。
~~~

---

## 21. 参考资料与事实范围

协议事实来自以下官方文档或原始实现；产品预算、阶段、命名、UI 和 API 是本文的设计选择。旧版固定提交用于说明首版所针对的经典 WPA2 profile，不作为新协议支持声明。开发时需要记录实际依赖与参考提交。

| ID | 来源与链接 | 本文用途 |
| --- | --- | --- |
| S1 | [OffSec PEN-210 官方课程介绍](https://www.offsec.com/courses/pen-210/) | 学习定位与课程主题范围 |
| S2 | [Wireshark：Windows 安装说明](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallWinInstall.html) | 已保存抓包与 Npcap 的区别 |
| S3 | [Wireshark：RSNA EAPOL 字段](https://www.wireshark.org/docs/dfref/w/wlan_rsna_eapol.html)；[EAPOL 字段](https://www.wireshark.org/docs/dfref/e/eapol.html) | 字段、消息编号提示、64 位 counter |
| S4 | [TShark 官方手册](https://www.wireshark.org/docs/man-pages/tshark.html) | 文件读取、输出格式、字段探针与名称解析 |
| S5 | [hostap：supplicant 状态与消息处理源码](https://w1.fi/hostapd/devel/src_2rsn__supp_2wpa_8c_source.html) | M2 / M4、MIC、M3 处理与 profile 区别 |
| S6 | [hostap：AP 状态机固定提交](https://android.googlesource.com/platform/external/wpa_supplicant_8/+/f7e0a9905988e62e4f70fed8b795722abeab719b/src/ap/wpa_auth.c) | AP 验证与状态转换、counter、重发 |
| S7 | [wpa_supplicant：wpa_passphrase.c](https://android.googlesource.com/platform/external/wpa_supplicant_8/+/refs/heads/main/wpa_supplicant/wpa_passphrase.c) | PBKDF2 参数与口令派生 |
| S8 | [hostap：经典 WPA 通用密码学实现](https://android.googlesource.com/platform/external/wpa_supplicant_8/+/android-4.3_r2/src/common/wpa_common.c) | PTK 输入顺序、MIC 算法与原始字节边界 |
| S9 | [hostap：SHA1 / PBKDF2 测试向量](https://fuchsia.googlesource.com/third_party/hostap/+/3aed10f3b7f643f288f6aa1c5aef223c5c679b9e/tests/test-sha1.c) | 公开的 PMK 已知答案 |
| S10 | [Wireshark：IEEE 802.11 解密密钥说明](https://www.wireshark.org/docs/wsug_html_chunked/Ch80211Keys.html) | 密钥类型及 WPA3 差异 |
| S11 | [GitHub：What is GitHub Pages](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages) | 静态演示部署边界 |
| S12 | [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259) | JSON 整数精度与互操作性 |
| S13 | [FastAPI：CORS](https://fastapi.tiangolo.com/tutorial/cors/) | Origin 定义与跨域配置 |
| S14 | [Python：subprocess](https://docs.python.org/3/library/subprocess.html) | 受控子进程与 shell 行为 |
| S15 | [FastAPI：Request Files](https://fastapi.tiangolo.com/tutorial/request-files/)；[Starlette：Requests](https://starlette.dev/requests/) | 流式上传、spooling 与 multipart 行为 |
| S16 | [IETF：pcapng 格式草案，固定版本 06](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-06.html) | section 内接口 ID 与时间戳语义 |
| S17 | [Cisco：802.11 认证、关联与密钥协商](https://www.cisco.com/c/en/us/support/docs/wireless-mobility/wireless-lan-wlan/116493-technote-technology-00.html) | Open System authentication 与后续 WPA 握手的区别 |

**设计交付的完成标准：** Codex 能据此明确知道要做什么、如何判断结果正确、什么必须保留为未知，以及每个阶段怎样实际验收。
