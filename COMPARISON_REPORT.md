# 固件在线分析与解密平台竞品对比及真实固件实测报告

| 字段 | 内容 |
| :--- | :--- |
| **说明** | 本平台（`firmware-decrypt-web`）与对标站点 `https://zhiwanyuzhou.com/multiple_analyse/firmware/` 的功能、解密面、真实固件 API 实测及后续演进对比评估报告 |
| **标题** | 在线 IoT 固件分析与解密平台竞品评测报告（真实固件实测版） |
| **时间** | 2026-12-24 |
| **目标** | 基于真实公开固件语料库（13 款真实固件 + 1 款真实路由器配置 + 1 份独立标注的合成回归夹具），全面验证本平台端到端能力，诚实对标智玩宇宙（V2.08 / V2.00）并给出后续 Agent/MCP 与未知加密破解演进路线 |

## 精炼总结

本平台（`firmware-decrypt-web` v1.0.0）在本地统一地址 `http://127.0.0.1:8000` 上集成了 **4 个伪加密自动修复插件、15 个厂商专有解密/解包插件、8 个配置文件解密插件及 30 个底层递归解包工具**（工具盘点 **71/71 可用**）。在覆盖 11 个主流厂商/生态的 **13 款真实公开固件** 实测中，平台实现 **100%（13/13）厂商与格式自动识别、100%（13/13）架构识别、100%（13/13）解密/修复/解包成功**，累计提取 **15,573 个文件、2,239 个 ELF 可执行文件与 18 个文件系统**，总耗时 **84.31 秒**（单样本平均 **6.49 秒**）；真实 ZTE `F600W.bin` 配置文件在 **125 ms** 内成功解密为 65,536 字节明文 XML；独立标注的合成 NAND 4 字节倒序夹具自动修复后与原镜像提取结果实现 **100% 字节级一致（1,045 文件 / 163 ELF）**。

对比目标站点 `zhiwanyuzhou.com/multiple_analyse/firmware/`（固件工具 V2.08 / 配置工具 V2.00），本平台不仅**全面覆盖**其公开宣称的核心厂商支持范围（D-Link SHRS/encimg、Buffalo、DrayTek、Xiaomi UBI、TP-Link、Netgear、ASUS、ZyXEL 及主流路由器配置），还在**伪加密自动修复**（HiWiFi XOR `0xFF`、Dahua `DH->PK`、NAND 4 字节倒序、Tenda 魔数）、**海康威视 `digicap.dav` 真实解密**（目标站作者公开确认暂不支持）、**香农熵可视化曲线、持久化 SQLite 历史、交互式文件树预览与安全护栏、Agent/MCP 结构化 JSON 报告**等维度实现了显著超越。同时，本报告如实记录仍待补全项（如配置反向加密编码 UI、更多老旧 RouterPassView 细分型号、动态 QEMU 仿真分析等）。

---

## 评测参数、关联文件、工具与术语说明

### 关联文件

| 文件路径 | 用途说明 |
| :--- | :--- |
| [manifest.json](file:///home/lin/Work/FirmwareWork/firmware-decrypt-web/test_samples/manifest.json) | 实测语料清单：记录全部 13 款真实固件、1 款真实配置及 1 份独立标注合成夹具的精确来源 URL、字节大小、MD5、SHA-256 与预期行为 |
| [run_benchmark.py](file:///home/lin/Work/FirmwareWork/firmware-decrypt-web/test_samples/run_benchmark.py) | 自动化实测脚本：通过真实 HTTP API（`/api/tasks/upload`、`/api/tasks/{id}`、`/api/tasks/{id}/mcp-report`、`/api/config/decrypt`）批量跑测并导出结构化结果 |
| [benchmark_results.json](file:///home/lin/Work/FirmwareWork/firmware-decrypt-web/test_samples/benchmark_results.json) | 2026-12-24 实测原始输出数据（与本报告第三节全部指标严格一致） |
| [TARGET_SPEC.md](file:///home/lin/Work/FirmwareWork/firmware-decrypt-web/docs/TARGET_SPEC.md) | 对标站点公开页面与 `/mnt/d/xxwork/PoxiaoFirmwareWork/` 资料调研基线 |
| [API_CONTRACT.md](file:///home/lin/Work/FirmwareWork/firmware-decrypt-web/docs/API_CONTRACT.md) | 平台 REST API、SSE 实时事件流及 MCP JSON 报告接口规范 |
| [tool_inventory.json](file:///home/lin/Work/FirmwareWork/firmware-decrypt-web/tools/tool_inventory.json) | 本地工具链清单（含路径、版本与烟雾测试状态） |

### 核心工具与组件说明

| 工具 / 组件 | 类型 | 作用解释 |
| :--- | :--- | :--- |
| **unblob (26.11.26)** | 通用递归解包引擎 | ONEKEY 开源的现代化固件解包引擎，内置 D-Link/Netgear/Xiaomi/QNAP/SquashFS/UBI 等多格式处理器，比传统 `binwalk` 具备更严格的偏移验证与更低误报率 |
| **binwalk (v2.3.3)** | 签名扫描与解包引擎 | 经典固件魔数扫描与递归提取工具，作为 `unblob` 之后的补充回退引擎 |
| **sasquatch / unsquashfs** | SquashFS 解包器 | `unsquashfs` 解包标准 SquashFS；`onekey-sec/sasquatch` 额外支持非标准压缩算法与魔改字节序的嵌入式 SquashFS |
| **ubi_reader / jefferson** | Flash 文件系统提取器 | 分别用于解析 NAND Flash 常见的 UBI/UBIFS 卷与 NOR Flash 常见的 JFFS2 文件系统 |
| **dlink-imgdecrypt / dlink_decrypt.py** | D-Link 专有解密器 | 解析 D-Link `SHRS`（AES-128-CBC）及 `encrpted_img` 加密固件 |
| **buffalo-enc / buffalo_decrypt.py** | Buffalo 专有解密器 | 编译自 OpenWrt `firmware-utils`，扫描 `bgn\0`/`start\0` 偏移并还原 Buffalo 加密载荷 |
| **hikvision_decrypt.py / hiktools** | 海康威视解密器 | 实现 `SWKH`/`HKWS` 16 字节旋转异或头解析（`key[(i + (i >> 4)) & 0xF]`）与内部 23+ 分区文件无损切分 |
| **draytek-arsenal / draytek_decrypt.py** | DrayTek 解密解包器 | 覆盖新版 Vigor `6216` TLV + ChaCha20 加密格式及旧版 `.all`/`.rst` DrayOS RTOS 解包 |
| **zcu (zte-config-utility)** | ZTE 配置解密器 | 解析中兴路由器/光猫 Type 1–5 加密/分块压缩 `config.bin` 配置备份 |

### 关键术语解释

- **香农熵（Shannon Entropy）**：衡量二进制数据随机度的统计指标，取值范围 `0.0–8.0` bit/byte。明文/代码通常 `< 5.5`，标准压缩数据常见于 `5.5–7.5`（高压缩率 LZMA/XZ 可达 `7.8–7.95`），强对称加密数据通常持续逼近 `7.95–8.00`。
- **伪加密（Pseudo-Encryption）**：厂商未采用密码学强加密，而通过改写魔数（如大华将 ZIP 头 `PK` 改为 `DH`、腾达将 `hsqs` 改为 `nice`）、对文件头局部异或（如极路由对 SquashFS 超级块字段异或 `0xFF`）或 NAND 芯片读取导致的 4 字节端序倒置（`UBI#` 变为 `#IBU`）阻断常规工具自动识别。
- **ELF（Executable and Linkable Format）**：Linux/类 Unix 嵌入式系统的标准可执行文件与动态库格式，提取出的 ELF 数量与 CPU 架构分布（MIPS/ARM/ARM64）是后续逆向分析与漏洞挖掘的核心指标。
- **Zip Slip / 符号链接逃逸**：恶意构造压缩包内含 `../` 路径穿越或指向宿主机绝对路径的软链接，解包器若未做沙箱校验会导致任意文件覆写或敏感文件泄露。
- **MCP（Model Context Protocol）**：面向 AI Agent 的标准化工具与上下文协议，使大模型能够结构化调用固件分析流水线并读取精简报告。

---

## 第一节：UI 与 UX 交互体验对比

> **对标核验合规声明**：2026-12-24 对 `https://zhiwanyuzhou.com/multiple_analyse/firmware/`（V2.08）与 `/config/`（V2.00）及其公开使用说明文章进行了只读访问核验。该站点**无登录墙、无 CAPTCHA 人机验证、无反爬拦截**（主页面均返回 HTTP 200）。但实时核验发现，其固件页面引用的前端脚本 `/multiple_analyse/firmware/static/js/config.js` 与 `ui.js` 当前返回 **HTTP 404**（而 `/config/static/js/config_decode.js` 与 `ui.js` 返回 HTTP 200）。严格遵循合规原则，本评测未尝试探测未公开接口或绕过限制，对目标站的交互描述完全基于其公开 HTML/JS、官方 V2.00–V2.08 更新说明与页面实测现象。

| 对比维度 | 对标站点（智玩宇宙 V2.08 / V2.00） | 本平台（`firmware-decrypt-web` v1.0.0） | 对比结论 |
| :--- | :--- | :--- | :---: |
| **整体架构与视觉** | 传统 Bootstrap 4 + jQuery 静态多页结构，操作页与结果页分离；固件、配置分属不同子路径 | React + Vite + Tailwind + ECharts 现代化单页应用（SPA），本地统一端口 `http://127.0.0.1:8000` 一站式切换「固件分析 / 配置解密 / 能力矩阵」 | **已超越** |
| **上传与批量队列** | 双栏布局（左侧 `jquery.dm-uploader` 拖拽区，右侧上传进度列表）；支持批量上传，但**强制依赖浏览器允许弹出窗口**自动打开多个结果页，单文件上限 `< 150 MB` | 支持单文件/多文件拖拽与选择、实时 XHR 上传进度条、可选厂商提示/密钥/阶段开关/最大递归深度；右侧实时展示批量任务队列，单文件上限提升至 **512 MB**，无需弹窗 | **已超越** |
| **实时进度与执行日志** | 仅展示上传百分比与简单耗时提示；分析过程黑盒，无流水线阶段拆分与实时日志流 | 基于 **SSE（Server-Sent Events）** 实时推送（含轮询降级），可视化 7 阶段状态机（`hashing -> static_analysis -> pre_decrypt -> decrypt -> extract -> indexing -> completed`）与可过滤终端日志流 | **已超越** |
| **香农熵可视化** | **无**（仅凭“无分析结果则可能加密”的文字提示） | **内置 ECharts 交互式香农熵曲线**：256–512 采样点、明文（`<5.5`）/压缩（`5.5–7.5`）/高熵加密（`>7.5`）三段色带阈值线、十六进制偏移悬停提示、缩放与分段统计列表 | **已超越** |
| **签名命中与解密链路溯源** | 仅展示第一/多层解包后的基本内核、文件系统、CPU 架构与部分厂商头信息 | 完整展示 **魔数/签名命中表**（精确十六进制偏移、厂商、置信度、字节特征）与 **流水线溯源卡片**（每一步预解密/解密/解包插件、输入输出文件、耗时与状态） | **已超越** |
| **交互式文件树与预览** | 提供“查看所有文件列表（单个文件下载）”页，支持悬停查看全路径/修改时间与点击单文件下载；**不支持在线预览、不支持按 ELF/脚本/配置筛选** | 交互式树形/平铺双视图，支持关键词搜索、按类别（`ELF / 脚本 / 配置 / 压缩包 / 加密文件 / 软链`）与 CPU 架构筛选、ELF 徽章标记、**内联文本/十六进制（Hex）预览**及安全路径校验 | **已超越** |
| **下载与任务持久化** | 解包产物**仅保留 1 小时**即自动清理，**无持久化历史任务列表**；公网带宽受限（宣称 10MB 带宽下 40MB 传统固件耗时约 60s） | **SQLite 持久化任务历史**（跨重启保留、支持搜索/状态筛选/一键切换/取消/删除）；提供单文件下载、整包安全 ZIP 打包下载、解密中间镜像下载；本地计算零上传带宽瓶颈 | **已超越** |
| **配置解密与加密** | 支持 100+ 常见路由器/光猫配置解密，并单独提供「配置加密」标签页（当前下拉列举 `HUAWEI GPON`） | 支持文件上传或文本/Base64 直接粘贴解密，自动多插件尝试并记录历史、在线明文预览与下载；**暂未提供配置反向重加密（encode）界面** | **解密持平且交互更优；反向加密仍待补全** |

---

## 第二节：解密面与工具链覆盖对比

本节对照 `zhiwanyuzhou.com` 公开说明文档（V2.00–V2.08 及配置工具 V2.00）列出的全部支持范围，与本平台实装并通过 `/api/capabilities` 动态暴露的能力清单逐项对标（标注规则：**已覆盖** = 与目标站持平；**已超越** = 目标站缺失/明确不支持或本平台实现更深层自动化；**仍待补全** = 目标站存在但本平台当前未覆盖或仅基础覆盖）。

| 分类 | 厂商 / 格式 / 技术项 | 目标站点（智玩宇宙） | 本平台（`firmware-decrypt-web`）实装状态 | 对标评级 |
| :--- | :--- | :--- | :--- | :---: |
| **通用递归解包** | `binwalk` 常规文件系统（SquashFS/JFFS2/CramFS/UBI/CPIO/uImage/FIT） | 基于 `binwalk` 解包 | **`unblob` (26.11.26, 15/15 外部依赖绿灯) + `binwalk` + `sasquatch` + `ubi_reader` + `jefferson` + `dumpimage` + `7z`/`lz4`/`zstd`**，叠加 Zip Slip 与软链逃逸沙箱护栏 | **已超越** |
| **伪加密自动修复** | **NAND 4 字节端序倒置**（`#IBU` / `!IBU` -> `UBI#` / `UBI!`） | 未支持（无自动修复） | 内置 `nand_endian_swap` 预解密插件，自动检测并无损翻转还原（实测 100% 恢复 1,045 文件 / 163 ELF） | **已超越** |
| **伪加密自动修复** | **HiWiFi 极路由 SquashFS 超级块 XOR `0xFF`** | 未内置自动修复（仅社区文章讲解手工修补） | 内置 `hiwifi_squashfs_xor_ff` 自动识别 `FBFF`/`FBFFFFFF` 并修复（真实 HC5861 实测提取 2,545 文件 / 583 ELF） | **已超越** |
| **伪加密自动修复** | **Dahua 大华 `DH\x03\x04 -> PK\x03\x04` 伪加密 ZIP** | 未支持 | 内置 `dahua_dh_to_pk` + `dahua_unpack.py` 无损修复并递归提取（真实 IPC-HX1XXX 实测提取 674 文件 / 73 ELF） | **已超越** |
| **伪加密自动修复** | **Tenda 腾达魔改魔数**（`nice -> hsqs`、`Tenda\0 -> XZ`） | 未支持 | 内置 `tenda_magic_repair` 自动归一化并已通过后端集成测试 | **已超越** |
| **对标厂商解密** | **D-Link**（`SHRS` AES-128-CBC、`encrpted_img`、DIR-882/850L/822/3060） | 支持（DIR-850L A/B、DIR-882、DIR-3060、DIR-822 C） | `dlink_decrypt`（`dlink-imgdecrypt` + `dlink_decrypt.py`）+ `unblob` 原生 D-Link 处理器；真实 DIR-882 与 DIR-822 C 均 100% 解出 | **已覆盖** |
| **对标厂商解密** | **Buffalo**（`WHR`/`WZR`/`WSR` `bgn\0`/`start\0` `buffalo-enc`） | 支持（WHR/WZR/WSR 系列） | `buffalo_decrypt`（`buffalo-enc` + `buffalo_decrypt.py` 自动扫描 `start\0` 偏移并链式衔接 `asus_trx`）；真实 WZR-900DHP 实测解出 1,095 文件 / 173 ELF | **已覆盖** |
| **对标厂商解密** | **DrayTek**（Vigor 3910/2962 `6216` ChaCha20 及传统 `.all`/`.rst`） | 支持（明确列出 Vigor 3910、Vigor 2962） | `draytek_vigor`（同时集成 `6216` TLV + ChaCha20 解密与 `draytek-arsenal` 传统 `.all`/`.rst` 解包）；真实 Vigor 130 `.all` 实测解出 759 文件 | **已超越** |
| **对标厂商解密** | **Xiaomi 小米**（`HDR1`/`HDR2`、UBI/FIT，AX1800/AX3600/Mi3G） | 支持（AX1800、AX3600） | `xiaomi_hdr` + `unblob` + `ubi_reader` + `dumpimage`；真实 Mi Router 3G UBI 实测解出 1,045 文件 / 163 ELF | **已覆盖** |
| **对标厂商解密** | **ZyXEL**（USG/VPN 系列加密 ZIP、`.fwpkg`、OpenSSL AES） | 支持（USG/VPN 系列） | `zyxel_decrypt` + `zyxel_decrypter.py` + `zytrx`/`zyimage` + 公开口令字典 ZIP 破解 | **已覆盖** |
| **对标厂商解密** | **TP-Link / Netgear / ASUS**（厂商头识别与解包） | V2.05 起支持 TP-Link、Netgear 等文件头识别 | 内置 `tplink_unpack`（+ `tplink-safeloader`/`mktplinkfw2`）、`netgear_chk`（保留外层 Netgear 厂商归属并链式解包 TRX）、`asus_trx`；三厂商真实样本均 100% 提取 | **已超越** |
| **高价值扩展厂商** | **Hikvision 海康威视 `digicap.dav`**（`SWKH`/`HKWS`/`HK20`/`HK30`） | **明确不支持**（站点作者 2024-11-29 公开确认） | 内置 `hikvision_dav` + `hikvision_decrypt.py`（旋转 XOR-16 头解析 + 23 分区提取 + 递归解包）；真实 58.07 MB（60,888,844 字节）`digicap.dav` 实测解出 **275 文件 / 42 ARM64 ELF** | **已超越** |
| **高价值扩展厂商** | **QNAP QTS（PC1 加密）** | 未支持 | 内置 `qnap_pc1` + `qnap_decrypt.py` + `unblob` 原生 QNAP 处理器 | **已超越** |
| **高价值扩展厂商** | **Synology（`.pat`/`.spk`）、FortiOS（`.out`）、Unitree（`.upk` TEA）、DJI（`IM*H`/`xV4`）** | 未支持 | 已集成 `synology_pat`、`fortios_decrypt`、`unitree_upk`（`UniTEABag`）、`dji_firmware`、`openssl_salted` 5 个扩展插件与对应 CLI 工具 | **已超越** |
| **配置加解密** | **路由器/光猫配置解密** | 宣称支持 100+ 型号（RouterPassView 体系：Linksys/Huawei/ZTE/TP-Link/Netgear/D-Link/ASUS/ZyXEL/Belkin/Thomson 等） | 已内置 8 个配置解密插件（`tplink_conf`、`zte_conf`/`zcu`、`huawei_conf`、`asus_cfg`、`hikvision_cfg`、`netgear_dlink_cfg`、`cisco_type7`、`generic_config`），实测 ZTE `F600W.bin` 秒级还原 XML；**但极老旧 ADSL 猫（Thomson/Edimax/Siemens/Comtrend 等数十款）细分规则尚未全部覆写** | **核心已覆盖；长尾老旧型号仍待补全** |
| **配置加解密** | **配置文件加密/重编码（Config Encode）** | 提供 `/config/encode` 页面（当前支持 `HUAWEI GPON`） | 当前仅实现解密（Decode），未提供重加密编码端点与界面 | **仍待补全** |
| **自动化与 AI 接口** | **公开 REST API / MCP 结构化报告 / 能力发现** | 无公开 API 文档 | 原生提供 `/api/capabilities`、`/api/tasks/{id}/mcp-report`、全套 OpenAPI 文档与 SSE 事件流 | **已超越** |
| **深度静态/动态分析** | 固件重打包（Repack）、QEMU 固件仿真与 Web 漏洞扫描 | 均未提供 | 均未提供（规划于下一阶段迭代） | **仍待补全（双方均缺）** |

---

## 第三节：真实固件实测对比表

### 3.1 语料构成与实测口径说明

- **真实公开语料（共 14 份）**：包含 **13 款真实固件镜像**（来自 OpenWrt 官方发布库、D-Link 官方支持站点、TP-Link 官方 CDN、DrayTek 官方固件服务器、Dahua 欧洲公开固件库、Archive.org 存档海康官方 `digicap.dav` 及极路由公开官方升级包，覆盖 MIPS BE/LE、ARM 32-bit LE、ARM64 四类架构与普通明文/UBI/FIT/伪加密/厂商专有加密全部形态）+ **1 款真实中兴路由器配置文件**（`F600W.bin`）。
- **独立标注的合成回归夹具（1 份）**：`synthetic_nand_swap` 由真实 `xiaomi_mi3g_ubi.bin` 执行严格 4 字节端序翻转生成（头魔数由 `UBI#` 变为 `#IBU`），用于回归验证 NAND 倒序修复的 1:1 还原精度，**在所有统计中与真实语料严格分列，绝不混充真实下载样本**。
- **目标站实测边界透明披露**：由于 `zhiwanyuzhou.com/multiple_analyse/firmware/` 首页加载的 `config.js` / `ui.js` 在评测当日（2026-12-24）返回 HTTP 404，且本评测严守合规红线不做未公开接口绕过，因此下表中目标站对比列基于其公开支持声明与已知能力基线给出客观对照（标注为「预期支持 / 明确不支持 / 未提供自动修复」），本平台列则全部为 `http://127.0.0.1:8000` 真实 HTTP API 端到端实测采集数据（见 [benchmark_results.json](file:///home/lin/Work/FirmwareWork/firmware-decrypt-web/test_samples/benchmark_results.json)）。

### 3.2 真实固件端到端实测总表（13 款真实固件 + 1 份独立合成夹具）

| # | 样本 ID（来源类型） | 大小 | 识别厂商 / 格式 | 识别 CPU 架构 | 熵值 Min/Mean/Max (分类) | 签名命中数 | 解密/修复状态 & 命中插件 | FS 数 | 提取文件数 | ELF 数 | 耗时 (s) | 目标站（智玩宇宙）对比评估 |
| :-: | :--- | ---: | :--- | :--- | :---: | :-: | :--- | :-: | ---: | ---: | ---: | :--- |
| 1 | **`openwrt_carambola2`** (真实·普通明文) | 5.81 MB | OpenWrt / SquashFS (LE `hsqs`) | MIPS (32-bit BE) | 1.97 / 7.94 / 7.99 (`encrypted`*) | 5 | `not_encrypted` (`-`) | 1 | 1,051 | 159 | 4.32 | 预期支持（binwalk）；本平台 4.3s 极速完成并给出熵曲线+架构统计 |
| 2 | **`xiaomi_mi3g_ubi`** (真实·UBI) | 4.75 MB | Xiaomi / UBI (`UBI#`) | MIPS (32-bit LE) | 0.00 / 6.29 / 7.99 (`compressed`) | 7 | `not_encrypted` (`-`) | 2 | 1,045 | 163 | 1.44 | 预期支持；本平台 1.44s 完整提取 2 个 FS 卷与 163 个 ELF |
| 3 | **`openwrt_e8450_fit`** (真实·FIT/UBI) | 9.45 MB | OpenWrt / FIT (`FDT`) + SquashFS | ARM64 (AArch64) LE | 5.13 / 7.96 / 8.00 (`encrypted`*) | 6 | `not_encrypted` (`-`) | 1 | 1,059 | 157 | 5.65 | 预期支持；本平台自动解析 FDT 设备树并识别 ARM64 架构 |
| 4 | **`dlink_dir882_shrs`** (真实·D-Link `SHRS`) | 13.12 MB | D-Link / `SHRS` AES-128-CBC | MIPS (32-bit LE) | 7.99 / 8.00 / 8.00 (`encrypted`) | 1 | **`decrypted`** (`dlink_decrypt`) | 2 | **2,770** | **408** | 11.13 | 目标站支持 DIR-882；本平台自动解密 AES-128-CBC 并深度提取 2,770 文件 |
| 5 | **`dlink_dir822_revc`** (真实·D-Link 加密) | 6.55 MB | D-Link / Raw Container (`unblob` 解密) | MIPS (32-bit BE) | 7.99 / 7.99 / 8.00 (`encrypted`) | 0 | `not_encrypted` (`unblob` 内置解密†) | 1 | **2,038** | 88 | 5.29 | 目标站支持 DIR-822 C；本平台 `unblob` 5.3s 内自动还原并提取 2,038 文件 |
| 6 | **`buffalo_wzr900dhp`** (真实·Buffalo 加密) | 8.00 MB | Buffalo / `bgn`+`start` (`buffalo-enc`) | ARM (32-bit) LE | 7.99 / 7.99 / 8.00 (`encrypted`) | 1 | **`decrypted`** (`buffalo_decrypt -> asus_trx`) | 2 | **1,095** | **173** | 3.69 | 目标站支持 WZR 系列；本平台自动定位 `0xc8` 偏移解密并链式解包 TRX |
| 7 | **`dahua_ipc_hx1xxx`** (真实·大华 `DH` 伪加密) | 10.68 MB | Dahua / `DH\x03\x04` 伪加密 ZIP | ARM (32-bit) LE | 7.96 / 8.00 / 8.00 (`encrypted`) | 7 | **`repaired`** (`dahua_dh_to_pk`) | 2 | **674** | **73** | 14.04 | **目标站未支持大华伪加密修复**；本平台一键自动修复 `DH->PK` 并提取完整分区 |
| 8 | **`hiwifi_hc5861_xor`** (真实·极路由 XOR `0xFF`) | 12.44 MB | HiWiFi (极路由) / SquashFS XOR `0xFF` | MIPS (32-bit LE) | 0.00 / 7.72 / 8.00 (`encrypted`) | 5 | **`repaired`** (`hiwifi_squashfs_xor_ff`) | 1 | **2,545** | **583** | 5.80 | **目标站无自动伪加密修复**；本平台自动识别 `0x170000` 偏移修复并解出 583 ELF |
| 9 | **`tplink_wr841n_v14`** (真实·TP-Link 官方) | 3.88 MB | TP-Link / `ver. 2.0` + SquashFS | MIPS (32-bit LE) | 0.00 / 7.92 / 7.99 (`encrypted`*) | 5 | `not_encrypted` (`-`) | 1 | 368 | 83 | 2.63 | 目标站支持 TP-Link 头识别；本平台 2.63s 快速完成提取与 ELF 索引 |
| 10 | **`netgear_r7000_chk`** (真实·Netgear `.chk`) | 7.00 MB | Netgear / CHK (`*#$^`) + TRX | ARM (32-bit) LE | 0.00 / 5.88 / 8.00 (`compressed`) | 6 | **`decrypted`** (`netgear_chk -> asus_trx`) | 2 | 947 | 155 | 3.10 | 目标站支持 Netgear 头识别；本平台保留 Netgear 归属并剥离 58B CHK + TRX |
| 11 | **`asus_rt_ac68u_trx`** (真实·ASUS `.trx`) | 7.00 MB | ASUS / Broadcom TRX (`HDR0`) | ARM (32-bit) LE | 0.00 / 5.88 / 8.00 (`compressed`) | 8 | **`decrypted`** (`asus_trx`) | 2 | 947 | 155 | 3.15 | 预期支持；本平台 3.15s 剥离 TRX 分区并递归提取 UBI + SquashFS |
| 12 | **`draytek_vigor130_all`** (真实·DrayTek `.all`) | 5.34 MB | DrayTek / Legacy `.all` (`rDkmfaaryTedecz`) | MIPS (DrayOS RTOS) | 5.74 / 7.05 / 8.00 (`compressed`) | 4 | **`decrypted`** (`draytek_vigor`) | 0 | **759** | 0‡ | 6.51 | 目标站仅列新架构 Vigor 3910/2962；本平台同时覆盖新版 ChaCha20 与旧版 RTOS `.all` |
| 13 | **`hikvision_ar336_dav`** (真实·海康 `digicap.dav`) | 58.07 MB | Hikvision / `digicap.dav` (`SWKH` 旋转 XOR) | ARM64 (AArch64) LE | 1.38 / 7.50 / 8.00 (`encrypted`) | 8 | **`decrypted`** (`hikvision_dav`) | 1 | **275** | **42** | 17.55 | **目标站明确不支持**；本平台解密 `0x434` 旋转 XOR 头、切分 23 分区并递归解出 ARM64 ELF |
| — | **真实固件汇总（13 份）** | **152.08 MB** | **13/13 准确识别（100%）** | **13/13 准确识别（100%）** | 全量生成熵曲线 | **63 处** | **13/13 成功（100%）** | **18** | **15,573** | **2,239** | **84.31s** | **单样本均耗 6.49s；MCP 报告 13/13 生成成功** |
| S1 | *`synthetic_nand_swap`* (**合成回归夹具**) | 4.75 MB | Generic / NAND (`#IBU`/`!IBU`) | MIPS (32-bit LE) | 0.00 / 6.29 / 7.99 (`compressed`) | 6 | **`repaired`** (`nand_endian_swap`) | 2 | **1,045** | **163** | 1.48 | **目标站无自动修复**；修复后文件数（1,045）与 ELF 数（163）与样本 #2 完全 1:1 一致 |

> **表注（诚实标注细节与待优化点）**：
> - `*` 样本 #1、#3、#9 为 LZMA/XZ 高压缩率明文固件，因均值熵 `7.92–7.96` 超过了全局固定阈值 `7.5`，其 `overall_class` 标记为 `encrypted`，但静态签名扫描器已准确命中 `uImage`/`FDT`/`hsqs` 且 `decryption_status` 正确判定为 `not_encrypted`。后续可将「高熵 + 无已知压缩魔数」联合作为加密分类判据，降低 LZMA/XZ 高熵误报。
> - `†` 样本 #5（`dlink_dir822_revc.bin`）在 `extract` 阶段由 `unblob` 内置 D-Link 处理器成功自动解密并提取 2,038 文件 / 88 ELF，但因未触发独立 `decrypt` 阶段插件，摘要字段仍显示 `decryption_status=not_encrypted`、`decryptor_used=None`；后续可解析 `unblob` JSON 报告，将其内置解密事件回填至平台 `decryptor_used` 字段。
> - `‡` 样本 #12（`draytek_vigor130.all`）为 DrayTek 专有实时操作系统 **DrayOS**（非 Linux），解包产物为单体 `rtos.bin`（8.32 MB 裸机镜像）及 758 个 Web/配置资源文件，因此不含 Linux ELF（`ELF=0`）符合固件真实结构。

### 3.3 真实路由器配置解密实测

| 样本 ID（来源类型） | 文件大小 | 识别厂商 / 格式 | 命中插件 | 解密结果 | 输出大小 | 耗时 | 明文预览片段 |
| :--- | ---: | :--- | :--- | :---: | ---: | ---: | :--- |
| **`zte_f600w_config`** (真实公开样本 `F600W.bin`) | 16,619 B | ZTE / Type 1 Chunked Zlib `config.bin` | `zte_conf` (`zcu`) | **成功** | 65,536 B | **125 ms** | `<DB><Tbl name="DBBase" RowCount="1"><Row No="0"><DM name="IFInfo" val="01010200...` |

### 3.4 实测驱动的缺陷闭环与关键观察

本次真实固件评测直接暴露并闭环修复了 **4 个仅靠合成单测难以发现的真实世界问题**，体现了真实语料回归的工程价值：

1. **海康威视 `digicap.dav` 旋转异或偏移差异**：早期纯合成测试假设全文件简单循环异或 `key[i % 16]`；实测 58.07 MB 真实 `AR336_8-digicap.dav` 证实其 `SWKH` 仅对前 `hlen=0x434` 字节头部使用旋转索引 `key[(i + (i >> 4)) & 0xF]`，文件表自 `0x40` 起始、23 个内部成员载荷为原始未异或切片。修复后由 `1 文件 / 0 ELF` 跃升至 **`275 文件 / 42 ARM64 ELF`**。
2. **Buffalo `bgn\0` 双层 `start\0` 封装**：真实 `WZR-900DHP` 镜像在 `0x00` 有 20 字节 `bgn\0` 外壳、`0x14` 为 152 字节元数据标签、真正 8.38 MB 加密载荷位于 **`0xc8`**。增加 `start\0` 偏移扫描与 `asus_trx` 链式衔接后，由解包失败跃升至 **`1,095 文件 / 173 ARM ELF`**（耗时仅 3.69s）。
3. **Netgear `.chk` 链式解包厂商归属覆盖**：`netgear_chk` 剥离 58 字节头部后移交 `asus_trx`，原逻辑将 `detected_vendor` 覆盖为 `ASUS`。修复后正确保留外层厂商 `Netgear` 并完整记录 `netgear_chk -> asus_trx` 调用链。
4. **DrayTek 旧版工具 Python 2 兼容性**：原生 `draytools.py` 为 Python 2 语法导致在 Python 3.12 下静默失败；引入 `draytek-arsenal` 升级 `draytek_decrypt.py` 后，真实 `Vigor130` `.all` 成功解出 **759 个文件**。

---

## 第四节：后续迭代建议（Agent/MCP 架构与未知加密破解 Hook）

当前平台已在 `backend` 暴露 `/api/capabilities` 与 `/api/tasks/{id}/mcp-report`，为下一阶段向 **AI 驱动的自动化固件逆向与未知加密分析平台** 演进奠定了清晰接口边界。建议按以下两条主线分阶段推进：

### 4.1 Agent / MCP 深度集成架构设计

```mermaid
flowchart LR
    User["安全研究员 / AI Agent"] --> MCP["Firmware MCP Server (Stdio / Streamable HTTP)"]
    MCP --> Cap["GET /api/capabilities\n动态发现工具与插件"]
    MCP --> Sub["POST /api/tasks/upload\n提交固件与策略参数"]
    MCP --> Rep["GET /api/tasks/{id}/mcp-report\n获取 Token 精简结构化摘要"]
    MCP --> FileAPI["GET /api/tasks/{id}/files & /preview\n按需读取 init 脚本/配置/ELF 元数据"]
    MCP --> Hook["POST /api/hooks/sandbox-script\n受限沙箱试探未知加密变换"]
    Rep --> Dec{"是否仍为高熵\nencrypted_unknown?"}
    Dec -- "否 (已解出根文件系统)" --> Vuln["自动审计链: 硬编码凭据 / Web CGI / 危险函数"]
    Dec -- "是 (未知加密)" --> Boot["定位历史未加密版本 / Bootloader 逆向提取密钥"]
    Boot --> Hook
```

**推荐封装的标准化 MCP Tool 集合**：
1. `firmware_submit(path, vendor_hint="auto", password=None)`：提交固件并阻塞等待（或订阅 SSE）直至进入终态，直接返回精简 `mcp-report` JSON，避免将上万条文件路径直接灌入 LLM 上下文窗口。
2. `firmware_search_files(task_id, query, category, arch, limit=50)`：支持 Agent 定向检索敏感目标（如 `category="config"`、`passwd`/`shadow`/`httpd`/`uhttpd`/`rcS`）。
3. `firmware_inspect_file(task_id, path, mode="auto", max_bytes=16384)`：安全读取小文件文本或十六进制切片，配合 `readelf` 摘要辅助定位入口二进制。
4. `firmware_triage_secrets(task_id)`（新增后端能力）：服务端一次性扫描私钥（`BEGIN RSA PRIVATE KEY`）、弱口令哈希、硬编码 AES/XOR 密钥常量与已知 CVE 组件版本，返回结构化漏洞线索列表。

### 4.2 未知加密自动化破解 Hook 机制

针对实测中可能遇到的全新未知加密固件（`decryption_status == "encrypted_unknown"` 且香农熵持续 `> 7.95`、无已知魔数命中），建议引入三层渐进式破解 Hook：

1. **静态特征与跨版本关联 Hook（Cross-Version Key Pivot）**：
   - 自动提取固件前 4 KB 头部结构（字段长度、CRC32/MD5/SHA-256 位置、疑似 IV/Nonce 偏移、ASCII 字符串标识），并在本地历史任务库（SQLite）中按型号前缀检索同系列**历史未加密版本或已解出版本**。
   - 若命中同型号历史版本，自动定位其升级校验二进制（如 `imgdecrypt`、`fwupgrade`、`mtd_write`、`upgrade.cgi`），通过 `strings` + 符号扫描 + MCP 联动反编译工具（Ghidra/radare2/IDA MCP）提取解密函数与硬编码密钥。
2. **受限沙箱自定义解密脚本 Hook（Sandboxed Transform Plugin）**：
   - 在插件注册表中开放 `custom_hook` 接口：允许研究员或 AI Agent 提交纯 Python 字节变换脚本（如“跳过前 `0x80` 字节后按给定 Key/IV 执行 AES-128-CBC / ChaCha20 / 自定义滚动 XOR”），在无网络、只读输入、严格 CPU/内存/超时配额的独立子进程中试跑。
   - 自动对 Hook 输出执行 **香农熵回落检测 + 魔数复扫（`hsqs`/`UBI#`/`uImage`/`PK`/`ELF`）**：若熵值显著下降或命中合法文件系统魔数，自动接入主流水线递归解包并支持一键固化为新插件。
3. **实用增量短板补齐清单（近期优先）**：
   - **熵分类联合判据**：结合「高熵 + 无 LZMA/XZ/SquashFS/ZIP 压缩魔数」判定 `encrypted`，消除高压缩明文固件的熵分类误报。
   - **`unblob` 内置解密事件回填**：解析 `unblob --report` 输出，将类似 D-Link DIR-822 Rev C 的内置解密过程清晰归因到 `decryptor_used` 与前端流水线卡片中。
   - **配置重加密（Encode）与长尾型号补齐**：补充 Huawei GPON / ZTE / TP-Link 配置回写编码能力，并引入更多 RouterPassView 开源老旧型号解码规则。
