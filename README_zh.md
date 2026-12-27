# Firmware Decrypt Web Platform（`FirmwareScope`）

一个本地优先、可扩展的嵌入式固件分析与解密 Web 平台，集成了静态特征识别、香农熵值可视化、伪加密自动修复、多厂商专有固件解密、路由器配置文件解密以及带安全防护的递归文件系统解包，并内置面向 AI Agent / MCP 的结构化 JSON 报告导出。

[English](README.md) | **中文**

---

## 界面预览

### 首页上传与任务历史
![首页上传与任务历史](docs/screenshots/01-home-upload.png)

### 固件分析与解密总览（以海康威视 `digicap.dav` 为例）
![固件分析与解密总览](docs/screenshots/02-analysis-dashboard.png)

### 交互式解包文件树与在线预览
![交互式解包文件树](docs/screenshots/03-file-tree.png)

---

## 核心特性

1. **静态分析与香农熵引擎**
   - 流式计算 MD5 / SHA-256 哈希，基于 `libmagic` 进行文件类型识别、厂商/格式推断，以及 CPU 架构检测（U-Boot 头部 + 基于 `pyelftools`/头部解析的已提取 ELF 扫描）。
   - 256 点滑动窗口香农熵曲线（`0.0–8.0` bits/byte），自动分段标注明文 / 压缩 / 加密区域，并使用 ECharts 提供交互式可视化。
   - 内置 45+ 条魔数与加密特征规则，精确输出十六进制偏移、置信度和可读说明。
2. **前置“伪加密”自动检测与修复**
   - **NAND 4 字节大小端反转**：检测 `#IBU` / `!IBU` / `unil` 并按 4 字节逆序还原 `UBI#` / `UBI!` / `linu`。
   - **极路由（HiWiFi）SquashFS `XOR 0xFF`**：修复被异或混淆的 SquashFS 超级块关键字段（`0x04–0x07`、`0x14–0x15`、`0x1C–0x1F`），以及按位取反的 `~hsqs` / `~sqsh` 载荷。
   - **大华魔改 ZIP（`DH` → `PK`）**：将 `DH\x03\x04` 头部还原为标准 `PK\x03\x04` ZIP 容器。
   - **腾达（Tenda）魔数还原**：将篡改的 SquashFS（`nice` → `hsqs`）与 XZ（`Tenda\x00` → `\xfd7zXZ\x00`）头部还原为标准魔数。
3. **可扩展的多厂商专有解密插件层**
   - **对齐对标站点的路由器/网关厂商**：D-Link（`SHRS` AES-128-CBC / `encrpted_img` / `FWHDR`）、Buffalo（`bgn` / `start`，通过 `buffalo-enc`）、ZyXEL（加密 ZIP / `.fwpkg`）、DrayTek Vigor（`6216` TLV + ChaCha20 及旧版格式）、小米（`HDR1` / `HDR2` / UBI / FIT）、TP-Link（SafeLoader 及 v1–v3 分段拆包）、Netgear（`.chk` `*#$^`）、ASUS（`.trx` `HDR0`）。
   - **扩展高价值厂商支持**：海康威视（`digicap.dav` `SWKH`/`HKWS` 16 字节 XOR + 文件表解包）、大华、QNAP（`QTS` PC1 流加密）、Synology（`.pat`/`.spk`）、Fortinet FortiOS（`.out`）、宇树科技 Unitree（`.upk` TEA）、大疆 DJI（`IM*H`/`xV4`）以及通用 OpenSSL `Salted__`。
   - **配置文件解密模块**：TP-Link `conf.bin`（DES-ECB + MD5 + zlib）、中兴 ZTE `config.bin`（Type 1–5，`zte-config-utility` + 纯 Python 实现）、华为 `hw_ctree.xml`（GZIP / AES-256-CBC）、ASUS `HDR1`/`HDR2`、海康威视 `configurationFile`（AES-128-ECB + XOR）、Netgear/D-Link `.cfg`、Cisco Type 7 以及通用 Base64 / Zlib / GZIP / LZMA / BZip2 / XOR / OpenSSL。
4. **带安全防护的递归解包与交互式文件浏览器**
   - 统一编排 `unblob`、`binwalk`、`sasquatch`、`unsquashfs`、`ubi_reader`、`jefferson`、`7z`、`lz4`、`dumpimage` 以及带防护的 Python ZIP/TAR 提取器。
   - **安全防护机制**：拦截 Zip Slip 与 TAR 路径穿越（`../`、绝对路径），剥离越界符号链接与特殊文件（FIFO/设备节点），并强制执行最大递归深度、单工具超时、总任务超时、最大文件数与最大解包体积限制。
   - 支持目录树与平铺列表切换、实时搜索、分类筛选（`ELF`、`script`、`config`、`archive`、`crypto`、`symlink`）、架构筛选、文本/Hex 在线预览、单文件下载、解密产物下载以及安全 ZIP 打包导出。
5. **实时 Web 界面、SQLite 持久化与 Agent/MCP 就绪**
   - 支持单文件与批量上传、基于 SSE 的实时进度与日志推送（`/api/tasks/{id}/events`），以及 SQLite 任务历史持久化（`backend/data/firmware_decrypt.db`）。
   - 提供结构化 Agent/MCP JSON 报告接口（`/api/tasks/{id}/mcp-report`）与动态插件/工具能力发现接口（`/api/capabilities`）。

---

## 目录结构

```text
firmware-decrypt-web/
├── backend/                # FastAPI + Uvicorn + SQLite 后端与插件引擎
│   ├── app/
│   │   ├── analyzers/      # 熵值引擎、特征扫描器、ELF 检查器
│   │   ├── extractors/     # 安全递归解包器与文件树索引器
│   │   ├── plugins/        # 伪加密修复、厂商解密与配置解密插件
│   │   ├── routers/        # REST + SSE API 路由
│   │   ├── services/       # 后台任务流水线、SSE 总线、MCP 报告构建器
│   │   └── main.py         # 统一 FastAPI 应用与前端 SPA 托管
│   ├── tests/              # Pytest 后端功能与安全回归测试套件
│   └── requirements.txt
├── frontend/               # React + Vite + TypeScript + Tailwind + ECharts 前端
├── tools/                  # 编译后的原生解密/解包工具与 CLI 封装
│   └── tool_inventory.json # 已验证工具的机读清单
├── scripts/
│   └── install_deps.sh     # 幂等的 WSL/Ubuntu 与 .venv 依赖安装脚本
├── test_samples/           # 真实固件样本清单与自动化评测脚本
├── docs/
│   ├── API_CONTRACT.md     # 完整 REST 与 SSE API 规范
│   └── TARGET_SPEC.md      # 对标站点审计与三层解密能力矩阵
├── COMPARISON_REPORT.md    # 竞品实测对比与差距分析报告
└── start.sh                # 一键启动脚本
```

---

## 快速开始（WSL / Ubuntu Linux）

### 1. 安装依赖与构建工具链
```bash
./scripts/install_deps.sh
```
该脚本会安装必要的 Ubuntu 解包依赖包、创建 `.venv/` 并安装 `unblob`、`ubi_reader`、`jefferson`、FastAPI/Uvicorn 及加解密库，将原生工具（`sasquatch`、`buffalo-enc`、`dlink-imgdecrypt` 等）编译到 `tools/bin/`，并生成 `tools/tool_inventory.json`。

### 2. 构建前端（如尚未构建）
```bash
cd frontend
npm install
npm run build
cd ..
```

### 3. 一键启动服务
```bash
./start.sh
```
启动后在浏览器访问 **`http://127.0.0.1:8000`**（交互式 OpenAPI 文档位于 `http://127.0.0.1:8000/docs`）。

可选环境变量：
- `FDW_HOST`（默认 `127.0.0.1`）
- `FDW_PORT`（默认 `8000`）
- `FDW_MAX_UPLOAD_MB`（默认 `512`）
- `FDW_MAX_RECURSION_DEPTH`（默认 `4`）
- `FDW_PER_TOOL_TIMEOUT_S`（默认 `120`）
- `FDW_TOTAL_TIMEOUT_S`（默认 `300`）

### 开发模式（前端热更新）
在一个终端运行 `./start.sh`（监听 `8000` 端口），在另一个终端执行：
```bash
cd frontend && npm run dev
```
Vite 会自动将 `/api/*` 请求代理到 `http://127.0.0.1:8000`。

---

## 测试与验证

运行后端功能与安全回归测试（覆盖伪加密修复、海康威视解密、配置解密、路径穿越与 Zip Slip 拦截、文件浏览与 MCP 接口）：
```bash
cd backend
PYTHONPATH=. ../.venv/bin/pytest -v tests/test_backend.py
```

对运行中的服务执行真实固件评测套件：
```bash
./.venv/bin/python test_samples/run_benchmark.py
```

---

## 主要 API 一览

完整字段说明请参见 [docs/API_CONTRACT.md](docs/API_CONTRACT.md)：
- `GET /api/health` — 服务状态与已就绪工具数量
- `GET /api/capabilities` — 动态返回伪加密修复、固件解密、配置解密、解包工具及安全限制矩阵
- `POST /api/tasks/upload` — 单文件或批量上传固件
- `GET /api/tasks` / `GET /api/tasks/{id}` — 持久化任务历史与完整分析报告
- `GET /api/tasks/{id}/events` — 实时 SSE 进度与执行日志流
- `GET /api/tasks/{id}/files`（以及 `/preview`、`/download`）— 文件树检索、文本/Hex 在线预览、单文件下载
- `GET /api/tasks/{id}/download-all` / `/download-decrypted` — 安全 ZIP 打包下载与解密产物下载
- `POST /api/config/decrypt` — 多厂商路由器/设备配置文件解密（支持文件上传或 JSON 文本/Base64）
- `GET /api/tasks/{id}/mcp-report` — 面向 AI Agent/MCP 的结构化 JSON 报告
