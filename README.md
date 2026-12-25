# WinTrayMonitor

[![CI Security & Build Check](https://github.com/CH-liao/WinTrayMonitor/actions/workflows/ci.yml/badge.svg)](https://github.com/CH-liao/WinTrayMonitor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An ultra-lightweight (~26 KB), zero-dependency Windows 10/11 system tray performance monitor written in a single C# source file. Displays a live Task-Manager-style tray icon and accurate real-time **CPU, Memory, Disk, Network, and GPU** utilization—including **AI / Compute GPU workloads** (such as `llama.cpp`, Vulkan, CUDA, and PyTorch) that many lightweight tray tools miss.

輕量級（約 26 KB）、零外部依賴的 Windows 10/11 系統匣即時效能監控工具。透過單一 C# 原始檔與系統內建編譯器即可建置，提供仿工作管理員風格的動態水位圖示，並精準監控 **CPU、記憶體、硬碟、網路與全引擎 GPU**（包含跑本地 AI `llama.cpp` / Vulkan / CUDA 時的 `Compute` 運算引擎）。

---

## ✨ Key Features / 核心特色

* **Accurate All-Engine Hardware GPU Monitoring / 全引擎實體 GPU 監控**
  * Queries Windows PDH `\GPU Engine(*)\Utilization Percentage` across **all hardware engines** (`3D`, `Compute`, `VideoDecode`, `VideoEncode`, `Copy`) and takes the maximum engine load—matching Windows 11 Task Manager.
  * Uses **DXGI (`CreateDXGIFactory1` / `EnumAdapters1`)** to whitelist real hardware GPU LUIDs, automatically filtering out **Microsoft Basic Render Driver (WARP)** and **NPU (`engtype_neural`)** accelerators (e.g., Intel AI Boost).
* **Task-Manager-Aligned CPU Utility / 對齊工作管理員的 CPU 監控**
  * Uses `\Processor Information(_Total)\% Processor Utility` to properly account for Turbo Boost and modern hybrid P/E-core frequency scaling (with automatic fallback to `GetSystemTimes`).
* **Physical Disk & Smart Network Filtering / 實體硬碟與智慧網卡過濾**
  * **Disk**: Tracks maximum active utilization (`100 - % Idle Time`) across physical disks rather than diluting load via `_Total`.
  * **Network**: Filters out virtual adapters (WireGuard, Hyper-V/WSL, VMware, VirtualBox, VPNs) so high-speed virtual NICs (e.g., 10–100 Gbps) never crush your real Wi-Fi/Ethernet utilization down to `0%`. Uses a monotonic `Stopwatch` and `GetIPStatistics()` (IPv4 + IPv6).
* **Zero External Dependencies & Ultra-Low Overhead / 零依賴與極致低耗能**
  * Compiles directly with Windows' built-in `.NET Framework 4.x` compiler (`csc.exe`)—no Visual Studio or `.NET SDK` required.
  * Verified **zero GDI / USER / OS handle leaks** and `< 0.1%` CPU usage.
* **Configurable Tray Water-Level Icon / 可切換動態水位圖示**
  * Right-click the tray icon to switch the live gauge between **CPU**, **Memory**, **GPU**, or **Auto Max (CPU/RAM/GPU)**.
  * Automatically shifts from cyan-blue to amber-orange when load reaches `>= 90%`.
  * Double-click to launch Windows `Task Manager`.
  * Supports optional **Start on boot** and safe automatic recalibration after sleep/hibernate resume.

---

## 🛠️ How to Build & Run / 編譯與執行方式

No third-party SDK or NuGet packages needed—Windows 10/11 already includes the compiler!

```powershell
# 1. Clone the repository
git clone https://github.com/CH-liao/WinTrayMonitor.git
cd WinTrayMonitor

# 2. Build into dist\WinTrayMonitor.exe
powershell -ExecutionPolicy Bypass -File .\build.ps1

# Or build and launch immediately
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Run
```

> Or download the pre-built `WinTrayMonitor.exe` directly from [GitHub Releases](https://github.com/CH-liao/WinTrayMonitor/releases).

---

## 🔒 Security & Privacy / 資安與隱私設計

* **100% Offline & Zero Telemetry**: Never opens any network socket or sends data externally.
* **Defense-in-Depth DLL Hijacking Protection (`CWE-427`)**: Enforces both `[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]` and process-wide `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` so neither direct nor indirect native DLL loads can be hijacked from `Downloads`.
* **64-bit High-Entropy ASLR & DEP**: Compiled with `/platform:x64 /highentropyva+` and verified in CI (`HIGH_ENTROPY_VA`, `DYNAMIC_BASE`, `NX_COMPAT`, `NO_SEH`).
* **Untrusted Path Protection (`CWE-426`)**: Launches `taskmgr.exe` strictly via `Environment.SystemDirectory` absolute path.
* **Session-Scoped Mutex (`CWE-276`) & Input Validation (`CWE-20`)**: Uses `Local\` namespace for multi-user isolation and validates registry `DisplayMode` strictly within `[0..3]`.
* **Thread-Safe `O(1)` Private Logging (`CWE-362 / 400`)**: Writes lock-protected logs to `%LOCALAPPDATA%\WinTrayMonitor\app.log` with `O(1)` rotation at `256 KB`.
* **Reproducible CI Releases & SLSA Provenance**: Official releases are compiled on clean GitHub-hosted `windows-latest` runners with Build Provenance Attestation (`gh attestation verify WinTrayMonitor.exe --repo CH-liao/WinTrayMonitor`).

---

## ⚙️ Architecture & Metric Sources / 監控指標來源對照

| Metric | Windows Data Source | Accuracy Notes |
| :--- | :--- | :--- |
| **CPU** | PDH `\Processor Information(_Total)\% Processor Utility` | Matches Windows 10/11 Task Manager frequency-scaled utility (falls back to `GetSystemTimes`). |
| **Memory** | Win32 `GlobalMemoryStatusEx` (`dwMemoryLoad`) | Direct kernel metric used by Task Manager's global memory percentage. |
| **Disk** | PDH `\PhysicalDisk(*)\% Idle Time` (excluding `_Total`) | Reports `max(100 - idle)` across physical drives. |
| **Network** | `NetworkInterface.GetIPStatistics()` + live `Speed` | Excludes virtual/VPN adapters; calculates per-NIC utilization via monotonic `Stopwatch`. |
| **GPU** | PDH `\GPU Engine(*)\Utilization Percentage` + DXGI LUID filter | Aggregates per physical GPU engine across all PIDs, excludes software adapters & NPU, takes `max`. |

---

## 🖱️ Tray Menu Controls / 系統匣右鍵選單

* **工作管理員 (Task Manager)** — Open Windows Task Manager (also triggered by double-clicking the icon).
* **藍色水位監控指標 (Water Level Indicator)** — Choose whether the live taskbar bar tracks `CPU`, `Memory`, `GPU`, or `Auto Max (CPU/RAM/GPU)`.
* **開機自動啟動 (Start on boot)** — Toggle `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
* **結束監控 (Exit)** — Cleanly dispose all PDH/GDI/Tray resources and exit.

---

## 📄 License

Distributed under the [MIT License](LICENSE).
