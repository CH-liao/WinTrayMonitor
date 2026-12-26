# WinTrayMonitor

[![CI Security & Build Check](https://github.com/CH-liao/WinTrayMonitor/actions/workflows/ci.yml/badge.svg)](https://github.com/CH-liao/WinTrayMonitor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A single-file C# tray monitor for Windows 10/11 x64. The icon and tooltip report **CPU, Memory, Disk, Network and GPU** usage about once per second, including GPU compute engines exposed by the driver.

輕量級 Windows 10/11 x64 系統匣監控工具，約每秒更新 CPU、記憶體、磁碟、網路與 GPU 數據。磁碟首次取得有效讀值前顯示「等待資料」，之後若暫時讀不到，會保留上一筆有效數字並標示「未更新」。其他項目缺值時顯示 `N/A`。水位圖示的灰色橫線表示暫時沒有資料。

---

## ✨ Key Features / 核心特色

* **Accurate All-Engine Hardware GPU Monitoring / 全引擎實體 GPU 監控**
  * Sums load across processes for each hardware engine (including 3D, Compute, Decode, Encode and Copy) and reports the busiest engine. See [Microsoft’s GPU reporting model](https://devblogs.microsoft.com/directx/gpus-in-the-task-manager/).
  * Requires GPU Engine counters and a matching DXGI hardware adapter. Software adapters and neural engines are excluded.
* **CPU busy time / CPU 忙碌時間**
  * Uses `\Processor Information(_Total)\% Processor Time` to follow the standard CPU workload metric in [recent Windows 11 Task Manager versions](https://support.microsoft.com/en-us/servicing/os/windows-11/2025/08/august-29-2025-kb5064081-os-build-26100-5074-preview). Different sampling windows and rounding can produce different readings.
  * 對齊新版工作管理員的 CPU 忙碌時間指標。舊版的 CPU Utility 會納入頻率因素，兩者可能不同。
* **Physical disks and network adapters / 實體磁碟與網卡**
  * Disk shows the highest activity among valid physical drives, excluding `_Total`. It displays `等待資料` until the first valid sample. If all drives lack valid readings, the last valid percentage stays visible with `（未更新）` until a fresh sample arrives. This also applies after wake. No disk estimates are used.
  * 磁碟只採用閒置率在 0–100% 內的實體磁碟，顯示其中最高的活動率。若本輪全無有效讀值，例如 `Disk: 4%（未更新）` 表示上次有效讀值為 4%。休眠喚醒後也會標示舊值，直到取得新資料。重新啟動程式後會重新取樣。
  * Uses Windows hardware flags to identify active Wi-Fi and Ethernet adapters. A failed read leaves both the byte counts and their timestamp intact. With no eligible adapter, Network displays `N/A`.
* **Availability / 資料可用性**
  * CPU, memory, network and GPU display `N/A` for missing or warming-up samples. A gray dash marks an unavailable gauge. Auto Max uses the available readings.
  * The monitor resets baselines on resume and periodically retries unavailable performance counters.
* **Configurable Tray Water-Level Icon / 可切換動態水位圖示**
  * Right-click the tray icon to switch the live gauge between **CPU**, **Memory**, **GPU**, or **Auto Max (CPU/RAM/GPU)**.
  * Automatically shifts from cyan-blue to amber-orange when load reaches `>= 90%`.
  * Double-click to launch Windows `Task Manager`.
  * Supports optional **Start on boot** and safe automatic recalibration after sleep/hibernate resume.

---

## 🛠️ How to Build & Run / 編譯與執行方式

The desktop app uses .NET Framework and the Windows system tray. The build script requires the x64 .NET Framework compiler (`Framework64\v4.0.30319\csc.exe`). No third-party SDK or NuGet packages are needed.

```powershell
# 1. Clone the repository
git clone https://github.com/CH-liao/WinTrayMonitor.git
cd WinTrayMonitor

# 2. Build into dist\WinTrayMonitor.exe
powershell -ExecutionPolicy Bypass -File .\build.ps1

# Build and run the command-line regression tests
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Test

# Or build and launch immediately
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Run
```

> Or download the pre-built `WinTrayMonitor.exe` directly from [GitHub Releases](https://github.com/CH-liao/WinTrayMonitor/releases).

---

## 🔒 Security & Privacy / 資安與隱私設計

* **100% Offline & Zero Telemetry**: Never opens any network socket or sends data externally.
* **Defense-in-Depth DLL Hijacking Protection (`CWE-427`)**: Restricts P/Invoke and the process default DLL search to System32. Startup stops if `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` fails.
* **64-bit High-Entropy ASLR & DEP**: Compiled with `/platform:x64 /highentropyva+` and verified in CI (`HIGH_ENTROPY_VA`, `DYNAMIC_BASE`, `NX_COMPAT`, `NO_SEH`).
* **Untrusted Path Protection (`CWE-426`)**: Launches `taskmgr.exe` strictly via `Environment.SystemDirectory` absolute path.
* **Session-Scoped Mutex (`CWE-276`) & Input Validation (`CWE-20`)**: Uses `Local\` namespace for multi-user isolation and validates registry `DisplayMode` strictly within `[0..3]`.
* **Thread-Safe `O(1)` Private Logging (`CWE-362 / 400`)**: Writes lock-protected logs to `%LOCALAPPDATA%\WinTrayMonitor\app.log` with `O(1)` rotation at `256 KB`.
* **CI Releases & SLSA Provenance**: A read-only build job checks the PE flags on a GitHub-hosted `windows-latest` runner. A separate release job verifies the executable's SHA-256 before attesting and publishing it. Verify downloaded builds with `gh attestation verify WinTrayMonitor.exe --repo CH-liao/WinTrayMonitor`.

---

## ⚙️ Architecture & Metric Sources / 監控指標來源對照

| Metric | Windows Data Source | Accuracy Notes |
| :--- | :--- | :--- |
| **CPU** | PDH `\Processor Information(_Total)\% Processor Time` | Busy time. On single-group systems, `GetSystemTimes` tracks each interval for fallback. |
| **Memory** | Win32 `GlobalMemoryStatusEx` | Approximate integer percentage of physical RAM in use. |
| **Disk** | PDH `\PhysicalDisk(*)\% Idle Time` | Highest `100 - idle` across valid physical drives. When none are valid, the previous reading is marked as stale. |
| **Network** | IP Helper `GetIfTable2` and monotonic `Stopwatch` timestamps | Highest per-adapter estimate. Combined receive and transmit bits per second divided by receive link speed, capped at 100%. This measures local link usage, independent of ISP plan speed. |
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
