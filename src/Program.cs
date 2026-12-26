using System;
using System.Collections.Generic;
using System.IO;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;
using System.Runtime.InteropServices;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Threading;
using Microsoft.Win32;

// Enforce loading all native P/Invoke DLLs (pdh.dll, dxgi.dll, psapi.dll, etc.) strictly from System32
// to prevent DLL Search Order Hijacking (CWE-427) when launched from untrusted folders like Downloads.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

public class Program {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetDefaultDllDirectories(uint DirectoryFlags);

    const uint LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800;

    private static Mutex singleMutex;
    private static readonly object logLock = new object();

    [STAThread]
    public static void Main() {
        // Lock process-wide native DLL search order strictly to System32 to block indirect DLL hijacking (CWE-427)
        try {
            if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            }
        } catch (Exception ex) {
            Log("Startup aborted: could not restrict DLL search to System32. " + ex.Message);
            Environment.ExitCode = 1;
            return;
        }

        bool createdNew = false;
        try {
            // Use Local\ session namespace instead of Global\ to avoid cross-user DoS / ACL collision (CWE-276)
            singleMutex = new Mutex(true, "Local\\WinTrayMonitor_SingleInstance_Mutex", out createdNew);
        } catch (UnauthorizedAccessException) {
            return;
        }
        if (!createdNew) {
            return;
        }

        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (s, e) => Log("ThreadException: " + e.Exception.ToString());
        AppDomain.CurrentDomain.UnhandledException += (s, e) => Log("Unhandled: " + e.ExceptionObject.ToString());

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Log("Starting WinTrayMonitor v1.1.1...");
        Application.Run(new TrayMonitorApp());
        Log("Application.Run exited normally.");
    }

    public static void Log(string msg) {
        lock (logLock) {
            try {
                // Store logs under user-private %LOCALAPPDATA%\WinTrayMonitor so the app works from read-only folders
                // (e.g., Program Files) and avoids writing into shared/untrusted directories like Downloads.
                string logDir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "WinTrayMonitor");
                if (!Directory.Exists(logDir)) {
                    Directory.CreateDirectory(logDir);
                }
                string file = Path.Combine(logDir, "app.log");
                // O(1) memory-safe log rotation (> 256 KB -> rotate to app.log.old) to prevent race/OOM (CWE-362/400)
                if (File.Exists(file)) {
                    FileInfo fi = new FileInfo(file);
                    if (fi.Length > 262144) {
                        string backup = file + ".old";
                        if (File.Exists(backup)) {
                            File.Delete(backup);
                        }
                        File.Move(file, backup);
                    }
                }
                File.AppendAllText(file, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " | " + msg + Environment.NewLine);
            } catch { }
        }
    }
}

/// <summary>
/// Collects Task-Manager-accurate real-time metrics via Windows PDH English Counters &amp; DXGI:
/// 1. CPU:  \Processor Information(_Total)\% Processor Utility (frequency-scaled, matches Windows 10/11 Task Manager)
/// 2. Disk: \PhysicalDisk(*)\% Idle Time (max active time across physical disks, excluding _Total)
/// 3. GPU:  \GPU Engine(*)\Utilization Percentage (all engines: 3D, Compute, VideoDecode, VideoEncode, Copy;
///          filtered to real hardware GPUs via DXGI LUIDs, excluding software WARP and Neural/NPU engines)
/// </summary>
public class SystemPdhMonitor : IDisposable {
    [DllImport("pdh.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern uint PdhOpenQuery(string szDataSource, IntPtr dwUserData, out IntPtr phQuery);

    [DllImport("pdh.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern uint PdhAddEnglishCounter(IntPtr hQuery, string szFullCounterPath, IntPtr dwUserData, out IntPtr phCounter);

    [DllImport("pdh.dll", SetLastError = true)]
    static extern uint PdhCollectQueryData(IntPtr hQuery);

    [DllImport("pdh.dll", SetLastError = true)]
    static extern uint PdhGetFormattedCounterValue(
        IntPtr hCounter,
        uint dwFormat,
        out uint lpdwType,
        out PDH_FORMATTED_VALUE pValue);

    [DllImport("pdh.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern uint PdhGetFormattedCounterArray(
        IntPtr hCounter,
        uint dwFormat,
        ref uint lpdwBufferSize,
        ref uint lpdwItemCount,
        IntPtr itemBuffer);

    [DllImport("pdh.dll", SetLastError = true)]
    static extern uint PdhCloseQuery(IntPtr hQuery);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct PDH_FMT_COUNTER_ITEM {
        public IntPtr szName;
        public PDH_FORMATTED_VALUE FmtValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct PDH_FORMATTED_VALUE {
        public uint cStatus;
        public double doubleValue;
    }

    [DllImport("dxgi.dll")]
    static extern int CreateDXGIFactory1(ref Guid riid, out IntPtr ppFactory);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct DXGI_ADAPTER_DESC1 {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string Description;
        public uint VendorId;
        public uint DeviceId;
        public uint SubSysId;
        public uint Revision;
        public UIntPtr DedicatedVideoMemory;
        public UIntPtr DedicatedSystemMemory;
        public UIntPtr SharedSystemMemory;
        public uint AdapterLuidLow;
        public int AdapterLuidHigh;
        public uint Flags;
    }

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int EnumAdapters1Delegate(IntPtr thisPtr, uint adapter, out IntPtr ppAdapter);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate int GetDesc1Delegate(IntPtr thisPtr, out DXGI_ADAPTER_DESC1 pDesc);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate uint ReleaseDelegate(IntPtr thisPtr);

    const uint DXGI_ADAPTER_FLAG_SOFTWARE = 2;
    const uint ERROR_SUCCESS = 0x00000000;
    const uint PDH_MORE_DATA = 0x800007D2;
    const uint PDH_CSTATUS_VALID_DATA = 0x00000000;
    const uint PDH_CSTATUS_NEW_DATA = 0x00000001;
    const uint PDH_FMT_DOUBLE = 0x00000200;

    private IntPtr hQuery = IntPtr.Zero;
    private IntPtr hCpuCounter = IntPtr.Zero;
    private IntPtr hDiskCounter = IntPtr.Zero;
    private IntPtr hGpuCounter = IntPtr.Zero;
    private HashSet<string> hardwareGpuLuids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private bool isInitialized = false;

    public void RefreshHardwareGpuLuids() {
        DiscoverHardwareGpuLuids();
    }

    private void DiscoverHardwareGpuLuids() {
        hardwareGpuLuids.Clear();
        try {
            Guid iidFactory1 = new Guid("770aae78-f26f-4dba-a829-253c83d1b387");
            IntPtr factory;
            if (CreateDXGIFactory1(ref iidFactory1, out factory) != 0 || factory == IntPtr.Zero) {
                return;
            }
            IntPtr factoryVtbl = Marshal.ReadIntPtr(factory);
            if (factoryVtbl == IntPtr.Zero) return;
            EnumAdapters1Delegate enumAdapters1 = (EnumAdapters1Delegate)Marshal.GetDelegateForFunctionPointer(
                Marshal.ReadIntPtr(factoryVtbl, 12 * IntPtr.Size), typeof(EnumAdapters1Delegate));
            ReleaseDelegate releaseFactory = (ReleaseDelegate)Marshal.GetDelegateForFunctionPointer(
                Marshal.ReadIntPtr(factoryVtbl, 2 * IntPtr.Size), typeof(ReleaseDelegate));

            try {
                for (uint i = 0; ; i++) {
                    IntPtr adapter;
                    if (enumAdapters1(factory, i, out adapter) != 0 || adapter == IntPtr.Zero) {
                        break;
                    }
                    IntPtr adapterVtbl = Marshal.ReadIntPtr(adapter);
                    if (adapterVtbl == IntPtr.Zero) break;
                    GetDesc1Delegate getDesc1 = (GetDesc1Delegate)Marshal.GetDelegateForFunctionPointer(
                        Marshal.ReadIntPtr(adapterVtbl, 10 * IntPtr.Size), typeof(GetDesc1Delegate));
                    ReleaseDelegate releaseAdapter = (ReleaseDelegate)Marshal.GetDelegateForFunctionPointer(
                        Marshal.ReadIntPtr(adapterVtbl, 2 * IntPtr.Size), typeof(ReleaseDelegate));

                    try {
                        DXGI_ADAPTER_DESC1 desc;
                        if (getDesc1(adapter, out desc) == 0) {
                            bool isSoftware = (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0;
                            string luidTag = string.Format("luid_0x{0:X8}_0x{1:X8}_", (uint)desc.AdapterLuidHigh, desc.AdapterLuidLow);
                            if (!isSoftware) {
                                hardwareGpuLuids.Add(luidTag);
                                Program.Log(string.Format("DXGI Hardware GPU registered: {0} ({1})", desc.Description, luidTag.TrimEnd('_')));
                            }
                        }
                    } finally {
                        releaseAdapter(adapter);
                    }
                }
            } finally {
                releaseFactory(factory);
            }
        } catch (Exception ex) {
            Program.Log("DXGI GPU discovery warning (will fallback to non-neural engines): " + ex.Message);
        }
    }

    public bool HasCpuCounter { get { return hCpuCounter != IntPtr.Zero; } }
    public bool HasDiskCounter { get { return hDiskCounter != IntPtr.Zero; } }
    public bool HasGpuCounter { get { return hGpuCounter != IntPtr.Zero; } }

    public bool Init() {
        try {
            // Discover real hardware GPU LUIDs via DXGI (excludes software renderers and NPU devices)
            DiscoverHardwareGpuLuids();

            if (PdhOpenQuery(null, IntPtr.Zero, out hQuery) != ERROR_SUCCESS) {
                return false;
            }

            // 1. CPU Processor Utility (matches Windows 10/11 Task Manager)
            IntPtr cpuH;
            if (PdhAddEnglishCounter(hQuery, @"\Processor Information(_Total)\% Processor Utility", IntPtr.Zero, out cpuH) == ERROR_SUCCESS) {
                hCpuCounter = cpuH;
            }

            // 2. PhysicalDisk Idle Time across all physical disks
            IntPtr diskH;
            if (PdhAddEnglishCounter(hQuery, @"\PhysicalDisk(*)\% Idle Time", IntPtr.Zero, out diskH) == ERROR_SUCCESS) {
                hDiskCounter = diskH;
            }

            // 3. All GPU Engines (3D, Compute, VideoDecode, VideoEncode, Copy, etc.)
            IntPtr gpuH;
            if (PdhAddEnglishCounter(hQuery, @"\GPU Engine(*)\Utilization Percentage", IntPtr.Zero, out gpuH) == ERROR_SUCCESS) {
                hGpuCounter = gpuH;
            }

            // Establish initial baseline sample for rate/delta counters
            PdhCollectQueryData(hQuery);
            isInitialized = true;
            Program.Log(string.Format("SystemPdhMonitor init: CPU={0}, Disk={1}, GPU={2}", HasCpuCounter, HasDiskCounter, HasGpuCounter));
            return true;
        } catch (Exception ex) {
            Program.Log("SystemPdhMonitor Init Error: " + ex.Message);
            return false;
        }
    }

    public bool Collect() {
        if (!isInitialized || hQuery == IntPtr.Zero) return false;
        try {
            return PdhCollectQueryData(hQuery) == ERROR_SUCCESS;
        } catch {
            return false;
        }
    }

    public bool TryGetCpuUtility(out int percent) {
        percent = 0;
        if (hCpuCounter == IntPtr.Zero) return false;
        try {
            uint type;
            PDH_FORMATTED_VALUE val;
            if (PdhGetFormattedCounterValue(hCpuCounter, PDH_FMT_DOUBLE, out type, out val) == ERROR_SUCCESS) {
                if (IsValidStatus(val.cStatus) && !double.IsNaN(val.doubleValue) && !double.IsInfinity(val.doubleValue)) {
                    percent = ClampPercent(val.doubleValue);
                    return true;
                }
            }
        } catch { }
        return false;
    }

    public bool TryGetDiskUsage(out int percent) {
        percent = 0;
        if (hDiskCounter == IntPtr.Zero) return false;
        try {
            List<KeyValuePair<string, double>> items = ReadCounterArray(hDiskCounter);
            if (items.Count == 0) return false;

            bool foundPhysical = false;
            double maxActive = 0.0;
            double totalFallback = 0.0;
            bool hasTotal = false;

            for (int i = 0; i < items.Count; i++) {
                string name = items[i].Key;
                double idle = items[i].Value;
                double active = 100.0 - idle;
                if (active < 0.0) active = 0.0;
                if (active > 100.0) active = 100.0;

                if (string.Equals(name, "_Total", StringComparison.OrdinalIgnoreCase)) {
                    totalFallback = active;
                    hasTotal = true;
                    continue;
                }

                foundPhysical = true;
                if (active > maxActive) maxActive = active;
            }

            if (foundPhysical) {
                percent = ClampPercent(maxActive);
                return true;
            }
            if (hasTotal) {
                percent = ClampPercent(totalFallback);
                return true;
            }
        } catch { }
        return false;
    }

    public int GetGpuUsage() {
        if (hGpuCounter == IntPtr.Zero) return 0;
        try {
            List<KeyValuePair<string, double>> items = ReadCounterArray(hGpuCounter);
            if (items.Count == 0) return 0;

            // Aggregate utilization per physical GPU engine across all PIDs, filtering out software adapters and NPUs
            Dictionary<string, double> engineTotals = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < items.Count; i++) {
                double val = items[i].Value;
                if (val <= 0.0) continue;

                string engineKey = ExtractGpuEngineKey(items[i].Key);

                // Exclude Neural/NPU engines (reported separately as NPU in Windows 11 Task Manager)
                if (engineKey.IndexOf("engtype_neural", StringComparison.OrdinalIgnoreCase) >= 0) {
                    continue;
                }

                // Restrict to verified DXGI hardware GPUs when available
                if (hardwareGpuLuids.Count > 0 && !IsHardwareGpuEngine(engineKey)) {
                    continue;
                }

                double prev;
                if (engineTotals.TryGetValue(engineKey, out prev)) {
                    engineTotals[engineKey] = prev + val;
                } else {
                    engineTotals[engineKey] = val;
                }
            }

            // Match Windows Task Manager: overall GPU utilization is the maximum across all hardware engines
            double maxEngineUsage = 0.0;
            foreach (KeyValuePair<string, double> kv in engineTotals) {
                if (kv.Value > maxEngineUsage) {
                    maxEngineUsage = kv.Value;
                }
            }

            return ClampPercent(maxEngineUsage);
        } catch {
            return 0;
        }
    }

    private bool IsHardwareGpuEngine(string engineKey) {
        foreach (string luidPrefix in hardwareGpuLuids) {
            if (engineKey.StartsWith(luidPrefix, StringComparison.OrdinalIgnoreCase)) {
                return true;
            }
        }
        return false;
    }

    private static string ExtractGpuEngineKey(string instanceName) {
        if (string.IsNullOrEmpty(instanceName)) return "unknown";
        int idx = instanceName.IndexOf("_luid_", StringComparison.OrdinalIgnoreCase);
        if (idx >= 0 && idx + 1 < instanceName.Length) {
            return instanceName.Substring(idx + 1);
        }
        return instanceName;
    }

    private static List<KeyValuePair<string, double>> ReadCounterArray(IntPtr hCounter) {
        List<KeyValuePair<string, double>> result = new List<KeyValuePair<string, double>>();
        if (hCounter == IntPtr.Zero) return result;

        // Retry up to 3 times if dynamic process churn triggers PDH_MORE_DATA between calls
        for (int attempt = 0; attempt < 3; attempt++) {
            uint bufferSize = 0;
            uint itemCount = 0;
            uint status = PdhGetFormattedCounterArray(hCounter, PDH_FMT_DOUBLE, ref bufferSize, ref itemCount, IntPtr.Zero);
            if (status != PDH_MORE_DATA && status != ERROR_SUCCESS) {
                return result;
            }
            // Guard against integer overflow or abnormal huge buffer allocation (max 64 MB)
            if (bufferSize == 0 || bufferSize > 67108864 || itemCount == 0) {
                return result;
            }

            IntPtr buffer = Marshal.AllocHGlobal((int)bufferSize);
            try {
                status = PdhGetFormattedCounterArray(hCounter, PDH_FMT_DOUBLE, ref bufferSize, ref itemCount, buffer);
                if (status == PDH_MORE_DATA) {
                    continue;
                }
                if (status == ERROR_SUCCESS) {
                    int itemSize = Marshal.SizeOf(typeof(PDH_FMT_COUNTER_ITEM));
                    if ((long)itemCount * (long)itemSize > (long)bufferSize) {
                        return result;
                    }
                    long baseAddr = buffer.ToInt64();
                    for (uint i = 0; i < itemCount; i++) {
                        IntPtr ptr = new IntPtr(baseAddr + (long)i * itemSize);
                        PDH_FMT_COUNTER_ITEM item = (PDH_FMT_COUNTER_ITEM)Marshal.PtrToStructure(ptr, typeof(PDH_FMT_COUNTER_ITEM));
                        if (IsValidStatus(item.FmtValue.cStatus) && !double.IsNaN(item.FmtValue.doubleValue) && !double.IsInfinity(item.FmtValue.doubleValue)) {
                            string name = item.szName != IntPtr.Zero ? Marshal.PtrToStringUni(item.szName) : "";
                            result.Add(new KeyValuePair<string, double>(name, item.FmtValue.doubleValue));
                        }
                    }
                    return result;
                }
                return result;
            } finally {
                Marshal.FreeHGlobal(buffer);
            }
        }
        return result;
    }

    private static bool IsValidStatus(uint status) {
        return status == PDH_CSTATUS_VALID_DATA || status == PDH_CSTATUS_NEW_DATA;
    }

    private static int ClampPercent(double val) {
        int pct = (int)Math.Round(val);
        if (pct < 0) return 0;
        if (pct > 100) return 100;
        return pct;
    }

    public void Dispose() {
        if (hQuery != IntPtr.Zero) {
            try { PdhCloseQuery(hQuery); } catch { }
            hQuery = IntPtr.Zero;
            hCpuCounter = IntPtr.Zero;
            hDiskCounter = IntPtr.Zero;
            hGpuCounter = IntPtr.Zero;
            isInitialized = false;
        }
    }
}

public class TrayMonitorApp : ApplicationContext {
    private const string SettingsRegPath = @"Software\WinTrayMonitor";
    private const string StartupValueName = "WinTrayMonitor";

    private NotifyIcon notifyIcon;
    private ContextMenuStrip trayMenu;
    private Font boldMenuFont;
    private System.Windows.Forms.Timer updateTimer;
    private PerformanceCounter fallbackDiskCounter;
    private SystemPdhMonitor pdhMonitor;

    // Per-NIC byte tracking with monotonic Stopwatch (immune to system clock adjustments)
    private Dictionary<string, long> prevNicBytes = new Dictionary<string, long>();
    private Stopwatch netStopwatch = new Stopwatch();
    private int tickCount = 0;

    // Cached metrics from the latest full 1-second interval for glitch-free UI mode switches
    private int lastCpu = 0;
    private int lastMem = 0;
    private int lastDisk = 0;
    private int lastNet = 0;
    private int lastGpu = 0;

    // Water level display mode: 0=CPU, 1=Memory, 2=GPU, 3=Max
    private int displayMode = 0;

    private static readonly string[] VirtualNicKeywords = new string[] {
        "virtual", "vmware", "virtualbox", "hyper-v", "wsl", "wireguard",
        "teredo", "radmin", "tap-", "wintun", "vpn", "loopback", "pseudo",
        "bluetooth", "zerotier", "tailscale", "hamachi", "npcap", "isatap", "kernel debug"
    };

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetSystemTimes(out System.Runtime.InteropServices.ComTypes.FILETIME idleTime,
                                     out System.Runtime.InteropServices.ComTypes.FILETIME kernelTime,
                                     out System.Runtime.InteropServices.ComTypes.FILETIME userTime);

    [StructLayout(LayoutKind.Sequential)]
    struct MEMORYSTATUSEX {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    static extern bool DestroyIcon(IntPtr handle);

    [DllImport("psapi.dll")]
    static extern int EmptyWorkingSet(IntPtr hwProc);

    private ulong prevIdleTime = 0;
    private ulong prevKernelTime = 0;
    private ulong prevUserTime = 0;

    public TrayMonitorApp() {
        Program.Log("TrayMonitorApp initializing...");
        LoadSettings();
        InitializeTray();
        InitializeMetrics();

        // Render initial tray icon cleanly before the first full 1-second delta window completes
        lastMem = GetMemoryUsage();
        RenderTrayVisuals();

        SystemEvents.PowerModeChanged += OnPowerModeChanged;

        updateTimer = new System.Windows.Forms.Timer();
        updateTimer.Interval = 1000;
        updateTimer.Tick += UpdateMetrics;
        updateTimer.Start();

        try { EmptyWorkingSet(Process.GetCurrentProcess().Handle); } catch { }
        Program.Log("TrayMonitorApp initialized successfully.");
    }

    private void OnPowerModeChanged(object sender, PowerModeChangedEventArgs e) {
        if (e.Mode == PowerModes.Resume) {
            Program.Log("System resumed from sleep/hibernate; refreshing GPU LUIDs and network baseline...");
            try {
                if (pdhMonitor != null) {
                    pdhMonitor.RefreshHardwareGpuLuids();
                    pdhMonitor.Collect();
                }
                InitializeNetworkBaseline();
            } catch (Exception ex) {
                Program.Log("Resume refresh warning: " + ex.Message);
            }
        }
    }

    private void LoadSettings() {
        try {
            using (var key = Registry.CurrentUser.OpenSubKey(SettingsRegPath)) {
                if (key != null) {
                    object val = key.GetValue("DisplayMode");
                    if (val != null) {
                        int parsed = Convert.ToInt32(val);
                        // Validate registry input strictly within allowed modes [0..3] (CWE-20)
                        displayMode = (parsed >= 0 && parsed <= 3) ? parsed : 0;
                    }
                }
            }
        } catch {
            displayMode = 0;
        }
    }

    private void SaveSettings() {
        try {
            using (var key = Registry.CurrentUser.CreateSubKey(SettingsRegPath)) {
                if (key != null) {
                    key.SetValue("DisplayMode", displayMode, RegistryValueKind.DWord);
                }
            }
        } catch { }
    }

    private void InitializeTray() {
        notifyIcon = new NotifyIcon();
        notifyIcon.Visible = true;
        notifyIcon.Text = "WinTrayMonitor";

        trayMenu = new ContextMenuStrip();
        var itemTaskmgr = trayMenu.Items.Add("工作管理員 (Task Manager)", null, (s, e) => {
            LaunchTaskManager();
        });
        boldMenuFont = new Font(itemTaskmgr.Font, FontStyle.Bold);
        itemTaskmgr.Font = boldMenuFont;

        trayMenu.Items.Add(new ToolStripSeparator());

        // Submenu: Water Level Indicator Selection
        var modeMenu = new ToolStripMenuItem("藍色水位監控指標 (Water Level Indicator)");
        var mCpu = new ToolStripMenuItem("CPU 使用率 (CPU)") { Checked = (displayMode == 0) };
        var mMem = new ToolStripMenuItem("記憶體使用率 (Memory)") { Checked = (displayMode == 1) };
        var mGpu = new ToolStripMenuItem("顯示卡使用率 (GPU)") { Checked = (displayMode == 2) };
        var mMax = new ToolStripMenuItem("綜合最高負載 (Auto Max: CPU/RAM/GPU)") { Checked = (displayMode == 3) };

        Action uncheckAll = () => {
            mCpu.Checked = false;
            mMem.Checked = false;
            mGpu.Checked = false;
            mMax.Checked = false;
        };

        mCpu.Click += (s, e) => { uncheckAll(); mCpu.Checked = true; displayMode = 0; SaveSettings(); RenderTrayVisuals(); };
        mMem.Click += (s, e) => { uncheckAll(); mMem.Checked = true; displayMode = 1; SaveSettings(); RenderTrayVisuals(); };
        mGpu.Click += (s, e) => { uncheckAll(); mGpu.Checked = true; displayMode = 2; SaveSettings(); RenderTrayVisuals(); };
        mMax.Click += (s, e) => { uncheckAll(); mMax.Checked = true; displayMode = 3; SaveSettings(); RenderTrayVisuals(); };

        modeMenu.DropDownItems.Add(mCpu);
        modeMenu.DropDownItems.Add(mMem);
        modeMenu.DropDownItems.Add(mGpu);
        modeMenu.DropDownItems.Add(mMax);
        trayMenu.Items.Add(modeMenu);

        trayMenu.Items.Add(new ToolStripSeparator());

        bool autoStart = false;
        try {
            using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", false)) {
                autoStart = key != null && key.GetValue(StartupValueName) != null;
            }
        } catch { }

        var itemAuto = new ToolStripMenuItem("開機自動啟動 (Start on boot)") { Checked = autoStart };
        itemAuto.Click += (s, e) => {
            try {
                bool nextState = !itemAuto.Checked;
                using (var key = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run")) {
                    if (key != null) {
                        if (nextState) {
                            key.SetValue(StartupValueName, "\"" + Application.ExecutablePath + "\"");
                        } else {
                            key.DeleteValue(StartupValueName, false);
                        }
                        itemAuto.Checked = nextState;
                    }
                }
            } catch (Exception ex) {
                Program.Log("Toggle auto-start failed: " + ex.Message);
            }
        };
        trayMenu.Items.Add(itemAuto);

        trayMenu.Items.Add(new ToolStripSeparator());

        trayMenu.Items.Add("結束監控 (Exit)", null, (s, e) => {
            Program.Log("Exit menu item clicked.");
            CleanupAndExit();
        });

        notifyIcon.ContextMenuStrip = trayMenu;
        notifyIcon.DoubleClick += (s, e) => {
            LaunchTaskManager();
        };
    }

    private static void LaunchTaskManager() {
        try {
            // Launch Task Manager strictly from System32 to prevent untrusted search path hijacking (CWE-426)
            string taskmgrPath = Path.Combine(Environment.SystemDirectory, "taskmgr.exe");
            ProcessStartInfo psi = new ProcessStartInfo(taskmgrPath);
            psi.UseShellExecute = true;
            Process.Start(psi);
        } catch { }
    }

    private void CleanupAndExit() {
        try { SystemEvents.PowerModeChanged -= OnPowerModeChanged; } catch { }
        try {
            if (updateTimer != null) {
                updateTimer.Stop();
                updateTimer.Dispose();
                updateTimer = null;
            }
        } catch { }
        try {
            if (notifyIcon != null) {
                notifyIcon.Visible = false;
                Icon curIcon = notifyIcon.Icon;
                notifyIcon.Icon = null;
                if (curIcon != null) curIcon.Dispose();
                notifyIcon.Dispose();
                notifyIcon = null;
            }
        } catch { }
        try { if (trayMenu != null) { trayMenu.Dispose(); trayMenu = null; } } catch { }
        try { if (boldMenuFont != null) { boldMenuFont.Dispose(); boldMenuFont = null; } } catch { }
        try { if (pdhMonitor != null) { pdhMonitor.Dispose(); pdhMonitor = null; } } catch { }
        try { if (fallbackDiskCounter != null) { fallbackDiskCounter.Dispose(); fallbackDiskCounter = null; } } catch { }
        Application.Exit();
    }

    private void InitializeMetrics() {
        // Fallback CPU baseline if PDH Processor Utility is unavailable
        System.Runtime.InteropServices.ComTypes.FILETIME idle, kernel, user;
        if (GetSystemTimes(out idle, out kernel, out user)) {
            prevIdleTime = ((ulong)idle.dwHighDateTime << 32) | (uint)idle.dwLowDateTime;
            prevKernelTime = ((ulong)kernel.dwHighDateTime << 32) | (uint)kernel.dwLowDateTime;
            prevUserTime = ((ulong)user.dwHighDateTime << 32) | (uint)user.dwLowDateTime;
        }

        // Unified PDH monitor (CPU Utility / PhysicalDisk / All-Engine Hardware GPU)
        try {
            pdhMonitor = new SystemPdhMonitor();
            pdhMonitor.Init();
        } catch (Exception ex) {
            Program.Log("SystemPdhMonitor exception: " + ex.Message);
        }

        if (pdhMonitor == null || !pdhMonitor.HasDiskCounter) {
            try {
                fallbackDiskCounter = new PerformanceCounter("PhysicalDisk", "% Idle Time", "_Total");
                fallbackDiskCounter.NextValue();
            } catch (Exception ex) {
                Program.Log("Fallback disk counter error: " + ex.Message);
            }
        }

        InitializeNetworkBaseline();
    }

    private void InitializeNetworkBaseline() {
        try {
            netStopwatch.Restart();
            prevNicBytes.Clear();
            List<NetworkInterface> nics = GetMonitoredInterfaces();
            for (int i = 0; i < nics.Count; i++) {
                NetworkInterface ni = nics[i];
                try {
                    IPInterfaceStatistics stats = ni.GetIPStatistics();
                    prevNicBytes[ni.Id] = stats.BytesReceived + stats.BytesSent;
                } catch { }
            }
        } catch (Exception ex) {
            Program.Log("Net init error: " + ex.Message);
        }
    }

    private void UpdateMetrics(object sender, EventArgs e) {
        bool pdhCollected = pdhMonitor != null && pdhMonitor.Collect();

        int cpu;
        if (!(pdhCollected && pdhMonitor.TryGetCpuUtility(out cpu))) {
            cpu = GetFallbackCpuUsage();
        }

        int mem = GetMemoryUsage();

        int disk;
        if (!(pdhCollected && pdhMonitor.TryGetDiskUsage(out disk))) {
            disk = GetFallbackDiskUsage();
        }

        int net = GetNetUsage();
        int gpu = pdhCollected ? pdhMonitor.GetGpuUsage() : 0;

        lastCpu = cpu;
        lastMem = mem;
        lastDisk = disk;
        lastNet = net;
        lastGpu = gpu;

        RenderTrayVisuals();

        tickCount++;
        if (tickCount == 1) {
            Program.Log(string.Format("Verified metrics sample -> CPU: {0}%, Memory: {1}%, Disk: {2}%, Network: {3}%, GPU: {4}%", cpu, mem, disk, net, gpu));
        }

        if (tickCount % 30 == 0) {
            try { EmptyWorkingSet(Process.GetCurrentProcess().Handle); } catch { }
        }
    }

    private void RenderTrayVisuals() {
        if (notifyIcon == null) return;

        int targetPercent = lastCpu;
        if (displayMode == 1) targetPercent = lastMem;
        else if (displayMode == 2) targetPercent = lastGpu;
        else if (displayMode == 3) targetPercent = Math.Max(lastCpu, Math.Max(lastMem, lastGpu));

        IntPtr hIconTemp = IntPtr.Zero;
        try {
            Icon newIcon = CreateIndicatorIcon(targetPercent, out hIconTemp);
            Icon oldIcon = notifyIcon.Icon;
            notifyIcon.Icon = newIcon;
            if (oldIcon != null) {
                oldIcon.Dispose();
            }
        } finally {
            if (hIconTemp != IntPtr.Zero) {
                DestroyIcon(hIconTemp);
            }
        }

        string tip = string.Format("CPU: {0}%\nMemory: {1}%\nDisk: {2}%\nNetwork: {3}%\nGPU: {4}%", lastCpu, lastMem, lastDisk, lastNet, lastGpu);
        if (tip.Length >= 64) tip = tip.Substring(0, 63);
        notifyIcon.Text = tip;
    }

    private int GetFallbackCpuUsage() {
        System.Runtime.InteropServices.ComTypes.FILETIME idle, kernel, user;
        if (!GetSystemTimes(out idle, out kernel, out user)) return 0;

        ulong curIdle = ((ulong)idle.dwHighDateTime << 32) | (uint)idle.dwLowDateTime;
        ulong curKernel = ((ulong)kernel.dwHighDateTime << 32) | (uint)kernel.dwLowDateTime;
        ulong curUser = ((ulong)user.dwHighDateTime << 32) | (uint)user.dwLowDateTime;

        ulong diffIdle = curIdle >= prevIdleTime ? (curIdle - prevIdleTime) : 0;
        ulong diffKernel = curKernel >= prevKernelTime ? (curKernel - prevKernelTime) : 0;
        ulong diffUser = curUser >= prevUserTime ? (curUser - prevUserTime) : 0;

        prevIdleTime = curIdle;
        prevKernelTime = curKernel;
        prevUserTime = curUser;

        ulong total = diffKernel + diffUser;
        if (total == 0) return 0;

        ulong busy = total > diffIdle ? (total - diffIdle) : 0;
        int pct = (int)Math.Round(((double)busy * 100.0) / (double)total);
        return Math.Max(0, Math.Min(100, pct));
    }

    private int GetMemoryUsage() {
        MEMORYSTATUSEX mem = new MEMORYSTATUSEX();
        mem.dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX));
        if (GlobalMemoryStatusEx(ref mem)) {
            return (int)mem.dwMemoryLoad;
        }
        return 0;
    }

    private int GetFallbackDiskUsage() {
        if (fallbackDiskCounter == null) return 0;
        try {
            float val = fallbackDiskCounter.NextValue();
            int active = (int)Math.Round(100.0f - val);
            return Math.Max(0, Math.Min(100, active));
        } catch {
            return 0;
        }
    }

    private List<NetworkInterface> GetMonitoredInterfaces() {
        List<NetworkInterface> physical = new List<NetworkInterface>();
        List<NetworkInterface> fallback = new List<NetworkInterface>();

        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces()) {
            if (ni.OperationalStatus != OperationalStatus.Up) continue;
            if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) {
                continue;
            }
            if (ni.Speed <= 0) continue;

            fallback.Add(ni);
            if (IsPhysicalNetworkInterface(ni)) {
                physical.Add(ni);
            }
        }

        return physical.Count > 0 ? physical : fallback;
    }

    private static bool IsPhysicalNetworkInterface(NetworkInterface ni) {
        if (ni.NetworkInterfaceType != NetworkInterfaceType.Ethernet &&
            ni.NetworkInterfaceType != NetworkInterfaceType.Wireless80211 &&
            ni.NetworkInterfaceType != NetworkInterfaceType.GigabitEthernet &&
            ni.NetworkInterfaceType != NetworkInterfaceType.FastEthernetT &&
            ni.NetworkInterfaceType != NetworkInterfaceType.FastEthernetFx) {
            return false;
        }

        string desc = (ni.Description ?? "").ToLowerInvariant();
        string name = (ni.Name ?? "").ToLowerInvariant();
        for (int i = 0; i < VirtualNicKeywords.Length; i++) {
            string kw = VirtualNicKeywords[i];
            if (desc.Contains(kw) || name.Contains(kw)) {
                return false;
            }
        }
        return true;
    }

    private int GetNetUsage() {
        try {
            double elapsed = netStopwatch.Elapsed.TotalSeconds;
            if (elapsed <= 0.05) return 0;
            netStopwatch.Restart();

            List<NetworkInterface> nics = GetMonitoredInterfaces();
            Dictionary<string, long> nextNicBytes = new Dictionary<string, long>();
            double maxPct = 0.0;

            for (int i = 0; i < nics.Count; i++) {
                NetworkInterface ni = nics[i];
                try {
                    IPInterfaceStatistics stats = ni.GetIPStatistics();
                    long curBytes = stats.BytesReceived + stats.BytesSent;
                    nextNicBytes[ni.Id] = curBytes;

                    long prevBytes;
                    if (prevNicBytes.TryGetValue(ni.Id, out prevBytes)) {
                        long delta = curBytes - prevBytes;
                        if (delta > 0 && ni.Speed > 0) {
                            double bitsPerSec = (delta * 8.0) / elapsed;
                            double pct = (bitsPerSec / (double)ni.Speed) * 100.0;
                            if (pct > maxPct) maxPct = pct;
                        }
                    }
                } catch { }
            }

            prevNicBytes = nextNicBytes;

            int result = (int)Math.Round(maxPct);
            return Math.Max(0, Math.Min(100, result));
        } catch {
            return 0;
        }
    }

    private Icon CreateIndicatorIcon(int percent, out IntPtr hIconOut) {
        int size = 32;
        using (Bitmap bmp = new Bitmap(size, size)) {
            using (Graphics g = Graphics.FromImage(bmp)) {
                g.SmoothingMode = SmoothingMode.None;
                g.PixelOffsetMode = PixelOffsetMode.Half;
                g.Clear(Color.Transparent);

                // Frame dimension: 26x26 inside 32x32 canvas
                int left = 3;
                int top = 3;
                int width = 26;
                int height = 26;
                int right = left + width - 1;
                int bottom = top + height - 1;

                // Inner area background
                Rectangle innerRect = new Rectangle(left + 1, top + 1, width - 2, height - 2);
                using (Brush bgBrush = new SolidBrush(Color.FromArgb(18, 18, 18))) {
                    g.FillRectangle(bgBrush, innerRect);
                }

                // Inner Grid lines (subtle dark grid pattern)
                using (Pen gridPen = new Pen(Color.FromArgb(44, 48, 52), 1)) {
                    for (int x = innerRect.Left + 4; x < innerRect.Right; x += 4) {
                        g.DrawLine(gridPen, x, innerRect.Top, x, innerRect.Bottom - 1);
                    }
                    for (int y = innerRect.Top + 4; y < innerRect.Bottom; y += 4) {
                        g.DrawLine(gridPen, innerRect.Left, y, innerRect.Right - 1, y);
                    }
                }

                // Water fill level calculated dynamically from bottom up
                int fillHeight = (int)Math.Round((percent / 100.0) * innerRect.Height);
                if (percent > 0 && fillHeight == 0) fillHeight = 1; // Minimum 1px when active

                if (fillHeight > 0) {
                    fillHeight = Math.Min(fillHeight, innerRect.Height);
                    int fillTop = innerRect.Bottom - fillHeight;
                    Rectangle fillRect = new Rectangle(innerRect.Left, fillTop, innerRect.Width, fillHeight);

                    // Dynamic color accent: Cyan/Blue (default) or Amber/Orange if critical (>= 90%)
                    Color waterColor = percent >= 90 ? Color.FromArgb(249, 115, 22) : Color.FromArgb(56, 189, 248);
                    Color gridOverlayColor = percent >= 90 ? Color.FromArgb(180, 70, 10) : Color.FromArgb(14, 116, 175);

                    using (Brush fillBrush = new SolidBrush(waterColor)) {
                        g.FillRectangle(fillBrush, fillRect);
                    }

                    // Grid lines across the filled area
                    using (Pen overlayPen = new Pen(gridOverlayColor, 1)) {
                        for (int x = innerRect.Left + 4; x < innerRect.Right; x += 4) {
                            g.DrawLine(overlayPen, x, fillTop, x, innerRect.Bottom - 1);
                        }
                        for (int y = innerRect.Top + 4; y < innerRect.Bottom; y += 4) {
                            if (y >= fillTop) {
                                g.DrawLine(overlayPen, innerRect.Left, y, innerRect.Right - 1, y);
                            }
                        }
                    }
                }

                // Outer 3D/Bevel Frame (matching Windows 11 Task Manager)
                using (Pen darkBorder = new Pen(Color.FromArgb(70, 70, 70), 1)) {
                    g.DrawLine(darkBorder, left, top, right, top);
                    g.DrawLine(darkBorder, left, top, left, bottom);
                }
                using (Pen lightBorder = new Pen(Color.FromArgb(190, 195, 200), 1)) {
                    g.DrawLine(lightBorder, right, top, right, bottom);
                    g.DrawLine(lightBorder, left, bottom, right, bottom);
                }
            }

            hIconOut = bmp.GetHicon();
            Icon icon = (Icon)Icon.FromHandle(hIconOut).Clone();
            return icon;
        }
    }
}
