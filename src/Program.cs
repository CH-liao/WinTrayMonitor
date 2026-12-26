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
[assembly: System.Reflection.AssemblyVersion("1.1.3.0")]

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
        Log("Starting WinTrayMonitor v1.1.3...");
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
/// Collects Windows PDH English counters and filters GPU engines via DXGI.
/// 1. CPU:  \Processor Information(_Total)\% Processor Time (busy time)
/// 2. Disk: \PhysicalDisk(*)\% Idle Time (per-drive % Disk Time estimate for out-of-range idle)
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
    const uint PDH_FMT_NOCAP100 = 0x00008000;

    private IntPtr hQuery = IntPtr.Zero;
    private IntPtr hCpuCounter = IntPtr.Zero;
    private IntPtr hDiskCounter = IntPtr.Zero;
    private IntPtr hDiskTimeCounter = IntPtr.Zero;
    private IntPtr hGpuCounter = IntPtr.Zero;
    private HashSet<string> hardwareGpuLuids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private bool isInitialized = false;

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
            hardwareGpuLuids.Clear();
            Program.Log("DXGI GPU discovery failed: " + ex.Message);
        }
    }

    public bool HasCpuCounter { get { return hCpuCounter != IntPtr.Zero; } }
    public bool HasDiskCounter { get { return hDiskCounter != IntPtr.Zero; } }
    public bool HasGpuCounter { get { return hGpuCounter != IntPtr.Zero; } }

    public bool Init() {
        Dispose();
        try {
            // Discover real hardware GPU LUIDs via DXGI (excludes software renderers and NPU devices)
            DiscoverHardwareGpuLuids();

            if (PdhOpenQuery(null, IntPtr.Zero, out hQuery) != ERROR_SUCCESS) {
                return false;
            }

            IntPtr cpuH;
            if (PdhAddEnglishCounter(hQuery, @"\Processor Information(_Total)\% Processor Time", IntPtr.Zero, out cpuH) == ERROR_SUCCESS) {
                hCpuCounter = cpuH;
            }

            // PhysicalDisk Idle Time across all physical disks
            IntPtr diskH;
            if (PdhAddEnglishCounter(hQuery, @"\PhysicalDisk(*)\% Idle Time", IntPtr.Zero, out diskH) == ERROR_SUCCESS) {
                hDiskCounter = diskH;
            }
            // Collect the fallback in the same query so its interval matches the idle counter.
            if (PdhAddEnglishCounter(hQuery, @"\PhysicalDisk(*)\% Disk Time", IntPtr.Zero, out diskH) == ERROR_SUCCESS) {
                hDiskTimeCounter = diskH;
            }

            // All GPU Engines (3D, Compute, VideoDecode, VideoEncode, Copy, etc.)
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

    public int? GetCpuUsage() {
        if (!HasCpuCounter) return null;
        try {
            uint type;
            PDH_FORMATTED_VALUE val;
            if (PdhGetFormattedCounterValue(hCpuCounter, PDH_FMT_DOUBLE, out type, out val) == ERROR_SUCCESS &&
                IsValidStatus(val.cStatus) && val.doubleValue >= 0 && val.doubleValue <= 100) {
                return ClampPercent(val.doubleValue);
            }
        } catch { }
        return null;
    }

    public int? GetDiskUsage(out bool estimated) {
        estimated = false;
        try {
            const uint format = PDH_FMT_DOUBLE | PDH_FMT_NOCAP100;
            return DiskUsage(ReadCounterArray(hDiskCounter, format), ReadCounterArray(hDiskTimeCounter, format), out estimated);
        } catch {
            return null;
        }
    }

    internal static int? DiskUsage(List<KeyValuePair<string, double>> items,
                                   List<KeyValuePair<string, double>> diskTimes, out bool estimated) {
        double maxActive = -1;
        double maxEstimate = -1;
        foreach (var item in items) {
            if (string.IsNullOrEmpty(item.Key) || item.Key.Equals("_Total", StringComparison.OrdinalIgnoreCase)) continue;
            if (item.Value >= 0 && item.Value <= 100) {
                maxActive = Math.Max(maxActive, 100 - item.Value);
                continue;
            }
            // % Disk Time includes overlapping I/O. Use it only as a marked estimate for this drive.
            foreach (var busy in diskTimes) {
                if (item.Key.Equals(busy.Key, StringComparison.OrdinalIgnoreCase) &&
                    busy.Value >= 0 && !double.IsInfinity(busy.Value)) {
                    maxEstimate = Math.Max(maxEstimate, Math.Min(100, busy.Value));
                }
            }
        }
        estimated = maxEstimate > maxActive;
        double highest = Math.Max(maxActive, maxEstimate);
        return highest < 0 ? (int?)null : ClampPercent(highest);
    }

    public int? GetGpuUsage() {
        try {
            return GpuUsage(ReadCounterArray(hGpuCounter), hardwareGpuLuids);
        } catch {
            return null;
        }
    }

    internal static int? GpuUsage(List<KeyValuePair<string, double>> items, HashSet<string> hardware) {
        if (hardware.Count == 0) return null;
        var totals = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        double maxEngine = -1;
        foreach (var item in items) {
            string key = ExtractGpuEngineKey(item.Key);
            if (item.Value < 0 || key.IndexOf("engtype_neural", StringComparison.OrdinalIgnoreCase) >= 0) continue;
            foreach (string prefix in hardware) {
                if (!key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
                // A matching idle engine is a valid zero. No matching engine means unavailable.
                if (maxEngine < 0) maxEngine = 0;
                if (item.Value == 0) break;
                double prev;
                totals.TryGetValue(key, out prev);
                totals[key] = prev + item.Value;
                maxEngine = Math.Max(maxEngine, totals[key]);
                break;
            }
        }
        return maxEngine < 0 ? (int?)null : ClampPercent(maxEngine);
    }

    private static string ExtractGpuEngineKey(string instanceName) {
        if (string.IsNullOrEmpty(instanceName)) return "unknown";
        int idx = instanceName.IndexOf("_luid_", StringComparison.OrdinalIgnoreCase);
        if (idx >= 0 && idx + 1 < instanceName.Length) {
            return instanceName.Substring(idx + 1);
        }
        return instanceName;
    }

    private static List<KeyValuePair<string, double>> ReadCounterArray(IntPtr hCounter, uint format = PDH_FMT_DOUBLE) {
        List<KeyValuePair<string, double>> result = new List<KeyValuePair<string, double>>();
        if (hCounter == IntPtr.Zero) return result;

        // Retry up to 3 times if dynamic process churn triggers PDH_MORE_DATA between calls
        for (int attempt = 0; attempt < 3; attempt++) {
            uint bufferSize = 0;
            uint itemCount = 0;
            uint status = PdhGetFormattedCounterArray(hCounter, format, ref bufferSize, ref itemCount, IntPtr.Zero);
            if (status != PDH_MORE_DATA && status != ERROR_SUCCESS) {
                return result;
            }
            // Guard against integer overflow or abnormal huge buffer allocation (max 64 MB)
            if (bufferSize == 0 || bufferSize > 67108864 || itemCount == 0) {
                return result;
            }

            IntPtr buffer = Marshal.AllocHGlobal((int)bufferSize);
            try {
                status = PdhGetFormattedCounterArray(hCounter, format, ref bufferSize, ref itemCount, buffer);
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
            hDiskTimeCounter = IntPtr.Zero;
            hGpuCounter = IntPtr.Zero;
            isInitialized = false;
        }
    }
}

internal struct CpuBaseline {
    [DllImport("kernel32.dll")]
    private static extern bool GetSystemTimes(out ulong idle, out ulong kernel, out ulong user);

    [DllImport("kernel32.dll")]
    private static extern ushort GetActiveProcessorGroupCount();

    private ulong previousIdle, previousTotal;
    private bool ready;

    internal int? Read(int? primary) {
        ulong idle, kernel, user;
        // GetSystemTimes covers only the caller's primary processor group.
        if (GetActiveProcessorGroupCount() != 1 || !GetSystemTimes(out idle, out kernel, out user)) {
            ready = false;
            return primary;
        }
        return Sample(primary, idle, kernel + user);
    }

    internal int? Sample(int? primary, ulong idle, ulong total) {
        if (!primary.HasValue && ready && total > previousTotal && idle >= previousIdle) {
            ulong elapsed = total - previousTotal;
            ulong idleDelta = idle - previousIdle;
            if (idleDelta <= elapsed) primary = (int)Math.Round(100.0 * (elapsed - idleDelta) / elapsed);
        }
        // Advance even when PDH succeeds so a fallback covers exactly one interval.
        previousIdle = idle;
        previousTotal = total;
        ready = true;
        return primary;
    }
}

internal sealed class NetworkUsage {
    [DllImport("iphlpapi.dll")]
    private static extern uint GetIfTable2(out IntPtr table);

    [DllImport("iphlpapi.dll")]
    private static extern void FreeMibTable(IntPtr table);

    // MIB_IF_ROW2 from netioapi.h. Keep the full native stride including unused counters.
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct Row {
        public ulong Luid;
        public uint Index;
        public Guid Id;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string Alias;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 257)] public string Description;
        public uint AddressLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 64)] public byte[] CurrentAndPermanentAddresses;
        public uint Mtu;
        public NetworkInterfaceType Type;
        public uint TunnelType, MediaType, PhysicalMedium, AccessType, DirectionType;
        public byte Flags;
        public OperationalStatus Status;
        public uint AdminStatus, MediaConnectState;
        public Guid NetworkGuid;
        public uint ConnectionType;
        public ulong TransmitSpeed, ReceiveSpeed, InOctets;
        public ulong InUnicast, InNonUnicast, InDiscards, InErrors, InUnknown, InUnicastBytes, InMulticastBytes, InBroadcastBytes;
        public ulong OutOctets, OutUnicast, OutNonUnicast, OutDiscards, OutErrors, OutUnicastBytes, OutMulticastBytes, OutBroadcastBytes, OutQueue;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Table {
        public uint Count;
        public Row First;
    }

    private static readonly int FirstRow = Marshal.OffsetOf(typeof(Table), "First").ToInt32();
    private static readonly int RowSize = Marshal.SizeOf(typeof(Row));
    private Dictionary<ulong, Row> previous = new Dictionary<ulong, Row>();
    private long previousTime;

    internal int? Read() {
        IntPtr table;
        try {
            if (GetIfTable2(out table) != 0 || table == IntPtr.Zero) return null;
            try {
                int count = Marshal.ReadInt32(table);
                Row[] rows = new Row[count];
                for (int i = 0; i < count; i++) {
                    IntPtr address = IntPtr.Add(table, checked(FirstRow + i * RowSize));
                    rows[i] = (Row)Marshal.PtrToStructure(address, typeof(Row));
                }
                return Sample(rows, Stopwatch.GetTimestamp());
            } finally {
                FreeMibTable(table);
            }
        } catch {
            return null;
        }
    }

    internal int? Sample(Row[] rows, long now) {
        if (rows == null) return null;
        double elapsed = (now - previousTime) / (double)Stopwatch.Frequency;
        var next = new Dictionary<ulong, Row>();
        double maximum = -1;
        foreach (Row row in rows) {
            // HardwareInterface set, FilterInterface clear. Never substitute virtual interfaces.
            if ((row.Flags & 3) != 1 || row.Status != OperationalStatus.Up ||
                row.ReceiveSpeed == 0 || row.ReceiveSpeed == ulong.MaxValue) continue;
            if (row.Type != NetworkInterfaceType.Wireless80211 && row.Type != NetworkInterfaceType.Ethernet &&
                row.Type != NetworkInterfaceType.GigabitEthernet && row.Type != NetworkInterfaceType.FastEthernetT &&
                row.Type != NetworkInterfaceType.FastEthernetFx) continue;

            next[row.Luid] = row;
            Row prior;
            if (elapsed <= 0.05 || !previous.TryGetValue(row.Luid, out prior) ||
                row.InOctets < prior.InOctets || row.OutOctets < prior.OutOctets) continue;
            double bytes = (double)(row.InOctets - prior.InOctets) + (row.OutOctets - prior.OutOctets);
            maximum = Math.Max(maximum, bytes * 800.0 / elapsed / row.ReceiveSpeed);
        }
        // Commit the timestamp and counters together, only after a complete read.
        previous = next;
        previousTime = now;
        return maximum < 0 ? (int?)null : (int)Math.Round(Math.Min(100, maximum));
    }
}

public class TrayMonitorApp : ApplicationContext {
    private const string SettingsRegPath = @"Software\WinTrayMonitor";
    private const string StartupValueName = "WinTrayMonitor";

    private NotifyIcon notifyIcon;
    private ContextMenuStrip trayMenu;
    private Font boldMenuFont;
    private System.Windows.Forms.Timer updateTimer;
    private SystemPdhMonitor pdhMonitor;
    private CpuBaseline cpuBaseline;
    private NetworkUsage network;
    private int tickCount;
    private int? lastCpu, lastMem, lastDisk, lastNet, lastGpu;
    private bool diskEstimated;

    // Water level display mode: 0=CPU, 1=Memory, 2=GPU, 3=Max
    private int displayMode = 0;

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

    public TrayMonitorApp() {
        Program.Log("TrayMonitorApp initializing...");
        LoadSettings();
        InitializeTray();
        InitializeMetrics();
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
            Program.Log("System resumed, resetting metric baselines.");
            try {
                InitializeMetrics();
                RenderTrayVisuals();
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
        Application.Exit();
    }

    private void InitializeMetrics() {
        if (pdhMonitor == null) pdhMonitor = new SystemPdhMonitor();
        pdhMonitor.Init();
        cpuBaseline = new CpuBaseline();
        cpuBaseline.Read(null);
        network = new NetworkUsage();
        network.Read();
        lastCpu = lastDisk = lastGpu = lastNet = null;
        diskEstimated = false;
        lastMem = GetMemoryUsage();
    }

    private void UpdateMetrics(object sender, EventArgs e) {
        bool collected = pdhMonitor.Collect();
        int? primaryCpu = collected ? pdhMonitor.GetCpuUsage() : null;
        lastCpu = cpuBaseline.Read(primaryCpu);
        lastMem = GetMemoryUsage();
        diskEstimated = false;
        lastDisk = collected ? pdhMonitor.GetDiskUsage(out diskEstimated) : null;
        lastNet = network.Read();
        lastGpu = collected ? pdhMonitor.GetGpuUsage() : null;

        RenderTrayVisuals();

        tickCount++;
        if (tickCount == 1) {
            Program.Log("First metrics sample -> " + MetricsText().Replace("\n", ", "));
        }
        if (tickCount % 30 == 0) {
            if (!primaryCpu.HasValue || !lastDisk.HasValue || !lastGpu.HasValue) {
                pdhMonitor.Init();
            }
            try { EmptyWorkingSet(Process.GetCurrentProcess().Handle); } catch { }
        }
    }

    private void RenderTrayVisuals() {
        if (notifyIcon == null) return;

        int targetPercent = lastCpu ?? -1;
        if (displayMode == 1) targetPercent = lastMem ?? -1;
        else if (displayMode == 2) targetPercent = lastGpu ?? -1;
        else if (displayMode == 3) targetPercent = Math.Max(targetPercent, Math.Max(lastMem ?? -1, lastGpu ?? -1));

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

        notifyIcon.Text = MetricsText();
    }

    internal static string FormatPercent(int? value, bool estimated = false) {
        return value.HasValue ? (estimated ? "~" : "") + value.Value + "%" : "N/A";
    }

    private string MetricsText() {
        return string.Format("CPU: {0}\nMemory: {1}\nDisk: {2}\nNetwork: {3}\nGPU: {4}",
            FormatPercent(lastCpu), FormatPercent(lastMem), FormatPercent(lastDisk, diskEstimated),
            FormatPercent(lastNet), FormatPercent(lastGpu));
    }

    private int? GetMemoryUsage() {
        MEMORYSTATUSEX mem = new MEMORYSTATUSEX();
        mem.dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX));
        return GlobalMemoryStatusEx(ref mem) ? (int)mem.dwMemoryLoad : (int?)null;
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

                if (percent < 0) {
                    g.FillRectangle(Brushes.Silver, 9, 14, 14, 4);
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
