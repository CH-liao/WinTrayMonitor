using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

internal static class MetricsTests {
    private static void Check(bool ok, string name) {
        if (!ok) throw new Exception(name);
    }

    public static void Main() {
        var cpu = new CpuBaseline();
        Check(cpu.Sample(null, 0, 0) == null, "CPU warmup");
        for (ulong i = 1; i <= 9; i++) {
            Check(cpu.Sample(20, i * 80, i * 100) == 20, "CPU primary");
        }
        Check(cpu.Sample(null, 720, 1000) == 100, "CPU fallback uses only the last interval");
        Check(cpu.Sample(null, 820, 1100) == 0, "idle CPU");
        Check(cpu.Sample(null, 1, 1) == null, "CPU counter reset");

        bool estimated;
        using (var pdh = new SystemPdhMonitor()) {
            Check(!pdh.Collect() && pdh.GetDiskUsage(out estimated) == null && !estimated && pdh.GetGpuUsage() == null, "missing PDH");
        }
        Check(TrayMonitorApp.FormatPercent(null) == "N/A" && TrayMonitorApp.FormatPercent(0) == "0%", "missing vs idle");
        Check(TrayMonitorApp.FormatPercent(1, true) == "~1%" && TrayMonitorApp.FormatPercent(null, true) == "N/A", "estimate label");
        var items = new List<KeyValuePair<string, double>>();
        var times = new List<KeyValuePair<string, double>>();
        items.Add(new KeyValuePair<string, double>("_Total", 40));
        times.Add(new KeyValuePair<string, double>("_Total", 95));
        times.Add(new KeyValuePair<string, double>("1 D:", 80));
        Check(SystemPdhMonitor.DiskUsage(items, times, out estimated) == null && !estimated, "no physical disk sample");
        items.Add(new KeyValuePair<string, double>("0 C:", 134.066));
        Check(SystemPdhMonitor.DiskUsage(items, times, out estimated) == null && !estimated, "no cross-drive fallback");
        times.Add(new KeyValuePair<string, double>("0 C:", double.NaN));
        times.Add(new KeyValuePair<string, double>("0 C:", double.PositiveInfinity));
        times.Add(new KeyValuePair<string, double>("0 C:", -1));
        Check(SystemPdhMonitor.DiskUsage(items, times, out estimated) == null && !estimated, "unusable fallback");
        items.Clear();
        times.Clear();
        items.Add(new KeyValuePair<string, double>("0 C:", 100.0 * 10262654 / 10037815));
        times.Add(new KeyValuePair<string, double>("0 c:", 1.252065));
        Check(SystemPdhMonitor.DiskUsage(items, times, out estimated) == 1 && estimated, "out-of-range idle with concurrent I/O");
        items.Add(new KeyValuePair<string, double>("1 D:", 100));
        Check(SystemPdhMonitor.DiskUsage(items, times, out estimated) == 1 && estimated, "estimate can win");
        times[0] = new KeyValuePair<string, double>("0 C:", 240);
        Check(SystemPdhMonitor.DiskUsage(items, times, out estimated) == 100 && estimated, "concurrent I/O bounded");
        times[0] = new KeyValuePair<string, double>("0 C:", 0);
        Check(SystemPdhMonitor.DiskUsage(items, times, out estimated) == 0 && !estimated, "measured value wins tie");
        items.RemoveAt(1);
        Check(SystemPdhMonitor.DiskUsage(items, times, out estimated) == 0 && estimated, "estimated idle");
        times.Clear();
        Check(SystemPdhMonitor.DiskUsage(items, times, out estimated) == null && !estimated, "no stale estimate");
        items.Clear();
        items.Add(new KeyValuePair<string, double>("0 C:", 100));
        times.Add(new KeyValuePair<string, double>("0 C:", 99));
        Check(SystemPdhMonitor.DiskUsage(items, times, out estimated) == 0 && !estimated, "valid idle overrides queue load");
        items.Add(new KeyValuePair<string, double>("1 D:", 20));
        items.Add(new KeyValuePair<string, double>("2 E:", 105));
        times.Add(new KeyValuePair<string, double>("2 E:", 15));
        Check(SystemPdhMonitor.DiskUsage(items, times, out estimated) == 80 && !estimated, "busiest disk");

        var hardware = new HashSet<string> { "luid_gpu_" };
        items.Clear();
        items.Add(new KeyValuePair<string, double>("pid_1_luid_warp_phys_0_eng_0_engtype_3D", 100));
        items.Add(new KeyValuePair<string, double>("pid_1_luid_gpu_phys_0_eng_2_engtype_neural", 90));
        Check(SystemPdhMonitor.GpuUsage(items, hardware) == null, "no eligible GPU engines");
        items.Add(new KeyValuePair<string, double>("pid_1_luid_gpu_phys_0_eng_1_engtype_3D", 0));
        Check(SystemPdhMonitor.GpuUsage(items, hardware) == 0, "idle GPU");
        items.Add(new KeyValuePair<string, double>("pid_2_luid_gpu_phys_0_eng_0_engtype_compute", 25));
        items.Add(new KeyValuePair<string, double>("pid_3_luid_gpu_phys_0_eng_0_engtype_compute", 40));
        Check(SystemPdhMonitor.GpuUsage(items, hardware) == 65, "sum PIDs per engine");
        hardware.Clear();
        Check(SystemPdhMonitor.GpuUsage(items, hardware) == null, "missing DXGI hardware list");

        Check(Marshal.SizeOf(typeof(NetworkUsage.Row)) == 1352, "MIB_IF_ROW2 size on x64");
        var net = new NetworkUsage();
        var rows = new[] { new NetworkUsage.Row {
            Luid = 1, Flags = 1, Type = NetworkInterfaceType.Ethernet,
            Status = OperationalStatus.Up, ReceiveSpeed = 100000000
        }};
        long second = Stopwatch.Frequency;
        Check(net.Sample(rows, 0) == null, "network warmup");
        rows[0].InOctets = 1250000;
        Check(net.Sample(rows, second) == 10, "10 Mbps on 100 Mbps");
        Check(net.Sample(null, 2 * second) == null, "network read failed");
        rows[0].InOctets = 3750000;
        Check(net.Sample(rows, 3 * second) == 10, "failed read does not double the next rate");
        Check(net.Sample(rows, 4 * second) == 0, "idle network");
        rows[0].InOctets = 0;
        Check(net.Sample(rows, 5 * second) == null, "network counter reset");
        rows[0].Flags = 0;
        Check(net.Sample(rows, 6 * second) == null && net.Sample(rows, 7 * second) == null, "virtual-only network");
        rows[0].Flags = 1;
        Check(net.Sample(rows, 8 * second) == null, "reconnected network requires a fresh baseline");
        Console.WriteLine("Metric regression tests passed.");
    }
}
