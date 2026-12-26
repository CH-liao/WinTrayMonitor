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

        using (var pdh = new SystemPdhMonitor()) {
            Check(!pdh.Collect() && pdh.GetDiskUsage() == null && pdh.GetGpuUsage() == null, "missing PDH");
        }
        Check(TrayMonitorApp.FormatPercent(null) == "N/A" && TrayMonitorApp.FormatPercent(0) == "0%", "missing vs idle");

        var disk = new DiskReading();
        var items = new List<KeyValuePair<string, double>>();
        items.Add(new KeyValuePair<string, double>("_Total", 40));
        disk.Update(SystemPdhMonitor.DiskUsage(items));
        Check(disk.ToString() == "等待資料", "no history before first physical disk sample");
        items.Add(new KeyValuePair<string, double>("0 C:", 96));
        disk.Update(SystemPdhMonitor.DiskUsage(items));
        Check(disk.ToString() == "4%", "first valid sample");
        items[1] = new KeyValuePair<string, double>("0 C:", 100.0 * 10262654 / 10037815);
        Check(SystemPdhMonitor.DiskUsage(items) == null, "out-of-range idle is not zero");
        disk.Update(SystemPdhMonitor.DiskUsage(items));
        Check(disk.ToString() == "4%（未更新）", "retain previous value on invalid idle");
        disk.Update(null);
        Check(disk.ToString() == "4%（未更新）", "multiple missed samples");
        disk.Update(4);
        Check(disk.ToString() == "4%", "same reading clears stale marker");
        items.Add(new KeyValuePair<string, double>("1 D:", 100));
        disk.Update(SystemPdhMonitor.DiskUsage(items));
        Check(disk.ToString() == "0%", "valid idle drive wins over missing drive");
        disk.Update(null);
        Check(disk.ToString() == "0%（未更新）", "zero is a valid last reading");
        items[1] = new KeyValuePair<string, double>("0 C:", 20);
        disk.Update(SystemPdhMonitor.DiskUsage(items));
        Check(disk.ToString() == "80%", "recover to busiest disk");
        items[1] = new KeyValuePair<string, double>("0 C:", -1);
        items[2] = new KeyValuePair<string, double>("1 D:", double.NaN);
        Check(SystemPdhMonitor.DiskUsage(items) == null, "no valid drive");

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
