using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;
using TunPilot.Core;

namespace TunPilot.Network;

[SupportedOSPlatform("windows")]
public sealed class WindowsProcessSnapshotProvider : IProcessSnapshotProvider
{
    private const int NoMoreFiles = 18;
    private const int InvalidParameter = 87;
    private const int InsufficientBuffer = 122;

    public IReadOnlyList<ProcessRecord> Capture()
    {
        const uint snapshotProcesses = 0x2;
        var before = DateTimeOffset.UtcNow;
        using var snapshot = CreateToolhelp32Snapshot(snapshotProcesses, 0);
        if (snapshot.IsInvalid)
            throw new Win32Exception(Marshal.GetLastPInvokeError());

        var result = new List<ProcessRecord>();
        var entry = new ProcessEntry { Size = Marshal.SizeOf<ProcessEntry>() };
        bool found = Process32FirstW(snapshot, ref entry);
        while (found)
        {
            if (entry.ProcessId > 0)
            {
                try
                {
                    // 不能将后来复用 PID 的进程与快照中较早的父 PID 拼在一起。
                    var record = Read(entry.ProcessId);
                    if (record is not null && record.Identity.StartTime <= before)
                        result.Add(record with { ParentProcessId = entry.ParentProcessId });
                }
                catch (Win32Exception)
                {
                    // 受保护或正在退出的进程不参与本次建树，不使用未经核验的文件名。
                }
            }
            found = Process32NextW(snapshot, ref entry);
        }
        int error = Marshal.GetLastPInvokeError();
        if (error != NoMoreFiles)
            throw new Win32Exception(error);
        return result;
    }

    public ProcessRecord? Read(int processId)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(processId);
        const int queryLimitedInformation = 0x1000;
        using var process = OpenProcess(queryLimitedInformation, false, processId);
        if (process.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            return error == InvalidParameter ? null : throw new Win32Exception(error);
        }

        // 同一句柄读取创建时间与 Win32 路径，避免在两次查询之间换成另一进程。
        if (!GetProcessTimes(process, out long created, out _, out _, out _))
            throw new Win32Exception(Marshal.GetLastPInvokeError());

        for (int capacity = 512; capacity <= 32768; capacity *= 2)
        {
            var path = new char[capacity];
            int length = path.Length;
            if (QueryFullProcessImageNameW(process, 0, path, ref length))
            {
                if (!GetExitCodeProcess(process, out int exitCode))
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
                const int stillActive = 259;
                if (exitCode != stillActive || length == 0 || created <= 0)
                    return null;
                return new ProcessRecord(new ProcessIdentity(processId, DateTime.FromFileTimeUtc(created)),
                    new string(path, 0, length));
            }
            int error = Marshal.GetLastPInvokeError();
            if (error != InsufficientBuffer)
                throw new Win32Exception(error);
        }
        throw new Win32Exception(InsufficientBuffer);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry
    {
        public int Size, Usage, ProcessId;
        public nuint DefaultHeapId;
        public int ModuleId, Threads, ParentProcessId, BasePriority, Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string? FileName;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle CreateToolhelp32Snapshot(uint flags, int processId);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool Process32FirstW(SafeFileHandle snapshot, ref ProcessEntry entry);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool Process32NextW(SafeFileHandle snapshot, ref ProcessEntry entry);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(int access, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(SafeProcessHandle process, out long created, out long exited,
        out long kernel, out long user);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(SafeProcessHandle process, out int exitCode);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, int flags,
        [Out] char[] path, ref int length);
}
