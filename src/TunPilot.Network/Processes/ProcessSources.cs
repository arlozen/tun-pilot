using TunPilot.Core;

namespace TunPilot.Network;

/// <summary>一次已核实的进程查询。单独按 PID 查询时不推断父进程。</summary>
public sealed record ProcessRecord(ProcessIdentity Identity, string ProcessPath, int ParentProcessId = 0);

public interface IProcessSnapshotProvider
{
    IReadOnlyList<ProcessRecord> Capture();

    /// <summary>进程已退出时返回 null，权限或系统错误由调用方区分。</summary>
    ProcessRecord? Read(int processId);
}

/// <summary>启动通知带父 PID（可能为 0），退出通知的父 PID 为 null。</summary>
public readonly record struct ProcessChange(int ProcessId, DateTimeOffset TimeStamp, int? ParentProcessId);

public interface IProcessEventSource
{
    IDisposable Subscribe(Action<ProcessChange> onChange, Action<Exception> onFailure);
}
