namespace TunPilot.Core;

/// <summary>标识一次进程启动。相同 PID 在不同时间可以属于不同的进程。</summary>
public sealed record ProcessIdentity
{
    public int ProcessId { get; }
    public DateTimeOffset StartTime { get; }

    public ProcessIdentity(int processId, DateTimeOffset startTime)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(processId);
        ArgumentOutOfRangeException.ThrowIfEqual(startTime, default);
        ProcessId = processId;
        StartTime = startTime;
    }
}
