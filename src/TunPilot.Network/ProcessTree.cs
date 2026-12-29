using TunPilot.Core;

namespace TunPilot.Network;

/// <summary>按启动、退出顺序维护进程实例。进程退出后，只有仍依赖它的快照会保留其祖先链。</summary>
public sealed class ProcessTree
{
    private readonly Lock _gate = new();
    private readonly Dictionary<int, ProcessSnapshot> _active = [];

    /// <summary>只关联当前可确认的父进程。重复或迟到的启动事件不会覆盖已知的新实例。</summary>
    public bool Start(ProcessIdentity identity, string? processName = null,
        string? processPath = null, ProcessIdentity? parent = null)
    {
        ArgumentNullException.ThrowIfNull(identity);
        lock (_gate)
        {
            if (_active.TryGetValue(identity.ProcessId, out var current) &&
                current.Identity.StartTime >= identity.StartTime)
                return false;

            var ancestor = parent is null ? null : FindActive(parent);
            _active[identity.ProcessId] = new ProcessSnapshot(identity, processName, processPath, ancestor);
            return true;
        }
    }

    public bool Exit(ProcessIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        lock (_gate)
            return FindActive(identity) is not null && _active.Remove(identity.ProcessId);
    }

    public ProcessSnapshot? Find(ProcessIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        lock (_gate)
            return FindActive(identity);
    }

    private ProcessSnapshot? FindActive(ProcessIdentity identity) =>
        _active.TryGetValue(identity.ProcessId, out var process) && process.Identity == identity
            ? process : null;
}
