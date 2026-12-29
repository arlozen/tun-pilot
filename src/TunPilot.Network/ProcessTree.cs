using TunPilot.Core;

namespace TunPilot.Network;

/// <summary>按启动、退出顺序维护进程实例。进程退出后，只有仍依赖它的快照会保留其祖先链。</summary>
public sealed class ProcessTree
{
    private readonly Lock _gate = new();
    private Dictionary<int, ProcessSnapshot> _active = [];

    /// <summary>用完整快照原子校准活动实例。父进程可能排在子进程之后，也可能已经退出。</summary>
    public void Synchronize(IEnumerable<ProcessRecord> records)
    {
        ArgumentNullException.ThrowIfNull(records);
        var ordered = records.OrderBy(record => record.Identity.StartTime).ToArray();
        lock (_gate)
        {
            var next = new Dictionary<int, ProcessSnapshot>(ordered.Length);
            foreach (var record in ordered)
            {
                var identity = record.Identity;
                var previous = FindActive(identity);
                next.TryGetValue(record.ParentProcessId, out var parent);
                // 快照只有父 PID。时间相同且没有其他证据时无法确认先后关系。
                if (parent?.Identity.StartTime >= identity.StartTime)
                    parent = null;
                if (previous?.Parent is { } confirmed && confirmed.Identity != parent?.Identity)
                    parent = confirmed;

                next[identity.ProcessId] = previous is not null && previous.Parent == parent &&
                    previous.ProcessPath == record.ProcessPath
                    ? previous
                    : new ProcessSnapshot(identity, processPath: record.ProcessPath, parent: parent);
            }
            _active = next;
        }
    }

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

    // 仅供事件合并和身份核对，不可单凭 PID 选择直连。
    internal ProcessSnapshot? FindByPid(int processId)
    {
        lock (_gate)
            return _active.GetValueOrDefault(processId);
    }

    private ProcessSnapshot? FindActive(ProcessIdentity identity) =>
        _active.TryGetValue(identity.ProcessId, out var process) && process.Identity == identity
            ? process : null;
}
