namespace TunPilot.Core;

/// <summary>进程及启动时确认的父进程。只记录身份和程序信息，直连权限由当前配置决定。</summary>
public sealed class ProcessSnapshot
{
    public ProcessIdentity Identity { get; }
    public string? ProcessName { get; }
    public string? ProcessPath { get; }
    public ProcessSnapshot? Parent { get; }

    public ProcessSnapshot(ProcessIdentity identity, string? processName = null,
        string? processPath = null, ProcessSnapshot? parent = null)
    {
        ArgumentNullException.ThrowIfNull(identity);
        Identity = identity;
        (ProcessName, ProcessPath) = NormalizeImage(processName, processPath);
        if (parent is not null && parent.Identity.ProcessId != identity.ProcessId &&
            parent.Identity.StartTime <= identity.StartTime)
            Parent = parent;
    }

    internal static (string? Name, string? Path) NormalizeImage(string? processName, string? processPath)
    {
        if (processPath is null)
            return (processName, null);

        // 即使在非 Windows 环境回放样例，也按 Windows 路径提取文件名。
        string path = processPath.Replace('/', '\\');
        string name = path[(path.LastIndexOf('\\') + 1)..];
        if (processName is not null && !name.Equals(processName, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("进程名与路径中的文件名不一致。", nameof(processName));

        return (processName ?? name, path);
    }
}
