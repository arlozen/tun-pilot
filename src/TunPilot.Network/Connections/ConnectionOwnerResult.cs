using TunPilot.Core;

namespace TunPilot.Network;

public enum ConnectionOwnerStatus
{
    Resolved,
    NotFound,
    Ambiguous,
    AccessDenied,
    ProcessExited,
    IdentityMismatch,
    Unsupported,
    QueryFailed
}

public sealed class ConnectionOwnerResult
{
    public ConnectionKey Connection { get; }
    public ConnectionOwnerStatus Status { get; }
    public ProcessSnapshot? Process { get; }
    public string Reason { get; }

    internal ConnectionOwnerResult(ConnectionKey connection, ConnectionOwnerStatus status,
        string reason, ProcessSnapshot? process = null)
    {
        Connection = connection;
        Status = status;
        Reason = reason;
        Process = status == ConnectionOwnerStatus.Resolved ? process : null;
    }

    // 未确认归属时不传入任何候选名或路径，仍允许域名、IP、端口等规则正常匹配。
    public ConnectionMetadata ToMetadata(string? domain = null) =>
        new(Connection.Protocol, Connection.RemotePort, Connection.RemoteAddress, domain, process: Process);
}

public interface IConnectionOwnerResolver
{
    ValueTask<ConnectionOwnerResult> ResolveAsync(ConnectionKey connection,
        CancellationToken cancellationToken = default);
}
