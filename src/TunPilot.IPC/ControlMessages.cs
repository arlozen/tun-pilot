namespace TunPilot.IPC;

public enum ControlCommand { Status, Start, Stop, Restart, Reload, Validate, Diagnostics, Logs, Routes }

public sealed record ControlRequest(int Version, Guid RequestId, string Command);

/// <summary>Error 为空表示命令成功。命令失败时也可返回当时的运行状态。</summary>
public sealed record ControlResponse(int Version, Guid RequestId, string? Error, RuntimeStatus? Status)
{
    public ConfigurationCheck? Configuration { get; init; }
    public MonitorStatus? Monitor { get; init; }
    public RuntimeEvent[]? Events { get; init; }
    public RouteEvent[]? Routes { get; init; }
    public string? PublishError { get; init; }
}

public sealed record ConfigurationCheck(bool Valid, string? Error, string? Field, string? ApplyWith,
    int Addresses, int Routes, int ExcludedRoutes, int Proxies, bool DomainSniffing, string? DnsMode);

public sealed record MonitorStatus(string Mode, string? EventError, string? SnapshotError);

public sealed record RuntimeEvent(DateTimeOffset Timestamp, string Action, string State, long Revision, string? Error);

public sealed record RouteEvent(DateTimeOffset Timestamp, string Protocol, int DestinationPort,
    string Owner, string DomainSource, string Source, int RuleIndex, string RuleType, string Outbound);

public sealed record RuntimeStatus(
    DateTimeOffset Timestamp, int Process, DateTimeOffset HostStartedAt, bool HostRunning,
    string State, long Revision, DateTimeOffset? StartedAt, string? Adapter,
    int ActiveTcp, int ActiveUdp, int DnsAddresses, TrafficStatus? Traffic,
    string? Error, string? LastCommand, long CommandNumber, string? CommandError);

public sealed record TrafficStatus(
    long DirectConnections, long ProxiedConnections, long RejectedConnections, long FailedConnections,
    long UploadedBytes, long DownloadedBytes, long TlsSniConnections, long HttpHostConnections,
    long SniffFallbacks, string? LastProxyAttempt, long DroppedPackets, long FilteredPackets,
    long QueueFullDrops, long ConnectionLimitDrops, long UnmatchedTcpDrops,
    long SendRingDrops, long OversizedDrops, string? LastError);
