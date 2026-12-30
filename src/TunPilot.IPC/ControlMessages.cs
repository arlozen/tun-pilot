namespace TunPilot.IPC;

public enum ControlCommand { Status, Start, Stop, Restart, Reload }

public sealed record ControlRequest(int Version, Guid RequestId, string Command);

/// <summary>Error 为空表示命令成功。命令失败时也可返回当时的运行状态。</summary>
public sealed record ControlResponse(int Version, Guid RequestId, string? Error, RuntimeStatus? Status);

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
