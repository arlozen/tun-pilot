using System.Net;
using System.Net.Sockets;

namespace TunPilot.Network;

/// <summary>本机发出的连接。ObservedAt 为首次观测时间，同一五元组再次使用时需重新创建。</summary>
public sealed record ConnectionKey
{
    public ProtocolType Protocol { get; }
    public IPAddress LocalAddress { get; }
    public int LocalPort { get; }
    public IPAddress RemoteAddress { get; }
    public int RemotePort { get; }
    public DateTimeOffset ObservedAt { get; }

    public ConnectionKey(ProtocolType protocol, IPAddress localAddress, int localPort,
        IPAddress remoteAddress, int remotePort, DateTimeOffset? observedAt = null)
    {
        ArgumentNullException.ThrowIfNull(localAddress);
        ArgumentNullException.ThrowIfNull(remoteAddress);
        if (protocol is not (ProtocolType.Tcp or ProtocolType.Udp))
            throw new ArgumentOutOfRangeException(nameof(protocol));
        if (localAddress.AddressFamily != remoteAddress.AddressFamily)
            throw new ArgumentException("连接两端的地址族必须一致。", nameof(remoteAddress));
        if (localPort is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(localPort));
        if (remotePort is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(remotePort));

        Protocol = protocol;
        LocalAddress = localAddress;
        LocalPort = localPort;
        RemoteAddress = remoteAddress;
        RemotePort = remotePort;
        ObservedAt = observedAt ?? DateTimeOffset.UtcNow;
    }
}

/// <summary>TCP 活动连接或 UDP 绑定端点。UDP 无远端信息，绑定时间未知时不得推断进程实例。</summary>
public sealed record ConnectionRow(IPAddress LocalAddress, int LocalPort, int ProcessId,
    DateTimeOffset? BoundAt, IPAddress? RemoteAddress = null, int RemotePort = 0);

public interface IConnectionTableProvider
{
    IReadOnlyList<ConnectionRow> Read(ProtocolType protocol, AddressFamily family, int localPort);
}
