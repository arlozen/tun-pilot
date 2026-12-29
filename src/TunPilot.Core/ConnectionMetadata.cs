using System.Net;
using System.Net.Sockets;

namespace TunPilot.Core;

/// <summary>一次分流决策已知的连接信息。域名和 IP 可以同时存在，也可以只提供其中之一。</summary>
public sealed class ConnectionMetadata
{
    public ProtocolType Protocol { get; }
    public int DestinationPort { get; }
    public IPAddress? DestinationAddress { get; }
    public AddressFamily? AddressFamily => DestinationAddress?.AddressFamily;
    public string? Domain { get; }
    public string? ProcessName { get; }
    public string? ProcessPath { get; }
    public ProcessSnapshot? Process { get; }

    public ConnectionMetadata(
        ProtocolType protocol,
        int destinationPort,
        IPAddress? destinationAddress = null,
        string? domain = null,
        string? processName = null,
        string? processPath = null,
        ProcessSnapshot? process = null)
    {
        if (protocol is not (ProtocolType.Tcp or ProtocolType.Udp))
            throw new ArgumentOutOfRangeException(nameof(protocol));
        if (destinationPort is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(destinationPort));
        if (destinationAddress is null && domain is null)
            throw new ArgumentException("至少需要提供目标地址或域名。");
        if (process is not null && (processName is not null || processPath is not null))
            throw new ArgumentException("指定进程快照时不能另外指定进程名或路径。", nameof(process));

        Protocol = protocol;
        DestinationPort = destinationPort;
        DestinationAddress = destinationAddress;
        Domain = domain is null ? null : DomainName.Normalize(domain);

        Process = process;
        (ProcessName, ProcessPath) = process is null
            ? ProcessSnapshot.NormalizeImage(processName, processPath)
            : (process.ProcessName, process.ProcessPath);
    }
}
