using System.Buffers;
using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace TunPilot.Network;

public sealed class WindowsConnectionTableProvider : IConnectionTableProvider
{
    [SupportedOSPlatform("windows")]
    public IReadOnlyList<ConnectionRow> Read(ProtocolType protocol, AddressFamily family, int localPort)
    {
        const int tcpOwnerModuleConnections = 7, udpOwnerModule = 2, insufficientBuffer = 122;
        if (family is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new NotSupportedException();

        // OWNER_MODULE 比 OWNER_PID 多提供绑定时间。查询期间表可能增长，按返回大小有限次重试。
        int size = 16384;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(size);
            try
            {
                size = buffer.Length;
                int status = protocol switch
                {
                    ProtocolType.Tcp => GetExtendedTcpTable(buffer, ref size, false, family, tcpOwnerModuleConnections, 0),
                    ProtocolType.Udp => GetExtendedUdpTable(buffer, ref size, false, family, udpOwnerModule, 0),
                    _ => throw new NotSupportedException()
                };
                if (status == 0)
                    return Decode(buffer.AsSpan(0, size), protocol, family, localPort);
                if (status != insufficientBuffer)
                    throw new Win32Exception(status);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            }
        }
        throw new Win32Exception(insufficientBuffer);
    }

    // Windows SDK tcpmib.h / udpmib.h 的 MIB_*ROW_OWNER_MODULE，行内 LARGE_INTEGER 按 8 字节对齐。
    // 只解码目标端口的候选行，跳过 16 个不参与归属判定的模块信息字段。
    internal static IReadOnlyList<ConnectionRow> Decode(ReadOnlySpan<byte> table, ProtocolType protocol,
        AddressFamily family, int localPort)
    {
        const int header = 8;
        var (stride, local, port, pid, time) = (protocol, family) switch
        {
            (ProtocolType.Tcp, AddressFamily.InterNetwork)   => (160, 4, 8, 20, 24),
            (ProtocolType.Tcp, AddressFamily.InterNetworkV6) => (192, 0, 20, 52, 56),
            (ProtocolType.Udp, AddressFamily.InterNetwork)   => (160, 0, 4, 8, 16),
            (ProtocolType.Udp, AddressFamily.InterNetworkV6) => (176, 0, 20, 24, 32),
            _ => throw new NotSupportedException()
        };

        if (!BinaryPrimitives.TryReadUInt32LittleEndian(table, out uint count) ||
            count > 0 && (table.Length - header) / stride < count)
            throw new InvalidDataException("连接表不完整。");

        bool ipv6 = family == AddressFamily.InterNetworkV6;
        var rows = new List<ConnectionRow>();
        for (int i = 0; i < count; i++)
        {
            var row = table.Slice(header + i * stride, stride);
            if (BinaryPrimitives.ReadUInt16BigEndian(row[port..]) != localPort)
                continue;

            IPAddress? remote = null;
            int remotePort = 0;
            if (protocol == ProtocolType.Tcp)
            {
                int state = BinaryPrimitives.ReadInt32LittleEndian(row[(ipv6 ? 48 : 0)..]);
                if (state is not (3 or 4 or 5)) // SYN_SENT、SYN_RCVD、ESTABLISHED
                    continue;
                remote = ReadAddress(row[(ipv6 ? 24 : 12)..], ipv6);
                remotePort = BinaryPrimitives.ReadUInt16BigEndian(row[(ipv6 ? 44 : 16)..]);
            }

            long timestamp = BinaryPrimitives.ReadInt64LittleEndian(row[time..]);
            DateTimeOffset? boundAt = timestamp > 0 && timestamp <= DateTimeOffset.MaxValue.ToFileTime()
                ? DateTime.FromFileTimeUtc(timestamp) : null;
            rows.Add(new ConnectionRow(ReadAddress(row[local..], ipv6), localPort,
                BinaryPrimitives.ReadInt32LittleEndian(row[pid..]), boundAt, remote, remotePort));
        }
        return rows;
    }

    private static IPAddress ReadAddress(ReadOnlySpan<byte> endpoint, bool ipv6) => ipv6
        ? new IPAddress(endpoint[..16], BinaryPrimitives.ReadUInt32BigEndian(endpoint[16..]))
        : new IPAddress(endpoint[..4]);

    [DllImport("iphlpapi.dll")]
    private static extern int GetExtendedTcpTable([Out] byte[] buffer, ref int size, bool sort,
        AddressFamily family, int tableClass, int reserved);

    [DllImport("iphlpapi.dll")]
    private static extern int GetExtendedUdpTable([Out] byte[] buffer, ref int size, bool sort,
        AddressFamily family, int tableClass, int reserved);
}
