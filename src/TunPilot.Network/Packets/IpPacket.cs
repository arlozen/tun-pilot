using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TunPilot.Network;

/// <summary>单个三层数据包的只读视图。使用期间调用方需保持原始缓冲区不变。</summary>
public readonly ref struct IpPacket
{
    public ReadOnlySpan<byte> Bytes { get; }
    public int Version => Bytes[0] >> 4;
    public IPAddress SourceAddress => new(Version == 4 ? Bytes[12..16] : Bytes[8..24]);
    public IPAddress DestinationAddress => new(Version == 4 ? Bytes[16..20] : Bytes[24..40]);
    public byte HopLimit => Version == 4 ? Bytes[8] : Bytes[7];

    /// <summary>包含已解析的 IPv6 扩展头。遇到实际分片时止于分片头。</summary>
    public int HeaderLength { get; }
    public ProtocolType Protocol { get; }
    /// <summary>分片在原始数据中的字节偏移。</summary>
    public int FragmentOffset { get; }
    public bool MoreFragments { get; }
    public bool IsFragmented => FragmentOffset != 0 || MoreFragments;

    public int TransportHeaderLength { get; }
    public int? SourcePort => HasPorts ? ReadUInt16(Bytes, HeaderLength) : null;
    public int? DestinationPort => HasPorts ? ReadUInt16(Bytes, HeaderLength + 2) : null;
    public byte? IcmpType => IsIcmp ? Bytes[HeaderLength] : null;
    public byte? IcmpCode => IsIcmp ? Bytes[HeaderLength + 1] : null;
    public ReadOnlySpan<byte> Payload => Bytes[(HeaderLength + TransportHeaderLength)..];

    private bool HasPorts => !IsFragmented && Protocol is ProtocolType.Tcp or ProtocolType.Udp;
    private bool IsIcmp => !IsFragmented && Protocol is ProtocolType.Icmp or ProtocolType.IcmpV6;

    private IpPacket(ReadOnlySpan<byte> bytes, int headerLength, ProtocolType protocol,
        int fragmentOffset, bool moreFragments, int transportHeaderLength)
    {
        Bytes = bytes;
        HeaderLength = headerLength;
        Protocol = protocol;
        FragmentOffset = fragmentOffset;
        MoreFragments = moreFragments;
        TransportHeaderLength = transportHeaderLength;
    }

    /// <summary>按本机出站方向提取五元组。IPv6 链路本地地址需要调用方提供接口索引。</summary>
    public ConnectionKey? GetOutboundConnection(DateTimeOffset observedAt, uint ipv6InterfaceIndex = 0)
    {
        if (SourcePort is not int source || source == 0 || DestinationPort is not int destination || destination == 0)
            return null;

        var local = SourceAddress;
        var remote = DestinationAddress;
        // IP 包不携带作用域。缺失时不能让带作用域的绑定被排除，进而误选通配 UDP 绑定。
        if (local.IsIPv6LinkLocal || remote.IsIPv6LinkLocal)
        {
            if (ipv6InterfaceIndex == 0)
                return null;
            if (local.IsIPv6LinkLocal)
                local.ScopeId = ipv6InterfaceIndex;
            if (remote.IsIPv6LinkLocal)
                remote.ScopeId = ipv6InterfaceIndex;
        }
        return new ConnectionKey(Protocol, local, source, remote, destination, observedAt);
    }

    /// <summary>要求恰好一个完整的 IP 包。校验结构和长度，不验证校验和或重组分片。</summary>
    public static bool TryParse(ReadOnlySpan<byte> bytes, out IpPacket packet)
    {
        packet = default;
        if (bytes.Length < 20)
            return false;

        int headerLength, fragmentOffset = 0;
        bool moreFragments = false;
        ProtocolType protocol;
        switch (bytes[0] >> 4)
        {
            case 4:
                headerLength = (bytes[0] & 0x0f) * 4;
                if (headerLength < 20 || headerLength > bytes.Length || ReadUInt16(bytes, 2) != bytes.Length)
                    return false;
                protocol = (ProtocolType)bytes[9];
                int flagsAndOffset = ReadUInt16(bytes, 6);
                fragmentOffset = (flagsAndOffset & 0x1fff) * 8;
                moreFragments = (flagsAndOffset & 0x2000) != 0;
                break;
            case 6:
                if (bytes.Length < 40 || ReadUInt16(bytes, 4) != bytes.Length - 40)
                    return false;
                if (!TryReadIpv6Headers(bytes, out headerLength, out protocol, out fragmentOffset, out moreFragments))
                    return false;
                break;
            default:
                return false;
        }

        var body = bytes[headerLength..];
        int transportLength = 0;
        if (fragmentOffset != 0 || moreFragments)
        {
            // 首片也不能作为完整连接处理。后续片的起始字节可能看起来像端口或扩展头。
            // IPv4 的长度包含首部，IPv6 的载荷长度不计基本头和重组时移除的分片头。
            int prefix = bytes[0] >> 4 == 4 ? headerLength : headerLength - 40 - 8;
            if (body.IsEmpty || (moreFragments && body.Length % 8 != 0) ||
                prefix + fragmentOffset + body.Length > ushort.MaxValue)
                return false;
        }
        else
        {
            switch (protocol)
            {
                case ProtocolType.Tcp:
                    if (body.Length < 20)
                        return false;
                    transportLength = (body[12] >> 4) * 4;
                    if (transportLength < 20 || transportLength > body.Length)
                        return false;
                    break;
                case ProtocolType.Udp:
                    if (body.Length < 8 || ReadUInt16(body, 4) != body.Length)
                        return false;
                    transportLength = 8;
                    break;
                case ProtocolType.Icmp:
                case ProtocolType.IcmpV6:
                    if (body.Length < 8)
                        return false;
                    transportLength = 8;
                    break;
            }
        }

        packet = new IpPacket(bytes, headerLength, protocol, fragmentOffset, moreFragments, transportLength);
        return true;
    }

    private static bool TryReadIpv6Headers(ReadOnlySpan<byte> bytes, out int offset, out ProtocolType protocol,
        out int fragmentOffset, out bool moreFragments)
    {
        offset = 40;
        protocol = (ProtocolType)bytes[6];
        fragmentOffset = 0;
        moreFragments = false;
        bool seenFragment = false;
        while (protocol is ProtocolType.IPv6HopByHopOptions or ProtocolType.IPv6RoutingHeader
            or ProtocolType.IPv6DestinationOptions or ProtocolType.IPv6FragmentHeader or ProtocolType.IPSecAuthenticationHeader)
        {
            var header = bytes[offset..];
            if (header.Length < 8 || (protocol == ProtocolType.IPv6HopByHopOptions && offset != 40))
                return false;

            int length;
            if (protocol == ProtocolType.IPv6FragmentHeader)
            {
                if (seenFragment)
                    return false;
                seenFragment = true;
                int field = ReadUInt16(header, 2);
                fragmentOffset = field & 0xfff8;
                moreFragments = (field & 1) != 0;
                length = 8;
            }
            else if (protocol == ProtocolType.IPSecAuthenticationHeader)
            {
                length = (header[1] + 2) * 4;
                if (length < 12 || length % 8 != 0)
                    return false;
            }
            else
                length = (header[1] + 1) * 8;

            if (length > header.Length)
                return false;
            offset += length;
            protocol = (ProtocolType)header[0];
            // 原子分片（偏移和 M 均为零）仍然是完整包，可以继续解析。
            if (fragmentOffset != 0 || moreFragments)
                break;
        }
        return true;
    }

    private static int ReadUInt16(ReadOnlySpan<byte> bytes, int offset) =>
        BinaryPrimitives.ReadUInt16BigEndian(bytes[offset..]);
}
