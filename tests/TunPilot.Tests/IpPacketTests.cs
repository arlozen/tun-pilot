using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TunPilot.Network;
using Xunit;

namespace TunPilot.Tests;

public sealed class IpPacketTests
{
    private const string Tcp = "C00101BB00000001000000006002100000000000020405B4";
    private const string Udp = "FFFE0035000B0000010203";

    [Fact]
    public void Ipv4AndTcpOptionsAreExcludedFromPayloadAndKey()
    {
        byte[] bytes = Convert.FromHexString("46000033432140003F060000C0000201CB00710A01010000" + Tcp + "AABBCC");
        Assert.True(IpPacket.TryParse(bytes, out var packet));
        Assert.Equal(4, packet.Version);
        Assert.Equal(63, packet.HopLimit);
        Assert.Equal(24, packet.HeaderLength);
        Assert.Equal(24, packet.TransportHeaderLength);
        Assert.False(packet.IsFragmented);
        Assert.Null(packet.IcmpType);
        Assert.Equal("AABBCC", Convert.ToHexString(packet.Payload));
        var time = DateTimeOffset.UnixEpoch;
        Assert.Equal(new ConnectionKey(ProtocolType.Tcp, IPAddress.Parse("192.0.2.1"), 49153,
            IPAddress.Parse("203.0.113.10"), 443, time), packet.GetOutboundConnection(time));
    }

    [Fact]
    public void Ipv6WalksOptionsRoutingAtomicFragmentAndAuthenticationHeaders()
    {
        byte[] bytes = Ipv6(0, "2B00000000000000" + "2C00000000000000" + "3300000000000001"
            + "3C020000000000010000000100000000" + "11010000000000000000000000000000" + Udp);
        Assert.True(IpPacket.TryParse(bytes, out var packet));
        Assert.Equal(6, packet.Version);
        Assert.Equal(64, packet.HopLimit);
        Assert.Equal(96, packet.HeaderLength);
        Assert.Equal(8, packet.TransportHeaderLength);
        Assert.False(packet.IsFragmented);
        Assert.Equal("010203", Convert.ToHexString(packet.Payload));
        Assert.Equal(new ConnectionKey(ProtocolType.Udp, IPAddress.Parse("2001:db8::1"), 65534,
            IPAddress.Parse("2001:db8::2"), 53, DateTimeOffset.UnixEpoch),
            packet.GetOutboundConnection(DateTimeOffset.UnixEpoch));
    }

    [Theory]
    [InlineData("fe80::1", "fe80::2", "fe80::1%3", "fe80::2%3")]
    [InlineData("fe80::1", "2001:db8::2", "fe80::1%3", "2001:db8::2")]
    [InlineData("2001:db8::1", "fe80::2", "2001:db8::1", "fe80::2%3")]
    public void LinkLocalConnectionRequiresTheInterfaceAndScopesOnlyLinkLocalAddresses(
        string source, string destination, string expectedLocal, string expectedRemote)
    {
        byte[] bytes = Ipv6(17, Udp);
        IPAddress.Parse(source).GetAddressBytes().CopyTo(bytes, 8);
        IPAddress.Parse(destination).GetAddressBytes().CopyTo(bytes, 24);
        Assert.True(IpPacket.TryParse(bytes, out var packet));
        Assert.Null(packet.GetOutboundConnection(DateTimeOffset.UnixEpoch));
        Assert.Equal(new ConnectionKey(ProtocolType.Udp, IPAddress.Parse(expectedLocal), 65534,
            IPAddress.Parse(expectedRemote), 53, DateTimeOffset.UnixEpoch),
            packet.GetOutboundConnection(DateTimeOffset.UnixEpoch, ipv6InterfaceIndex: 3));
        Assert.Equal(IPAddress.Parse(source), packet.SourceAddress);
    }

    [Theory]
    [InlineData(4, 1, "0800123400010002FF")]
    [InlineData(6, 58, "8000123400010002FF")]
    public void IcmpHasTypeAndCodeWithoutPorts(int version, byte protocol, string body)
    {
        byte[] bytes = version == 4 ? Ipv4(protocol, body) : Ipv6(protocol, body);
        Assert.True(IpPacket.TryParse(bytes, out var packet));
        Assert.Equal((ProtocolType)protocol, packet.Protocol);
        Assert.Equal(bytes[^9], packet.IcmpType);
        Assert.Equal((byte)0, packet.IcmpCode);
        Assert.Null(packet.SourcePort);
        Assert.Null(packet.DestinationPort);
        Assert.Null(packet.GetOutboundConnection(DateTimeOffset.UnixEpoch));
        Assert.Equal("FF", Convert.ToHexString(packet.Payload));
    }

    [Theory]
    [InlineData(50, "12345678")]
    [InlineData(59, "")]
    [InlineData(253, Udp)]
    public void OtherNextHeadersAreOpaque(byte protocol, string body)
    {
        Assert.True(IpPacket.TryParse(Ipv6(protocol, body), out var packet));
        Assert.Equal((ProtocolType)protocol, packet.Protocol);
        Assert.Equal(body, Convert.ToHexString(packet.Payload));
        Assert.Null(packet.SourcePort);
        Assert.Null(packet.GetOutboundConnection(DateTimeOffset.UnixEpoch));
    }

    [Theory]
    [InlineData("0000003500080000", 0, 53)]
    [InlineData("FFFF000000080000", 65535, 0)]
    public void ZeroPortIsVisibleButNotAConnection(string udp, int source, int destination)
    {
        Assert.True(IpPacket.TryParse(Ipv4(17, udp), out var packet));
        Assert.Equal(source, packet.SourcePort);
        Assert.Equal(destination, packet.DestinationPort);
        Assert.Null(packet.GetOutboundConnection(DateTimeOffset.UnixEpoch));
    }

    [Theory]
    [InlineData(4, true)]
    [InlineData(4, false)]
    [InlineData(6, true)]
    [InlineData(6, false)]
    public void NeitherFirstNorLaterFragmentsProducePorts(int version, bool first)
    {
        const string body = "C00101BB00200000";
        byte[] bytes;
        if (version == 4)
        {
            bytes = Ipv4(17, body);
            BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(6), (ushort)(first ? 0x2000 : 3));
        }
        else
            bytes = Ipv6(44, (first ? "1100000100000001" : "3C00001800000001") + body);

        Assert.True(IpPacket.TryParse(bytes, out var packet));
        Assert.True(packet.IsFragmented);
        Assert.Equal(first, packet.MoreFragments);
        Assert.Equal(first ? 0 : 24, packet.FragmentOffset);
        Assert.Null(packet.SourcePort);
        Assert.Null(packet.GetOutboundConnection(DateTimeOffset.UnixEpoch));
        Assert.Equal(body, Convert.ToHexString(packet.Payload));
    }

    [Fact]
    public void OnlyOneCompletePacketIsAccepted()
    {
        foreach (byte[] bytes in new[] { Ipv4(6, Tcp), Ipv4(17, Udp), Ipv6(6, Tcp), Ipv6(17, Udp) })
        {
            Assert.True(IpPacket.TryParse(bytes, out _));
            for (int length = 0; length < bytes.Length; length++)
                Assert.False(IpPacket.TryParse(bytes.AsSpan(0, length), out _));
            Assert.False(IpPacket.TryParse([.. bytes, 0], out _));
        }
    }

    [Theory]
    [InlineData(0, 0x35)] // 未知版本
    [InlineData(0, 0x44)] // IHL 太短
    [InlineData(0, 0x4f)] // IHL 超出包长
    [InlineData(3, 19)]
    [InlineData(6, 0x20)] // 非末片长度未对齐
    [InlineData(25, 7)] // UDP 长度小于头
    [InlineData(25, 10)]
    [InlineData(25, 12)]
    public void InvalidIpv4AndUdpLengthsAreRejected(int index, byte value)
    {
        byte[] bytes = Ipv4(17, Udp);
        bytes[index] = value;
        Assert.False(IpPacket.TryParse(bytes, out _));
    }

    [Theory]
    [InlineData(0, "1100")]
    [InlineData(43, "1101000000000000")]
    [InlineData(60, "0000000000000000" + "1100000000000000" + Udp)]
    [InlineData(44, "2C000000000000001100000000000000" + Udp)]
    [InlineData(44, "1100000100000000")]
    [InlineData(44, "1100FFF800000000" + Udp)]
    [InlineData(51, "1100000000000000" + Udp)]
    [InlineData(51, "11FF000000000000" + Udp)]
    [InlineData(6, "C00101BB")]
    [InlineData(6, "C00101BB00000001000000004002100000000000")]
    [InlineData(6, "C00101BB0000000100000000F002100000000000")]
    [InlineData(17, "FFFE00350008")]
    [InlineData(58, "80000000")]
    public void InvalidExtensionsAndTransportHeadersAreRejected(byte protocol, string body) =>
        Assert.False(IpPacket.TryParse(Ipv6(protocol, body), out _));

    private static byte[] Ipv4(byte protocol, string body)
    {
        byte[] bytes = Convert.FromHexString("450000000000000040000000C0000201CB00710A" + body);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(2), (ushort)bytes.Length);
        bytes[9] = protocol;
        return bytes;
    }

    private static byte[] Ipv6(byte protocol, string body)
    {
        byte[] bytes = Convert.FromHexString("600000000000004020010DB8000000000000000000000001"
            + "20010DB8000000000000000000000002" + body);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(4), (ushort)(bytes.Length - 40));
        bytes[6] = protocol;
        return bytes;
    }
}
