using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;

namespace TunPilot.Network;

[Flags]
internal enum TcpFlags : byte
{
    Fin = 1, Syn = 2, Rst = 4, Psh = 8, Ack = 16
}

// Payload 借用 ReceivePacket 返回的数组，排队期间不再修改它。
internal readonly record struct TransportPacket(ReadOnlyMemory<byte> Payload, TcpFlags Flags = 0,
    uint Sequence = 0, uint Ack = 0, ushort Window = 0, int Mss = 0, ConnectionKey? Datagram = null)
{
    internal const int MaxSegment = 1200;
    internal bool IsSyn => (Flags & (TcpFlags.Syn | TcpFlags.Ack | TcpFlags.Rst | TcpFlags.Fin)) == TcpFlags.Syn;
    internal bool IsReset => (Flags & TcpFlags.Rst) != 0;

    internal static bool TryRead(byte[] bytes, [NotNullWhen(true)] out ConnectionKey? key, out TransportPacket packet)
    {
        packet = default;
        key = null;
        if (!IpPacket.TryParse(bytes, out var ip) || ip.GetOutboundConnection(DateTimeOffset.UtcNow) is not { } flow
            || !IsUnicast(flow.LocalAddress) || !IsUnicast(flow.RemoteAddress))
            return false;

        var body = bytes.AsSpan(ip.HeaderLength);
        bool tcp = ip.Protocol == ProtocolType.Tcp;
        // IPv4 UDP 允许省略校验和。IPv6 必须提供，伪首部长度不计扩展头。
        if (ip.Version == 4 && Checksum(bytes.AsSpan(0, ip.HeaderLength)) != 0)
            return false;
        bool omitted = !tcp && Read16(body, 6) == 0;
        if (omitted ? ip.Version == 6 : TransportChecksum(bytes, ip.HeaderLength, ip.Protocol) != 0)
            return false;
        var payload = bytes.AsMemory(ip.HeaderLength + ip.TransportHeaderLength);
        if (tcp)
        {
            var flags = (TcpFlags)body[13];
            int mss = 0;
            if ((flags & TcpFlags.Syn) != 0)
            {
                mss = ReadMss(body[20..ip.TransportHeaderLength], ip.Version == 4 ? 536 : 1220);
                if (mss <= 0)
                    return false;
            }
            packet = new(payload, flags, BinaryPrimitives.ReadUInt32BigEndian(body[4..]),
                BinaryPrimitives.ReadUInt32BigEndian(body[8..]), Read16(body, 14), mss);
        }
        else
            packet = new(payload, Datagram: flow);
        key = flow;
        return true;
    }

    private static bool IsUnicast(IPAddress address) =>
        !IPAddress.IsLoopback(address) && (address.AddressFamily == AddressFamily.InterNetwork
            ? address.GetAddressBytes()[0] is > 0 and < 224
            : !address.IsIPv6Multicast && !address.IsIPv4MappedToIPv6 && !address.Equals(IPAddress.IPv6Any));

    private static int ReadMss(ReadOnlySpan<byte> options, int value)
    {
        while (!options.IsEmpty && options[0] != 0)
        {
            if (options[0] == 1)
            {
                options = options[1..];
                continue;
            }
            if (options.Length < 2 || options[1] < 2 || options[1] > options.Length)
                return 0;
            if (options[0] == 2)
                return options[1] == 4 ? Read16(options, 2) : 0;
            options = options[options[1]..];
        }
        return value;
    }

    internal byte[] Reset(ConnectionKey key)
    {
        if ((Flags & TcpFlags.Ack) != 0)
            return Tcp(key, TcpFlags.Rst, Ack, 0);
        uint end = Sequence + (uint)Payload.Length;
        if ((Flags & TcpFlags.Syn) != 0) end++;
        if ((Flags & TcpFlags.Fin) != 0) end++;
        return Tcp(key, TcpFlags.Rst | TcpFlags.Ack, 0, end);
    }

    internal static byte[] Tcp(ConnectionKey key, TcpFlags flags, uint sequence, uint ack,
        ReadOnlySpan<byte> payload = default, ushort window = ushort.MaxValue)
    {
        bool syn = (flags & TcpFlags.Syn) != 0;
        int header = syn ? 24 : 20;
        byte[] bytes = Reply(key, header + payload.Length, out int offset);
        var body = bytes.AsSpan(offset);
        BinaryPrimitives.WriteUInt32BigEndian(body[4..], sequence);
        BinaryPrimitives.WriteUInt32BigEndian(body[8..], ack);
        body[12] = (byte)(header << 2);
        body[13] = (byte)flags;
        Write16(body, 14, window);
        if (syn)
        {
            body[20] = 2;
            body[21] = 4;
            Write16(body, 22, MaxSegment);
        }
        payload.CopyTo(body[header..]);
        Write16(body, 16, TransportChecksum(bytes, offset, ProtocolType.Tcp));
        return bytes;
    }

    internal static byte[] Udp(ConnectionKey key, ReadOnlySpan<byte> payload)
    {
        byte[] bytes = Reply(key, 8 + payload.Length, out int offset);
        var body = bytes.AsSpan(offset);
        Write16(body, 4, body.Length);
        payload.CopyTo(body[8..]);
        ushort checksum = TransportChecksum(bytes, offset, ProtocolType.Udp);
        Write16(body, 6, checksum == 0 ? ushort.MaxValue : checksum);
        return bytes;
    }

    private static byte[] Reply(ConnectionKey key, int length, out int offset)
    {
        bool ipv4 = key.LocalAddress.AddressFamily == AddressFamily.InterNetwork;
        offset = ipv4 ? 20 : 40;
        if (offset + length > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(length));
        byte[] bytes = new byte[offset + length];
        key.RemoteAddress.TryWriteBytes(bytes.AsSpan(ipv4 ? 12 : 8), out _);
        key.LocalAddress.TryWriteBytes(bytes.AsSpan(ipv4 ? 16 : 24), out _);
        if (ipv4)
        {
            bytes[0] = 0x45;
            Write16(bytes, 2, bytes.Length);
            bytes[6] = 0x40;
            bytes[8] = 64;
            bytes[9] = (byte)key.Protocol;
            Write16(bytes, 10, Checksum(bytes.AsSpan(0, offset)));
        }
        else
        {
            bytes[0] = 0x60;
            Write16(bytes, 4, length);
            bytes[6] = (byte)key.Protocol;
            bytes[7] = 64;
        }
        Write16(bytes, offset, key.RemotePort);
        Write16(bytes, offset + 2, key.LocalPort);
        return bytes;
    }

    private static ushort TransportChecksum(ReadOnlySpan<byte> bytes, int offset, ProtocolType protocol)
    {
        var addresses = bytes[0] >> 4 == 4 ? bytes[12..20] : bytes[8..40];
        uint sum = (uint)(bytes.Length - offset) + (uint)protocol + (ushort)~Checksum(addresses);
        return Checksum(bytes[offset..], sum);
    }

    private static ushort Checksum(ReadOnlySpan<byte> data, uint sum = 0)
    {
        for (int i = 0; i + 1 < data.Length; i += 2)
            sum += Read16(data, i);
        if (data.Length % 2 != 0)
            sum += (uint)data[^1] << 8;
        while (sum > ushort.MaxValue)
            sum = (sum >> 16) + (sum & 0xffff);
        return (ushort)~sum;
    }

    private static ushort Read16(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt16BigEndian(data[offset..]);

    private static void Write16(Span<byte> data, int offset, int value) =>
        BinaryPrimitives.WriteUInt16BigEndian(data[offset..], checked((ushort)value));
}
