using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TunPilot.Proxy;

public sealed class Socks5Exception(byte reply) : IOException($"SOCKS5 请求失败，REP=0x{reply:X2}。")
{
    public byte Reply { get; } = reply;
}

internal static class Socks5Protocol
{
    internal static async ValueTask GreetAsync(Socket control, CancellationToken token)
    {
        using var stream = new NetworkStream(control, ownsSocket: false);
        await stream.WriteAsync(new byte[] { 5, 1, 0 }, token);
        byte[] response = new byte[2];
        await stream.ReadExactlyAsync(response, token);
        if (response[0] != 5 || response[1] != 0)
            throw new InvalidDataException("SOCKS5 上游未接受无认证连接。");
    }

    // RFC 1928。TCP 传入实际目标，UDP 在中继分配前尚不知道本地端点，发送全零地址和端口。
    internal static async ValueTask<(string Host, int Port)> RequestAsync(Socket control,
        IPEndPoint? target, CancellationToken token)
    {
        await GreetAsync(control, token);
        using var stream = new NetworkStream(control, ownsSocket: false);
        byte[] response = new byte[4];

        var any = control.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any;
        byte[] request = UdpHeader(target ?? new IPEndPoint(any, 0));
        request[0] = 5;
        request[1] = target is null ? (byte)3 : (byte)1;
        await stream.WriteAsync(request, token);
        await stream.ReadExactlyAsync(response, token);
        if (response[0] != 5 || response[2] != 0)
            throw new InvalidDataException("无效的 SOCKS5 响应。");
        if (response[1] != 0)
            throw new Socks5Exception(response[1]);

        int length;
        switch (response[3])
        {
            case 1: length = 4; break;
            case 4: length = 16; break;
            case 3:
                await stream.ReadExactlyAsync(response.AsMemory(0, 1), token);
                length = response[0];
                if (length == 0)
                    throw new InvalidDataException("SOCKS5 返回了空域名。");
                break;
            default: throw new InvalidDataException("未知的 SOCKS5 地址类型。");
        }

        byte[] bound = new byte[length + 2];
        await stream.ReadExactlyAsync(bound, token);
        string host = response[3] == 3 ? Encoding.ASCII.GetString(bound, 0, length)
            : new IPAddress(bound.AsSpan(0, length)).ToString();
        return (host, BinaryPrimitives.ReadUInt16BigEndian(bound.AsSpan(length)));
    }

    internal static byte[] UdpHeader(IPEndPoint target)
    {
        bool ipv4 = target.AddressFamily == AddressFamily.InterNetwork;
        byte[] header = new byte[ipv4 ? 10 : 22];
        header[3] = ipv4 ? (byte)1 : (byte)4;
        target.Address.TryWriteBytes(header.AsSpan(4), out _);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(header.Length - 2), (ushort)target.Port);
        return header;
    }
}
