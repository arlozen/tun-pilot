using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TunPilot.Core;

namespace TunPilot.Dns;

/// <summary>一个 UDP 查询使用一条独立的代理 TCP 连接，超时和取消由调用方控制。</summary>
public sealed class DnsTcpExchange(IOutboundConnector connector)
{
    public async ValueTask<byte[]> ExchangeAsync(Outbound.Socks5 proxy, IPAddress server,
        ReadOnlyMemory<byte> query, CancellationToken token)
    {
        var expected = DnsMessage.Inspect(query.Span, false, out int questionEnd, out int limit);
        using var socket = await connector.ConnectTcpAsync(proxy, new(server, 53), token).ConfigureAwait(false);
        using var stream = new NetworkStream(socket);
        byte[] frame = new byte[query.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)query.Length);
        query.CopyTo(frame.AsMemory(2));
        await stream.WriteAsync(frame, token).ConfigureAwait(false);
        await stream.ReadExactlyAsync(frame.AsMemory(0, 2), token).ConfigureAwait(false);
        byte[] reply = new byte[BinaryPrimitives.ReadUInt16BigEndian(frame)];
        await stream.ReadExactlyAsync(reply, token).ConfigureAwait(false);
        if (DnsMessage.Inspect(reply, true, out _, out _) != expected)
            throw new InvalidDataException("DNS 应答与请求不匹配。");
        if (reply.Length <= limit)
            return reply;

        // 只返回完整问题和 TC，客户端可按 TCP 重试。绝不截取半条资源记录。
        byte[] truncated = query[..questionEnd].ToArray();
        truncated[2] = (byte)(reply[2] | 2);
        truncated[3] = (byte)(reply[3] & ~0x20); // 无完整应答，清除 AD。
        truncated.AsSpan(6, 6).Clear();
        return truncated;
    }
}
