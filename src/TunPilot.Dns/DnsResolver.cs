using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TunPilot.Core;

namespace TunPilot.Dns;

/// <summary>通过指定出口向明确给出的 DNS 服务器查询。UDP 截断时仍使用原出口和服务器重试 TCP。</summary>
public sealed class DnsResolver(IOutboundConnector connector, DnsAssociationCache? associations = null)
{
    private readonly IOutboundConnector _connector = connector ?? throw new ArgumentNullException(nameof(connector));

    public async Task<IReadOnlyList<IPAddress>> ResolveAsync(string domain, AddressFamily family,
        IPEndPoint server, Outbound outbound, bool tcpOnly = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(outbound);
        cancellationToken.ThrowIfCancellationRequested();
        byte[] query = DnsMessage.CreateQuery(domain, family, out var question);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            DnsAnswer? answer = null;
            if (!tcpOnly)
            {
                await using var udp = await _connector.OpenUdpAsync(outbound, server, timeout.Token).ConfigureAwait(false);
                await udp.SendAsync(query, timeout.Token).ConfigureAwait(false);
                byte[] buffer = new byte[ushort.MaxValue];
                do
                {
                    int count = await udp.ReceiveAsync(buffer, timeout.Token).ConfigureAwait(false);
                    if (DnsMessage.TryReadAnswer(buffer.AsSpan(0, count), question, out answer))
                        break;
                } while (true);
            }
            if (answer is null || answer.Truncated)
            {
                using var socket = await _connector.ConnectTcpAsync(outbound, server, timeout.Token).ConfigureAwait(false);
                using var stream = new NetworkStream(socket);
                byte[] frame = new byte[2 + query.Length];
                BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)query.Length);
                query.CopyTo(frame, 2);
                await stream.WriteAsync(frame, timeout.Token).ConfigureAwait(false);
                await stream.ReadExactlyAsync(frame.AsMemory(0, 2), timeout.Token).ConfigureAwait(false);
                byte[] response = new byte[BinaryPrimitives.ReadUInt16BigEndian(frame)];
                await stream.ReadExactlyAsync(response, timeout.Token).ConfigureAwait(false);
                if (!DnsMessage.TryReadAnswer(response, question, out answer) || answer.Truncated)
                    throw new InvalidDataException("DNS TCP 应答无效、截断或与查询不匹配。");
            }
            if (answer.ResponseCode is not (0 or 3))
                throw new IOException($"DNS 查询失败，返回码 {answer.ResponseCode}。");
            associations?.Record(question.Name, answer);
            return answer.Addresses;
        }
        catch (OperationCanceledException error) when (!cancellationToken.IsCancellationRequested && timeout.IsCancellationRequested)
        {
            throw new TimeoutException("DNS 查询超时。", error);
        }
    }
}
