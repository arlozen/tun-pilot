using System.Net;
using System.Net.Sockets;
using TunPilot.Core;
using TunPilot.Dns;
using Xunit;
using static TunPilot.Tests.DnsSamples;

namespace TunPilot.Tests;

public sealed class DnsTcpExchangeTests
{
    private static readonly Outbound.Socks5 Proxy = new("proxy", "proxy.example", 1080);

    private sealed class Connector(IPEndPoint loopback) : IOutboundConnector
    {
        public async ValueTask<Socket> ConnectTcpAsync(Outbound outbound, IPEndPoint target, CancellationToken token)
        {
            Assert.Same(Proxy, outbound);
            Assert.Equal(new IPEndPoint(Address, 53), target);
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(loopback, token);
            return socket;
        }

        public ValueTask<IUdpAssociation> OpenUdpAsync(Outbound outbound, IPEndPoint target, CancellationToken token) =>
            throw new InvalidOperationException();
    }

    private static async Task<byte[]> Exchange(byte[] query, byte[] response)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var exchange = new DnsTcpExchange(new Connector((IPEndPoint)listener.LocalEndpoint));
        var task = exchange.ExchangeAsync(Proxy, Address, query, deadline.Token);
        using var remote = await listener.AcceptTcpClientAsync(deadline.Token);
        var stream = remote.GetStream();
        byte[] packet = new byte[query.Length + 2];
        await stream.ReadExactlyAsync(packet, deadline.Token);
        Assert.Equal(Frame(query), packet);
        byte[] wire = Frame(response);
        await stream.WriteAsync(wire.AsMemory(0, 1), deadline.Token);
        await stream.WriteAsync(wire.AsMemory(1), deadline.Token);
        return await task;
    }

    [Theory]
    [InlineData(1)]
    [InlineData(28)]
    [InlineData(16)]
    [InlineData(65)]
    public async Task PreservesQuestionAndNegativeAnswer(byte type)
    {
        var query = DnsMessage.CreateQuery("test.example", AddressFamily.InterNetwork, out _);
        query[^3] = type;
        var response = Reply(query);
        response[3] |= 3;
        Assert.Equal(response, await Exchange(query, response));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    [InlineData(13)]
    [InlineData(27)]
    [InlineData(29)]
    [InlineData(7)]
    public async Task RejectsWrongTransactionFlagsQuestionOrCount(int index)
    {
        var query = DnsMessage.CreateQuery("test.example", AddressFamily.InterNetwork, out _);
        var response = Reply(query);
        response[index] ^= 128;
        await Assert.ThrowsAsync<InvalidDataException>(() => Exchange(query, response));
    }

    [Theory]
    [InlineData(0, 600, true)]
    [InlineData(100, 600, true)]
    [InlineData(1024, 600, false)]
    [InlineData(4096, 1250, true)]
    public async Task HonorsEdnsAndReturnsOnlyQuestionWhenTooLarge(int size, int length, bool truncate)
    {
        var question = DnsMessage.CreateQuery("test.example", AddressFamily.InterNetwork, out _);
        byte[] query = [.. question];
        if (size > 0)
        {
            query[11] = 1;
            query = [.. query, 0, 0, 41, (byte)(size >> 8), (byte)size, 0, 0, 0, 0, 0, 0];
        }
        var response = Reply(question, Record(16, 60, new byte[length]));
        var result = await Exchange(query, response);
        Assert.Equal(truncate ? 2 : 0, result[2] & 2);
        if (truncate)
        {
            Assert.Equal(question[4..], result[4..]);
            Assert.Equal(question[..2], result[..2]);
        }
        else
            Assert.Equal(response, result);
    }

    [Fact]
    public async Task InvalidQueryRejectedBeforeDial()
    {
        var exchange = new DnsTcpExchange(new Connector(new(IPAddress.Loopback, 0)));
        await Assert.ThrowsAsync<InvalidDataException>(async () =>
            await exchange.ExchangeAsync(Proxy, Address, new byte[12], default));
    }
}
