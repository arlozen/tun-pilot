using System.Net;
using System.Net.Sockets;
using TunPilot.Core;
using TunPilot.Dns;
using TunPilot.Proxy;
using Xunit;
using static TunPilot.Tests.DnsSamples;

namespace TunPilot.Tests;

internal static class DnsSamples
{
    internal static readonly IPAddress Address = IPAddress.Parse("198.51.100.7");
    internal static readonly IPAddress Address6 = IPAddress.Parse("2001:db8::7");

    internal static byte[] Reply(byte[] query, params byte[][] answers)
    {
        byte[] reply = [.. query, .. answers.SelectMany(record => record)];
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[7] = (byte)answers.Length;
        return reply;
    }

    internal static byte[] Record(byte type, uint ttl, byte[] data, byte[]? owner = null) =>
        [.. owner ?? [0xc0, 12], 0, type, 0, 1, (byte)(ttl >> 24), (byte)(ttl >> 16), (byte)(ttl >> 8),
            (byte)ttl, (byte)(data.Length >> 8), (byte)data.Length, .. data];

    internal static byte[] Frame(byte[] message) => [(byte)(message.Length >> 8), (byte)message.Length, .. message];

    internal sealed class Clock : TimeProvider
    {
        private long _ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _ticks;
        internal void Advance(int seconds) => _ticks += TimeSpan.FromSeconds(seconds).Ticks;
    }
}

public sealed class DnsTests
{
    [Fact]
    public void CompressedAliasChainUsesOriginalNameAndShortestLifetimeRegardlessOfOrder()
    {
        byte[] query = DnsMessage.CreateQuery("Api.Example.", AddressFamily.InterNetwork, out var question);
        Assert.Equal("api.example", question.Name);
        Assert.Equal("0100000100000000000003617069076578616D706C650000010001", Convert.ToHexString(query[2..]));
        byte[] edge = [4, .. "EDGE"u8, 0xc0, 16];
        byte[] cdn = [3, .. "cdn"u8, 0xc0, 16];
        byte[] reply = Reply(query,
            Record(1, 60, Address.GetAddressBytes(), edge),
            Record(1, 30, [192, 0, 2, 2], edge),
            Record(5, 11, [0xc0, (byte)query.Length], cdn),
            Record(1, 3, [203, 0, 113, 1], [3, .. "bad"u8, 0xc0, 16]),
            Record(5, 25, cdn));
        Assert.True(DnsMessage.TryReadAnswer(reply, question, out var answer));
        Assert.Equal(new[] { Address, IPAddress.Parse("192.0.2.2") }, answer.Addresses);
        Assert.Equal(TimeSpan.FromSeconds(11), answer.Ttl);
    }

    [Fact]
    public void OnlyRequestedFamilyAndAnswerSectionAreUsedEvenWithEdns()
    {
        byte[] query = DnsMessage.CreateQuery("例子.测试", AddressFamily.InterNetworkV6, out var question);
        Assert.Equal("xn--fsqu00a.xn--0zwm56d", question.Name);
        byte[] response = Reply(query, Record(1, 1, Address.GetAddressBytes()),
            Record(28, 40, Address6.GetAddressBytes()), Record(28, 20, Address6.GetAddressBytes()),
            Record(28, 2, IPAddress.IPv6Loopback.GetAddressBytes()), Record(41, 0, [], [0]));
        response[7] = 3;
        response[9] = 1;
        response[11] = 1;
        Assert.True(DnsMessage.TryReadAnswer(response, question, out var answer));
        Assert.Equal(Address6, Assert.Single(answer.Addresses));
        Assert.Equal(TimeSpan.FromSeconds(20), answer.Ttl);
        response[^6] = 1;
        Assert.False(DnsMessage.TryReadAnswer(response, question, out _));
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(0x80000001u)]
    public void InvalidOrZeroTtlStillResolvesButDoesNotAssociate(uint ttl)
    {
        byte[] query = DnsMessage.CreateQuery("example.org", AddressFamily.InterNetwork, out var question);
        var cache = new DnsAssociationCache();
        Assert.True(DnsMessage.TryReadAnswer(Reply(query, Record(1, ttl, Address.GetAddressBytes())), question, out var answer));
        Assert.Equal(Address, Assert.Single(answer.Addresses));
        cache.Record(question.Name, answer);
        Assert.Null(cache.Lookup(Address));
    }

    [Fact]
    public void MalformedOrUnmatchedMessagesNeverPublishPartialAnswers()
    {
        byte[] query = DnsMessage.CreateQuery("api.example", AddressFamily.InterNetwork, out var question);
        byte[] record = Record(1, 60, Address.GetAddressBytes());
        byte[] reply = Reply(query, record, record);
        for (int i = 0; i < reply.Length; i++)
            Assert.False(DnsMessage.TryReadAnswer(reply.AsSpan(0, i), question, out _));
        for (int i = 0; i < query.Length; i++)
            Assert.False(DnsMessage.TryReadQuery(query.AsSpan(0, i), out _));
        Assert.True(DnsMessage.TryReadQuery(query, out var parsed));
        Assert.Equal(question, parsed);
        Assert.False(DnsMessage.TryReadQuery(reply, out _));
        foreach (int i in new[] { 0, 2, 4, 13, query.Length - 3, query.Length - 1 })
        {
            byte[] changed = [.. reply];
            changed[i] ^= 0x80;
            Assert.False(DnsMessage.TryReadAnswer(changed, question, out _));
        }
        foreach (byte[] invalid in new byte[][]
        {
            [.. reply, 0], Reply(query, record, Record(1, 1, [1, 2, 3])),
            Reply(query, Record(5, 1, [0xc0, 12])), Reply(query, Record(5, 1, [0xc0, 16, 0])),
            Reply(query, Record(5, 1, [0xc0, 16]), Record(5, 1, [1, 97, 0])),
            Reply(query, Record(5, 1, [0xc0, 16]), record),
            Reply(query, Record(1, 1, [1, 2, 3, 4], [0xc0, (byte)query.Length])),
            Reply(query, Record(1, 1, [1, 2, 3, 4], [0xc0, 13])),
            Reply(query, Record(1, 1, [1, 2, 3, 4], [0xc0, 0])),
            Reply(query, Record(1, 1, [1, 2, 3, 4], [64, .. new byte[64], 0]))
        })
            Assert.False(DnsMessage.TryReadAnswer(invalid, question, out _));
    }

    [Fact]
    public void AssociationExpiresOnMonotonicClockAndRefusesSharedIpUntilUnique()
    {
        var clock = new Clock();
        var cache = new DnsAssociationCache(2, clock);
        var first = new DnsAnswer([Address, Address6], TimeSpan.FromSeconds(10));
        cache.Record("api.example", first);
        clock.Advance(4);
        cache.Record("cdn.example", new([Address], TimeSpan.FromSeconds(3)));
        Assert.Equal(1, cache.AssociatedAddresses);
        Assert.Null(cache.Lookup(Address));
        Assert.Equal("api.example", cache.Lookup(Address6));
        clock.Advance(3);
        Assert.Equal("api.example", cache.Lookup(Address));
        cache.Record("api.example", new([Address], TimeSpan.FromSeconds(20)));
        cache.Record("third.example", new([IPAddress.Loopback], TimeSpan.FromSeconds(5)));
        Assert.Null(cache.Lookup(Address6));
        clock.Advance(5);
        Assert.Null(cache.Lookup(IPAddress.Loopback));
        Assert.Equal(1, cache.AssociatedAddresses);
        Assert.Equal("api.example", cache.Lookup(Address));
        clock.Advance(15);
        Assert.Null(cache.Lookup(Address));
    }

    [Fact]
    public void OverflowAtSharedAddressDoesNotSelectAnArbitraryHost()
    {
        var clock = new Clock();
        var cache = new DnsAssociationCache(clock: clock);
        for (int i = 0; i < 10; i++)
            cache.Record($"test{i}.example", new([Address], TimeSpan.FromSeconds(i + 1)));
        clock.Advance(9);
        Assert.Null(cache.Lookup(Address));
        clock.Advance(1);
        cache.Record("new.example", new([Address], TimeSpan.FromSeconds(1)));
        Assert.Equal("new.example", cache.Lookup(Address));
    }

    // Windows 分别保留 TCP 和 UDP 端口。核对解析器仍请求同一目标后，再连接独立的回环监听端。
    private sealed class DnsLoopback(IPEndPoint server, IPEndPoint tcp) : IOutboundConnector
    {
        private readonly OutboundConnector _connector = new();

        public ValueTask<Socket> ConnectTcpAsync(Outbound outbound, IPEndPoint target, CancellationToken token)
        {
            Assert.Equal(server, target);
            Assert.Equal(Outbound.Direct, outbound);
            return _connector.ConnectTcpAsync(outbound, tcp, token);
        }

        public ValueTask<IUdpAssociation> OpenUdpAsync(Outbound outbound, IPEndPoint target, CancellationToken token)
        {
            Assert.Equal(server, target);
            Assert.Equal(Outbound.Direct, outbound);
            return _connector.OpenUdpAsync(outbound, server, token);
        }
    }

    [Fact]
    public async Task ResolverIgnoresWrongIdAndRetriesTruncatedUdpOverFramedTcp()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var token = timeout.Token;
        using var tcp = new TcpListener(IPAddress.Loopback, 0);
        tcp.Start();
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var server = (IPEndPoint)udp.Client.LocalEndPoint!;
        var cache = new DnsAssociationCache();
        var resolver = new DnsResolver(new DnsLoopback(server, (IPEndPoint)tcp.LocalEndpoint), cache);
        var result = resolver.ResolveAsync("API.Example.", AddressFamily.InterNetworkV6, server, Outbound.Direct,
            cancellationToken: token);
        var request = await udp.ReceiveAsync(token);
        byte[] wrong = Reply(request.Buffer, Record(28, 30, IPAddress.IPv6Loopback.GetAddressBytes()));
        wrong[0] ^= 1;
        await udp.SendAsync(wrong, request.RemoteEndPoint, token);
        byte[] truncated = Reply(request.Buffer);
        truncated[2] |= 2;
        await udp.SendAsync(truncated, request.RemoteEndPoint, token);
        using var client = await tcp.AcceptTcpClientAsync(token);
        using var stream = client.GetStream();
        byte[] query = new byte[request.Buffer.Length + 2];
        await stream.ReadExactlyAsync(query, token);
        Assert.Equal(Frame(request.Buffer), query);
        byte[] reply = Frame(Reply(request.Buffer, Record(28, 60, Address6.GetAddressBytes())));
        await stream.WriteAsync(reply.AsMemory(0, 1), token);
        await stream.WriteAsync(reply.AsMemory(1), token);
        Assert.Equal(Address6, Assert.Single(await result));
        Assert.Null(cache.Lookup(IPAddress.IPv6Loopback));
        Assert.Equal("api.example", cache.Lookup(Address6));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task ResolverDistinguishesNoDataAndNxDomainFromFailure(int code)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var token = timeout.Token;
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var server = (IPEndPoint)udp.Client.LocalEndPoint!;
        var resolver = new DnsResolver(new OutboundConnector());
        var result = resolver.ResolveAsync("test.example", AddressFamily.InterNetwork, server, Outbound.Direct,
            cancellationToken: token);
        var request = await udp.ReceiveAsync(token);
        byte[] response = Reply(request.Buffer);
        response[3] |= (byte)code;
        await udp.SendAsync(response, request.RemoteEndPoint, token);
        if (code == 2)
            await Assert.ThrowsAsync<IOException>(() => result);
        else
            Assert.Empty(await result);
    }
}
