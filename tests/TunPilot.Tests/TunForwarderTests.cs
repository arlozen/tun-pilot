using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using TunPilot.Core;
using TunPilot.Dns;
using TunPilot.Network;
using TunPilot.Proxy;
using Xunit;
using static TunPilot.Network.TcpFlags;

namespace TunPilot.Tests;

public sealed partial class TunForwarderTests : IAsyncDisposable
{
    private readonly CancellationTokenSource _timeout = new(TimeSpan.FromSeconds(10));
    private readonly BlockingCollection<byte[]> _outgoing = [];
    private readonly Channel<byte[]> _replies = Channel.CreateUnbounded<byte[]>();
    private readonly ConcurrentQueue<ConnectionKey> _decisions = [];
    private readonly LoopbackConnector _connector = new();
    private Task? _running;
    private CancellationToken Token => _timeout.Token;

    public async ValueTask DisposeAsync()
    {
        _timeout.Cancel();
        if (_running is not null)
            await _running.WaitAsync(TimeSpan.FromSeconds(3));
        _connector.Dispose();
        _outgoing.Dispose();
        _timeout.Dispose();
    }

    // 测试输入由本机发往隧道。使用相反方向的键生成输入，返回包应保留该键的端点。
    private static ConnectionKey Key(ProtocolType protocol, bool ipv6, int port = 49000) =>
        new(protocol, IPAddress.Parse(ipv6 ? "2001:db8::9" : "198.51.100.9"), 443,
            IPAddress.Parse(ipv6 ? "2001:db8:1::1" : "192.0.2.1"), port, DateTimeOffset.UnixEpoch);

    private TunForwarder Start(ForwardingOptions? options = null, Outbound? outbound = null, IPAddress? broadcast = null)
    {
        var forwarder = new TunForwarder((key, _) =>
        {
            _decisions.Enqueue(key);
            return ValueTask.FromResult(outbound ?? Outbound.Direct);
        }, _connector, options);
        _running = forwarder.RunAsync(_outgoing.Take, bytes => _replies.Writer.TryWrite(bytes), Token, broadcast);
        return forwarder;
    }

    [Fact]
    public async Task SubnetBroadcastIsDroppedBeforeRoutingButUnicastOnSamePortIsForwarded()
    {
        var local = IPAddress.Parse("192.0.2.1");
        var broadcast = IPAddress.Parse("192.0.2.3");
        var forwarder = Start(broadcast: broadcast);
        _outgoing.Add(TransportPacket.Udp(new(ProtocolType.Udp, broadcast, 137, local, 137), [1]));
        _outgoing.Add(TransportPacket.Udp(new(ProtocolType.Udp, IPAddress.Parse("192.0.2.2"), 137, local, 137), [2]));
        Assert.Equal(new byte[] { 2 }, (await _connector.Peer.ReceiveAsync(Token)).Buffer);
        Assert.Single(_decisions);
        Assert.Equal(1, forwarder.DroppedPackets);
        Assert.Equal(1, forwarder.FilteredPackets);
    }

    private async Task<TransportPacket> ReadAsync(ConnectionKey key)
    {
        byte[] bytes = await _replies.Reader.ReadAsync(Token);
        Assert.True(TransportPacket.TryRead(bytes, out var actual, out var packet));
        Assert.True(IpPacket.TryParse(bytes, out var ip));
        Assert.Equal(key, ip.GetOutboundConnection(key.ObservedAt));
        Assert.Equal(key.Protocol, actual.Protocol);
        return packet;
    }

    private async Task WaitEmptyAsync(TunForwarder forwarder)
    {
        while (forwarder.ActiveConnections != 0)
            await Task.Delay(5, Token);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ForwardedDnsAssociatesBeforeDeliveryAndLeavesPayloadIntact(bool tcp)
    {
        var cache = new DnsAssociationCache();
        var forwarder = new TunForwarder((_, _) => ValueTask.FromResult(Outbound.Direct), _connector,
            observe: key => cache.Observe(key.Protocol, key.RemoteAddress, key.RemotePort));
        _running = forwarder.RunAsync(_outgoing.Take, bytes => _replies.Writer.TryWrite(bytes), Token);
        var key = new ConnectionKey(tcp ? ProtocolType.Tcp : ProtocolType.Udp, IPAddress.Parse("192.0.2.53"),
            53, IPAddress.Parse("192.0.2.1"), 49000, DateTimeOffset.UnixEpoch);
        byte[] query = DnsMessage.CreateQuery("site.example", AddressFamily.InterNetwork, out _);
        var address = DnsSamples.Address;
        byte[] answer = DnsSamples.Reply(query, DnsSamples.Record(1, 30, address.GetAddressBytes()));
        if (tcp)
        {
            _outgoing.Add(TransportPacket.Tcp(key, Syn, 10, 0));
            using var peer = await _connector.Listener.AcceptSocketAsync(Token);
            using var stream = new NetworkStream(peer);
            uint ack = (await ReadAsync(key)).Sequence + 1;
            byte[] request = DnsSamples.Frame(query);
            var first = TransportPacket.Tcp(key, Ack, 11, ack, request.AsSpan(0, 5));
            _outgoing.Add(first);
            _outgoing.Add(first);
            _outgoing.Add(TransportPacket.Tcp(key, Ack, 16, ack, request.AsSpan(5)));
            Assert.Equal(16u, (await ReadAsync(key)).Ack);
            Assert.Equal(16u, (await ReadAsync(key)).Ack);
            Assert.Equal(11u + request.Length, (await ReadAsync(key)).Ack);
            byte[] received = new byte[request.Length];
            await stream.ReadExactlyAsync(received, Token);
            Assert.Equal(request, received);
            byte[] response = DnsSamples.Frame(answer);
            await stream.WriteAsync(response, Token);
            var data = new List<byte>();
            while (data.Count < response.Length)
                data.AddRange((await ReadAsync(key)).Payload.ToArray());
            Assert.Equal(response, data);
        }
        else
        {
            var peer = _connector.Peer;
            foreach (byte[] request in new[] { query, new byte[] { 1, 2 }, query })
            {
                _outgoing.Add(TransportPacket.Udp(key, request));
                var outgoing = await peer.ReceiveAsync(Token);
                Assert.Equal(request, outgoing.Buffer);
                byte[] reply = request == query ? answer : request;
                await peer.SendAsync(reply, outgoing.RemoteEndPoint, Token);
                Assert.Equal(reply, (await ReadAsync(key)).Payload.ToArray());
            }
        }
        Assert.Equal("site.example", cache.Lookup(address));
        Assert.Equal(1, forwarder.DirectConnections);
        Assert.Null(forwarder.LastError);
    }

    [Fact]
    public void ReplyChecksumsMatchFixedIpv4UdpAndIpv6TcpVectors()
    {
        byte[] udp = TransportPacket.Udp(Key(ProtocolType.Udp, false), [1, 2, 3]);
        Assert.Equal("4500001F0000400040114E90C0000201C6336409BF6801BB000B4E74010203", Convert.ToHexString(udp));
        byte[] syn = TransportPacket.Tcp(Key(ProtocolType.Tcp, true), Syn, 1, 0);
        Assert.Equal("600000000018064020010DB800010000000000000000000120010DB8000000000000000000000009"
            + "BF6801BB00000001000000006002FFFF7C890000020404B0", Convert.ToHexString(syn));
        udp[26] = udp[27] = 0;
        Assert.True(TransportPacket.TryRead(udp, out _, out _));
        byte[] ipv6 = TransportPacket.Udp(Key(ProtocolType.Udp, true), [1]);
        ipv6[46] = ipv6[47] = 0;
        Assert.False(TransportPacket.TryRead(ipv6, out _, out _));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TcpHandlesRetransmissionsOverlapWrapAroundAndBothHalfCloses(bool ipv6)
    {
        var forwarder = Start();
        var key = Key(ProtocolType.Tcp, ipv6);
        var syn = TransportPacket.Tcp(key, Syn, uint.MaxValue - 1, 0);
        _outgoing.Add(syn);
        using var peer = await _connector.Listener.AcceptSocketAsync(Token);
        using var stream = new NetworkStream(peer);
        var opening = await ReadAsync(key);
        Assert.Equal(Syn | Ack, opening.Flags);
        Assert.Equal(uint.MaxValue, opening.Ack);
        _outgoing.Add(syn);
        Assert.Equal(opening.Sequence, (await ReadAsync(key)).Sequence);
        uint seq = opening.Sequence + 1;
        _outgoing.Add(TransportPacket.Tcp(key, Ack, uint.MaxValue, seq));
        _outgoing.Add(TransportPacket.Tcp(key, Ack, 2, seq, "late"u8));
        Assert.Equal(uint.MaxValue, (await ReadAsync(key)).Ack);
        _outgoing.Add(TransportPacket.Tcp(key, Ack, uint.MaxValue, seq, "abc"u8));
        Assert.Equal(2u, (await ReadAsync(key)).Ack);
        _outgoing.Add(TransportPacket.Tcp(key, Ack, uint.MaxValue, seq, "abc"u8));
        Assert.Equal(2u, (await ReadAsync(key)).Ack);
        _outgoing.Add(TransportPacket.Tcp(key, Ack | Fin, 1, seq, "cde"u8, window: 3));
        Assert.Equal(5u, (await ReadAsync(key)).Ack);
        byte[] received = new byte[8];
        await stream.ReadExactlyAsync(received.AsMemory(0, 5), Token);
        Assert.Equal("abcde"u8.ToArray(), received[..5]);
        Assert.Equal(0, await stream.ReadAsync(received, Token));

        await stream.WriteAsync("hello"u8.ToArray(), Token);
        var reply = await ReadAsync(key);
        Assert.Equal(seq, reply.Sequence);
        Assert.Equal("hel"u8.ToArray(), reply.Payload.ToArray());
        _outgoing.Add(TransportPacket.Tcp(key, Ack, 5, seq + 3));
        Assert.Equal("lo"u8.ToArray(), (await ReadAsync(key)).Payload.ToArray());
        peer.Shutdown(SocketShutdown.Send);
        var fin = await ReadAsync(key);
        Assert.Equal(Ack | Fin, fin.Flags);
        Assert.Equal(seq + 5, fin.Sequence);
        _outgoing.Add(TransportPacket.Tcp(key, Ack, 5, seq + 6));
        await WaitEmptyAsync(forwarder);
        Assert.Single(_decisions);
        Assert.Equal(1, forwarder.DirectConnections);
        Assert.Equal(5, forwarder.UploadedBytes);
        Assert.Equal(5, forwarder.DownloadedBytes);
        Assert.Null(forwarder.LastError);
    }

    [Fact]
    public async Task MissingAckRetransmitsAndResetClosesUpstream()
    {
        var forwarder = Start();
        var key = Key(ProtocolType.Tcp, false);
        _outgoing.Add(TransportPacket.Tcp(key, Syn, 10, 0));
        using var peer = await _connector.Listener.AcceptSocketAsync(Token);
        var syn = await ReadAsync(key);
        _outgoing.Add(TransportPacket.Tcp(key, Ack, 11, syn.Sequence + 1));
        await peer.SendAsync(new byte[] { 19 }, SocketFlags.None, Token);
        var data = await ReadAsync(key);
        var retry = await ReadAsync(key);
        Assert.Equal(data.Sequence, retry.Sequence);
        Assert.Equal(data.Payload.ToArray(), retry.Payload.ToArray());
        _outgoing.Add(TransportPacket.Tcp(key, Rst, 11, 0));
        Assert.Equal(0, await peer.ReceiveAsync(new byte[1], SocketFlags.None, Token));
        await WaitEmptyAsync(forwarder);
        Assert.Null(forwarder.LastError);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DatagramFlowReusesSocketUntilIdleAndThenRoutesAgain(bool ipv6)
    {
        var forwarder = Start(new() { UdpIdleTimeout = TimeSpan.FromMilliseconds(250) });
        var key = Key(ProtocolType.Udp, ipv6);
        var peer = _connector.Peer;
        IPEndPoint? source = null;
        foreach (byte[] data in new byte[][] { [11, 22, 33], [], [7] })
        {
            _outgoing.Add(TransportPacket.Udp(key, data));
            var request = await peer.ReceiveAsync(Token);
            Assert.Equal(data, request.Buffer);
            source ??= request.RemoteEndPoint;
            Assert.Equal(source, request.RemoteEndPoint);
            await peer.SendAsync(data, source, Token);
            Assert.Equal(data, (await ReadAsync(key)).Payload.ToArray());
        }
        await WaitEmptyAsync(forwarder);
        var first = Assert.Single(_decisions);
        Assert.Equal(4, forwarder.UploadedBytes);
        Assert.Equal(4, forwarder.DownloadedBytes);
        Assert.Equal((0, 0), forwarder.ActiveByProtocol);
        Assert.Equal(key.RemoteAddress, first.LocalAddress);
        Assert.Equal(key.LocalAddress, first.RemoteAddress);
        _outgoing.Add(TransportPacket.Udp(key, [1]));
        await peer.ReceiveAsync(Token);
        Assert.True(_decisions.Last().ObservedAt > first.ObservedAt);
        Assert.Equal(2, forwarder.DirectConnections);
        _timeout.Cancel();
        await _running!;
        Assert.Equal(0, forwarder.ActiveConnections);
        Assert.Null(forwarder.LastError);
    }

    [Fact]
    public async Task ReboundUdpPortCannotKeepThePreviousDirectGrant()
    {
        var first = new TaskCompletionSource<ConnectionKey>(TaskCreationOptions.RunContinuationsAsynchronously);
        var changed = new TaskCompletionSource<ConnectionKey>(TaskCreationOptions.RunContinuationsAsynchronously);
        var forwarder = new TunForwarder((key, _) =>
        {
            if (first.TrySetResult(key))
                return ValueTask.FromResult(Outbound.Direct);
            changed.SetResult(key);
            return ValueTask.FromResult(Outbound.Reject);
        }, _connector, canReuseDirectUdp: _ => false);
        _running = forwarder.RunAsync(_outgoing.Take, bytes => _replies.Writer.TryWrite(bytes), Token);
        var key = Key(ProtocolType.Udp, false);
        _outgoing.Add(TransportPacket.Udp(key, [1]));
        Assert.Equal(new byte[] { 1 }, (await _connector.Peer.ReceiveAsync(Token)).Buffer);
        var original = await first.Task.WaitAsync(Token);
        await Task.Delay(20, Token);
        _outgoing.Add(TransportPacket.Udp(key, [2]));
        var next = await changed.Task.WaitAsync(Token);
        await WaitEmptyAsync(forwarder);
        Assert.True(next.ObservedAt > original.ObservedAt);
        Assert.Equal(original.LocalPort, next.LocalPort);
        Assert.Equal(1, forwarder.DirectConnections);
        Assert.Equal(1, forwarder.RejectedConnections);
        Assert.Equal(0, _connector.Peer.Available);
        Assert.Null(forwarder.LastError);
    }

    [Fact]
    public async Task RejectResetsSynDropsUdpAndDoesNotOpenAnOutlet()
    {
        var forwarder = Start(outbound: Outbound.Reject);
        var key = Key(ProtocolType.Tcp, false);
        _outgoing.Add(TransportPacket.Udp(Key(ProtocolType.Udp, false), [12]));
        _outgoing.Add(TransportPacket.Tcp(key, Syn, 77, 0));
        var response = await ReadAsync(key);
        Assert.Equal(Rst | Ack, response.Flags);
        Assert.Equal(78u, response.Ack);
        await WaitEmptyAsync(forwarder);
        Assert.Equal(2, forwarder.RejectedConnections);
        Assert.Equal(0, _connector.Attempts);
        Assert.False(_replies.Reader.TryRead(out _));
    }

    [Fact]
    public async Task BlockedConnectionDoesNotStallOtherFlowsAndAdmissionIsBounded()
    {
        _connector.BlockTcp = true;
        var forwarder = Start(new() { MaxConnections = 2, ConnectTimeout = TimeSpan.FromMilliseconds(600) });
        var key = Key(ProtocolType.Tcp, true);
        var second = Key(ProtocolType.Tcp, true, 49001);
        _outgoing.Add(TransportPacket.Tcp(key, Syn, 10, 0));
        _outgoing.Add(TransportPacket.Udp(Key(ProtocolType.Udp, false), [4]));
        _outgoing.Add(TransportPacket.Tcp(second, Syn, 77, 0));
        Assert.Equal(78u, (await ReadAsync(second)).Ack);
        Assert.Equal(new byte[] { 4 }, (await _connector.Peer.ReceiveAsync(Token)).Buffer);
        Assert.Equal(11u, (await ReadAsync(key)).Ack);
        Assert.IsType<TimeoutException>(forwarder.LastError);
        Assert.Equal(1, forwarder.FailedConnections);
        Assert.Equal(2, _decisions.Count);
        Assert.Equal(1, forwarder.DroppedPackets);
        Assert.Equal(1, forwarder.ConnectionLimitDrops);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task InvalidChecksumOrUnsolicitedTcpNeverOpensConnections(bool ipv6)
    {
        var forwarder = Start();
        var key = Key(ProtocolType.Tcp, ipv6);
        var corrupt = TransportPacket.Tcp(key, Syn, 12, 0);
        corrupt[^1] ^= 1;
        _outgoing.Add(corrupt);
        var udp = TransportPacket.Udp(Key(ProtocolType.Udp, ipv6), [1, 2, 3]);
        udp[^1] ^= 1;
        _outgoing.Add(udp);
        _outgoing.Add(TransportPacket.Tcp(key, Rst, 0, 0));
        _outgoing.Add(TransportPacket.Tcp(key, Ack, 15, 78));
        var response = await ReadAsync(key);
        Assert.Equal(Rst, response.Flags);
        Assert.Equal(78u, response.Sequence);
        Assert.Equal(4, forwarder.DroppedPackets);
        Assert.Equal(2, forwarder.FilteredPackets);
        Assert.Equal(2, forwarder.UnmatchedTcpDrops);
        Assert.Empty(_decisions);
    }

    private sealed class LoopbackConnector : IOutboundConnector, IDisposable
    {
        internal readonly TcpListener Listener = new(IPAddress.Loopback, 0);
        internal readonly UdpClient Peer = new(new IPEndPoint(IPAddress.Loopback, 0));
        internal bool BlockTcp;
        internal int Attempts;

        internal LoopbackConnector() => Listener.Start();

        public async ValueTask<Socket> ConnectTcpAsync(Outbound outbound, IPEndPoint target, CancellationToken token)
        {
            Interlocked.Increment(ref Attempts);
            if (BlockTcp)
                await Task.Delay(Timeout.Infinite, token);
            return await new OutboundConnector().ConnectTcpAsync(outbound,
                outbound == Outbound.Direct ? (IPEndPoint)Listener.LocalEndpoint : target, token);
        }

        public ValueTask<IUdpAssociation> OpenUdpAsync(Outbound outbound, IPEndPoint target, CancellationToken token)
        {
            Interlocked.Increment(ref Attempts);
            return new OutboundConnector().OpenUdpAsync(outbound, (IPEndPoint)Peer.Client.LocalEndPoint!, token);
        }

        public void Dispose()
        {
            Listener.Dispose();
            Peer.Dispose();
        }
    }
}
