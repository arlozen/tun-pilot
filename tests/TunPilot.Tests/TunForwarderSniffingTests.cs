using System.Net;
using System.Net.Sockets;
using TunPilot.Core;
using TunPilot.Dns;
using TunPilot.Network;
using TunPilot.Routing;
using Xunit;
using static TunPilot.Network.TcpFlags;

namespace TunPilot.Tests;

public sealed partial class TunForwarderTests
{
    private string SniffRules => $$"""
        {
          "outbounds": [{"name":"Lab","type":"socks5","host":"127.0.0.1","port":{{((IPEndPoint)_connector.Listener.LocalEndpoint).Port}}}],
          "rules": [
            {"type":"DOMAIN","value":"blocked.example","outbound":"REJECT"},
            {"type":"DOMAIN-SUFFIX","value":"example","outbound":"Lab"},
            {"type":"NETWORK","value":"TCP","outbound":"REJECT"},
            {"type":"MATCH","outbound":"Lab"}
          ]
        }
        """;

    private TunForwarder StartSniffing(RoutingEngine engine, DnsAssociationCache? cache = null,
        ForwardingOptions? options = null)
    {
        var forwarder = new TunForwarder((key, _) =>
        {
            _decisions.Enqueue(key);
            return ValueTask.FromResult(engine.Plan(new ConnectionMetadata(key.Protocol, key.RemotePort,
                key.RemoteAddress, cache?.Lookup(key.RemoteAddress))));
        }, _connector, options);
        _running = forwarder.RunAsync(_outgoing.Take, bytes => _replies.Writer.TryWrite(bytes), Token);
        return forwarder;
    }

    private async Task<uint> OpenForSniffingAsync(ConnectionKey key)
    {
        _outgoing.Add(TransportPacket.Tcp(key, Syn, 10, 0));
        var syn = await ReadAsync(key);
        Assert.Equal(Syn | Ack, syn.Flags);
        Assert.Equal(0, _connector.Attempts);
        return syn.Sequence + 1;
    }

    private async Task<NetworkStream> AcceptProxyAsync(ConnectionKey key)
    {
        var socket = await _connector.Listener.AcceptSocketAsync(Token);
        var stream = new NetworkStream(socket, ownsSocket: true);
        byte[] greeting = new byte[3];
        await stream.ReadExactlyAsync(greeting, Token);
        Assert.Equal(new byte[] { 5, 1, 0 }, greeting);
        await stream.WriteAsync(new byte[] { 5, 0 }, Token);
        // 嗅探名称只参与分流。CONNECT 仍须携带原始地址和端口。
        byte[] address = key.LocalAddress.GetAddressBytes();
        byte[] request = new byte[address.Length + 6];
        await stream.ReadExactlyAsync(request, Token);
        Assert.Equal(new byte[] { 5, 1, 0, (byte)(address.Length == 4 ? 1 : 4) }, request[..4]);
        Assert.Equal(address, request[4..^2]);
        Assert.Equal(key.LocalPort, request[^2] * 256 + request[^1]);
        await stream.WriteAsync(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, Token);
        return stream;
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SniffingOverridesDnsPreservesRuleSnapshotAndDeliversOverlapsOnce(bool tls)
    {
        var key = tls ? Key(ProtocolType.Tcp, true)
            : new ConnectionKey(ProtocolType.Tcp, IPAddress.Parse("198.51.100.9"), 8080,
                IPAddress.Parse("192.0.2.1"), 49000);
        var cache = new DnsAssociationCache();
        cache.Record("blocked.example", new([key.LocalAddress], TimeSpan.FromMinutes(1), 0));
        var engine = RoutingEngine.FromJson(SniffRules);
        var forwarder = StartSniffing(engine, cache);
        uint ack = await OpenForSniffingAsync(key);
        engine.ReloadJson(SniffRules.Replace("DOMAIN-SUFFIX", "DOMAIN"));
        byte[] bytes = tls ? TlsSamples.Record(TlsSamples.Hello(TlsSamples.ServerName("api.example")))
            : "POST / HTTP/1.1\r\nHOST: API.example:8080\r\nContent-Length: 4\r\n\r\nbody"u8.ToArray();
        var part = TransportPacket.Tcp(key, Ack, 11, ack, bytes.AsSpan(0, 13));
        _outgoing.Add(TransportPacket.Tcp(key, Ack, 24, ack, bytes.AsSpan(13)));
        Assert.Equal(11u, (await ReadAsync(key)).Ack);
        _outgoing.Add(part);
        _outgoing.Add(part);
        Assert.Equal(24u, (await ReadAsync(key)).Ack);
        Assert.Equal(24u, (await ReadAsync(key)).Ack);
        _outgoing.Add(TransportPacket.Tcp(key, Ack, 24, ack, bytes.AsSpan(13, 4)));
        Assert.Equal(28u, (await ReadAsync(key)).Ack);
        Assert.Equal(0, _connector.Attempts);
        _outgoing.Add(TransportPacket.Tcp(key, Ack | Fin, 21, ack, bytes.AsSpan(10)));
        using var stream = await AcceptProxyAsync(key);
        Assert.Equal(12u + bytes.Length, (await ReadAsync(key)).Ack);
        using var received = new MemoryStream();
        await stream.CopyToAsync(received, Token);
        Assert.Equal(bytes, received.ToArray());
        Assert.Equal("blocked.example", cache.Lookup(key.LocalAddress));
        Assert.Single(_decisions);
        Assert.Equal(tls ? 1 : 0, forwarder.TlsSniConnections);
        Assert.Equal(tls ? 0 : 1, forwarder.HttpHostConnections);
        Assert.Equal(1, forwarder.ProxiedConnections);
        Assert.Equal("Connected", forwarder.LastProxyAttempt);
        Assert.Equal(0, forwarder.SniffFallbacks);
        Assert.Null(forwarder.LastError);
    }

    [Theory]
    [InlineData("blocked.example")]
    [InlineData("outside.test")]
    public async Task NewNameReplacesDnsEvenWhenOnlyNonDomainRuleMatches(string name)
    {
        var key = Key(ProtocolType.Tcp, false);
        var cache = new DnsAssociationCache();
        cache.Record("allowed.example", new([key.LocalAddress], TimeSpan.FromMinutes(1), 0));
        var forwarder = StartSniffing(RoutingEngine.FromJson(SniffRules), cache);
        uint ack = await OpenForSniffingAsync(key);
        _outgoing.Add(TransportPacket.Tcp(key, Ack, 11, ack, TlsSamples.Record(TlsSamples.Hello(TlsSamples.ServerName(name)))));
        var reset = await ReadAsync(key);
        Assert.Equal(Rst | Ack, reset.Flags);
        Assert.Equal(ack, reset.Sequence);
        await WaitEmptyAsync(forwarder);
        Assert.Equal(1, forwarder.TlsSniConnections);
        Assert.Equal(1, forwarder.RejectedConnections);
        Assert.Equal(0, _connector.Attempts);
        Assert.Null(forwarder.LastError);
    }

    [Theory]
    [InlineData("limit")]
    [InlineData("timeout")]
    [InlineData("unknown")]
    [InlineData("server-first")]
    [InlineData("fin")]
    public async Task UnavailableNameFallsBackToDnsWithoutLosingBytesOrSwitchingLater(string reason)
    {
        var key = Key(ProtocolType.Tcp, false);
        var cache = new DnsAssociationCache();
        cache.Record("allowed.example", new([key.LocalAddress], TimeSpan.FromMinutes(1), 0));
        var forwarder = StartSniffing(RoutingEngine.FromJson(SniffRules), cache, new()
        {
            MaxSniffBytes = reason == "limit" ? 12 : 1024,
            SniffTimeout = TimeSpan.FromMilliseconds(250)
        });
        uint ack = await OpenForSniffingAsync(key);
        byte[] bytes = reason switch
        {
            "limit" => "GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n"u8.ToArray(),
            "unknown" => [0, 1, 2],
            "server-first" => [],
            _ => "GET /"u8.ToArray()
        };
        _outgoing.Add(TransportPacket.Tcp(key, reason == "fin" ? Ack | Fin : Ack, 11, ack, bytes));
        using var stream = await AcceptProxyAsync(key);
        if (bytes.Length > 0)
            Assert.Equal(11u + bytes.Length + (reason == "fin" ? 1 : 0), (await ReadAsync(key)).Ack);
        if (reason != "fin")
        {
            byte[] later = "GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n"u8.ToArray();
            _outgoing.Add(TransportPacket.Tcp(key, Ack | Fin, 11 + (uint)bytes.Length, ack, later));
            bytes = [.. bytes, .. later];
        }
        using var delivered = new MemoryStream();
        await stream.CopyToAsync(delivered, Token);
        Assert.Equal(bytes, delivered.ToArray());
        Assert.Equal(1, forwarder.SniffFallbacks);
        Assert.Equal(1, forwarder.ProxiedConnections);
        Assert.Equal(1, _connector.Attempts);
        Assert.Null(forwarder.LastError);
    }

    [Fact]
    public async Task ResetWhileWaitingForNameDoesNotDialOrReportFailure()
    {
        var key = Key(ProtocolType.Tcp, false);
        var forwarder = StartSniffing(RoutingEngine.FromJson(SniffRules));
        uint ack = await OpenForSniffingAsync(key);
        _outgoing.Add(TransportPacket.Tcp(key, Ack, 11, ack, "GET"u8));
        Assert.Equal(14u, (await ReadAsync(key)).Ack);
        _outgoing.Add(TransportPacket.Tcp(key, Rst, 14, 0));
        await WaitEmptyAsync(forwarder);
        Assert.Equal(0, _connector.Attempts);
        Assert.Equal(0, forwarder.SniffFallbacks);
        Assert.Null(forwarder.LastError);
    }

    [Fact]
    public async Task SniffedProxyConnectionFailureResetsEstablishedFlowWithoutRetry()
    {
        _connector.BlockTcp = true;
        var key = Key(ProtocolType.Tcp, false);
        var forwarder = StartSniffing(RoutingEngine.FromJson(SniffRules), options: new()
        {
            ConnectTimeout = TimeSpan.FromMilliseconds(500)
        });
        uint ack = await OpenForSniffingAsync(key);
        _outgoing.Add(TransportPacket.Tcp(key, Ack, 11, ack, "GET / HTTP/1.1\r\nHost: app.example\r\n\r\n"u8));
        var reset = await ReadAsync(key);
        Assert.Equal(Rst | Ack, reset.Flags);
        Assert.Equal(ack, reset.Sequence);
        await WaitEmptyAsync(forwarder);
        Assert.Equal(1, forwarder.FailedConnections);
        Assert.Equal("Failed", forwarder.LastProxyAttempt);
        Assert.IsType<TimeoutException>(forwarder.LastError);
        Assert.Equal(1, _connector.Attempts);
        Assert.Equal(0, forwarder.DirectConnections);
        Assert.Equal(0, forwarder.ProxiedConnections);
    }

    [Fact]
    public async Task StoppingWithPartialRequestCancelsSniffingWithoutFallback()
    {
        var key = Key(ProtocolType.Tcp, false);
        var forwarder = StartSniffing(RoutingEngine.FromJson(SniffRules));
        uint ack = await OpenForSniffingAsync(key);
        _outgoing.Add(TransportPacket.Tcp(key, Ack, 11, ack, "GET"u8));
        Assert.Equal(14u, (await ReadAsync(key)).Ack);
        _timeout.Cancel();
        await _running!.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(0, forwarder.ActiveConnections);
        Assert.Equal(0, forwarder.SniffFallbacks);
        Assert.Equal(0, _connector.Attempts);
        Assert.Null(forwarder.LastError);
    }

    [Fact]
    public void SniffingLimitsMustBePositiveAndBounded()
    {
        foreach (var options in new ForwardingOptions[]
        {
            new() { MaxSniffBytes = 0 }, new() { MaxSniffBytes = 65537 },
            new() { SniffTimeout = TimeSpan.Zero }, new() { SniffTimeout = TimeSpan.MaxValue }
        })
            Assert.Throws<ArgumentOutOfRangeException>(() => Start(options));
    }

    [Fact]
    public async Task DisabledSniffingRejectsAtSyn()
    {
        var forwarder = StartSniffing(RoutingEngine.FromJson(SniffRules), options: new() { EnableDomainSniffing = false });
        var key = Key(ProtocolType.Tcp, false);
        _outgoing.Add(TransportPacket.Tcp(key, Syn, 10, 0));
        Assert.Equal(Rst | Ack, (await ReadAsync(key)).Flags);
        Assert.Equal(1, forwarder.RejectedConnections);
        Assert.Equal(0, _connector.Attempts);
    }
}
